//! Merge agent additions at the autosync boundary. The local polling ID,
//! credential and target snapshot never go on the wire. Every revision
//! gets a new signed request and cannot inherit a previous decision.

use super::*;
use crate::access::Access;
use std::collections::BTreeSet;

const MAX_ADDITIONS: usize = 64;
const PER_AGENT: usize = 32;
const MAX_NAMES: usize = 128;
const MAX_BYTES: usize = 4096;

pub(super) struct Addition {
    id: String,
    agent: String,
    project: String,
    keys: Vec<String>,
    snapshot: String,
    caller: String,
    credential: Option<SecretString>,
    created: u64,
    deadline: Instant,
}

impl Addition {
    pub(super) fn live(&self, at: u64) -> bool {
        at < self.created + REQUEST_SECONDS && Instant::now() < self.deadline
    }

    fn matches(&self, id: &str, hash: &str) -> bool {
        self.id == id
            && self
                .credential
                .as_ref()
                .is_some_and(|h| ct_eq(h.expose().as_bytes(), hash.as_bytes()))
    }

    fn current(&self, store: &Store) -> bool {
        store
            .approval_targets(&self.project, Some(&self.keys))
            .is_ok_and(|(_, digest)| digest == self.snapshot)
    }

    fn pending(&self) -> Value {
        json!({"id": self.id, "status":"pending", "expiresAt": self.created + REQUEST_SECONDS})
    }
}

fn additions(p: &Pending) -> &[Addition] {
    match &p.claim {
        Claim::Keys(items) => items,
        _ => &[],
    }
}

fn fits<'a>(items: impl Iterator<Item = &'a Addition>) -> bool {
    let mut keys = Vec::new();
    let mut callers = BTreeSet::new();
    for a in items {
        keys.extend(&a.keys);
        callers.insert(&a.caller);
    }
    keys.len() <= MAX_NAMES
        && serde_json::to_vec(&(keys, callers)).is_ok_and(|v| v.len() <= MAX_BYTES)
}

impl Remote {
    pub(super) fn queue_keys(
        &self,
        shared: &Shared,
        store: &Store,
        agent: &Agent,
        project: &str,
        keys: Vec<String>,
        caller: String,
    ) -> Result<Value, Reply> {
        let channel = channel(shared, store, Role::AgentServer)?;
        let (project, _) = store.find_project(project)?.ok_or_else(invalid)?;
        if !channel.can_review_project(&project) {
            return Err(unavailable(
                "No paired owner can review this project. Use the password on this device.",
            ));
        }
        let mut state = self.state();
        state.prune();
        let outstanding = state
            .queued
            .iter()
            .chain(state.pending.iter().flat_map(additions));
        if outstanding.clone().count() >= MAX_ADDITIONS
            || outstanding.filter(|a| a.agent == agent.id).count() >= PER_AGENT
        {
            return Err(Reply::error(
                429,
                "Too many additions waiting for approval.",
            ));
        }
        let (_, snapshot) = store.approval_targets(&project, Some(&keys))?;
        let addition = Addition {
            id: hex(&random_array::<32>()),
            agent: agent.id.clone(),
            project,
            keys,
            snapshot,
            caller,
            credential: agent
                .credential_hash()
                .filter(|_| !agent.one_use())
                .map(SecretString::new),
            created: now(),
            deadline: Instant::now() + Duration::from_secs(REQUEST_SECONDS),
        };
        if !fits(std::iter::once(&addition)) {
            return Err(invalid());
        }
        let response = addition.pending();
        state.queued.push_back(addition);
        shared.autosync.approval_changed();
        Ok(response)
    }
}

impl State {
    pub(super) fn finish_addition(&mut self, addition: Addition, reply: &Reply) {
        if let Some(hash) = addition.credential {
            let mut body = reply.body.clone();
            body["id"] = json!(addition.id);
            if body["status"] == "approved" {
                body["result"]["approved"] = json!(addition.keys);
            }
            self.finish(addition.id, Claim::Agent(hash), Reply::ok(body));
        }
    }

    pub(super) fn poll_addition(&mut self, poll: &Poll, token: Option<&str>) -> Option<Reply> {
        let hash = token_hash(token?);
        let matches = |a: &Addition| a.matches(&poll.id, &hash);
        if let Some(i) = self.queued.iter().position(matches) {
            if !poll.cancel {
                return Some(Reply::ok(self.queued[i].pending()));
            }
            self.queued.remove(i);
        } else {
            let (i, j) = self
                .pending
                .iter()
                .enumerate()
                .find_map(|(i, p)| additions(p).iter().position(matches).map(|j| (i, j)))?;
            if !poll.cancel {
                return Some(Reply::ok(additions(&self.pending[i])[j].pending()));
            }
            // Invalidate the entire signed batch. Other local waiters keep
            // their IDs, deadlines and original snapshots for the next push.
            if let Claim::Keys(mut items) = self.pending.remove(i).claim {
                items.remove(j);
                self.queued.extend(items);
            }
        }
        Some(status(&poll.id, "canceled"))
    }

    pub(super) fn issue_keys(&mut self, store: &mut Store, channel: &Channel, access: &Access) {
        let mut waiting = Vec::from(std::mem::take(&mut self.queued));
        while let Some(first) = waiting.first() {
            let agent = first.agent.clone();
            let project = first.project.clone();
            let (group, rest): (Vec<_>, _) = waiting
                .into_iter()
                .partition(|a| a.agent == agent && a.project == project);
            waiting = rest;
            let active = self.pending.iter().position(|p| {
                additions(p)
                    .first()
                    .is_some_and(|a| a.agent == agent && a.project == project)
            });
            let paused = store
                .agent_records()
                .is_ok_and(|agents| agents.iter().any(|a| a.id == agent && a.review_paused()));
            if !self.has_capacity(Some(&agent), active)
                || paused
                || access.check_declined(&agent).is_err()
            {
                self.queued.extend(group);
                continue;
            }
            let existing = active
                .map(|i| additions(&self.pending[i]))
                .unwrap_or_default();
            let mut fresh = Vec::new();
            for item in group {
                if fits(existing.iter().chain(&fresh).chain(std::iter::once(&item))) {
                    fresh.push(item);
                } else {
                    self.queued.push_back(item);
                }
            }
            if fresh.is_empty() {
                continue;
            }
            if let Some(i) = active {
                if let Claim::Keys(mut previous) = self.pending.remove(i).claim {
                    previous.append(&mut fresh);
                    fresh = previous;
                }
            }
            let (items, stale): (Vec<_>, Vec<_>) =
                fresh.into_iter().partition(|a| a.current(store));
            for a in stale {
                self.finish_addition(a, &status("", "changed"));
            }
            if let Some(batch) = prepare_batch(store, channel, &items) {
                self.requests.push_back((Instant::now(), Some(agent)));
                self.pending.push(Pending {
                    claim: Claim::Keys(items),
                    ..batch
                });
            } else {
                for a in items {
                    self.finish_addition(a, &status("", "changed"));
                }
            }
        }
        // A silent queue (rate limit, decline, or full active set) needs
        // another turn even when there is no unrelated Git traffic.
        self.retry_keys_at = (!self.queued.is_empty()).then(|| Instant::now() + MINUTE);
    }
}

fn prepare_batch(store: &mut Store, channel: &Channel, items: &[Addition]) -> Option<Pending> {
    let first = items.first()?;
    let mut callers: BTreeSet<_> = items.iter().map(|a| a.caller.clone()).collect();
    let caller = callers.pop_first()?;
    let operation = Operation::Keys {
        agent_id: first.agent.clone(),
        project: first.project.clone(),
        keys: items.iter().flat_map(|a| a.keys.iter().cloned()).collect(),
        other_callers: callers.into_iter().collect(),
    };
    let key = Key32::random();
    let prepared = operation.prepare(store, &key, &caller).ok()?;
    let created = items.iter().map(|a| a.created).min()?;
    let sent = channel
        .request_at(
            prepared.description,
            prepared.digest,
            &prepared.projects,
            created,
        )
        .ok()?;
    Some(Pending {
        claim: Claim::Detached,
        target: None,
        requester: Some(first.agent.clone()),
        subjects: vec![first.agent.clone()],
        caller,
        sent,
        key,
        operation,
        deadline: items.iter().map(|a| a.deadline).min()?,
    })
}
