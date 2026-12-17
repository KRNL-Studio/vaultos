//! Server operations live only in this owner's memory. The store lock
//! serializes enqueue, cancellation, state recheck, consumption, and use.
//! Incoming reviews and outgoing decisions have no authority on their own.
mod keys;
mod operation;

use crate::api::{self, Reply};
use crate::human::Peer;
use crate::server::Shared;
use keys::Addition;
use operation::{Operation, Target};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use vaultos_core::admin::Admin;
use vaultos_core::agents::{token_hash, Agent};
use vaultos_core::crypto::{ct_eq, hex, random_array};
use vaultos_core::env::EnvImport;
use vaultos_core::model::HUMAN;
use vaultos_core::secret::Key32;
use vaultos_core::{Error, SecretString, Store};
use vaultos_sync::approvals::{
    now, Answer, Channel, Choice, Inbox, Packet, Review, Sent, MAX_REQUESTS, MAX_REVIEWS,
    REQUEST_SECONDS,
};
use vaultos_sync::{Role, Sync};

const MINUTE: Duration = Duration::from_secs(60);
const RATE: usize = 12;
const MAX_RECEIPTS: usize = 128;
const AGENT_LIMIT: usize = 2;
const AGENT_RATE: usize = 4;
// Leave room both in the local queue and in the receiving owner's
// independent per-server admission budget for the owner's commands.
const AGENT_SLOTS: usize = MAX_REQUESTS - 2;
/// Enough room for a 1 MiB .env plus JSON escaping. Descriptions have
/// their own much smaller limit, enforced independently on both devices.
pub(crate) const MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct Remote(Mutex<State>);

#[derive(Default)]
struct State {
    pending: Vec<Pending>,
    finished: VecDeque<Receipt>,
    requests: VecDeque<(Instant, Option<String>)>,
    queued: VecDeque<Addition>,
    retry_keys_at: Option<Instant>,
    reviews: Vec<Review>,
    answers: BTreeMap<String, Answer>,
    admissions: VecDeque<(Instant, String, String)>,
}

struct Pending {
    sent: Sent,
    claim: Claim,
    deadline: Instant,
    key: Key32,
    operation: Operation,
    target: Option<Target>,
    requester: Option<String>,
    subjects: Vec<String>,
    caller: String,
}

enum Claim {
    /// A separate capability for a local CLI. Never appears in sync or CLI output.
    Local(SecretString),
    /// Agent requests are also bound to the exact requesting credential.
    Agent(SecretString),
    /// Pollers only know their local IDs. Replacing a signed batch does
    /// not invalidate another addition's receipt or expose its keys.
    Keys(Vec<Addition>),
    /// An automatic notification about an already pending key or project.
    Detached,
}

impl Claim {
    fn matches(&self, ticket: Option<&str>, token: Option<&str>) -> bool {
        match (self, ticket, token) {
            (Self::Local(secret), Some(ticket), None) => {
                ct_eq(secret.expose().as_bytes(), ticket.as_bytes())
            }
            (Self::Agent(hash), None, Some(token)) => {
                ct_eq(hash.expose().as_bytes(), token_hash(token).as_bytes())
            }
            _ => false,
        }
    }

    fn same_caller(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(_), Self::Local(_)) | (Self::Detached, Self::Detached) => true,
            (Self::Agent(a), Self::Agent(b)) => a == b,
            _ => false,
        }
    }
}

struct Receipt {
    id: String,
    claim: Claim,
    reply: Reply,
    at: Instant,
}

fn status(id: &str, state: &str) -> Reply {
    Reply::ok(json!({"id": id, "status": state}))
}

fn unavailable(reason: &str) -> Reply {
    Reply::error(503, reason)
}

fn invalid() -> Reply {
    // Do not turn an unauthenticated preview into an oracle for grants or item names.
    Reply::error(400, "Cannot review this operation. Check the selection, limits and command, or use the password.")
}

fn audit(
    store: &mut Store,
    action: &str,
    id: &str,
    owner: &str,
    choice: Choice,
) -> Result<(), Error> {
    store.audit(
        action,
        &format!("request {id}, device {owner}, {choice:?}"),
        HUMAN,
    )
}

impl State {
    fn finish(&mut self, id: String, claim: Claim, reply: Reply) {
        if let Claim::Keys(additions) = claim {
            for addition in additions {
                self.finish_addition(addition, &reply);
            }
            return;
        }
        if !matches!(claim, Claim::Detached) {
            if self.finished.len() >= MAX_RECEIPTS {
                self.finished.pop_front();
            }
            self.finished.push_back(Receipt {
                id,
                claim,
                reply,
                at: Instant::now(),
            });
        }
    }

    fn prune(&mut self) -> bool {
        let before = self.pending.len();
        let at = now();
        self.pending.retain_mut(|p| {
            let live = p.sent.expires_at() > at && Instant::now() < p.deadline;
            if !live {
                if let Claim::Keys(items) = &mut p.claim {
                    // Only the oldest member necessarily expired.
                    self.queued.extend(items.drain(..).filter(|a| a.live(at)));
                }
            }
            live
        });
        self.finished
            .retain(|r| r.at.elapsed() < Duration::from_secs(REQUEST_SECONDS));
        self.requests.retain(|(t, _)| t.elapsed() < MINUTE);
        self.queued.retain(|a| a.live(at));
        self.reviews.retain(|r| r.expires_at > at);
        self.admissions.retain(|(t, _, _)| t.elapsed() < MINUTE);
        let retry =
            !self.queued.is_empty() && self.retry_keys_at.is_some_and(|t| Instant::now() >= t);
        if retry {
            self.retry_keys_at = None;
        }
        self.pending.len() != before || retry
    }

    fn has_capacity(&self, agent: Option<&str>, replacing: Option<usize>) -> bool {
        let active = self
            .pending
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != replacing);
        if active.clone().count() >= MAX_REQUESTS || self.requests.len() >= RATE {
            return false;
        }
        let Some(agent) = agent else { return true };
        let agents = active.filter_map(|(_, p)| p.requester.as_deref());
        let recent = self.requests.iter().filter_map(|(_, id)| id.as_deref());
        agents.clone().count() < AGENT_SLOTS
            && agents.filter(|id| *id == agent).count() < AGENT_LIMIT
            && recent.clone().count() < AGENT_SLOTS
            && recent.filter(|id| *id == agent).count() < AGENT_RATE
    }

    fn receive_reviews(&mut self, channel: &Channel, inbox: Inbox) {
        // Remember our own delivered decisions across a desktop handover.
        // Keep them until the server removes the corresponding request.
        for answer in inbox.answers.iter().filter(|a| channel.current(a.packet())) {
            self.answers
                .entry(answer.review().to_owned())
                .or_insert_with(|| answer.clone());
        }
        self.answers.retain(|id, a| {
            channel.current(a.packet()) && inbox.reviews.iter().any(|r| &r.id == id)
        });
        self.reviews.clear();
        for review in inbox.reviews {
            if self.answers.contains_key(&review.id)
                || inbox.answers.iter().any(|a| a.review() == review.id)
            {
                continue;
            }
            // A malicious peer may replace its whole batch every round.
            // Admission on the receiving owner never trusts sender-side limits.
            if !self.admissions.iter().any(|(_, _, id)| id == &review.id) {
                if self.admissions.len() >= MAX_REVIEWS
                    || self
                        .admissions
                        .iter()
                        .filter(|(_, server, _)| *server == review.server)
                        .count()
                        >= MAX_REQUESTS
                {
                    continue;
                }
                self.admissions.push_back((
                    Instant::now(),
                    review.server.clone(),
                    review.id.clone(),
                ));
            }
            self.reviews.push(review);
        }
    }

    fn receive_decisions(
        &mut self,
        shared: &Shared,
        store: &mut Store,
        channel: &Channel,
        inbox: Inbox,
    ) {
        let mut pending = std::mem::take(&mut self.pending);
        for p in pending.drain(..) {
            let id = p.sent.id().to_owned();
            if !channel.current(p.sent.packet()) {
                self.finish(id.clone(), p.claim, status(&id, "expired"));
                continue;
            }
            let mut matching = inbox.answers.iter().filter(|a| a.id() == id);
            let Some(answer) = matching.next() else {
                self.pending.push(p);
                continue;
            };
            // Consume before doing anything fallible. Conflicting concurrent
            // decisions, redirects, stale approvals and replays fail closed.
            let reply = if matching.next().is_some()
                || !p.sent.accepts(answer)
                || Instant::now() >= p.deadline
            {
                status(&id, "expired")
            } else if answer.choice() == Choice::Deny {
                for agent in p.subjects.iter().chain(&p.requester) {
                    shared.access.decline(agent);
                }
                let _ = store.pause_agent_reviews(&p.subjects);
                let _ = audit(store, "remote_denied", &id, answer.owner(), answer.choice());
                status(&id, "denied")
            } else if let Some(prepared) = p
                .operation
                .prepare(store, &p.key, &p.caller)
                .ok()
                .filter(|prepared| p.sent.matches(&prepared.digest) && answer.live())
            {
                match audit(
                    store,
                    "remote_approved",
                    &id,
                    answer.owner(),
                    answer.choice(),
                )
                .and_then(|()| {
                    p.operation
                        .apply(store, &shared.access, answer, prepared.plan)
                }) {
                    Ok(result) => Reply::ok(
                        json!({"id": id, "status": "approved", "choice": answer.choice(), "result": result}),
                    ),
                    Err(_) => {
                        let _ = audit(store, "remote_failed", &id, answer.owner(), answer.choice());
                        status(&id, "failed")
                    }
                }
            } else {
                let _ = audit(
                    store,
                    "remote_changed",
                    &id,
                    answer.owner(),
                    answer.choice(),
                );
                status(&id, "changed")
            };
            self.finish(id, p.claim, reply);
        }
    }
}

impl Remote {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn review_ids(&self) -> Vec<String> {
        let at = now();
        let state = self.state();
        // Prefer the latest arrival when a wake-up delivers a whole
        // batch. The server appends retries after outstanding requests.
        let mut reviews: Vec<_> = state
            .reviews
            .iter()
            .rev()
            .filter(|review| review.expires_at > at)
            .collect();
        reviews.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        reviews
            .into_iter()
            .map(|review| review.id.clone())
            .collect()
    }

    pub(crate) fn clear(&self) {
        *self.state() = State::default();
    }

    pub(crate) fn prune(&self, shared: &Shared) {
        if self.state().prune() {
            shared.autosync.approval_changed();
        }
    }

    /// Called only after a successful, conflict-free pull under the sync and store locks.
    pub(crate) fn receive(
        &self,
        shared: &Shared,
        store: &mut Store,
        sync: &Sync,
        inbox: Inbox,
        pull_only: bool,
    ) {
        let Ok(channel) = enabled(shared, store)
            .and_then(|()| sync.approval_channel(store).map_err(|_| invalid()))
        else {
            self.clear();
            return;
        };
        let mut state = self.state();
        let queued = state.answers.len() + state.pending.len();
        let pruned = state.prune();
        match channel.role() {
            Role::Owner => {
                state.pending.clear();
                state.queued.clear();
                state.receive_reviews(&channel, inbox);
            }
            Role::AgentServer => {
                state.reviews.clear();
                state.answers.clear();
                state.receive_decisions(shared, store, &channel, inbox);
            }
        }
        // Only an actual local change schedules a normal follow-up round.
        // A bare or repeated nudge cannot turn a pull into a push.
        if pull_only && (pruned || queued > state.answers.len() + state.pending.len()) {
            shared.autosync.approval_changed();
        }
    }

    pub(crate) fn packets(
        &self,
        shared: &Shared,
        store: &mut Store,
        sync: &Sync,
    ) -> Option<Vec<Packet>> {
        if enabled(shared, store).is_err() {
            return None;
        }
        let channel = sync.approval_channel(store).ok()?;
        let mut state = self.state();
        state.prune();
        if channel.role() == Role::AgentServer {
            state.issue_keys(store, &channel, &shared.access);
        }
        let packets = state
            .pending
            .iter()
            .map(|p| p.sent.packet())
            .chain(state.answers.values().map(Answer::packet))
            .filter(|p| channel.current(p))
            .cloned()
            .collect();
        Some(packets)
    }

    fn submit(
        &self,
        shared: &Shared,
        store: &mut Store,
        operation: Operation,
        caller: String,
        claim: Claim,
    ) -> Result<Reply, Reply> {
        api::ready(store)?;
        let channel = channel(shared, store, Role::AgentServer)?;
        let mut state = self.state();
        state.prune();
        let requester = match &operation {
            // Enrollment has no prior token. Group reissues under the
            // existing agent ID and new names under their normalized name.
            Operation::Admin(
                Admin::Enroll(vaultos_core::agents::Enrollment { name, .. })
                | Admin::Connect { name, .. },
            ) => Some(
                store
                    .enrollment_agent(name)
                    .map_err(|_| invalid())?
                    .map_or_else(
                        || format!("enrollment:{}", name.trim().to_lowercase()),
                        |a| a.id,
                    ),
            ),
            _ if matches!(claim, Claim::Local(_)) => None,
            _ => operation.requester().map(str::to_owned),
        };
        let agent = requester.as_deref();
        if let Some(id) = agent {
            shared.access.check_declined(id)?;
        }
        let full = || Reply::error(429, "Too many remote approval requests. Wait a minute.");
        if state.requests.len() >= RATE {
            return Err(full());
        }
        let key = Key32::random();
        let prepared = operation.prepare(store, &key, &caller).map_err(|_| {
            if state.has_capacity(agent, None) {
                state
                    .requests
                    .push_back((Instant::now(), agent.map(str::to_owned)));
            }
            invalid()
        })?;
        let subjects = operation.affected_agents(store).map_err(|_| invalid())?;
        for agent in store
            .agent_records()?
            .iter()
            .filter(|agent| subjects.contains(&agent.id) || requester.as_ref() == Some(&agent.id))
        {
            shared.access.check_request(agent)?;
        }
        let target = operation.target(&prepared.description);
        let replacing = state.pending.iter().position(|p| {
            target.is_some()
                && p.target == target
                && p.caller == caller
                && p.claim.same_caller(&claim)
        });
        if !state.has_capacity(agent, replacing) {
            return Err(full());
        }
        state
            .requests
            .push_back((Instant::now(), agent.map(str::to_owned)));
        let sent = channel
            .request(prepared.description, prepared.digest, &prepared.projects)
            .map_err(|e| {
                if e.code == "NO_REVIEWER" {
                    unavailable(&e.message)
                } else {
                    invalid()
                }
            })?;
        let mut response =
            json!({"status":"pending", "id": sent.id(), "expiresAt": sent.expires_at()});
        if let Claim::Local(secret) = &claim {
            response["ticket"] = json!(secret.expose());
        }
        // Retire the previous binding only once the new review can be sent.
        if let Some(i) = replacing {
            let old = state.pending.remove(i);
            let id = old.sent.id();
            state.finish(id.into(), old.claim, status(id, "changed"));
        }
        state.pending.push(Pending {
            target,
            requester,
            subjects,
            sent,
            claim,
            deadline: Instant::now() + Duration::from_secs(REQUEST_SECONDS),
            key,
            operation,
            caller,
        });
        shared.autosync.approval_changed();
        Ok(Reply::ok(response))
    }

    /// A claimant can ask only about its own operation. Cancellation races
    /// the decision under the very same lock, so password fallback cannot
    /// apply a command a second time after it has already run.
    fn poll(&self, shared: &Shared, poll: Poll, token: Option<&str>) -> Reply {
        let mut state = self.state();
        if state.prune() {
            shared.autosync.approval_changed();
        }
        let matches =
            |id: &str, claim: &Claim| id == poll.id && claim.matches(poll.ticket.as_deref(), token);
        if let Some(i) = state.finished.iter().position(|r| matches(&r.id, &r.claim)) {
            return state.finished.remove(i).expect("located receipt").reply;
        }
        if let Some(reply) = state.poll_addition(&poll, token) {
            if poll.cancel {
                shared.autosync.approval_changed();
            }
            return reply;
        }
        if let Some(i) = state
            .pending
            .iter()
            .position(|p| matches(p.sent.id(), &p.claim))
        {
            if poll.cancel {
                state.pending.remove(i);
                shared.autosync.approval_changed();
                return status(&poll.id, "canceled");
            }
            return Reply::ok(
                json!({"id":poll.id, "status":"pending", "expiresAt":state.pending[i].sent.expires_at()}),
            );
        }
        status(&poll.id, "expired")
    }
}

fn enabled(shared: &Shared, store: &Store) -> Result<(), Reply> {
    if !store.is_unlocked() {
        return Err(Reply::from_error(&Error::Locked));
    }
    if !crate::autosync::settings(store).0 {
        return Err(unavailable(
            "Automatic sync is off. Use the password on this device.",
        ));
    }
    if !shared.autosync.approval_ready() {
        return Err(unavailable(
            "Automatic sync is halted or stopping. Use the password on this device.",
        ));
    }
    Ok(())
}

fn channel(shared: &Shared, store: &Store, role: Role) -> Result<Channel, Reply> {
    enabled(shared, store)?;
    let sync = shared.autosync.sync(store);
    if !sync.configured(store) {
        return Err(unavailable(
            "Sync is not configured. Pair an owner first, or use the password.",
        ));
    }
    let c = sync.approval_channel(store).map_err(|e| {
        if e.code == "VERIFYING_PULL" {
            return Reply::error(425, e.message);
        }
        unavailable(
            "No verified owner is paired. Complete pairing and sync first, or use the password.",
        )
    })?;
    if c.role() != role {
        return Err(match role {
            Role::AgentServer => {
                unavailable("Only a paired agent server can request remote approval.")
            }
            Role::Owner => Reply::error(
                403,
                "Only a paired owner device can review remote requests.",
            ),
        });
    }
    Ok(c)
}

/// Only the password-authenticated human route and the desktop Rust
/// handlers call this function. No review list is exposed to session-only clients.
pub(crate) fn owner(
    shared: &Shared,
    store: &mut Store,
    decision: Option<(&str, Choice)>,
) -> Result<Value, Reply> {
    api::ready(store)?;
    let channel = match channel(shared, store, Role::Owner) {
        // A nudge can arrive between polls. While the checkout is being
        // verified, return no reviews and never sign a decision.
        Err(r) if decision.is_none() && r.status == 425 => return Ok(json!([])),
        result => result?,
    };
    let mut state = shared.remote.state();
    state.prune();
    let Some((id, choice)) = decision else {
        return Ok(json!(state.reviews));
    };
    let review = state
        .reviews
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| Reply::error(409, "This request is no longer waiting"))?;
    let answer = channel.decide(review, choice).map_err(|_| invalid())?;
    audit(store, "remote_decision", id, &review.server, choice)?;
    state.answers.insert(id.into(), answer);
    state.reviews.retain(|r| r.id != id);
    shared.autosync.approval_changed();
    Ok(json!({"id": id, "choice": choice, "status":"queued"}))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Submission {
    Command {
        command: Admin,
        overwrite: Option<Vec<String>>,
    },
    ApproveKeys {
        ids: Vec<String>,
        all: bool,
        project: Option<String>,
    },
    Approve {
        ids: Vec<String>,
        all: bool,
    },
}

impl Submission {
    fn resolve(self, store: &Store) -> Result<Admin, Reply> {
        match self {
            Self::Command {
                mut command,
                overwrite,
            } => {
                if let Admin::ImportEnv {
                    project,
                    environment,
                    contents,
                    expect,
                } = &mut command
                {
                    let mut preview = EnvImport::parse(contents)
                        .and_then(|import| {
                            import.preview_in(store, project, environment.as_deref())
                        })
                        .map_err(|_| invalid())?;
                    let digest = store
                        .env_import_digest(&preview, contents)
                        .map_err(|_| invalid())?;
                    if expect.as_ref().is_some_and(|expected| *expected != digest) {
                        return Err(invalid());
                    }
                    if let Some(mut keys) = overwrite {
                        keys.sort();
                        preview.overwritten_keys.sort();
                        if keys != preview.overwritten_keys {
                            return Err(invalid());
                        }
                    }
                    *expect = Some(digest);
                } else if overwrite.is_some()
                    || matches!(
                        command,
                        Admin::DecideAccess { .. } | Admin::DecidePending { .. }
                    )
                {
                    return Err(invalid());
                }
                Ok(command)
            }
            Self::ApproveKeys {
                mut ids,
                all,
                project,
            } => {
                if all != ids.is_empty() || (!all && project.is_some()) {
                    return Err(invalid());
                }
                if all {
                    let project = project
                        .map(|p| {
                            store
                                .find_project(&p)
                                .map_err(|_| invalid())?
                                .map(|p| p.0)
                                .ok_or_else(invalid)
                        })
                        .transpose()?;
                    ids = store
                        .pending_reviews()
                        .map_err(|_| invalid())?
                        .into_iter()
                        .filter(|r| project.as_ref().is_none_or(|id| *id == r.project_id))
                        .map(|r| r.id)
                        .collect();
                }
                Ok(Admin::DecidePending { ids, approve: true })
            }
            Self::Approve { ids, all } => {
                if all != ids.is_empty() {
                    return Err(invalid());
                }
                let mut reviews = store.access_requests().map_err(|_| invalid())?;
                if !all {
                    reviews.retain(|r| ids.contains(&r.id));
                    if reviews.len() != ids.len() {
                        return Err(invalid());
                    }
                }
                Ok(Admin::DecideAccess {
                    reviews,
                    approve: true,
                })
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Poll {
    id: String,
    ticket: Option<String>,
    #[serde(default)]
    cancel: bool,
}

pub(crate) fn route(
    shared: &Shared,
    path: &str,
    body: &[u8],
    token: Option<&str>,
    pid: Option<i32>,
) -> Reply {
    shared
        .with_store(|store| {
            api::ready(store)?;
            match path {
                "/remote/available" => {
                    channel(shared, store, Role::AgentServer)?;
                    Ok(Reply::ok(json!({"available": true})))
                }
                "/remote/request" => {
                    enabled(shared, store)?;
                    let req: Submission = serde_json::from_slice(body).map_err(|_| invalid())?;
                    let command = req.resolve(store)?;
                    let ticket = SecretString::new(hex(&random_array::<32>()));
                    shared.remote.submit(
                        shared,
                        store,
                        Operation::Admin(command),
                        crate::enrollment::caller(&Peer::of(pid)),
                        Claim::Local(ticket),
                    )
                }
                "/remote/status" => {
                    let poll: Poll = serde_json::from_slice(body).map_err(|_| invalid())?;
                    if poll.id.len() != 64 || !poll.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(Reply::error(400, "Invalid request ID"));
                    }
                    if let Some(token) = token {
                        store
                            .authenticate_agent(token)?
                            .ok_or_else(|| Reply::error(403, "An active agent is required"))?;
                    }
                    Ok(shared.remote.poll(shared, poll, token))
                }
                _ => Err(Reply::error(404, "Not found")),
            }
        })
        .unwrap_or_else(|r| r)
}

pub(crate) fn access(
    shared: &Shared,
    agent: Agent,
    ask: crate::access::Ask,
    pid: Option<i32>,
) -> Reply {
    shared
        .with_store(|store| {
            api::ready(store)?;
            let hash = agent.credential_hash().ok_or_else(invalid)?;
            if !store
                .agent_records()?
                .iter()
                .any(|a| a.id == agent.id && a.credential_hash() == Some(hash))
            {
                return Err(invalid());
            }
            let claim = Claim::Agent(SecretString::new(hash));
            shared.remote.submit(
                shared,
                store,
                Operation::Access {
                    agent_id: agent.id,
                    project: ask.project,
                    scopes: ask.scopes,
                    minutes: ask.minutes,
                    reason: ask.reason,
                },
                crate::enrollment::caller(&Peer::of(pid)),
                claim,
            )
        })
        .unwrap_or_else(|r| r)
}

/// Already saved local requests stay pending if sync is off, full, or halted.
pub(crate) fn connected(shared: &Shared, store: &mut Store, result: &Value, pid: Option<i32>) {
    if let Some(id) = result["requestId"].as_str() {
        let req = Submission::Approve {
            ids: vec![id.into()],
            all: false,
        };
        if let Ok(command) = req.resolve(store) {
            let _ = shared.remote.submit(
                shared,
                store,
                Operation::Admin(command),
                crate::enrollment::caller(&Peer::of(pid)),
                Claim::Detached,
            );
        }
    }
}

pub(crate) fn added(
    shared: &Shared,
    store: &mut Store,
    agent: &Agent,
    req: &api::Request,
    reply: &mut Reply,
    pid: Option<i32>,
) {
    if req.method != "POST" || reply.status != 200 || req.agent_token.is_none() {
        return;
    }
    let (project, keys) = if req.target == "/import" {
        let Some(name) = reply.body["project"].as_str() else {
            return;
        };
        let Ok(keys) = serde_json::from_value::<Vec<String>>(reply.body["keys"].clone()) else {
            return;
        };
        (name.to_owned(), keys)
    } else {
        let Some(path) = req
            .target
            .strip_prefix("/projects/")
            .and_then(|s| s.strip_suffix("/secrets"))
        else {
            return;
        };
        let (Ok(project), Some(key)) = (api::decode(path), reply.body["key"].as_str()) else {
            return;
        };
        (project, vec![key.to_owned()])
    };
    let (Ok(Some((id, _))), Ok(rows)) = (store.find_project(&project), store.pending_reviews())
    else {
        return;
    };
    let actor = agent.reference();
    let keys: Vec<_> = keys
        .into_iter()
        .filter(|key| {
            rows.iter()
                .any(|r| r.project_id == id && r.key == *key && r.modified_by == actor)
        })
        .collect();
    if !keys.is_empty() {
        match shared.remote.queue_keys(
            shared,
            store,
            agent,
            &project,
            keys,
            crate::enrollment::caller(&Peer::of(pid)),
        ) {
            Ok(approval) => reply.body["approval"] = approval,
            Err(error) if crate::autosync::settings(store).0 => {
                reply.body["approval"] = json!({"status":"unavailable"});
                if error.status == 503 {
                    reply.body["approval"]["message"] = error.body["error"].clone();
                }
            }
            Err(_) => {}
        }
    }
}
