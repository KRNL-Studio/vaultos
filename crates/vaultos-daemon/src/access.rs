//! Just-in-time access: an agent asks for scopes on one project for a few minutes
//! (`POST /access/request`), and the human confirms it in the app (Touch ID, or the app's
//! dialog). A grant applies only to that project, lives only in the owner's memory and ends
//! when it expires, when the vault locks, when the human ends it, or when the owner stops.
//! A request may name a project that does not exist yet; confirming it creates the project.
//! A headless agent server instead queues a remote review. The remote owner
//! can sign a one-use credit or an encrypted, project-scoped grant.

use crate::api::Reply;
use crate::human::{clean, Peer};
use crate::server::{Confirm, Confirming, Shared};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use vaultos_core::admin::{Admin, ProjectChange};
use vaultos_core::agents::{Agent, ALL_SCOPES};
use vaultos_core::model::{agent_ref, HUMAN};
use vaultos_core::SecretString;

pub const DEFAULT_MINUTES: u64 = 15;
pub const MAX_MINUTES: u64 = 60;
/// After the human declines, that agent waits this long before asking again.
const DECLINED_PAUSE: Duration = Duration::from_secs(60);

/// Temporary scopes for one agent on one project.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub agent_id: String,
    pub agent: String,
    pub project_id: String,
    pub project: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub once: bool,
    #[serde(skip)]
    consumed: Option<Arc<AtomicBool>>,
    // Retained by a running command so ending access can stop it even
    // though the credit no longer appears in the agent's live grants.
    #[serde(skip)]
    revoked: Arc<AtomicBool>,
    #[serde(skip)]
    credential: Option<SecretString>,
    #[serde(skip)]
    until: Instant,
    #[serde(skip)]
    locks: u64,
}

impl Grant {
    pub fn allows(&self, project_id: &str, scope: &str) -> bool {
        self.project_id == project_id && self.scopes.iter().any(|s| s == scope)
    }

    pub(crate) fn belongs_to(&self, agent: &Agent) -> bool {
        self.agent_id == agent.id
            && self
                .credential
                .as_ref()
                .is_none_or(|h| Some(h.expose()) == agent.credential_hash())
    }

    /// A single request can check several keys or scopes. All checks and
    /// the next live() snapshot are serialized by the owner's store lock.
    pub(crate) fn use_for(&self, project: &str, scope: &str) -> bool {
        if self.until <= Instant::now() || !self.allows(project, scope) {
            return false;
        }
        if let Some(used) = &self.consumed {
            used.store(true, Ordering::Release);
        }
        true
    }

    pub(crate) fn claimed(&self) -> bool {
        self.consumed
            .as_ref()
            .is_some_and(|v| v.load(Ordering::Acquire))
    }

    pub(crate) fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub(crate) fn expires_in(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }
}

/// Resolve names under the same store lock as a grant edit. Only discard
/// in-memory access once the matching encrypted change has committed.
pub(crate) enum Revocations {
    All,
    Projects(Vec<String>),
}

impl Revocations {
    pub(crate) fn for_command(
        command: &Admin,
        store: &vaultos_core::Store,
    ) -> vaultos_core::Result<Self> {
        Ok(match command {
            Admin::Enroll(_)
            | Admin::Revoke { .. }
            | Admin::Grant {
                scopes: Some(_), ..
            }
            | Admin::Grant {
                projects: Some(ProjectChange::Replace(_)),
                ..
            } => Self::All,
            Admin::Grant {
                projects: Some(ProjectChange::Edit { remove, .. }),
                ..
            } => Self::Projects(store.grant_project_ids(remove)?),
            _ => Self::Projects(Vec::new()),
        })
    }

    pub(crate) fn apply(self, access: &Access, agent_id: &str) {
        match self {
            Self::All => {
                access.end(agent_id, None);
            }
            Self::Projects(ids) => {
                for id in ids {
                    access.end(agent_id, Some(&id));
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Access {
    grants: Mutex<Vec<Grant>>,
    declined: Mutex<HashMap<String, Instant>>,
    confirm: Mutex<Option<Confirm>>,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Access")
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Access {
    pub(crate) fn decline(&self, agent_id: &str) {
        lock(&self.declined).insert(agent_id.into(), Instant::now());
    }

    pub(crate) fn check_request(&self, agent: &Agent) -> Result<(), Reply> {
        if agent.review_paused() {
            return Err(Self::paused());
        }
        self.check_declined(&agent.id)
    }

    fn paused() -> Reply {
        Reply::error(
            429,
            "The human declined this agent's last request. Wait a minute before asking again",
        )
    }

    pub(crate) fn check_declined(&self, agent_id: &str) -> Result<(), Reply> {
        let mut declined = lock(&self.declined);
        declined.retain(|_, at| at.elapsed() < DECLINED_PAUSE);
        if declined.contains_key(agent_id) {
            return Err(Self::paused());
        }
        Ok(())
    }

    /// The grants still in force while the vault's lock count is `locks`.
    pub(crate) fn live(&self, locks: u64) -> Vec<Grant> {
        let mut g = lock(&self.grants);
        g.retain(|g| {
            g.locks == locks
                && g.until > Instant::now()
                && (!g.claimed() || Arc::strong_count(&g.revoked) > 1)
        });
        g.iter().filter(|g| !g.claimed()).cloned().collect()
    }

    /// One credit across the whole reviewed set, including multi-project
    /// connection requests. It cannot outlive the session or a token change.
    pub(crate) fn once(
        &self,
        agent: &Agent,
        projects: &[(String, String)],
        scopes: &[String],
        locks: u64,
        ttl: Duration,
    ) {
        let Some(hash) = agent.credential_hash() else {
            return;
        };
        let consumed = Arc::new(AtomicBool::new(false));
        let until = Instant::now() + ttl;
        let expires_at = vaultos_core::model::iso_after(ttl);
        lock(&self.grants).extend(projects.iter().map(|(id, name)| Grant {
            agent_id: agent.id.clone(),
            agent: agent.name.clone(),
            project_id: id.clone(),
            project: name.clone(),
            scopes: scopes.to_vec(),
            expires_at: expires_at.clone(),
            once: true,
            consumed: Some(consumed.clone()),
            revoked: Arc::default(),
            credential: Some(SecretString::new(hash)),
            until,
            locks,
        }));
    }

    pub(crate) fn set_confirm(&self, confirm: Option<Confirm>) {
        *lock(&self.confirm) = confirm;
    }

    /// Ends an agent's grants (all of them, or one project's).
    pub(crate) fn end(&self, agent_id: &str, project_id: Option<&str>) -> usize {
        let mut g = lock(&self.grants);
        let before = g.len();
        g.retain(|g| {
            let keep = g.agent_id != agent_id || project_id.is_some_and(|p| p != g.project_id);
            if !keep {
                g.revoked.store(true, Ordering::Release);
            }
            keep
        });
        before - g.len()
    }
}

pub(crate) struct Ask {
    pub project: String,
    pub scopes: Vec<String>,
    pub minutes: u64,
    pub reason: String,
}

fn parse(body: &[u8]) -> Result<Ask, Reply> {
    let bad = |m: &str| Reply::error(400, m);
    let b: Value = serde_json::from_slice(body).map_err(|_| bad("Invalid JSON body"))?;
    let project = b["project"]
        .as_str()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| bad("project is required"))?
        .to_owned();
    let mut scopes: Vec<String> = b["scopes"]
        .as_array()
        .and_then(|a| a.iter().map(|s| s.as_str().map(str::to_owned)).collect())
        .filter(|s: &Vec<String>| !s.is_empty())
        .ok_or_else(|| bad("scopes must be a list, like [\"read\"]"))?;
    if let Some(s) = scopes.iter().find(|s| !ALL_SCOPES.contains(&s.as_str())) {
        return Err(bad(&format!("Unknown scope {}", clean(s))));
    }
    scopes.sort();
    scopes.dedup();
    let minutes = match &b["minutes"] {
        Value::Null => DEFAULT_MINUTES,
        v => v
            .as_u64()
            .filter(|m| (1..=MAX_MINUTES).contains(m))
            .ok_or_else(|| bad("minutes must be 1 to 60"))?,
    };
    let reason = b["reason"].as_str().map(clean).unwrap_or_default();
    if reason.is_empty() {
        return Err(bad("reason is required: say what the access is for"));
    }
    Ok(Ask {
        project,
        scopes,
        minutes,
        reason,
    })
}

/// `POST /access/request`, with this agent's token.
pub(crate) async fn request(
    shared: Arc<Shared>,
    token: String,
    body: Vec<u8>,
    pid: Option<i32>,
) -> Reply {
    let ask = match parse(&body) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let s = shared.clone();
    let project = ask.project.clone();
    let found = tokio::task::spawn_blocking(move || {
        s.with_store(|store| {
            if !store.is_unlocked() {
                return Err(Reply::error(423, "Vault is locked. Unlock the app."));
            }
            let agent = match store.authenticate_agent(&token) {
                Ok(Some(a)) => a,
                _ => {
                    return Err(Reply::error(
                        403,
                        "An enrolled, active agent token is required",
                    ))
                }
            };
            let found = store.find_project(&project).ok().flatten();
            let local_review = s.autosync.sync(store).require_review_owner(store).is_ok();
            Ok((agent, found, store.lock_count(), local_review))
        })
    })
    .await
    .unwrap_or_else(|_| Err(Reply::error(500, "Internal error")));
    let (agent, found, locks, local_review) = match found {
        Ok(f) => f,
        Err(r) => return r,
    };
    let not_granted = || Reply::error(403, "The human did not grant this access");
    // A project that does not exist yet is asked about like any other, so the reply cannot tell
    // an agent which names exist; confirming creates it.
    let (project_id, project) = match found {
        Some((id, name)) => (Some(id), name),
        None => (None, ask.project.clone()),
    };
    if let Err(reply) = shared.access.check_request(&agent) {
        return reply;
    }
    let confirm = lock(&shared.access.confirm)
        .clone()
        .filter(|_| local_review);
    let Some(confirm) = confirm else {
        return tokio::task::spawn_blocking(move || {
            crate::remote::access(&shared, agent, ask, pid)
        })
        .await
        .unwrap_or_else(|_| Reply::error(500, "Internal error"));
    };
    if shared.confirming.swap(true, Ordering::SeqCst) {
        return Reply::error(429, "Another request is waiting for confirmation");
    }
    let _one = Confirming(&shared.confirming);
    let reason = format!(
        "{}give agent “{}” {} access to {} for {} minutes, for “{}” ({})",
        if project_id.is_none() {
            "create a new project and "
        } else {
            ""
        },
        clean(&agent.name),
        ask.scopes.join(", "),
        clean(&project),
        ask.minutes,
        ask.reason,
        Peer::of(pid).shown(),
    );
    let answer = tokio::task::spawn_blocking(move || (confirm.0)(&reason))
        .await
        .ok()
        .flatten();
    if answer != Some(true) {
        shared.access.decline(&agent.id);
        let s = shared.clone();
        let _ = tokio::task::spawn_blocking(move || {
            s.with_store(|store| {
                if store.lock_count() == locks && store.is_unlocked() {
                    let _ = store.pause_agent_reviews(std::slice::from_ref(&agent.id));
                    let _ = store.audit_event(
                        "deny_access",
                        HUMAN,
                        &vaultos_core::activity::Fields {
                            agent: Some(agent.name),
                            outcome: vaultos_core::activity::Outcome::Denied,
                            ..Default::default()
                        },
                    );
                }
            })
        })
        .await;
        return not_granted();
    }
    let ttl = Duration::from_secs(ask.minutes * 60);
    let s = shared.clone();
    let (agent_id, agent_name, scopes) = (agent.id.clone(), agent.name.clone(), ask.scopes);
    let recorded = tokio::task::spawn_blocking(move || {
        s.with_store(|store| -> Option<Grant> {
            if store.lock_count() != locks || !store.is_unlocked() {
                return None;
            }
            s.autosync.sync(store).require_review_owner(store).ok()?;
            // Created by the human's confirmation, unless someone made it meanwhile.
            let (project_id, project) = match project_id {
                Some(id) => (id, project),
                None => match store.find_project(&project).ok().flatten() {
                    Some(found) => found,
                    None => store.create_project(&project, HUMAN).ok()?,
                },
            };
            let detail = format!(
                "{} ({}): {} on {} for {} min: {}",
                agent_name,
                agent_ref(&agent_id),
                scopes.join(", "),
                project,
                ask.minutes,
                ask.reason
            );
            store.audit("access-grant", &detail, HUMAN).ok()?;
            Some(Grant {
                agent_id,
                agent: agent_name,
                project_id,
                project,
                scopes,
                expires_at: vaultos_core::model::iso_after(ttl),
                once: false,
                consumed: None,
                revoked: Arc::default(),
                credential: None,
                until: Instant::now() + ttl,
                locks,
            })
        })
    })
    .await
    .ok()
    .flatten();
    let Some(grant) = recorded else {
        return not_granted();
    };
    lock(&shared.access.declined).remove(&agent.id);
    lock(&shared.access.grants).push(grant.clone());
    Reply::ok(json!({
        "granted": true,
        "project": grant.project,
        "scopes": grant.scopes,
        "minutes": ask.minutes,
        "expiresAt": grant.expires_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decline_pause_is_shared_by_agent_and_expires_after_one_minute() {
        let access = Access::default();
        access.decline("reader");
        assert_eq!(
            access
                .check_declined("reader")
                .expect_err("cooldown")
                .status,
            429
        );
        assert!(access.check_declined("other").is_ok());
        assert_eq!(DECLINED_PAUSE, Duration::from_secs(60));
        lock(&access.declined).insert("reader".into(), Instant::now() - DECLINED_PAUSE);
        assert!(access.check_declined("reader").is_ok());
        assert!(lock(&access.declined).is_empty());
    }
}
