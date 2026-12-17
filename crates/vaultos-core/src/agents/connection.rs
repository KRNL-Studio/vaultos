//! Human-requested permanent project grants. A request belongs to one credential,
//! uses project ids and never adds a scope, a folder or a wildcard.
use super::{token_hash, Agent, Wildcards, DEFAULT_SCOPES};
use crate::crypto::{ct_eq, random_id};
use crate::model::{now_iso, HUMAN};
use crate::{Error, Result, SecretString, Store};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PendingAccess {
    id: String,
    projects: Vec<String>,
    // With a desktop owner, a new credential must not authenticate until reviewed.
    // Its live token_hash stays empty, including for readers predating this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment_hash: Option<String>,
}

/// Everything the human reviews. Compared again under the owner lock, including
/// the current scopes, executable permissions and the names of the projects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessReview {
    pub id: String,
    pub agent_id: String,
    pub agent: String,
    pub enrollment: bool,
    pub scopes: Vec<String>,
    pub projects: Vec<RequestedProject>,
    pub roots: Vec<String>,
    pub any_root: bool,
    pub run_commands: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedProject {
    pub id: String,
    /// A deleted project can be dismissed but never approved by name.
    pub name: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub name: String,
    pub scopes: Vec<String>,
    pub reused: bool,
    pub awaiting_enrollment: bool,
    pub granted: Vec<String>,
    pub pending: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deleted_project_ids: Vec<String>,
    pub requested: Vec<String>,
    pub request_id: Option<String>,
}

impl Agent {
    pub(super) fn awaiting_enrollment(&self) -> bool {
        self.pending_access
            .as_ref()
            .is_some_and(|p| p.enrollment_hash.is_some())
    }

    /// Manual grant changes invalidate an earlier selection. Never leave an
    /// already fulfilled request around to re-grant access after its removal.
    pub(super) fn refresh_request(&mut self) {
        if let Some(p) = &mut self.pending_access {
            p.projects
                .retain(|id| !self.all_projects && !self.projects.contains(id));
            if p.projects.is_empty() && p.enrollment_hash.is_none() {
                self.pending_access = None;
            } else {
                p.id = random_id();
            }
        }
    }

    fn review(&self, store: &Store) -> Result<Option<AccessReview>> {
        let Some(pending) = &self.pending_access else {
            return Ok(None);
        };
        let mut projects = Vec::new();
        for id in &pending.projects {
            let name = store.find_project(id)?.filter(|p| p.0 == *id).map(|p| p.1);
            projects.push(RequestedProject {
                id: id.clone(),
                name,
            });
        }
        Ok(Some(AccessReview {
            id: pending.id.clone(),
            agent_id: self.id.clone(),
            agent: self.name.clone(),
            enrollment: self.awaiting_enrollment(),
            scopes: self.scopes.clone(),
            projects,
            roots: self.roots.clone(),
            any_root: self.any_root,
            run_commands: self.run_commands.clone(),
        }))
    }
}

impl Agent {
    pub fn review_paused(&self) -> bool {
        self.extra
            .get("reviewDeclinedAt")
            .and_then(serde_json::Value::as_str)
            .and_then(crate::model::parse_iso)
            .is_some_and(|at| {
                let age = time::OffsetDateTime::now_utc() - at;
                age >= time::Duration::ZERO && age < time::Duration::minutes(1)
            })
    }

    fn pause_reviews(&mut self) {
        self.extra
            .insert("reviewDeclinedAt".into(), now_iso().into());
    }
}

impl Store {
    /// Keep the one-minute pause across offline decisions, owner restarts
    /// and relay requests. Agent records are local to this encrypted vault.
    pub fn pause_agent_reviews(&mut self, ids: &[String]) -> Result<()> {
        let mut agents = self.agent_records()?;
        let mut changed = false;
        for a in &mut agents {
            if ids.contains(&a.id) {
                a.pause_reviews();
                changed = true;
            }
        }
        if changed {
            self.save_agents(&agents)?;
        }
        Ok(())
    }

    /// Password-authorized CLI only. Never reissue on a name match: the private
    /// file must already hold this active (or awaiting review) credential.
    pub(crate) fn connect_agent(
        &mut self,
        name: &str,
        projects: &[String],
        token: &SecretString,
        dry_run: bool,
        desktop: bool,
    ) -> Result<(Connection, Option<SecretString>)> {
        let existing = self.enrollment_agent(name)?;
        if let Some(a) = &existing {
            if a.revoked_at.is_some() {
                return Err(Error::forbidden(
                    "Agent revoked. Explicitly reissue it or choose another --name.",
                ));
            }
            let hash = a
                .pending_access
                .as_ref()
                .and_then(|p| p.enrollment_hash.as_deref())
                .or_else(|| a.credential_hash());
            if token.is_empty()
                || a.one_use()
                || !hash.is_some_and(|hash| {
                    ct_eq(token_hash(token.expose()).as_bytes(), hash.as_bytes())
                })
            {
                return Err(Error::Conflict("The agent already exists but its private token file is missing or does not match. Restore it, explicitly reissue the token or choose another --name.".into()));
            }
        } else if !token.is_empty() {
            return Err(Error::Conflict(
                "An unrelated token file already exists. Choose another --name.".into(),
            ));
        }
        let mut out = Connection {
            name: existing
                .as_ref()
                .map_or_else(|| name.trim().to_owned(), |a| a.name.clone()),
            scopes: existing.as_ref().map_or_else(
                || DEFAULT_SCOPES.map(String::from).to_vec(),
                |a| a.scopes.clone(),
            ),
            reused: existing.is_some(),
            awaiting_enrollment: existing
                .as_ref()
                .map_or(desktop, Agent::awaiting_enrollment),
            granted: Vec::new(),
            pending: Vec::new(),
            deleted_project_ids: Vec::new(),
            requested: Vec::new(),
            request_id: None,
        };
        let mut pending = existing.as_ref().and_then(|a| a.pending_access.clone());
        let mut ids = Vec::new();
        if let Some(p) = &pending {
            ids.clone_from(&p.projects);
            out.request_id = Some(p.id.clone());
            for id in &ids {
                if let Some((_, project)) = self.find_project(id)?.filter(|p| p.0 == *id) {
                    out.pending.push(project);
                } else {
                    out.deleted_project_ids.push(id.clone());
                }
            }
        }
        let (requested, _) = self.validate_access(projects, &[])?;
        for id in requested {
            let (_, project) = self
                .find_project(&id)?
                .ok_or_else(|| Error::not_found("Project not found"))?;
            if existing.as_ref().is_some_and(|a| a.allowed_project(&id)) {
                out.granted.push(project);
            } else if !ids.contains(&id) {
                ids.push(id);
                out.requested.push(project.clone());
                out.pending.push(project);
            }
        }
        if ids.len() + existing.as_ref().map_or(0, |a| a.projects.len()) > 1000 {
            return Err(Error::invalid("Too many project grants"));
        }
        if !out.requested.is_empty() {
            if existing.as_ref().is_some_and(Agent::review_paused) {
                return Err(Error::forbidden("The human declined this agent's last request. Wait a minute before asking again."));
            }
            // A changed selection gets a new id on commit. A preview should
            // never offer the old id for approval of the new list.
            out.request_id = None;
        }
        if dry_run || (out.reused && out.requested.is_empty()) {
            return Ok((out, None));
        }

        self.batch(|s| {
            let mut issued = None;
            if existing.is_none() {
                let new = s.enrol_agent(&out.name, None, &[], &[], Wildcards::default())?;
                issued = Some(new.token);
                if !desktop {
                    s.audit("enrol_agent", &format!("{} via connect", out.name), HUMAN)?;
                }
            }
            if !ids.is_empty() || out.awaiting_enrollment {
                let mut agents = s.agent_records()?;
                let agent = agents
                    .iter_mut()
                    .find(|a| a.name == out.name)
                    .ok_or_else(super::not_found)?;
                let enrollment_hash = if issued.is_some() && desktop {
                    Some(std::mem::take(&mut agent.token_hash))
                } else {
                    pending.take().and_then(|p| p.enrollment_hash)
                };
                let id = random_id();
                out.request_id = Some(id.clone());
                agent.pending_access = Some(PendingAccess {
                    id,
                    projects: ids,
                    enrollment_hash,
                });
                s.save_agents(&agents)?;
                s.audit(
                    "request_access",
                    &format!("{}: {:?}", out.name, out.pending),
                    HUMAN,
                )?;
            }
            Ok((out, issued))
        })
    }

    pub fn access_requests(&self) -> Result<Vec<AccessReview>> {
        self.agent_records()?
            .iter()
            .filter_map(|a| a.review(self).transpose())
            .collect()
    }

    /// Apply exactly the displayed requests. Never evaluate "all" again after
    /// confirmation, and never mix these decisions with injection approvals.
    pub fn decide_access(
        &mut self,
        reviews: &[AccessReview],
        approve: bool,
        via: &str,
    ) -> Result<()> {
        let stale = || Error::Conflict("Access requests changed. Review them again.".into());
        if reviews.is_empty() {
            return Err(Error::invalid("Select at least one access request"));
        }
        let mut agents = self.agent_records()?;
        let mut seen = HashSet::new();
        for reviewed in reviews {
            let agent = agents
                .iter_mut()
                .find(|a| a.id == reviewed.agent_id)
                .ok_or_else(stale)?;
            if !seen.insert(&reviewed.id)
                || agent.revoked_at.is_some()
                || (approve && !reviewed.enrollment && agent.credential_hash().is_none())
                || agent.review(self)?.as_ref() != Some(reviewed)
            {
                return Err(stale());
            }
            let pending = agent.pending_access.take().ok_or_else(stale)?;
            if approve {
                if reviewed.projects.iter().any(|p| p.name.is_none()) {
                    return Err(Error::Conflict(
                        "A requested project was deleted. Dismiss the request and connect again."
                            .into(),
                    ));
                }
                if agent.projects.len() + pending.projects.len() > 1000 {
                    return Err(Error::invalid("Too many project grants"));
                }
                if let Some(hash) = pending.enrollment_hash {
                    agent.token_hash = hash;
                }
                agent.projects.extend(pending.projects);
            } else {
                agent.pause_reviews();
                if pending.enrollment_hash.is_some() {
                    agent.revoked_at = Some(now_iso());
                }
            }
        }
        self.batch(|s| {
            for reviewed in reviews {
                if approve && reviewed.enrollment {
                    s.audit(
                        "enrol_agent",
                        &format!("{} via {via}", reviewed.agent),
                        HUMAN,
                    )?;
                }
                let action = if approve {
                    "grant_agent"
                } else {
                    "deny_access"
                };
                let projects: Vec<_> = reviewed
                    .projects
                    .iter()
                    .map(|p| p.name.as_ref().unwrap_or(&p.id))
                    .collect();
                s.audit(
                    action,
                    &format!("{}: {projects:?} via {via}", reviewed.agent),
                    HUMAN,
                )?;
            }
            s.save_agents(&agents)
        })
    }
}
