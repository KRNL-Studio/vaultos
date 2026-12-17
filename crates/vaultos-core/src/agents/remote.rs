//! Remote grants are local encrypted agent metadata. An hour is measured
//! from the owner's signature, never from receipt, unlock, or daemon startup.
//! Temporary credentials leave the legacy tokenHash empty, so old clients
//! cannot accidentally treat one as a permanent enrollment.
use super::*;
use crate::model::iso;
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DurationGrant {
    Hour { issued: u64 },
    UntilRevoked,
}

impl DurationGrant {
    pub fn live(self) -> bool {
        self.remaining().is_none_or(|d| !d.is_zero())
    }

    fn remaining(self) -> Option<Duration> {
        match self {
            Self::UntilRevoked => None,
            Self::Hour { issued } => {
                let now = OffsetDateTime::now_utc().unix_timestamp_nanos();
                let elapsed = now - i128::from(issued) * 1_000_000_000;
                if !(0..3_600_000_000_000).contains(&elapsed) {
                    Some(Duration::ZERO)
                } else {
                    Some(Duration::from_nanos((3_600_000_000_000 - elapsed) as u64))
                }
            }
        }
    }

    fn expiry(self) -> Option<String> {
        match self {
            Self::UntilRevoked => None,
            Self::Hour { issued } => {
                OffsetDateTime::from_unix_timestamp(i64::try_from(issued.checked_add(3600)?).ok()?)
                    .ok()
                    .map(iso)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Limited {
    pub hash: String,
    pub issued: u64,
    pub once: bool,
}

impl Limited {
    fn term(&self) -> DurationGrant {
        DurationGrant::Hour {
            issued: self.issued,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProjectGrant {
    project_id: String,
    scopes: Vec<String>,
    term: DurationGrant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectAccess {
    pub project_id: String,
    pub project: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

impl Agent {
    pub fn credential_hash(&self) -> Option<&str> {
        if self.revoked_at.is_some() || self.awaiting_enrollment() {
            return None;
        }
        match &self.limited {
            Some(l) => (self.token_hash.is_empty() && !l.hash.is_empty() && l.term().live())
                .then_some(l.hash.as_str()),
            None => (!self.token_hash.is_empty()).then_some(&self.token_hash),
        }
    }

    pub fn limited(&self) -> bool {
        self.limited.is_some()
    }

    pub fn one_use(&self) -> bool {
        self.limited.as_ref().is_some_and(|l| l.once)
    }

    pub fn credential_expiry(&self) -> Option<String> {
        self.limited.as_ref().and_then(|l| l.term().expiry())
    }

    pub fn next_expiry(&self) -> Option<Duration> {
        self.project_grants
            .iter()
            .map(|g| g.term)
            .chain(self.limited.iter().map(Limited::term))
            .filter_map(DurationGrant::remaining)
            .filter(|d| !d.is_zero())
            .min()
    }

    /// Cap a command by both its credential and the longest live grant
    /// which actually authorizes it. None means the access is permanent.
    pub fn access_window(
        &self,
        project: &str,
        scope: &str,
        temporary: Option<Duration>,
    ) -> Option<Duration> {
        let credential = self.limited.as_ref().and_then(|l| l.term().remaining());
        if self.has_scope(scope) && self.allowed_project(project) {
            return credential;
        }
        let mut best = temporary.unwrap_or_default();
        for g in &self.project_grants {
            if g.project_id == project && g.scopes.iter().any(|s| s == scope) {
                let Some(remaining) = g.term.remaining() else {
                    return credential;
                };
                best = best.max(remaining);
            }
        }
        Some(credential.map_or(best, |left| left.min(best)))
    }

    pub fn project_access(&self, store: &Store) -> Vec<ProjectAccess> {
        self.project_grants
            .iter()
            .filter(|g| g.term.live())
            .filter_map(|g| {
                let (id, project) = store.find_project(&g.project_id).ok()??;
                (id == g.project_id).then(|| ProjectAccess {
                    project_id: id,
                    project,
                    scopes: g.scopes.clone(),
                    expires_at: g.term.expiry(),
                })
            })
            .collect()
    }

    pub fn scoped(&self, project: Option<&str>, scope: Option<&str>) -> bool {
        self.project_grants.iter().any(|g| {
            project.is_none_or(|p| p == g.project_id)
                && scope.is_none_or(|s| g.scopes.iter().any(|x| x == s))
                && g.term.live()
        })
    }
}

impl Store {
    /// Limit a newly issued credential in the very same save as issuance.
    pub fn limit_enrollment(&mut self, agent_id: &str, issued: u64, once: bool) -> Result<()> {
        if !(DurationGrant::Hour { issued }).live() {
            return Err(Error::forbidden("Enrollment approval expired"));
        }
        self.change_agent(agent_id, |agent| {
            agent.limited = Some(Limited {
                hash: std::mem::take(&mut agent.token_hash),
                issued,
                once,
            });
        })
    }

    /// Claim before serving, under the store lock. A failed operation burns
    /// the credit too. Failure to persist revocation withholds the operation.
    pub fn claim_enrollment(&mut self, agent: &Agent) -> Result<()> {
        if agent.one_use() {
            self.batch(|s| {
                s.revoke_agent(&agent.id)?;
                s.audit("consume_enrollment", &agent.name, &agent.reference())
            })?;
        }
        Ok(())
    }

    /// Never form the cross product of a new scope and an agent's other
    /// projects. Fold exact matches into the normal project list.
    pub fn grant_scoped(
        &mut self,
        id: &str,
        project_id: &str,
        scopes: &[String],
        term: DurationGrant,
    ) -> Result<()> {
        let scopes = check_scopes(scopes)?;
        if scopes.is_empty()
            || !term.live()
            || self
                .find_project(project_id)?
                .is_none_or(|p| p.0 != project_id)
        {
            return Err(Error::invalid("Invalid project access grant"));
        }
        let agent = self
            .find_agent(id)?
            .filter(|a| a.id == id && a.credential_hash().is_some())
            .ok_or_else(not_found)?;
        if term == DurationGrant::UntilRevoked
            && scopes.len() == agent.scopes.len()
            && scopes.iter().all(|s| agent.has_scope(s))
            && !agent.all_projects
        {
            return self.grant_project(id, project_id);
        }
        self.change_agent(id, |a| {
            a.project_grants.retain(|g| {
                g.term.live()
                    && !(g.project_id == project_id
                        && g.scopes == scopes
                        && (g.term == term || g.term != DurationGrant::UntilRevoked))
            });
            a.project_grants.push(ProjectGrant {
                project_id: project_id.into(),
                scopes,
                term,
            });
        })
    }

    /// Consumes the displayed request without adding a permanent project
    /// grant. A pending enrollment is activated only inside a limited save.
    pub fn approve_limited_access(
        &mut self,
        review: &AccessReview,
        issued: u64,
        once: bool,
    ) -> Result<()> {
        let agent = self
            .agent_records()?
            .into_iter()
            .find(|a| a.id == review.agent_id)
            .ok_or_else(not_found)?;
        self.batch(|s| {
            s.decide_access(std::slice::from_ref(review), true, "remote approval")?;
            if review.enrollment {
                s.limit_enrollment(&agent.id, issued, once)
            } else {
                s.change_agent(&agent.id, |a| a.projects = agent.projects)?;
                if !once {
                    for p in &review.projects {
                        s.grant_scoped(
                            &agent.id,
                            &p.id,
                            &review.scopes,
                            DurationGrant::Hour { issued },
                        )?;
                    }
                }
                Ok(())
            }
        })
    }

    pub fn revoke_scoped(&mut self, id: &str, project_id: Option<&str>) -> Result<()> {
        self.change_agent(id, |a| {
            a.project_grants
                .retain(|g| project_id.is_some_and(|p| p != g.project_id));
        })
    }
}
