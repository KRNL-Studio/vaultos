//! The human CLI's operations, shared by the offline owner and the authenticated
//! /human/admin handler. No caller-supplied actor, token path or arbitrary store calls.
use crate::agents::{AccessReview, Enrollment, EnrollmentPlan, Selection, Summary};
use crate::model::HUMAN;
use crate::{Error, Fields, Result, SecretString, Store};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

mod project_values;
use crate::agents::EnvironmentChange;
use crate::environments::Lookup;
pub use project_values::ProjectValues;

const VIA: &str = "admin CLI";

// Only these wire fields may serialize a SecretString.
mod secret {
    use crate::SecretString;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(s: &SecretString, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(s.expose())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<SecretString, D::Error> {
        String::deserialize(de).map(SecretString::new)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    #[serde(with = "secret")]
    pub password: SecretString,
    #[serde(default, with = "secret")]
    pub secret_key: SecretString,
    /// Optional precondition, never authorization. A multi-command CLI must
    /// stop if this owner locked (even if it was immediately unlocked again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_unlocked: Option<String>,
    /// Optimistic concurrency check for a plan reviewed under this owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_revision: Option<u64>,
    pub command: Admin,
}

/// Only an authenticated human can see or revoke live render authorizations.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum WatchQuery {
    List,
    Stop { id: String },
}

/// Job controls are also available to the initiating agent. Only the live owner
/// can answer them, and only human administration may cross agent boundaries.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum JobQuery {
    List,
    Status {
        job_id: String,
    },
    Output {
        job_id: String,
        #[serde(default)]
        offset: u64,
    },
    Stop {
        job_id: String,
    },
}

/// Preserve the existing "all" and {"only": [...]} wire forms. An incremental
/// edit is a single request, applied to the current IDs under the owner's lock.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ProjectChange {
    Replace(Selection),
    Edit {
        add: Vec<String>,
        remove: Vec<String>,
    },
}

impl ProjectChange {
    fn apply(
        self,
        store: &Store,
        mut current: Vec<String>,
        all: bool,
    ) -> Result<(Vec<String>, bool)> {
        match self {
            Self::Replace(Selection::All) => Ok((Vec::new(), true)),
            Self::Replace(Selection::Only(values)) => Ok((values, false)),
            Self::Edit { add, remove } => {
                if all {
                    return Err(Error::invalid(
                        "This agent has all projects. Use --projects to choose an explicit list first.",
                    ));
                }
                let add = store.grant_project_ids(&add)?;
                let remove = store.grant_project_ids(&remove)?;
                if add.iter().any(|id| remove.contains(id)) {
                    return Err(Error::invalid("Cannot add and remove the same project"));
                }
                current.retain(|id| !remove.contains(id));
                for id in add {
                    if !current.contains(&id) {
                        current.push(id);
                    }
                }
                Ok((current, false))
            }
        }
    }
}

/// Only display metadata goes back to the caller. The action is private
/// input to the owner's in-memory projection (connect can carry a token).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewStep {
    pub line: usize,
    pub display: Value,
    pub action: ReviewAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ReviewAction {
    Command(Admin),
    // The separate import preview binds file bytes and key versions with a
    // vault-keyed digest. Only the target and names are needed to project it.
    Import {
        project: String,
        environment: Option<String>,
        keys: Vec<String>,
    },
    NoChange,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Admin {
    ProjectValues(ProjectValues),
    ReviewStart,
    ReviewPlan {
        steps: Vec<ReviewStep>,
    },
    ApproverStatus,
    SetApprover,
    ClearApprover,
    Projects,
    Project {
        project: String,
    },
    CreateProject {
        name: String,
    },
    RenameProject {
        project: String,
        name: String,
    },
    DeleteProject {
        project: String,
        confirmed: bool,
    },
    Keys {
        project: String,
        #[serde(default, skip_serializing_if = "Lookup::is_normal")]
        lookup: Lookup,
    },
    Show {
        project: String,
        #[serde(default, skip_serializing_if = "Lookup::is_normal")]
        lookup: Lookup,
        key: String,
    },
    Set {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        key: String,
        #[serde(with = "secret")]
        value: SecretString,
        note: Option<String>,
        provider: Option<String>,
        edit: bool,
    },
    Remove {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        confirmed: bool,
        key: String,
    },
    ImportEnv {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(with = "secret")]
        contents: SecretString,
        /// Omit for a preview. A commit must match the owner's review digest.
        #[serde(skip_serializing_if = "Option::is_none")]
        expect: Option<String>,
    },
    Agents,
    Connect {
        name: String,
        projects: Vec<String>,
        #[serde(default, with = "secret")]
        token: SecretString,
        dry_run: bool,
    },
    AccessRequests,
    RemoteApprovals,
    DecideRemote {
        id: String,
        choice: String,
    },
    DecideAccess {
        reviews: Vec<AccessReview>,
        approve: bool,
    },
    Job(JobQuery),
    Activity(Box<crate::activity::Query>),
    AcknowledgeRestart {
        device: String,
        entry: u64,
    },
    ShareActivity {
        enabled: bool,
    },
    Watch(WatchQuery),
    ServerInfo,
    Enroll(Enrollment),
    Grant {
        name: String,
        scopes: Option<Vec<String>>,
        projects: Option<ProjectChange>,
        roots: Option<Selection>,
        commands: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environments: Vec<EnvironmentChange>,
    },
    Revoke {
        name: String,
    },
    Pending,
    Reviews,
    DecidePending {
        ids: Vec<String>,
        approve: bool,
    },
}

impl Admin {
    /// Resolve exactly the same project edits and folder paths a grant
    /// would save. The owner rechecks these while applying a remote decision.
    pub fn grant_plan(&self, store: &Store) -> Result<EnrollmentPlan> {
        let Self::Grant {
            name,
            scopes,
            projects,
            roots,
            commands,
            ..
        } = self
        else {
            return Err(Error::invalid("Expected a grant"));
        };
        let agent = store.find_agent(name)?.ok_or_else(agent_missing)?;
        let projects = match projects.clone() {
            Some(change) => {
                let (ids, all) = change.apply(store, agent.projects, agent.all_projects)?;
                Some(if all {
                    Selection::All
                } else {
                    Selection::Only(ids)
                })
            }
            None => None,
        };
        let mut plan = store.prepare_enrollment(&Enrollment {
            name: agent.name,
            projects,
            scopes: scopes.clone(),
            roots: roots.clone(),
        })?;
        if let Some(commands) = commands {
            plan.run_commands = crate::agents::check_commands(commands)?;
        }
        Ok(plan)
    }

    /// Apply the canonical IDs and folders in the plan checked under the
    /// store lock. Never resolve the caller's original folder aliases here.
    pub fn apply_agent_plan(&self, store: &mut Store, plan: &EnrollmentPlan) -> Result<Value> {
        match self {
            Self::Enroll(_) => {
                let (issued, summary) = store.issue_enrollment(plan, VIA)?;
                let mut out = json!(summary);
                out["reissued"] = json!(plan.reissued());
                out["token"] = json!(issued.token.expose());
                Ok(out)
            }
            Self::Grant {
                scopes,
                projects,
                roots,
                commands,
                environments,
                ..
            } => {
                let a = plan.existing().ok_or_else(agent_missing)?;
                store.batch(|s| {
                    if projects.is_some() || roots.is_some() {
                        if a.scoped(None, None) {
                            match projects {
                                Some(ProjectChange::Edit { remove, .. }) => {
                                    for id in s.grant_project_ids(remove)? {
                                        s.revoke_scoped(&a.id, Some(&id))?;
                                    }
                                }
                                Some(ProjectChange::Replace(_)) => s.revoke_scoped(&a.id, None)?,
                                None => {}
                            }
                        }
                        s.set_agent_access(&a.id, &plan.projects, &plan.roots, plan.wildcards)?;
                    }
                    for change in environments {
                        s.set_agent_environments(&a.id, change)?;
                    }
                    if scopes.is_some() {
                        s.set_agent_scopes(&a.id, &plan.scopes)?;
                    }
                    if commands.is_some() {
                        s.set_agent_run_commands(&a.id, &plan.run_commands)?;
                    }
                    let updated = summary(s, &a.id)?;
                    plan.check_saved(&updated)?;
                    s.audit("grant_agent", &format!("{} via {VIA}", a.name), HUMAN)?;
                    let names = s.grant_project_names(&updated.projects, updated.all_projects)?;
                    let mut out = json!(updated);
                    out["projectNames"] = json!(names);
                    Ok(out)
                })
            }
            _ => Err(Error::invalid("Expected an agent enrollment or grant")),
        }
    }

    /// Signed remote decisions use the separate verified channel. This is
    /// the boundary for decisions initiated by a locally authenticated human.
    pub fn decides_review(&self) -> bool {
        matches!(self, Self::DecidePending { .. } | Self::DecideAccess { .. })
    }

    pub fn changes_store(&self) -> bool {
        !matches!(
            self,
            Self::ReviewStart
                | Self::ReviewPlan { .. }
                | Self::ApproverStatus
                | Self::Projects
                | Self::ProjectValues(
                    ProjectValues::List { .. }
                        | ProjectValues::Diff { .. }
                        | ProjectValues::RemoveEnvironment { expect: None, .. }
                )
                | Self::Project { .. }
                | Self::Keys { .. }
                | Self::Show { .. }
                | Self::ImportEnv { expect: None, .. }
                | Self::Agents
                | Self::Connect { dry_run: true, .. }
                | Self::RemoteApprovals
                | Self::DecideRemote { .. }
                | Self::AccessRequests
                | Self::Job(_)
                | Self::Reviews
                | Self::Activity(_)
                | Self::AcknowledgeRestart { .. }
                | Self::Watch(_)
                | Self::ServerInfo
                | Self::Pending
        )
    }

    /// Called only after human authorization, while holding the store. Enrollment
    /// returns a one-time token for the CLI to take out before printing the summary.
    pub fn execute(self, store: &mut Store) -> Result<Value> {
        self.execute_for_owner(store, false)
    }

    /// The owner chooses the enrollment policy. It is never a wire field.
    pub fn execute_for_owner(self, store: &mut Store, desktop: bool) -> Result<Value> {
        let project_result = |(id, name): (String, String)| json!({ "id": id, "name": name });
        Ok(match self {
            Self::ProjectValues(op) => op.execute(store)?,
            Self::ReviewStart => {
                json!({"revision": store.change_count()})
            }
            Self::ReviewPlan { steps } => store.review_admin(steps, desktop)?,
            Self::ApproverStatus => json!({"approverConfigured": store.approver_configured()?}),
            Self::ClearApprover => json!({"approverConfigured": store.set_approver_hash(None)?}),
            Self::SetApprover => {
                let token = store.issue_approver_token()?;
                json!({"approverConfigured": true, "token": token.expose()})
            }
            Self::Projects => json!(store.list_projects()?),
            Self::Project { project } => {
                let (id, _) = store
                    .find_project(&project)?
                    .ok_or_else(|| Error::not_found("project not found"))?;
                json!(store
                    .list_projects()?
                    .into_iter()
                    .find(|p| p.id == id)
                    .ok_or_else(|| Error::not_found("project not found"))?)
            }
            Self::CreateProject { name } => project_result(store.create_project(&name, HUMAN)?),
            Self::RenameProject { project, name } => {
                project_result(store.rename_project(&project, &name, HUMAN)?)
            }
            Self::DeleteProject { project, confirmed } => {
                if !confirmed {
                    return Err(Error::invalid("Confirm project deletion with --yes"));
                }
                let links = store.linked_from(&project, None, HUMAN)?;
                let mut output = project_result(store.delete_project(&project, HUMAN)?);
                if !links.is_empty() {
                    output["unavailableLinks"] = json!(links);
                }
                output
            }
            Self::Keys { project, lookup } => json!(store.list_items_in(&project, &lookup)?),
            Self::Show {
                project,
                key,
                lookup,
            } => {
                let item = store
                    .find_item_in(&project, &key, &lookup)?
                    .filter(|i| i.trashed_at.is_empty())
                    .ok_or_else(|| Error::missing_key(&key))?;
                let mut reply = json!(item);
                if item.linked {
                    reply["linkedTo"] = json!(store.link_source(&project, &key, HUMAN)?);
                }
                reply
            }
            Self::Set {
                project,
                environment,
                key,
                value,
                note,
                provider,
                edit,
            } => {
                if value.is_empty() {
                    return Err(Error::invalid("No value was received"));
                }
                let fields = Fields {
                    key,
                    value: Some(value),
                    note,
                    provider,
                    ..Default::default()
                };
                let (created, saved) = store.batch(|s| {
                    let created = s.find_project(&project)?.is_none();
                    if edit {
                        s.find_item(&project, &fields.key)?
                            .filter(|i| i.trashed_at.is_empty())
                            .ok_or_else(|| Error::missing_key(&fields.key))?;
                    } else if created {
                        s.create_project(&project, HUMAN)?;
                    }
                    Ok((
                        created,
                        s.set_item_in(&project, &fields, environment.as_deref(), HUMAN)?,
                    ))
                })?;
                let mut output =
                    json!({ "project": project, "stored": saved.key, "createdProject": created });
                if let Some(env) = environment {
                    output["environment"] = json!(env);
                }
                output
            }
            Self::Remove {
                project,
                key,
                environment,
                confirmed,
            } => {
                let links = store.linked_from(&project, Some(&key), HUMAN)?;
                if !links.is_empty() && !confirmed {
                    return Err(Error::Conflict(format!(
                        "This change affects linked keys: {}. Review them, then repeat with --yes.",
                        links.join(", ")
                    )));
                }
                let removed = match &environment {
                    Some(env) => store.clear_override(&project, &key, env, HUMAN)?,
                    None => store.delete_item(&project, &key, HUMAN)?,
                };
                let mut output = json!({ "project": project, "removed": removed });
                if let Some(env) = environment {
                    output["environment"] = json!(env);
                }
                if !links.is_empty() {
                    output["affectedLinks"] = json!(links);
                }
                output
            }
            Self::ImportEnv {
                project,
                environment,
                contents,
                expect,
            } => {
                let import = crate::env::EnvImport::parse(&contents)?;
                let preview = import.preview_in(store, &project, environment.as_deref())?;
                let digest = store.env_import_digest(&preview, &contents)?;
                let mut result = json!(preview);
                if let Some(expected) = &expect {
                    if !crate::crypto::ct_eq(expected.as_bytes(), digest.as_bytes()) {
                        return Err(Error::Conflict(
                            "The file or target changed. Review the import again.".into(),
                        ));
                    }
                    import.apply(store, &preview)?;
                } else {
                    result["digest"] = json!(digest);
                }
                result["imported"] = json!(expect.is_some());
                result
            }
            Self::Agents => json!(store.list_agents()?),
            Self::Connect {
                name,
                projects,
                token,
                dry_run,
            } => {
                let (connection, issued) =
                    store.connect_agent(&name, &projects, &token, dry_run, desktop)?;
                let mut out = json!(connection);
                if let Some(token) = issued {
                    out["token"] = json!(token.expose());
                }
                out
            }
            Self::AccessRequests => json!(store.access_requests()?),
            Self::RemoteApprovals | Self::DecideRemote { .. } => {
                return Err(Error::invalid(
                    "Remote approval needs a running owner device",
                ));
            }
            Self::DecideAccess { reviews, approve } => {
                if desktop && approve && reviews.iter().any(|r| r.enrollment) {
                    return Err(Error::forbidden(
                        "Review new enrollments in the VaultOS desktop app under Projects → Needs your review.",
                    ));
                }
                store.decide_access(&reviews, approve, VIA)?;
                json!({ "approved": approve, "requests": reviews })
            }
            Self::Watch(_) => {
                return Err(Error::invalid("Watches require a running VaultOS owner"))
            }
            Self::ServerInfo => {
                return Err(Error::invalid("Server status requires a running owner"))
            }
            Self::Job(_) => return Err(Error::invalid("Jobs require a running VaultOS owner")),
            Self::Activity(_) | Self::AcknowledgeRestart { .. } => {
                return Err(Error::invalid("Activity needs the owner’s sync reader"))
            }
            Self::ShareActivity { enabled } => {
                store.set_activity_sharing(enabled)?;
                json!({ "sharing": store.shares_activity()? })
            }
            Self::Enroll(ref request) => {
                if desktop {
                    return Err(Error::forbidden(
                        "Request enrollment through desktop approval",
                    ));
                }
                let plan = store.prepare_enrollment(request)?;
                self.apply_agent_plan(store, &plan)?
            }
            Self::Grant { .. } => {
                let plan = self.grant_plan(store)?;
                self.apply_agent_plan(store, &plan)?
            }
            Self::Revoke { name } => {
                let a = store.find_agent(&name)?.ok_or_else(agent_missing)?;
                store.revoke_agent(&a.id)?;
                store.audit("revoke_agent", &format!("{} via {VIA}", a.name), HUMAN)?;
                json!(summary(store, &a.id)?)
            }
            Self::Pending => json!(store.pending_reviews()?),
            Self::Reviews => json!({
                "keys": store.pending_reviews()?,
                "accessRequests": store.access_requests()?,
            }),
            Self::DecidePending { ids, approve } => {
                json!(store.decide_pending(&ids, approve, VIA)?)
            }
        })
    }
}

fn agent_missing() -> Error {
    Error::not_found("Agent not found")
}

fn summary(store: &Store, id: &str) -> Result<Summary> {
    store
        .list_agents()?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(agent_missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_wire_format_and_redacted_credentials() -> serde_json::Result<()> {
        let body = json!({
            "password": "test-password", "secretKey": "test-factor",
            "command": {"set": {"project": "P", "key": "K", "value": "test-value",
                "note": null, "provider": null, "edit": true}}
        });
        let request: Request = serde_json::from_value(body.clone())?;
        assert!(request.command.changes_store());
        assert!(!format!("{request:?}").contains("test-"));
        assert!(serde_json::to_value(request)? == body);
        for command in [
            json!({"importEnv": {"project": "P", "contents": "KEY=test-value"}}),
            json!({"connect": {"name": "tool", "projects": ["P"],
                "token": "test-token", "dryRun": true}}),
        ] {
            let preview: Admin = serde_json::from_value(command.clone())?;
            assert!(!preview.changes_store());
            assert!(!format!("{preview:?}").contains("test-"));
            assert!(serde_json::to_value(preview)? == command);
        }
        for invalid in [
            json!({"password": "p", "command": "unlock"}),
            json!({"password": "p", "command": "projects", "approved": true}),
            json!({"password": "p", "command": {"enroll": {"name":"x", "tokenFile":"x"}}}),
            json!({"password": "p", "command": {"importEnv": {
                "project": "P", "contents": "K=test-value", "dryRun": false, "overwrite": true
            }}}),
        ] {
            assert!(serde_json::from_value::<Request>(invalid).is_err());
        }
        assert!(!Admin::Projects.changes_store());
        Ok(())
    }
}
