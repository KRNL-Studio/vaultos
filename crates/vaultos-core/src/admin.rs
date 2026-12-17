//! The human CLI's operations, shared by the offline owner and the authenticated
//! /human/admin handler. No caller-supplied actor, token path or arbitrary store calls.
use crate::agents::{AccessReview, Enrollment, Selection, Summary, Wildcards};
use crate::model::HUMAN;
use crate::{Error, Fields, Result, SecretString, Store};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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
    pub command: Admin,
}

/// Job controls are also available to the initiating agent. Only the live owner
/// can answer them, and only human administration may cross agent boundaries.
#[derive(Debug, Serialize, Deserialize)]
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
            Self::Replace(selection) => Ok(select(Some(selection), current, all)),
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Admin {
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
    },
    Show {
        project: String,
        key: String,
    },
    Set {
        project: String,
        key: String,
        #[serde(with = "secret")]
        value: SecretString,
        note: Option<String>,
        provider: Option<String>,
        edit: bool,
    },
    Remove {
        project: String,
        key: String,
    },
    ImportEnv {
        project: String,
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
    Enroll(Enrollment),
    Grant {
        name: String,
        scopes: Option<Vec<String>>,
        projects: Option<ProjectChange>,
        roots: Option<Selection>,
        commands: Option<Vec<String>>,
    },
    Revoke {
        name: String,
    },
    Pending,
    Approve {
        project: String,
        key: String,
    },
    ApproveAll {
        project: Option<String>,
    },
    Deny {
        project: String,
        key: String,
    },
}

impl Admin {
    /// Resolve exactly the same project edits and folder paths a grant
    /// would save. The owner rechecks these while applying a remote decision.
    pub fn grant_plan(&self, store: &Store) -> Result<crate::agents::EnrollmentPlan> {
        let Self::Grant {
            name,
            scopes,
            projects,
            roots,
            commands,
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

    pub fn changes_store(&self) -> bool {
        !matches!(
            self,
            Self::Projects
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
                project_result(store.delete_project(&project, HUMAN)?)
            }
            Self::Keys { project } => json!(store.list_items(&project)?),
            Self::Show { project, key } => json!(store
                .find_item(&project, &key)?
                .filter(|i| i.trashed_at.is_empty())
                .ok_or_else(|| Error::missing_key(&key))?),
            Self::Set {
                project,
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
                    Ok((created, s.set_item(&project, &fields, HUMAN)?))
                })?;
                json!({ "project": project, "stored": saved.key, "createdProject": created })
            }
            Self::Remove { project, key } => {
                json!({ "project": project, "removed": store.delete_item(&project, &key, HUMAN)? })
            }
            Self::ImportEnv {
                project,
                contents,
                expect,
            } => {
                let import = crate::env::EnvImport::parse(&contents)?;
                let preview = import.preview(store, &project)?;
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
                        "Review new enrollments in the VaultOS desktop Projects screen.",
                    ));
                }
                store.decide_access(&reviews, approve, VIA)?;
                json!({ "approved": approve, "requests": reviews })
            }
            Self::Job(_) => return Err(Error::invalid("Jobs require a running VaultOS owner")),
            Self::Enroll(request) => {
                if desktop {
                    return Err(Error::forbidden(
                        "Request enrollment through desktop approval",
                    ));
                }
                let plan = store.prepare_enrollment(&request)?;
                let (issued, summary) = store.issue_enrollment(&plan, VIA)?;
                let mut out = json!(summary);
                out["reissued"] = json!(plan.reissued());
                out["token"] = json!(issued.token.expose());
                out
            }
            Self::Grant {
                name,
                scopes,
                projects,
                roots,
                commands,
            } => {
                let a = store.find_agent(&name)?.ok_or_else(agent_missing)?;
                let scoped = a.scoped(None, None);
                store.batch(|s| {
                    if projects.is_some() || roots.is_some() {
                        if scoped {
                            match &projects {
                                Some(ProjectChange::Edit { remove, .. }) => {
                                    for id in s.grant_project_ids(remove)? {
                                        s.revoke_scoped(&a.id, Some(&id))?;
                                    }
                                }
                                Some(ProjectChange::Replace(_)) => s.revoke_scoped(&a.id, None)?,
                                None => {}
                            }
                        }
                        let (projects, all_projects) = match projects {
                            Some(change) => change.apply(s, a.projects, a.all_projects)?,
                            None => (a.projects, a.all_projects),
                        };
                        let (roots, any_root) = select(roots, a.roots, a.any_root);
                        s.set_agent_access(
                            &a.id,
                            &projects,
                            &roots,
                            Wildcards {
                                all_projects,
                                any_root,
                            },
                        )?;
                    }
                    if let Some(scopes) = scopes {
                        s.set_agent_scopes(&a.id, &scopes)?;
                    }
                    if let Some(commands) = commands {
                        s.set_agent_run_commands(&a.id, &commands)?;
                    }
                    Ok(())
                })?;
                store.audit("grant_agent", &format!("{} via {VIA}", a.name), HUMAN)?;
                let updated = summary(store, &a.id)?;
                let names = store.grant_project_names(&updated.projects, updated.all_projects)?;
                let mut out = json!(updated);
                out["projectNames"] = json!(names);
                out
            }
            Self::Revoke { name } => {
                let a = store.find_agent(&name)?.ok_or_else(agent_missing)?;
                store.revoke_agent(&a.id)?;
                store.audit("revoke_agent", &format!("{} via {VIA}", a.name), HUMAN)?;
                json!(summary(store, &a.id)?)
            }
            Self::Pending => json!(store.pending_approvals()?),
            Self::Approve { project, key } => json!(store.approve_pending(&project, &key, VIA)?),
            Self::ApproveAll { project } => {
                json!(store.approve_all_pending(VIA, project.as_deref())?)
            }
            Self::Deny { project, key } => json!(store.deny_pending(&project, &key, VIA)?),
        })
    }
}

fn select(change: Option<Selection>, current: Vec<String>, all: bool) -> (Vec<String>, bool) {
    match change {
        Some(Selection::All) => (Vec::new(), true),
        Some(Selection::Only(values)) => (values, false),
        None => (current, all),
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
