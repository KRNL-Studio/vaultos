//! Each operation has an explicit, value-free review. The digest additionally
//! covers the full local wire input (including secrets), resolved IDs,
//! credentials, and versions of the selected sealed records. Its key exists
//! only for this particular pending operation.

use crate::access::{Access, Revocations};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use vaultos_core::admin::{Admin, ProjectChange};
use vaultos_core::agents::{AccessReview, Agent, DurationGrant, EnrollmentPlan};
use vaultos_core::crypto::{hex, hmac_sha256_parts};
use vaultos_core::env::EnvImport;
use vaultos_core::model::HUMAN;
use vaultos_core::secret::encode_json as try_encode;
use vaultos_core::secret::Key32;
use vaultos_core::{Error, Result, Store};
use vaultos_sync::approvals::{now, Answer, Choice, Command, Description, Field};

#[derive(Serialize)]
pub(super) enum Operation {
    Admin(Admin),
    Keys {
        agent_id: String,
        project: String,
        keys: Vec<String>,
        other_callers: Vec<String>,
    },
    Access {
        agent_id: String,
        project: String,
        scopes: Vec<String>,
        minutes: u64,
        reason: String,
    },
}

/// A retry replaces the same caller's earlier intent even if its secret,
/// scope or other arguments changed. Never use this for authorization.
#[derive(PartialEq, Eq)]
pub(super) enum Target {
    Key(String, String),
    Import(String),
    Project(String),
    Agent(String),
    Access(String, String),
    Pending(Vec<String>),
    Requests(Vec<String>),
}

impl Operation {
    pub(super) fn requester(&self) -> Option<&str> {
        match self {
            Self::Access { agent_id, .. } | Self::Keys { agent_id, .. } => Some(agent_id),
            Self::Admin(Admin::DecideAccess { reviews, .. }) if reviews.len() == 1 => {
                Some(&reviews[0].agent_id)
            }
            _ => None,
        }
    }

    pub(super) fn affected_agents(&self, store: &Store) -> Result<Vec<String>> {
        match self {
            Self::Admin(Admin::DecideAccess { reviews, .. }) => {
                Ok(reviews.iter().map(|r| r.agent_id.clone()).collect())
            }
            Self::Admin(Admin::DecidePending { ids, .. }) => Ok(store
                .pending_reviews()?
                .into_iter()
                .filter(|r| ids.contains(&r.id))
                .filter_map(|r| r.modified_by.strip_prefix("agent:").map(str::to_owned))
                .collect()),
            _ => Ok(self.requester().map(str::to_owned).into_iter().collect()),
        }
    }

    pub(super) fn target(&self, description: &Description) -> Option<Target> {
        let name = |fields: &[Field]| {
            description
                .details
                .iter()
                .find_map(|(field, names)| fields.contains(field).then(|| names.first()).flatten())
                .map(|s| s.trim().to_lowercase())
        };
        let project = || name(&[Field::Projects, Field::CreateProject]);
        Some(match self {
            Self::Access { agent_id, .. } => Target::Access(agent_id.clone(), project()?),
            Self::Admin(cmd) => match cmd {
                Admin::Set { key, .. } | Admin::Remove { key, .. } => {
                    Target::Key(project()?, key.clone())
                }
                Admin::ImportEnv { .. } => Target::Import(project()?),
                Admin::CreateProject { .. }
                | Admin::RenameProject { .. }
                | Admin::DeleteProject { .. } => Target::Project(project()?),
                Admin::Enroll(_)
                | Admin::Grant { .. }
                | Admin::Revoke { .. }
                | Admin::Connect { .. } => Target::Agent(name(&[Field::Agent])?),
                Admin::DecidePending { ids, .. } => {
                    let mut ids = ids.clone();
                    ids.sort();
                    Target::Pending(ids)
                }
                Admin::DecideAccess { reviews, .. } => {
                    let mut ids: Vec<_> = reviews.iter().map(|r| r.id.clone()).collect();
                    ids.sort();
                    Target::Requests(ids)
                }
                _ => return None,
            },
            Self::Keys { .. } => return None, // merged per agent and project before publication
        })
    }
}

fn changed() -> Error {
    Error::Conflict("The operation or its target changed. Request approval again.".into())
}

fn agent_by_id(store: &Store, id: &str) -> Result<Agent> {
    store
        .agent_records()?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(changed)
}

fn key_reviews(
    store: &Store,
    agent: &Agent,
    project: &str,
    keys: &[String],
) -> Result<Vec<String>> {
    let actor = agent.reference();
    let mut current: std::collections::HashMap<_, _> = store
        .pending_reviews()?
        .into_iter()
        .filter(|r| r.project_id == project && r.modified_by == actor)
        .map(|r| (r.key, r.id))
        .collect();
    keys.iter()
        .map(|k| current.remove(k).ok_or_else(changed))
        .collect()
}

fn approve_keys(store: &mut Store, ids: &[String]) -> Result<()> {
    let decision = store.decide_pending(ids, true, "remote approval")?;
    if !decision.stale.is_empty() {
        return Err(changed());
    }
    Ok(())
}

fn projects(store: &Store, ids: &[String]) -> Result<Vec<String>> {
    ids.iter()
        .map(|id| {
            store
                .find_project(id)?
                .filter(|p| p.0 == *id)
                .map(|p| p.1)
                .ok_or_else(changed)
        })
        .collect()
}

/// Produced under the store lock, immediately before comparing the signed
/// digest. Apply this exact resolution without a second filesystem lookup
/// of the command's original aliases.
pub(super) struct Prepared {
    pub description: Description,
    pub digest: String,
    pub projects: BTreeSet<String>,
    pub plan: Option<EnrollmentPlan>,
}

#[derive(Default)]
struct Preview {
    projects: BTreeSet<String>,
    plan: Option<EnrollmentPlan>,
    fields: Vec<(Field, Vec<String>)>,
    // These inputs never form part of the display or the sync message.
    targets: Vec<Value>,
}

impl Preview {
    fn field(&mut self, label: Field, value: &str) {
        self.fields.push((label, vec![value.into()]));
    }

    fn list(&mut self, label: Field, values: &[String]) {
        self.fields.push((label, values.to_vec()));
    }

    fn agent(&mut self, mut agent: Agent) {
        agent.last_seen_at = None;
        self.field(Field::Agent, &agent.name);
        self.field(Field::AgentId, &agent.id);
        if let Some(expires) = agent.credential_expiry() {
            self.field(Field::CredentialExpiresAt, &expires);
        }
        self.targets.push(json!(agent));
    }

    fn project(&mut self, store: &Store, project: &str, create: bool) -> Result<Option<String>> {
        let found = store.find_project(project)?;
        self.targets.push(json!(found));
        match found {
            Some((id, name)) => {
                self.projects.insert(id.clone());
                self.field(Field::Projects, &name);
                Ok(Some(id))
            }
            None if create => {
                self.field(Field::CreateProject, project);
                Ok(None)
            }
            None => Err(changed()),
        }
    }

    fn include_grants(&mut self, store: &Store, agent: &Agent) -> Result<()> {
        if agent.all_projects {
            self.projects
                .extend(store.list_projects()?.into_iter().map(|p| p.id));
        } else {
            self.projects.extend(agent.projects.iter().cloned());
        }
        self.projects.extend(
            agent
                .project_access(store)
                .into_iter()
                .map(|g| g.project_id),
        );
        Ok(())
    }

    fn enrollment(&mut self, store: &Store, plan: EnrollmentPlan) -> Result<()> {
        if let Some(existing) = plan.existing() {
            self.include_grants(store, existing)?;
            self.agent(existing.clone());
        } else {
            self.field(Field::Agent, &plan.name);
        }
        self.projects.extend(plan.projects.iter().cloned());
        self.targets.push(json!(plan.projects));
        if plan.wildcards.all_projects {
            self.projects
                .extend(store.list_projects()?.into_iter().map(|p| p.id));
            self.field(Field::AllProjects, "Including future projects");
        } else {
            self.list(Field::Projects, &projects(store, &plan.projects)?);
        }
        self.list(Field::Scopes, &plan.scopes);
        if plan.wildcards.any_root {
            self.field(Field::AnyFolder, "Any writable folder outside the vault");
        } else {
            self.list(Field::Folders, &plan.roots);
        }
        self.list(Field::AllowedCommands, &plan.run_commands);
        self.plan = Some(plan);
        Ok(())
    }

    fn pending(&mut self, store: &Store, ids: &[String]) -> Result<()> {
        let mut rows: std::collections::HashMap<_, _> = store
            .pending_reviews()?
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        if ids.is_empty() {
            return Err(changed());
        }
        for id in ids {
            let row = rows.remove(id).ok_or_else(changed)?;
            self.projects.insert(row.project_id.clone());
            self.field(Field::Projects, &row.project);
            self.field(
                Field::Agent,
                row.agent.as_deref().unwrap_or(&row.modified_by),
            );
            self.field(Field::Keys, &row.key);
            if !row.environments.is_empty() {
                self.list(Field::Environments, &row.environments);
            }
            self.targets.push(json!(row));
        }
        Ok(())
    }

    fn environment(&mut self, store: &Store, project: &str, name: &str) -> Result<()> {
        let environment = store.environment(project, name)?;
        self.field(Field::Environments, &environment.name);
        self.targets.push(json!(environment));
        Ok(())
    }

    fn access_review(&mut self, store: &Store, review: &AccessReview) -> Result<()> {
        let agent = agent_by_id(store, &review.agent_id)?;
        if !review.enrollment && agent.credential_hash().is_none() {
            return Err(changed());
        }
        self.projects
            .extend(review.projects.iter().map(|p| p.id.clone()));
        self.agent(agent);
        if review.enrollment {
            self.field(Field::Metadata, "Activate a new credential");
        }
        self.list(
            Field::Projects,
            &review
                .projects
                .iter()
                .map(|p| p.name.clone().ok_or_else(changed))
                .collect::<Result<Vec<_>>>()?,
        );
        self.list(Field::Scopes, &review.scopes);
        if review.any_root {
            self.field(Field::AnyFolder, "Any writable folder outside the vault");
        } else {
            self.list(Field::Folders, &review.roots);
        }
        self.list(Field::AllowedCommands, &review.run_commands);
        Ok(())
    }

    fn admin(&mut self, store: &mut Store, command: &Admin) -> Result<Command> {
        Ok(match command {
            Admin::Set {
                project,
                environment,
                key,
                value,
                edit,
                note,
                provider,
            } => {
                if value.is_empty() || value.expose().len() > 65536 {
                    return Err(changed());
                }
                let found = self.project(store, project, !edit)?;
                if let Some(env) = environment {
                    self.environment(store, found.as_deref().ok_or_else(changed)?, env)?;
                }
                let mut existing = false;
                if let Some(id) = found {
                    let (names, state) =
                        store.approval_targets(&id, Some(std::slice::from_ref(key)))?;
                    self.targets.push(json!(state));
                    if !names.is_empty() {
                        if names.len() != 1 || &names[0] != key {
                            return Err(changed());
                        }
                        if store
                            .find_item(&id, key)?
                            .is_some_and(|i| !i.trashed_at.is_empty())
                        {
                            if *edit {
                                return Err(changed());
                            }
                            self.field(Field::Metadata, "Restore from Trash and replace this key");
                        }
                        existing = true;
                    }
                }
                if *edit && !existing {
                    return Err(changed());
                }
                self.field(
                    if existing {
                        Field::ReplaceKeys
                    } else {
                        Field::NewKeys
                    },
                    key,
                );
                if note.is_some() {
                    self.field(Field::Metadata, "Change note");
                }
                if provider.is_some() {
                    self.field(Field::Metadata, "Change provider");
                }
                if *edit {
                    Command::Edit
                } else {
                    Command::Add
                }
            }
            Admin::Remove {
                project,
                key,
                environment,
                confirmed,
            } => {
                let id = self.project(store, project, false)?.ok_or_else(changed)?;
                if let Some(env) = environment {
                    self.environment(store, &id, env)?;
                    self.field(Field::Metadata, "Clear this override only");
                }
                let links = store.linked_from(&id, Some(key), HUMAN)?;
                if !links.is_empty() {
                    if !confirmed {
                        return Err(changed());
                    }
                    self.field(
                        Field::Metadata,
                        &format!("Affects {} linked keys", links.len()),
                    );
                    self.targets.push(json!(links));
                }
                let (names, state) =
                    store.approval_targets(&id, Some(std::slice::from_ref(key)))?;
                if names.len() != 1 {
                    return Err(changed());
                }
                self.list(Field::Keys, &names);
                self.targets.push(json!(state));
                Command::Remove
            }
            Admin::ImportEnv {
                project,
                environment,
                contents,
                expect: Some(expected),
            } => {
                let preview = EnvImport::parse(contents)?.preview_in(
                    store,
                    project,
                    environment.as_deref(),
                )?;
                if let Some(env) = environment {
                    self.environment(store, project, env)?;
                }
                let digest = store.env_import_digest(&preview, contents)?;
                if &digest != expected {
                    return Err(changed());
                }
                if let Some(id) = self.project(store, &preview.project, true)? {
                    self.targets
                        .push(json!(store.approval_targets(&id, Some(&preview.keys))?));
                }
                self.list(Field::NewKeys, &preview.new_keys);
                self.list(Field::ReplaceKeys, &preview.overwritten_keys);
                Command::Import
            }
            Admin::CreateProject { name } => {
                if self.project(store, name.trim(), true)?.is_some() {
                    return Err(changed());
                }
                Command::CreateProject
            }
            Admin::RenameProject { project, name } => {
                self.project(store, project, false)?;
                self.field(Field::RenameTo, name.trim());
                let destination = store.find_project(name.trim())?;
                if let Some((id, _)) = &destination {
                    self.projects.insert(id.clone());
                }
                self.targets.push(json!(destination));
                Command::RenameProject
            }
            Admin::DeleteProject {
                project,
                confirmed: true,
            } => {
                let id = self.project(store, project, false)?.ok_or_else(changed)?;
                let (names, state) = store.approval_targets(&id, None)?;
                self.list(Field::Keys, &names);
                self.targets.push(json!(state));
                Command::DeleteProject
            }
            Admin::Enroll(ask) => {
                let plan = store.prepare_enrollment(ask)?;
                let reissued = plan.reissued();
                self.enrollment(store, plan)?;
                if reissued {
                    Command::Reissue
                } else {
                    Command::Enroll
                }
            }
            Admin::Grant {
                scopes,
                projects: change,
                environments,
                ..
            } => {
                let plan = command.grant_plan(store)?;
                self.enrollment(store, plan)?;
                for change in environments {
                    let id = self
                        .project(store, &change.project, false)?
                        .ok_or_else(changed)?;
                    self.field(
                        Field::Metadata,
                        "Replace environment access for this project",
                    );
                    for name in &change.names {
                        if name == vaultos_core::environments::NORMAL {
                            self.field(Field::Environments, name);
                        } else {
                            self.environment(store, &id, name)?;
                        }
                    }
                }
                if let Some(ProjectChange::Edit { remove, .. }) = change {
                    let ids = store.grant_project_ids(remove)?;
                    if !ids.is_empty() {
                        self.projects.extend(ids.iter().cloned());
                        self.list(Field::RemoveProjects, &projects(store, &ids)?);
                        self.targets.push(json!(ids));
                    }
                }
                if scopes.is_some() || matches!(change, Some(ProjectChange::Replace(_))) {
                    self.field(
                        Field::Metadata,
                        "Replace permissions and end additional project grants",
                    );
                }
                Command::Grant
            }
            Admin::Revoke { name } => {
                let a = store.find_agent(name)?.ok_or_else(changed)?;
                self.include_grants(store, &a)?;
                if a.all_projects {
                    self.field(Field::AllProjects, "All present and future projects");
                } else {
                    self.list(Field::Projects, &projects(store, &a.projects)?);
                }
                self.list(Field::Scopes, &a.scopes);
                for grant in a.project_access(store) {
                    self.field(Field::RemoveProjects, &grant.project);
                    self.list(Field::Scopes, &grant.scopes);
                }
                self.list(Field::AllowedCommands, &a.run_commands);
                if a.any_root {
                    self.field(Field::AnyFolder, "Any writable folder outside the vault");
                } else {
                    self.list(Field::Folders, &a.roots);
                }
                self.agent(a);
                Command::Revoke
            }
            Admin::DecidePending { ids, approve: true } => {
                self.pending(store, ids)?;
                Command::ApproveKeys
            }
            Admin::DecideAccess {
                reviews,
                approve: true,
            } => {
                let current = store.access_requests()?;
                if reviews.is_empty() || reviews.len() > 8 {
                    return Err(changed());
                }
                for review in reviews {
                    if !current.contains(review) {
                        return Err(changed());
                    }
                    self.access_review(store, review)?;
                }
                if reviews.len() == 1 {
                    Command::ProjectAccess
                } else {
                    // A bulk admin command is a single, explicit permanent
                    // grant. It cannot mint several "one use" credentials.
                    self.field(Field::Metadata, "Grant all listed access until revoked");
                    Command::ApproveRequests
                }
            }
            Admin::Connect {
                name,
                projects,
                token,
                dry_run: false,
            } => {
                let preview = Admin::Connect {
                    name: name.clone(),
                    projects: projects.clone(),
                    token: token.clone(),
                    dry_run: true,
                }
                .execute_for_owner(store, true)?;
                let pending: Vec<String> =
                    serde_json::from_value(preview["pending"].clone()).map_err(|_| changed())?;
                let scopes: Vec<String> =
                    serde_json::from_value(preview["scopes"].clone()).map_err(|_| changed())?;
                if preview["deletedProjectIds"]
                    .as_array()
                    .is_some_and(|ids| !ids.is_empty())
                {
                    return Err(changed());
                }
                for p in &pending {
                    let target = store.find_project(p)?.ok_or_else(changed)?;
                    self.projects.insert(target.0.clone());
                    self.targets.push(json!(target));
                }
                let name = preview["name"].as_str().ok_or_else(changed)?;
                if let Some(a) = store.enrollment_agent(name)? {
                    if a.one_use() {
                        return Err(changed());
                    }
                    self.list(Field::AllowedCommands, &a.run_commands);
                    self.list(Field::Folders, &a.roots);
                    if a.any_root {
                        self.field(Field::AnyFolder, "Any writable folder outside the vault");
                    }
                    self.agent(a);
                } else {
                    self.field(Field::Agent, name);
                }
                self.list(Field::Projects, &pending);
                self.list(Field::Scopes, &scopes);
                if preview["awaitingEnrollment"] == true {
                    Command::Enroll
                } else {
                    Command::ProjectAccess
                }
            }
            // No read, reveal, run, job, sync, relay, general admin, or
            // decision about a remote request can be delegated here.
            _ => {
                return Err(Error::Forbidden(
                    "This command requires the master password".into(),
                ))
            }
        })
    }
}

impl Operation {
    pub(super) fn prepare(&self, store: &mut Store, key: &Key32, caller: &str) -> Result<Prepared> {
        let mut review = Preview::default();
        let command = match self {
            Self::Admin(command) => review.admin(store, command)?,
            Self::Keys {
                agent_id,
                project,
                keys,
                other_callers,
            } => {
                let agent = agent_by_id(store, agent_id)?;
                let id = review.project(store, project, false)?.ok_or_else(changed)?;
                let ids = key_reviews(store, &agent, &id, keys)?;
                review.targets.push(json!(ids));
                review.agent(agent);
                review.list(Field::Keys, keys);
                if !other_callers.is_empty() {
                    review.list(Field::Caller, other_callers);
                }
                review
                    .targets
                    .push(json!(store.approval_targets(&id, Some(keys))?));
                Command::ApproveKeys
            }
            Self::Access {
                agent_id,
                project,
                scopes,
                minutes,
                reason,
            } => {
                let agent = agent_by_id(store, agent_id)?;
                if agent.credential_hash().is_none() || agent.one_use() {
                    return Err(changed());
                }
                review.agent(agent.clone());
                review.project(store, project, true)?;
                review.list(Field::Scopes, scopes);
                if scopes.iter().any(|s| s == "run") {
                    review.list(Field::AllowedCommands, &agent.run_commands);
                }
                if scopes
                    .iter()
                    .any(|s| matches!(s.as_str(), "run" | "inject"))
                {
                    if agent.any_root {
                        review.field(Field::AnyFolder, "Any writable folder outside the vault");
                    } else {
                        review.list(Field::Folders, &agent.roots);
                    }
                }
                review.field(Field::RequestedMinutes, &minutes.to_string());
                review.field(Field::Reason, reason);
                Command::RequestAccess
            }
        };
        review.field(Field::Caller, caller);
        let description = Description {
            command,
            details: review.fields,
        };
        let input = try_encode(self).map_err(|_| changed())?;
        let target = try_encode(&(
            store.vault_id()?,
            &description,
            &review.projects,
            &review.targets,
        ))
        .map_err(|_| changed())?;
        let digest = hex(&hmac_sha256_parts(
            key,
            &[b"vaultos/remote-operation/1\0", &input, b"\0", &target],
        ));
        Ok(Prepared {
            description,
            digest,
            projects: review.projects,
            plan: review.plan,
        })
    }

    pub(super) fn apply(
        self,
        store: &mut Store,
        access: &Access,
        answer: &Answer,
        plan: Option<EnrollmentPlan>,
    ) -> Result<Value> {
        let choice = answer.choice();
        let issued = answer.decided_at();
        let mut one = Vec::new();
        let mut end = None;
        let result = store.batch(|s| {
            if !answer.live() || choice == Choice::Deny {
                return Err(changed());
            }
            let mut result = match self {
                Self::Keys {
                    agent_id,
                    project,
                    keys,
                    ..
                } => {
                    let ids = key_reviews(s, &agent_by_id(s, &agent_id)?, &project, &keys)?;
                    approve_keys(s, &ids)?;
                    json!({"approved": keys})
                }
                Self::Access {
                    agent_id,
                    project,
                    scopes,
                    ..
                } => {
                    let agent = agent_by_id(s, &agent_id)?;
                    let (id, name) = match s.find_project(&project)? {
                        Some(p) => p,
                        None => s.create_project(&project, HUMAN)?,
                    };
                    match choice {
                        Choice::UntilRevoked => {
                            s.grant_scoped(&agent_id, &id, &scopes, DurationGrant::UntilRevoked)?
                        }
                        Choice::Hour => {
                            s.grant_scoped(&agent_id, &id, &scopes, DurationGrant::Hour { issued })?
                        }
                        Choice::Once => one.push((agent, vec![(id, name.clone())], scopes.clone())),
                        Choice::Deny => return Err(changed()),
                    }
                    s.audit(
                        "access-grant",
                        &format!("{} on {name} {scopes:?} via remote approval", agent_id),
                        HUMAN,
                    )?;
                    json!({"granted": true, "project": name, "scopes": scopes, "choice": choice})
                }
                Self::Admin(Admin::DecideAccess {
                    reviews,
                    approve: true,
                }) => {
                    if let [review] = reviews.as_slice() {
                        approve_review(s, review, answer, &mut one)?;
                    } else if choice == Choice::Once && !reviews.is_empty() {
                        s.decide_access(&reviews, true, "remote bulk approval")?;
                    } else {
                        return Err(changed());
                    }
                    json!({"approved": true, "count": reviews.len()})
                }
                Self::Admin(Admin::DecidePending { ids, approve: true }) => {
                    approve_keys(s, &ids)?;
                    json!({"approved":true, "count":ids.len()})
                }
                Self::Admin(command @ Admin::Connect { .. }) => {
                    let mut out = command.execute_for_owner(s, true)?;
                    if let Some(id) = out["requestId"].as_str() {
                        let review = s
                            .access_requests()?
                            .into_iter()
                            .find(|r| r.id == id)
                            .ok_or_else(changed)?;
                        approve_review(s, &review, answer, &mut one)?;
                        out["approvedProjects"] = out["pending"].take();
                        out["pending"] = json!([]);
                        out["requestId"] = Value::Null;
                        out["awaitingEnrollment"] = json!(false);
                    }
                    out
                }
                Self::Admin(command) => {
                    let enroll = matches!(command, Admin::Enroll(_));
                    let revocations = Revocations::for_command(&command, s)?;
                    let mut out = if enroll || matches!(command, Admin::Grant { .. }) {
                        command.apply_agent_plan(s, &plan.ok_or_else(changed)?)?
                    } else {
                        command.execute(s)?
                    };
                    if enroll && choice != Choice::UntilRevoked {
                        let id = out["id"].as_str().ok_or_else(changed)?;
                        s.limit_enrollment(id, issued, choice == Choice::Once)?;
                        let limited = agent_by_id(s, id)?;
                        out["credentialExpiresAt"] = json!(limited.credential_expiry());
                        out["oneUse"] = json!(limited.one_use());
                    }
                    if let Some(id) = out["id"].as_str() {
                        end = Some((id.to_string(), revocations));
                    }
                    out
                }
            };
            if let Some(obj) = result.as_object_mut() {
                obj.insert("approvalChoice".into(), json!(choice));
            }
            Ok(result)
        })?;
        if let Some((id, revocations)) = end {
            revocations.apply(access, &id);
        }
        let ttl = Duration::from_secs((issued + 3600).saturating_sub(now()));
        for (agent, projects, scopes) in one {
            access.once(&agent, &projects, &scopes, store.lock_count(), ttl);
        }
        Ok(result)
    }
}

type Credit = (Agent, Vec<(String, String)>, Vec<String>);

fn approve_review(
    store: &mut Store,
    review: &AccessReview,
    answer: &Answer,
    one: &mut Vec<Credit>,
) -> Result<()> {
    match answer.choice() {
        Choice::UntilRevoked => {
            store.decide_access(std::slice::from_ref(review), true, "remote approval")
        }
        Choice::Hour | Choice::Once => {
            let once = answer.choice() == Choice::Once;
            store.approve_limited_access(review, answer.decided_at(), once)?;
            if once && !review.enrollment {
                let projects = review
                    .projects
                    .iter()
                    .map(|p| Ok((p.id.clone(), p.name.clone().ok_or_else(changed)?)))
                    .collect::<Result<Vec<_>>>()?;
                one.push((
                    agent_by_id(store, &review.agent_id)?,
                    projects,
                    review.scopes.clone(),
                ));
            }
            Ok(())
        }
        Choice::Deny => Err(changed()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultos_core::{Fields, KdfParams, SecretString};

    #[test]
    fn an_existing_id_never_names_a_new_agent_or_connection() {
        let root = tempfile::tempdir().expect("root");
        let mut store = Store::new(root.path()).expect("store");
        store
            .create(
                &SecretString::new("synthetic-test-pass"),
                None,
                KdfParams::FLOOR,
            )
            .expect("vault");
        let reader = store
            .enrol_agent("Reader", None, &[], &[], Default::default())
            .expect("reader");
        for name in [&reader.id, &reader.id.to_uppercase()] {
            for input in [
                json!({"enroll":{"name":name,"scopes":["reveal"]}}),
                json!({"connect":{"name":name,"projects":[],"dryRun":false}}),
            ] {
                let command = serde_json::from_value(input).expect("wire command");
                assert!(Operation::Admin(command)
                    .prepare(&mut store, &Key32::random(), "test")
                    .is_err());
            }
            assert!(store
                .enrol_agent(name, None, &[], &[], Default::default())
                .is_err());
        }
        let command = serde_json::from_value(json!({"enroll":{"name":"reader","scopes":["read"]}}))
            .expect("reissue");
        let review = Operation::Admin(command)
            .prepare(&mut store, &Key32::random(), "test")
            .expect("plan");
        assert_eq!(review.description.command, Command::Reissue);
        assert!(review
            .description
            .details
            .contains(&(Field::Agent, vec!["Reader".into()])));
        assert!(review
            .description
            .details
            .contains(&(Field::AgentId, vec![reader.id])));
        assert_eq!(store.list_agents().expect("unchanged").len(), 1);
    }

    #[test]
    fn enrollment_and_grant_use_the_exact_reviewed_folders_even_if_aliases_change() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().expect("root");
        let mut store = Store::new(root.path().join("data")).expect("store");
        store
            .create(
                &SecretString::new("synthetic-test-pass"),
                None,
                KdfParams::FLOOR,
            )
            .expect("vault");
        let safe = root.path().join("safe");
        let wide = root.path().join("wide");
        let alias = root.path().join("link");
        std::fs::create_dir(&safe).expect("safe");
        std::fs::create_dir(&wide).expect("wide");
        let reviewed = safe.canonicalize().expect("canonical");
        for kind in ["enroll", "grant", "enroll"] {
            symlink(&safe, &alias).expect("alias");
            let command = serde_json::from_value(json!({
                (kind): {"name":"Reader","roots":{"only":[alias]},"scopes":["inject"]}
            }))
            .expect("command");
            let operation = Operation::Admin(command);
            let key = Key32::random();
            let preview = operation
                .prepare(&mut store, &key, "test")
                .expect("preview");
            assert!(preview.description.details.contains(&(
                Field::Folders,
                vec![reviewed.to_string_lossy().into_owned()]
            )));
            let checked = operation
                .prepare(&mut store, &key, "test")
                .expect("recheck");
            assert_eq!(preview.digest, checked.digest);
            std::fs::remove_file(&alias).expect("remove alias");
            symlink(&wide, &alias).expect("redirect");
            // A change before verification invalidates the decision. A change
            // after it cannot redirect the already resolved grant.
            assert_ne!(
                operation
                    .prepare(&mut store, &key, "test")
                    .expect("changed")
                    .digest,
                preview.digest
            );
            let Operation::Admin(command) = operation else {
                unreachable!()
            };
            let result = command
                .apply_agent_plan(&mut store, &checked.plan.expect("plan"))
                .expect("save");
            assert_eq!(result["roots"], json!([reviewed]));
            assert_eq!(
                store.list_agents().expect("stored")[0].roots,
                vec![reviewed.to_string_lossy()]
            );
            std::fs::remove_file(&alias).expect("cleanup");
        }
    }

    #[test]
    fn local_digest_binds_both_value_and_target_without_disclosing_either() {
        let root = tempfile::tempdir().expect("root");
        let mut store = Store::new(root.path()).expect("store");
        store
            .create(
                &SecretString::new("synthetic-test-pass"),
                None,
                KdfParams::FLOOR,
            )
            .expect("vault");
        let project = "Example";
        store.create_project(project, HUMAN).expect("project");
        let set = |store: &mut Store, key: &str, value: &str| {
            store
                .set_item(
                    project,
                    &Fields {
                        key: key.into(),
                        value: Some(SecretString::new(value)),
                        ..Default::default()
                    },
                    HUMAN,
                )
                .expect("write");
        };
        set(&mut store, "KEY", "synthetic-existing");
        let bind = |store: &mut Store, key: &Key32, value: &str, note: &str| {
            Operation::Admin(Admin::Set {
                project: project.into(),
                environment: None,
                key: "KEY".into(),
                value: SecretString::new(value),
                edit: true,
                note: Some(note.into()),
                provider: Some("synthetic-provider".into()),
            })
            .prepare(store, key, "terminal")
            .expect("bind")
        };
        let key = Key32::random();
        let prepare = |s: &mut Store| bind(s, &key, "synthetic-new", "synthetic-note");
        let Prepared {
            description: display,
            digest,
            ..
        } = prepare(&mut store);
        assert!(!json!(display).to_string().contains("synthetic"));
        for other in [
            bind(&mut store, &key, "synthetic-changed", "synthetic-note"),
            bind(&mut store, &key, "synthetic-new", "synthetic-changed"),
            bind(
                &mut store,
                &Key32::random(),
                "synthetic-new",
                "synthetic-note",
            ),
        ] {
            assert_eq!(display, other.description);
            assert_ne!(digest, other.digest);
        }
        set(&mut store, "UNRELATED", "synthetic-unrelated");
        assert_eq!(prepare(&mut store).digest, digest);
        set(&mut store, "KEY", "synthetic-different");
        assert_ne!(prepare(&mut store).digest, digest);
        set(&mut store, "KEY", "synthetic-existing");
        assert_ne!(
            prepare(&mut store).digest,
            digest,
            "rewriting an old value still changes the record"
        );
    }
}
