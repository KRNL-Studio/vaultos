//! Resolve a plan under the same owner lock and with the same command
//! implementations as execution. The draft never owns a writer, audit log,
//! jobs, or configuration files. It discards all pending changes on return.
use super::{Open, Store};
use crate::admin::{Admin, ReviewAction, ReviewStep};
use crate::agents::{AccessReview, Agent};
use crate::crypto::{hex, hkdf, hmac_sha256_parts};
use crate::env::EnvImport;
use crate::model::HUMAN;
use crate::{Error, Fields, Result, SecretString};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

impl Store {
    pub(crate) fn review_admin(&self, steps: Vec<ReviewStep>, desktop: bool) -> Result<Value> {
        if steps.is_empty() || steps.len() > 100 {
            return Err(Error::invalid("Review between 1 and 100 commands"));
        }
        let open = self.open()?;
        let relay = if steps.iter().any(|s| {
            matches!(
                s.action,
                ReviewAction::Command(Admin::SetApprover | Admin::ClearApprover)
            )
        }) {
            self.approver_hash()?
        } else {
            None
        };
        let mut draft = Draft {
            original: self,
            store: Store {
                data_dir: self.data_dir.clone(),
                vault_path: self.vault_path.clone(),
                open: Some(Open {
                    keys: open.keys.clone(),
                    state: self.state()?.clone(),
                    audit_head: None,
                    saved_anchor: None,
                    audit_problem: None,
                    opened_at: String::new(),
                }),
                disk_hash: None,
                disk_id: None,
                batching: true,
                reviewing: true,
                pending: None,
                locks: 0,
                changes: 0,
                before_lock: None,
            },
            desktop,
            created: BTreeMap::new(),
            decisions: BTreeSet::new(),
            credentials: BTreeMap::new(),
        };
        let mut plan = Vec::with_capacity(steps.len());
        for step in steps {
            let line = step.line;
            if let ReviewAction::Import {
                project,
                environment,
                keys,
            } = &step.action
            {
                let preview = |store: &Store| {
                    EnvImport::preview_keys(
                        store,
                        project,
                        keys.iter().map(String::as_str),
                        environment.as_deref(),
                    )
                };
                if preview(self)? != preview(&draft.store)? {
                    return Ok(json!({
                        "line": line, "phase": "validation",
                        "error": "An earlier command would invalidate the import review. Import first or review it separately."
                    }));
                }
            }
            match draft.resolve(step) {
                Ok(entry) => plan.push(entry),
                Err(error) => return Ok(json!({"line": line, "error": error.to_string()})),
            }
        }

        // The public plan includes each import's keyed proof over its exact
        // bytes and target revisions. Bind the credential behind each current
        // grant as well, without printing a token hash or a secret verifier.
        let key = hkdf(
            open.keys.vk.expose(),
            open.keys.vault_id.as_bytes(),
            b"vaultos/v4/admin-plan",
        );
        let binding = crate::secret::encode_json(&(&plan, &draft.credentials, relay))
            .map_err(|_| Error::invalid("Cannot encode the admin plan"))?;
        let digest = hex(&hmac_sha256_parts(&key, &[&binding]));
        Ok(json!({"plan": plan, "digest": digest, "revision": self.change_count()}))
    }
}

struct Draft<'a> {
    original: &'a Store,
    store: Store,
    desktop: bool,
    // Fresh random IDs in a draft have no meaning outside it. Refer to
    // these entities by their creating line throughout the printable plan.
    created: BTreeMap<String, usize>,
    decisions: BTreeSet<String>,
    credentials: BTreeMap<String, Agent>,
}

impl Draft<'_> {
    fn id(&self, id: &str) -> Value {
        self.created
            .get(id)
            .map_or_else(|| json!(id), |line| json!({"createdOnLine": line}))
    }

    fn project(&self, name: &str) -> Result<Value> {
        let Some((id, name)) = self.store.find_project(name)? else {
            return Err(Error::not_found("Project not found"));
        };
        Ok(json!({"id": self.id(&id), "name": name}))
    }

    fn agent(&self, agent: &Agent) -> Result<Value> {
        let projects = if agent.all_projects {
            self.store
                .list_projects()?
                .into_iter()
                .map(|p| json!({"id": self.id(&p.id), "name": p.name}))
                .collect::<Vec<_>>()
        } else {
            let mut projects = Vec::new();
            for id in &agent.projects {
                let name = self
                    .store
                    .find_project(id)?
                    .filter(|p| p.0 == *id)
                    .map(|p| p.1);
                projects.push(json!({"id": self.id(id), "name": name}));
            }
            projects
        };
        let mut summary = json!({
            "id": self.id(&agent.id), "name": agent.name, "revoked": agent.revoked_at.is_some(),
            "scopes": agent.scopes, "allProjects": agent.all_projects, "projects": projects,
            "anyRoot": agent.any_root, "roots": agent.roots, "runCommands": agent.run_commands,
        });
        if !agent.environment_grants.is_empty() {
            summary["environmentGrants"] = json!(agent
                .environment_grants
                .iter()
                .map(|(project, grant)| {
                    json!({"project": projects.iter().find(|p| p["id"] == self.id(project)),
                       "normal": grant.normal, "environments": grant.environments})
                })
                .collect::<Vec<_>>());
        }
        Ok(summary)
    }

    fn bind(&mut self, agent: &Agent) -> Result<()> {
        // Earlier simulated decisions can update a pause timestamp or rotate a
        // token. Only the original credential is stable between review and apply.
        if !self.created.contains_key(&agent.id) && !self.credentials.contains_key(&agent.id) {
            let mut original = self
                .original
                .agent_records()?
                .into_iter()
                .find(|a| a.id == agent.id)
                .ok_or_else(|| Error::not_found("Agent not found"))?;
            original.last_seen_at = None;
            self.credentials.insert(agent.id.clone(), original);
        }
        Ok(())
    }

    fn execute(&mut self, command: Admin) -> Result<()> {
        let mut result = command.execute_for_owner(&mut self.store, self.desktop)?;
        // Enrollment and connection can produce an ephemeral token. Nothing
        // from the command result is used as display metadata.
        crate::secret::scrub_json(&mut result);
        Ok(())
    }

    fn resolve(&mut self, step: ReviewStep) -> Result<Value> {
        let ReviewStep {
            line,
            action,
            mut display,
        } = step;
        if !display.is_object() {
            return Err(Error::invalid("Invalid review metadata"));
        }
        display["line"] = json!(line);
        let widening = match action {
            ReviewAction::NoChange => false,
            ReviewAction::Import {
                project,
                environment,
                keys,
            } => {
                // Each file was reviewed separately, so a batch can contain
                // more import bytes than fit in one owner request.
                let id = match self.store.find_project(&project)? {
                    Some((id, _)) => id,
                    None => {
                        let id = self.store.create_project(&project, HUMAN)?.0;
                        self.created.insert(id.clone(), line);
                        id
                    }
                };
                display["target"] = self.project(&id)?;
                for key in keys {
                    let fields = Fields {
                        key,
                        value: Some(SecretString::new("preview")),
                        ..Default::default()
                    };
                    let new = self.store.find_item(&id, &fields.key)?.is_none();
                    let saved =
                        self.store
                            .set_item_in(&id, &fields, environment.as_deref(), HUMAN)?;
                    if new {
                        self.created.insert(saved.id, line);
                    }
                }
                false
            }
            ReviewAction::Command(command) => self.command(command, line, &mut display)?,
        };
        display["widensAccess"] = json!(widening);
        Ok(display)
    }

    fn command(&mut self, command: Admin, line: usize, display: &mut Value) -> Result<bool> {
        match &command {
            Admin::ReviewStart
            | Admin::ReviewPlan { .. }
            | Admin::ImportEnv { .. }
            | Admin::ProjectValues(_)
            | Admin::Activity(_)
            | Admin::AcknowledgeRestart { .. }
            | Admin::ShareActivity { .. }
            | Admin::Watch(_)
            | Admin::RemoteApprovals
            | Admin::DecideRemote { .. }
            | Admin::ServerInfo => return Err(Error::invalid("Unsupported review step")),
            Admin::Job(_)
            | Admin::Projects
            | Admin::Agents
            | Admin::Reviews
            | Admin::Pending
            | Admin::AccessRequests
            | Admin::ApproverStatus => return Ok(false),
            Admin::SetApprover | Admin::ClearApprover => {
                let set = matches!(command, Admin::SetApprover);
                display["currentApproverConfigured"] = json!(self.store.approver_configured()?);
                self.execute(command)?;
                return Ok(set);
            }
            Admin::DecidePending { ids, approve } => {
                let result = self.store.decide_pending(ids, *approve, "admin preview")?;
                if !result.stale.is_empty() {
                    return Err(Error::invalid(
                        "Some keys changed. Review vaultos pending again.",
                    ));
                }
                display["keys"] = json!(result.decided);
                return Ok(*approve);
            }
            Admin::DecideAccess { reviews, approve } => {
                return self.decide(reviews, *approve, display);
            }
            Admin::Grant { name, .. }
            | Admin::Revoke { name }
            | Admin::Enroll(crate::agents::Enrollment { name, .. })
            | Admin::Connect { name, .. } => {
                let name = name.clone();
                return self.agent_change(command, &name, line, display);
            }
            Admin::CreateProject { name } => {
                let (id, _) = self.store.create_project(name, HUMAN)?;
                self.created.insert(id.clone(), line);
                display["target"] = self.project(&id)?;
                return Ok(false);
            }
            Admin::Set { project, key, .. } => {
                let new = self.store.find_project(project)?.is_none();
                let (project, key) = (project.clone(), key.clone());
                let new_key = new || self.store.find_item(&project, &key)?.is_none();
                self.execute(command)?;
                let id = self
                    .store
                    .find_project(&project)?
                    .ok_or_else(|| Error::not_found("Project not found"))?
                    .0;
                if new {
                    self.created.insert(id.clone(), line);
                }
                display["target"] = self.project(&id)?;
                let item = self
                    .store
                    .find_item(&id, &key)?
                    .ok_or_else(|| Error::not_found("Key not found"))?;
                if new_key {
                    self.created.insert(item.id.clone(), line);
                }
                display["key"] =
                    json!({"id": self.id(&item.id), "key": item.key, "revision": item.rev});
                return Ok(false);
            }
            Admin::Project { project }
            | Admin::Keys { project, .. }
            | Admin::RenameProject { project, .. }
            | Admin::DeleteProject { project, .. }
            | Admin::Show { project, .. }
            | Admin::Remove { project, .. } => {
                display["target"] = self.project(project)?;
                if let Admin::Remove { key, .. } | Admin::Show { key, .. } = &command {
                    let item = self
                        .store
                        .find_item(project, key)?
                        .ok_or_else(|| Error::not_found("Key not found"))?;
                    display["key"] = json!({"id": self.id(&item.id), "key": item.key, "owner": item.owner, "revision": item.rev});
                }
            }
        }
        self.execute(command)?;
        Ok(false)
    }

    fn agent_change(
        &mut self,
        command: Admin,
        name: &str,
        line: usize,
        display: &mut Value,
    ) -> Result<bool> {
        let enroll = matches!(command, Admin::Enroll(_));
        let connect = matches!(command, Admin::Connect { .. });
        let dry = matches!(command, Admin::Connect { dry_run: true, .. });
        let grant = matches!(command, Admin::Grant { .. });
        // Enrollment and connect accept a name only. Grant and revoke also
        // accept an id, with a matching name taking precedence.
        let lookup = |s: &Store| -> Result<Option<Agent>> {
            if enroll || connect {
                Ok(s.agent_records()?
                    .into_iter()
                    .find(|a| a.name.to_lowercase() == name.trim().to_lowercase()))
            } else {
                s.find_agent(name)
            }
        };
        let before = lookup(&self.store)?;
        if let Some(a) = &before {
            self.bind(a)?;
            display["currentGrants"] = self.agent(a)?;
        } else {
            display["currentGrants"] = Value::Null;
        }
        if enroll || connect {
            display["identity"] = json!(match (before.is_some(), enroll) {
                (false, _) => "new",
                (true, true) => "reissue existing",
                (true, false) => "reuse existing",
            });
        }
        if let Admin::Connect { projects, .. } = &command {
            display["requestedProjects"] = json!(projects
                .iter()
                .map(|p| self.project(p))
                .collect::<Result<Vec<_>>>()?);
        }
        self.execute(command)?;
        if dry {
            return Ok(false);
        }
        let after = lookup(&self.store)?.ok_or_else(|| Error::not_found("Agent not found"))?;
        if before.is_none() {
            self.created.insert(after.id.clone(), line);
        }
        display["newGrants"] = self.agent(&after)?;
        Ok(enroll || connect || (grant && before.as_ref().is_none_or(|a| widens(a, &after))))
    }

    fn decide(
        &mut self,
        reviews: &[AccessReview],
        approve: bool,
        display: &mut Value,
    ) -> Result<bool> {
        let pending = self.store.access_requests()?;
        let mut current = Vec::new();
        let mut effective = Vec::new();
        let mut changes = Vec::new();
        for original in reviews {
            if !self.decisions.insert(original.id.clone()) {
                return Err(Error::invalid(
                    "Each access request can be decided only once in a batch",
                ));
            }
            let agent = self
                .store
                .find_agent(&original.agent_id)?
                .filter(|a| a.id == original.agent_id && a.revoked_at.is_none())
                .ok_or_else(|| {
                    Error::invalid("An earlier command invalidates this access request")
                })?;
            self.bind(&agent)?;
            changes.push(json!({"currentGrants": self.agent(&agent)?}));
            let Some(request) = pending.iter().find(|r| r.agent_id == original.agent_id) else {
                if approve
                    && !original.enrollment
                    && original
                        .projects
                        .iter()
                        .all(|p| agent.allowed_project(&p.id))
                {
                    continue; // Fully satisfied by a previous grant.
                }
                return Err(Error::invalid(
                    "An earlier command invalidates this access request",
                ));
            };
            if request.enrollment != original.enrollment
                || request
                    .projects
                    .iter()
                    .any(|p| !original.projects.iter().any(|prior| prior.id == p.id))
            {
                return Err(Error::invalid(
                    "An earlier command expanded this request. Review it separately.",
                ));
            }
            current.push(request.clone());
            // A grant refreshes the random request ID. Bind all other fields
            // and retain the explicit original ID as the stable reference.
            let mut projected = request.clone();
            projected.id.clone_from(&original.id);
            effective.push(projected);
        }
        if !current.is_empty() {
            self.execute(Admin::DecideAccess {
                reviews: current,
                approve,
            })?;
        }
        for (change, original) in changes.iter_mut().zip(reviews) {
            let agent = self
                .store
                .find_agent(&original.agent_id)?
                .ok_or_else(|| Error::not_found("Agent not found"))?;
            change["newGrants"] = self.agent(&agent)?;
        }
        display["effectiveRequests"] = json!(effective);
        display["changes"] = json!(changes);
        Ok(approve && !effective.is_empty())
    }
}

fn widens(before: &Agent, after: &Agent) -> bool {
    (!before.all_projects
        && (after.all_projects || after.projects.iter().any(|p| !before.projects.contains(p))))
        || before.environment_grants.keys().any(|project| {
            after.allowed_project(project)
                && !before.allows_normal(project)
                && after.allows_normal(project)
        })
        || after.environment_grants.iter().any(|(project, grant)| {
            grant.environments.iter().any(|(name, id)| {
                before
                    .environment_grants
                    .get(project)
                    .and_then(|g| g.environments.get(name))
                    != Some(id)
            })
        })
        || after.scopes.iter().any(|s| !before.scopes.contains(s))
        || (!before.any_root
            && (after.any_root
                || after.roots.iter().any(|root| {
                    !before
                        .roots
                        .iter()
                        .any(|parent| Path::new(root).starts_with(parent))
                })))
        || after.run_commands.iter().any(|command| {
            let argv = command
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            before.run_entry(&argv).is_none()
        })
}
