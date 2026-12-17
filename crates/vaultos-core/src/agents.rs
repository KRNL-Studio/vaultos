//! Enrolled agents, ported from `agents.js`: identity, token hashes, scopes, and grants to
//! projects and folders. Records live in the vault's metadata in the JavaScript app's shape.

use crate::crypto::{ct_eq, hex, random_array, random_id, sha256_hex};
use crate::error::{Error, Result};
use crate::model::{agent_ref, now_iso};
use crate::secret::SecretString;
use crate::store::Store;
use crate::validate;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

mod connection;
mod environments;
mod remote;
pub use connection::{AccessReview, Connection};
pub use environments::{EnvironmentChange, EnvironmentGrant};
pub use remote::{DurationGrant, ProjectAccess};
use std::collections::BTreeMap;

pub const ALL_SCOPES: [&str; 8] = [
    "read",
    "add",
    "edit:own",
    "edit:delegated",
    "delete:own",
    "inject",
    "run",
    "reveal",
];

/// Most commands one agent may run with secrets, and the longest one.
pub const MAX_RUN_COMMANDS: usize = 50;
const MAX_RUN_COMMAND_LEN: usize = 200;
pub const DEFAULT_SCOPES: [&str; 2] = ["read", "inject"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub roots: Vec<String>,
    #[serde(default)]
    pub all_projects: bool,
    #[serde(default)]
    pub any_root: bool,
    #[serde(default)]
    pub enrolled_at: String,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// With the run scope: the commands it may run with a project's values, each a program
    /// and optionally its first arguments ("npm test").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run_commands: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment_grants: BTreeMap<String, EnvironmentGrant>,
    /// Local, encrypted requests. These are deliberately separate from projects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_access: Option<connection::PendingAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limited: Option<remote::Limited>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    project_grants: Vec<remote::ProjectGrant>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Agent {
    /// The allowed command `argv` starts with, word for word, if any.
    pub fn run_entry(&self, argv: &[String]) -> Option<&str> {
        self.run_commands
            .iter()
            .find(|entry| {
                let words: Vec<&str> = entry.split_whitespace().collect();
                !words.is_empty()
                    && argv.len() >= words.len()
                    && words.iter().zip(argv).all(|(w, a)| *w == a)
            })
            .map(String::as_str)
    }

    pub fn reference(&self) -> String {
        agent_ref(&self.id)
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn allowed_project(&self, id: &str) -> bool {
        !id.is_empty() && (self.all_projects || self.projects.iter().any(|p| p == id))
    }
}

/// What `agents list` shows: everything but the token hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub id: String,
    pub name: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub scopes: Vec<String>,
    pub enrolled_at: String,
    pub last_seen_at: Option<String>,
    pub revoked: bool,
    pub revoked_at: Option<String>,
    pub projects: Vec<String>,
    pub roots: Vec<String>,
    pub all_projects: bool,
    pub any_root: bool,
    pub run_commands: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment_grants: BTreeMap<String, EnvironmentGrant>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_enrollment: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub project_access: Vec<ProjectAccess>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_expires_at: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub one_use: bool,
}

/// A new or reissued token. It is shown once, to be written to a private file.
#[derive(Debug)]
pub struct Issued {
    pub id: String,
    pub name: String,
    pub reference: String,
    pub token: SecretString,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wildcards {
    pub all_projects: bool,
    pub any_root: bool,
}

/// A requested enrollment. On reissue an omitted field preserves the existing grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Enrollment {
    pub name: String,
    pub scopes: Option<Vec<String>>,
    pub projects: Option<Selection>,
    pub roots: Option<Selection>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Selection {
    All,
    Only(Vec<String>),
}

/// Effective grants, with names resolved to project IDs and folders to canonical paths.
#[derive(Debug, PartialEq)]
pub struct EnrollmentPlan {
    pub name: String,
    pub scopes: Vec<String>,
    pub projects: Vec<String>,
    pub roots: Vec<String>,
    pub wildcards: Wildcards,
    pub run_commands: Vec<String>,
    // Compare credentials and grants as well as the displayed fields on reissue.
    existing: Option<Agent>,
    change_access: bool,
}

impl EnrollmentPlan {
    /// Revalidation of a canonical path may refuse a changed folder, but
    /// must never substitute a different folder, project or permission.
    pub(crate) fn check_saved(&self, saved: &Summary) -> Result<()> {
        if self.existing.as_ref().is_some_and(|a| a.id != saved.id)
            || self.name != saved.name
            || self.projects != saved.projects
            || self.roots != saved.roots
            || self.scopes != saved.scopes
            || self.run_commands != saved.run_commands
            || self.wildcards.all_projects != saved.all_projects
            || self.wildcards.any_root != saved.any_root
        {
            return Err(Error::Conflict(
                "Agent permissions changed. Review the request again.".into(),
            ));
        }
        Ok(())
    }

    pub fn reissued(&self) -> bool {
        self.existing.is_some()
    }

    /// The identity resolved by name while preparing this plan. A second
    /// lookup accepting IDs could display a different agent.
    pub fn existing(&self) -> Option<&Agent> {
        self.existing.as_ref()
    }
}

pub fn new_token() -> SecretString {
    SecretString::new(hex(&random_array::<32>()))
}

pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

fn check_scopes(scopes: &[String]) -> Result<Vec<String>> {
    let bad: Vec<&str> = scopes
        .iter()
        .filter(|s| !ALL_SCOPES.contains(&s.as_str()))
        .map(String::as_str)
        .collect();
    if !bad.is_empty() {
        return Err(Error::invalid(format!(
            "unknown scope(s): {}",
            bad.join(", ")
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    Ok(out)
}

pub(crate) fn check_commands(commands: &[String]) -> Result<Vec<String>> {
    if commands.len() > MAX_RUN_COMMANDS {
        return Err(Error::invalid(format!(
            "At most {MAX_RUN_COMMANDS} commands"
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for c in commands {
        let words = c.split_whitespace().collect::<Vec<_>>().join(" ");
        if words.is_empty() || words.len() > MAX_RUN_COMMAND_LEN || c.chars().any(char::is_control)
        {
            return Err(Error::invalid(
                "Each command is a program and optionally its first arguments, on one line",
            ));
        }
        if !out.contains(&words) {
            out.push(words);
        }
    }
    Ok(out)
}

fn grant_roots(data_dir: &Path, roots: &[String]) -> Result<Vec<String>> {
    if roots.len() > 100 {
        return Err(Error::invalid("Invalid agent access"));
    }
    let data =
        std::fs::canonicalize(data_dir).map_err(Error::io("cannot resolve the data directory"))?;
    let mut folders: Vec<String> = Vec::new();
    for r in roots {
        let choose = || Error::invalid("Choose an existing absolute folder");
        let path = Path::new(r);
        if !path.is_absolute() || !path.is_dir() {
            return Err(choose());
        }
        let canonical = std::fs::canonicalize(path).map_err(|_| choose())?;
        if canonical.parent().is_none() || data == canonical || data.starts_with(&canonical) {
            return Err(Error::invalid(
                "Choose a project folder, not a folder containing the vault",
            ));
        }
        let s = canonical.to_string_lossy().into_owned();
        if !folders.contains(&s) {
            folders.push(s);
        }
    }
    Ok(folders)
}

/// Validate the parts of a grant that need no unlocked state. A batch can
/// create projects and agents before granting them. Resolve those under the
/// store lock at execution, which also repeats these checks.
pub fn validate_grant_options(
    data_dir: &Path,
    scopes: Option<&[String]>,
    roots: Option<&Selection>,
    commands: Option<&[String]>,
) -> Result<()> {
    if let Some(scopes) = scopes {
        check_scopes(scopes)?;
    }
    if let Some(Selection::Only(roots)) = roots {
        grant_roots(data_dir, roots)?;
    }
    if let Some(commands) = commands {
        check_commands(commands)?;
    }
    Ok(())
}

fn not_found() -> Error {
    Error::not_found("Agent not found")
}

impl Store {
    pub fn agent_records(&self) -> Result<Vec<Agent>> {
        self.agents()?
            .iter()
            .map(|v| {
                serde_json::from_value(v.clone())
                    .map_err(|_| Error::Format("an agent record is malformed".into()))
            })
            .collect()
    }

    fn save_agents(&mut self, agents: &[Agent]) -> Result<()> {
        let values = agents
            .iter()
            .map(|a| serde_json::to_value(a).map_err(|e| Error::Format(e.to_string())))
            .collect::<Result<Vec<_>>>()?;
        self.set_agents(values)
    }

    pub fn list_agents(&self) -> Result<Vec<Summary>> {
        Ok(self
            .agent_records()?
            .into_iter()
            .map(|a| Summary {
                reference: a.reference(),
                awaiting_enrollment: a.awaiting_enrollment(),
                revoked: a.revoked_at.is_some() || (a.limited() && a.credential_hash().is_none()),
                project_access: a.project_access(self),
                credential_expires_at: a.credential_expiry(),
                one_use: a.one_use(),
                id: a.id,
                name: a.name,
                scopes: a.scopes,
                enrolled_at: a.enrolled_at,
                last_seen_at: a.last_seen_at,
                revoked_at: a.revoked_at,
                projects: a.projects,
                roots: a.roots,
                all_projects: a.all_projects,
                any_root: a.any_root,
                run_commands: a.run_commands,
                environment_grants: a.environment_grants,
            })
            .collect())
    }

    /// An agent by id or (case-insensitive) name.
    pub fn find_agent(&self, id_or_name: &str) -> Result<Option<Agent>> {
        let lower = id_or_name.to_lowercase();
        let all = self.agent_records()?;
        Ok(all
            .iter()
            .find(|a| a.name.to_lowercase() == lower)
            .or_else(|| all.iter().find(|a| a.id == id_or_name))
            .cloned())
    }

    /// Resolve project names and IDs before applying a grant or comparing two edits.
    pub fn grant_project_ids(&self, projects: &[String]) -> Result<Vec<String>> {
        if projects.len() > 1000 {
            return Err(Error::invalid("Invalid agent access"));
        }
        let mut ids: Vec<String> = Vec::new();
        for p in projects {
            let (id, _) = self
                .find_project(p)?
                .ok_or_else(|| Error::not_found("Project not found"))?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// Checks grants: projects must exist (they are stored by id) and folders must be real,
    /// absolute directories that neither are the filesystem root nor contain the vault.
    pub fn validate_access(
        &self,
        projects: &[String],
        roots: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        let ids = self.grant_project_ids(projects)?;
        let folders = grant_roots(self.data_dir(), roots)?;
        Ok((ids, folders))
    }

    /// Enrollment and connection take a name, never an agent selector.
    pub fn enrollment_agent(&self, name: &str) -> Result<Option<Agent>> {
        validate::text(name, "agent name", 100, false)?;
        let all = self.agent_records()?;
        let name = name.trim().to_lowercase();
        if all.iter().any(|a| a.id.eq_ignore_ascii_case(&name)) {
            return Err(Error::invalid("An agent name cannot be another agent's ID"));
        }
        Ok(all.into_iter().find(|a| a.name.to_lowercase() == name))
    }

    pub fn prepare_enrollment(&self, request: &Enrollment) -> Result<EnrollmentPlan> {
        let name = request.name.trim();
        let mut existing = self.enrollment_agent(&request.name)?;
        if let Some(agent) = &mut existing {
            // Activity during review does not change what the human is authorizing.
            agent.last_seen_at = None;
        }
        let selection =
            |requested: &Option<Selection>, inherited: Vec<String>, all: bool| match requested {
                Some(Selection::All) => (Vec::new(), true),
                Some(Selection::Only(list)) => (list.clone(), false),
                None => (inherited, all),
            };
        let (projects, all_projects) = selection(
            &request.projects,
            existing
                .as_ref()
                .map(|a| a.projects.clone())
                .unwrap_or_default(),
            existing.as_ref().is_some_and(|a| a.all_projects),
        );
        let (roots, any_root) = selection(
            &request.roots,
            existing
                .as_ref()
                .map(|a| a.roots.clone())
                .unwrap_or_default(),
            existing.as_ref().is_some_and(|a| a.any_root),
        );
        let change_access =
            existing.is_none() || request.projects.is_some() || request.roots.is_some();
        let (projects, roots) = if change_access {
            self.validate_access(&projects, &roots)?
        } else {
            (projects, roots)
        };
        let scopes = match &request.scopes {
            Some(scopes) => check_scopes(scopes)?,
            None => existing.as_ref().map_or_else(
                || DEFAULT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
                |a| a.scopes.clone(),
            ),
        };
        Ok(EnrollmentPlan {
            name: existing
                .as_ref()
                .map_or_else(|| name.to_owned(), |a| a.name.clone()),
            scopes,
            projects,
            roots,
            wildcards: Wildcards {
                all_projects,
                any_root,
            },
            run_commands: existing
                .as_ref()
                .map(|a| a.run_commands.clone())
                .unwrap_or_default(),
            existing,
            change_access,
        })
    }

    /// Call with a current, human-authorized plan under the owner lock. Audit and save
    /// before returning the new credential.
    pub fn issue_enrollment(
        &mut self,
        plan: &EnrollmentPlan,
        via: &str,
    ) -> Result<(Issued, Summary)> {
        self.batch(|s| {
            let issue = match &plan.existing {
                Some(agent) => {
                    if plan.change_access {
                        s.set_agent_access(&agent.id, &plan.projects, &plan.roots, plan.wildcards)?;
                    }
                    if plan.scopes != agent.scopes {
                        s.set_agent_scopes(&agent.id, &plan.scopes)?;
                    }
                    s.reissue_agent(&agent.id)?
                }
                None => s.enrol_agent(
                    &plan.name,
                    Some(&plan.scopes),
                    &plan.projects,
                    &plan.roots,
                    plan.wildcards,
                )?,
            };
            let summary = s
                .list_agents()?
                .into_iter()
                .find(|agent| agent.id == issue.id)
                .ok_or_else(not_found)?;
            plan.check_saved(&summary)?;
            let action = if plan.reissued() {
                "reissue_agent"
            } else {
                "enrol_agent"
            };
            s.audit(
                action,
                &format!("{} via {via}", issue.name),
                crate::model::HUMAN,
            )?;
            Ok((issue, summary))
        })
    }

    pub fn enrol_agent(
        &mut self,
        name: &str,
        scopes: Option<&[String]>,
        projects: &[String],
        roots: &[String],
        wildcards: Wildcards,
    ) -> Result<Issued> {
        if self.enrollment_agent(name)?.is_some() {
            return Err(Error::Conflict(format!(
                "an agent named \"{name}\" is already enrolled"
            )));
        }
        let (projects, roots) = self.validate_access(projects, roots)?;
        let mut all = self.agent_records()?;
        let scopes = match scopes {
            Some(s) => check_scopes(s)?,
            None => DEFAULT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
        };
        let token = new_token();
        let agent = Agent {
            id: random_id(),
            name: name.trim().to_owned(),
            token_hash: token_hash(token.expose()),
            scopes,
            projects,
            roots,
            all_projects: wildcards.all_projects,
            any_root: wildcards.any_root,
            enrolled_at: now_iso(),
            last_seen_at: None,
            revoked_at: None,
            run_commands: Vec::new(),
            environment_grants: BTreeMap::new(),
            pending_access: None,
            limited: None,
            project_grants: Vec::new(),
            extra: Map::new(),
        };
        let issued = Issued {
            id: agent.id.clone(),
            name: agent.name.clone(),
            reference: agent.reference(),
            token,
        };
        all.push(agent);
        self.save_agents(&all)?;
        Ok(issued)
    }

    fn change_agent<R>(&mut self, id: &str, f: impl FnOnce(&mut Agent) -> R) -> Result<R> {
        let mut all = self.agent_records()?;
        let a = all.iter_mut().find(|a| a.id == id).ok_or_else(not_found)?;
        let r = f(a);
        // A new desktop connection may be revoked or explicitly reissued,
        // but cannot acquire unreviewed grants before its token is activated.
        if a.awaiting_enrollment() {
            return Err(Error::Conflict(
                "Review the pending enrollment first".into(),
            ));
        }
        a.refresh_request();
        self.save_agents(&all)?;
        Ok(r)
    }

    pub fn set_agent_access(
        &mut self,
        id: &str,
        projects: &[String],
        roots: &[String],
        wildcards: Wildcards,
    ) -> Result<()> {
        let (projects, roots) = self.validate_access(projects, roots)?;
        self.change_agent(id, |a| {
            if !wildcards.all_projects {
                a.environment_grants.retain(|pid, _| projects.contains(pid));
            }
            a.projects = projects;
            a.roots = roots;
            a.all_projects = wildcards.all_projects;
            a.any_root = wildcards.any_root;
        })
    }

    pub fn set_agent_scopes(&mut self, id: &str, scopes: &[String]) -> Result<()> {
        let scopes = check_scopes(scopes)?;
        self.change_agent(id, |a| {
            a.scopes = scopes;
            // An explicit replacement must also remove project-specific
            // rights which are absent from the new base scope list.
            a.project_grants.clear();
        })
    }

    /// The commands an agent with the run scope may run with secrets.
    pub fn set_agent_run_commands(&mut self, id: &str, commands: &[String]) -> Result<()> {
        let commands = check_commands(commands)?;
        self.change_agent(id, |a| a.run_commands = commands)
    }

    /// A new token for an agent; the old one stops working, and a revoked agent is restored.
    pub fn reissue_agent(&mut self, id: &str) -> Result<Issued> {
        let token = new_token();
        let hash = token_hash(token.expose());
        self.change_agent(id, |a| {
            a.pending_access = None;
            a.limited = None;
            a.project_grants.clear();
            a.token_hash = hash;
            a.revoked_at = None;
            Issued {
                id: a.id.clone(),
                name: a.name.clone(),
                reference: a.reference(),
                token,
            }
        })
    }

    /// Adds a project to an agent's grants (the agent created it).
    pub fn grant_project(&mut self, id: &str, project_id: &str) -> Result<()> {
        self.change_agent(id, |a| {
            if !a.projects.iter().any(|p| p == project_id) {
                a.projects.push(project_id.to_owned());
            }
        })
    }

    pub fn revoke_agent(&mut self, id: &str) -> Result<()> {
        self.change_agent(id, |a| {
            a.pending_access = None;
            a.revoked_at = Some(now_iso());
            a.limited = None;
            a.project_grants.clear();
        })
    }

    /// The active agent holding `token`, comparing hashes in constant time.
    pub fn authenticate_agent(&self, token: &str) -> Result<Option<Agent>> {
        if token.is_empty() {
            return Ok(None);
        }
        let h = token_hash(token);
        Ok(self.agent_records()?.into_iter().find(|a| {
            a.credential_hash()
                .is_some_and(|hash| ct_eq(hash.as_bytes(), h.as_bytes()))
        }))
    }
}

/// Lexically resolves `..` and `.` in an absolute path, as Node's `path.resolve` does.
pub fn resolve_lexically(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn absolute(target: &str) -> Result<PathBuf> {
    let p = Path::new(target);
    if !p.is_absolute() || target.contains('\0') {
        return Err(Error::invalid("An absolute file path is required"));
    }
    Ok(resolve_lexically(p))
}

fn symlink_at(p: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(m) => Ok(m.file_type().is_symlink()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io("cannot inspect a file path")(e)),
    }
}

/// `fs-safe.js` `checkedPath`: a path inside one of the agent's folders, with no symbolic link
/// between the folder and the file, and the folder itself unchanged since it was approved.
pub fn checked_path(target: &str, roots: &[String]) -> Result<PathBuf> {
    let target = absolute(target)?;
    let root = roots
        .iter()
        .map(PathBuf::from)
        .find(|r| target.starts_with(r) && target != *r)
        .ok_or_else(|| {
            Error::invalid("This path is outside the folders approved for this agent")
        })?;
    if std::fs::canonicalize(&root).ok().as_deref() != Some(root.as_path()) {
        return Err(Error::invalid("Approved folder changed; approve it again"));
    }
    let mut p = root.clone();
    for part in target
        .strip_prefix(&root)
        .unwrap_or(Path::new(""))
        .components()
    {
        p.push(part);
        if symlink_at(&p)? {
            return Err(Error::invalid(
                "Symbolic links are not allowed in file paths",
            ));
        }
    }
    Ok(target)
}

/// `api.js` `canonicalTarget`, for agents allowed any folder: the real path of the deepest
/// existing ancestor, plus the parts that do not exist yet. A link as the target is refused.
pub fn canonical_target(target: &str) -> Result<PathBuf> {
    let full = absolute(target)?;
    let mut base = full;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&base) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (Some(name), Some(parent)) = (base.file_name(), base.parent()) else {
                    return Err(Error::io("cannot resolve the file path")(e));
                };
                rest.insert(0, name.to_owned());
                base = parent.to_path_buf();
            }
            Err(e) => return Err(Error::io("cannot resolve the file path")(e)),
        }
    }
    if rest.is_empty() && symlink_at(&base)? {
        return Err(Error::invalid(
            "Symbolic links are not allowed as file paths",
        ));
    }
    let mut out =
        std::fs::canonicalize(&base).map_err(Error::io("cannot resolve the file path"))?;
    out.extend(rest);
    Ok(out)
}

impl Agent {
    /// Where this agent may read or write a file: inside its folders, or anywhere when it is
    /// allowed any folder, but never the vault's own files.
    pub fn file_target(&self, target: &str, data_dir: &Path) -> Result<PathBuf> {
        let resolved = if self.any_root {
            canonical_target(target)?
        } else {
            checked_path(target, &self.roots)?
        };
        let real = std::fs::canonicalize(data_dir).ok();
        for dir in std::iter::once(data_dir).chain(real.as_deref()) {
            if resolved.starts_with(dir) {
                return Err(Error::forbidden("Vault files are not export destinations"));
            }
        }
        Ok(resolved)
    }

    /// Where this agent may run a command: one of its folders, a folder inside one, or any
    /// folder when it is allowed any; never inside the vault's data.
    pub fn work_dir(&self, dir: &str, data_dir: &Path) -> Result<PathBuf> {
        let full = absolute(dir)?;
        let resolved = if !self.any_root && self.roots.iter().any(|r| Path::new(r) == full) {
            if std::fs::canonicalize(&full).ok().as_deref() != Some(full.as_path()) {
                return Err(Error::invalid("Approved folder changed; approve it again"));
            }
            full
        } else {
            self.file_target(dir, data_dir)?
        };
        if !resolved.is_dir() {
            return Err(Error::invalid(
                "The working folder must be an existing folder",
            ));
        }
        Ok(resolved)
    }
}
