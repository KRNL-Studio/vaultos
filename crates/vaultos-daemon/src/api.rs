//! Request handling, ported from `api.js`. The transport (`server.rs`) has already checked the
//! peer's user id, the size of the body and the owner's session token; everything here runs
//! with the store locked. Agent permissions are enforced here, never in clients.

use crate::access::Grant;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use vaultos_client::run::{Program, RunMode};
use vaultos_core::agents::Agent;
use vaultos_core::env::{self, Format};
use vaultos_core::environments::{Lookup, Origin};
use vaultos_core::model::agent_ref;
use vaultos_core::store::InjectOptions;
use vaultos_core::{Error, Fields, SecretKey, SecretString, Store};

pub const MAX_BODY: usize = 1024 * 1024;
const RESERVED: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// What the transport hands over: the parts of a request routing needs.
#[derive(Default)]
pub struct Request {
    pub method: String,
    /// The path and query, as sent.
    pub target: String,
    pub agent_token: Option<String>,
    pub approver: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Just-in-time grants in force (see [`crate::access`]).
    pub grants: Vec<Grant>,
}

/// Tokens and the body (which can carry a value) are never printed.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

#[derive(PartialEq)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

/// The body can carry a revealed value, so only the status is printed.
impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A reply can carry values (a reveal, the human's values); its strings are zeroed when it
/// goes, whether it was sent or not.
impl Drop for Reply {
    fn drop(&mut self) {
        vaultos_core::secret::scrub_json(&mut self.body);
    }
}

impl Reply {
    pub fn ok(body: Value) -> Reply {
        Reply { status: 200, body }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Reply {
        Reply {
            status,
            body: json!({ "error": message.into() }),
        }
    }

    pub(crate) fn from_error(e: &Error) -> Reply {
        let message = match e {
            // OS errors can name paths or echo arguments.
            Error::Io { .. } => "File operation failed; check permissions and retry".to_owned(),
            other => other.to_string(),
        };
        let status = match e {
            Error::NeedsUpgrade | Error::TooNew { .. } => 409,
            other => other.status(),
        };
        Reply::error(status, message)
    }
}

impl From<Error> for Reply {
    fn from(e: Error) -> Self {
        Self::from_error(&e)
    }
}

type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(msg: &str) -> Error {
    Error::Invalid(msg.to_owned())
}

fn deny(msg: impl Into<String>) -> Error {
    Error::Forbidden(msg.into())
}

/// How an agent can get what it lacks, appended to every scope and project refusal.
const ASK: &str = "Ask the human for it with request_access (vaultos-agent request-access), or in VaultOS → Agents";

fn missing_scope(name: &str) -> Error {
    deny(format!("This agent does not have the {name} scope. {ASK}"))
}

/// `validation.js` `object`, applied to a request body.
pub(crate) fn parse_body(req: &Request) -> std::result::Result<Map<String, Value>, Reply> {
    if req.body.is_empty() {
        return Ok(Map::new());
    }
    let json = req
        .content_type
        .as_deref()
        .is_some_and(|c| c.starts_with("application/json"));
    if !json {
        return Err(Reply::error(415, "JSON required"));
    }
    let Ok(value) = serde_json::from_slice::<Value>(&req.body) else {
        return Err(Reply::error(400, "Invalid JSON"));
    };
    let Value::Object(map) = value else {
        return Err(Reply::error(400, "Expected an object"));
    };
    if RESERVED.iter().any(|k| map.contains_key(*k)) {
        return Err(Reply::error(400, "Reserved object key"));
    }
    Ok(map)
}

fn text<'a>(body: &'a Map<String, Value>, field: &str, label: &str) -> Result<&'a str> {
    body.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid(format!("Invalid {label}")))
}

/// An optional string field: absent is `None`; present but not a string is an error, as in
/// `validation.js` `secret`.
fn optional(body: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    match body.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::Invalid(format!("Invalid {field}"))),
    }
}

pub(crate) fn lookup(body: &Map<String, Value>) -> Result<Lookup> {
    let lookup = Lookup {
        environment: optional(body, "environment")?,
        strict: match body.get("strict") {
            Some(Value::Bool(v)) => *v,
            Some(_) => return Err(invalid("strict must be boolean")),
            None => false,
        },
    };
    lookup.validate()?;
    Ok(lookup)
}

fn fields_from(body: &Map<String, Value>) -> Result<Fields> {
    if [
        "link",
        "shares",
        "overrides",
        "environmentCatalog",
        "sourceProject",
        "sourceKey",
    ]
    .iter()
    .any(|k| body.contains_key(*k))
    {
        return Err(deny("Only the human can manage links and environments"));
    }
    Ok(Fields {
        key: text(body, "key", "key name")?.to_owned(),
        value: optional(body, "value")?.map(SecretString::new),
        password: optional(body, "password")?.map(SecretString::new),
        note: optional(body, "note")?,
        username: optional(body, "username")?,
        email: optional(body, "email")?,
        url: optional(body, "url")?,
        provider: optional(body, "provider")?,
        permission: optional(body, "permission")?,
        expires_at: optional(body, "expiresAt")?,
        kind: optional(body, "kind")?,
        tags: match body.get("tags") {
            None => None,
            Some(Value::Array(a)) => Some(
                a.iter()
                    .map(|t| t.as_str().map(str::to_owned))
                    .collect::<Option<_>>()
                    .ok_or_else(|| invalid("Invalid tags"))?,
            ),
            Some(_) => return Err(invalid("Invalid tags")),
        },
        // Favorites, archiving and custom fields are the app's.
        ..Fields::default()
    })
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Format(e.to_string()))
}

pub(crate) fn decode(segment: &str) -> Result<String> {
    percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| invalid("URI malformed"))
}

pub(crate) fn query_param(query: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Owner routes other than `/status`, `/shutdown` and `/sync`, which the transport answers.
pub fn owner(store: &mut Store, req: &Request) -> Option<Reply> {
    let route = (req.method.as_str(), req.target.as_str());
    if !matches!(route, ("POST", "/unlock") | ("POST", "/lock")) {
        return None;
    }
    if req.agent_token.is_some() {
        return Some(Reply::error(403, "Agents cannot lock or unlock the vault"));
    }
    if route.1 == "/lock" {
        store.lock();
        return Some(Reply::ok(json!({ "ok": true, "locked": true })));
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return Some(r),
    };
    Some(unlock(store, &body).unwrap_or_else(|e| Reply::from_error(&e)))
}

fn unlock(store: &mut Store, body: &Map<String, Value>) -> Result<Reply> {
    if store.is_unlocked() {
        return Ok(Reply::ok(json!({ "ok": true, "locked": false })));
    }
    let password = SecretString::new(text(body, "password", "master password")?);
    let secret_key = optional(body, "secretKey")?
        .filter(|s| !s.trim().is_empty())
        .map(|s| SecretKey::parse(&s))
        .transpose()?;
    store.unlock(&password, secret_key.as_ref())?;
    let _ = store.purge_expired_trash(vaultos_core::model::HUMAN);
    Ok(Reply::ok(json!({
        "ok": true,
        "locked": false,
        "auditProblem": store.audit_problem(),
    })))
}

/// Everything after the owner's routes: agent requests and the approval relay.
/// An unlocked store with the file on disk loaded.
pub(crate) fn ready(store: &mut Store) -> std::result::Result<(), Reply> {
    if !store.is_unlocked() {
        return Err(Reply::error(423, "Vault is locked. Unlock the app."));
    }
    if let Err(e) = store.reload_if_changed() {
        // A file this session can no longer open (a new password or Secret Key, or damage)
        // ends the session; a writer holding the lock does not.
        if !matches!(e, Error::Busy | Error::Io { .. } | Error::Conflict(_)) {
            store.lock();
        }
        return Err(Reply::error(
            409,
            "The vault changed on disk and could not be reloaded. Unlock the app again.",
        ));
    }
    Ok(())
}

/// The enrolled, active agent whose token the request carries.
pub(crate) fn agent_of(store: &mut Store, req: &Request) -> std::result::Result<Agent, Reply> {
    let token = req.agent_token.as_deref().unwrap_or("");
    match store.authenticate_agent(token) {
        Ok(Some(a)) => {
            if a.one_use() && req.target == "/jobs/start" {
                return Err(Reply::error(403, "Use run for a one-use enrollment. A background job needs an active credential for supervision."));
            }
            if req.method != "GET" || req.target.split('?').next() != Some("/whoami") {
                store.claim_enrollment(&a)?;
            }
            store.note_agent_seen(&a.id);
            Ok(a)
        }
        Ok(None) => Err(Reply::error(
            403,
            "An enrolled, active agent token is required",
        )),
        Err(e) => Err(Reply::from_error(&e)),
    }
}

pub fn handle(store: &mut Store, req: &Request) -> Reply {
    handle_with(store, req, None, |_, _, _| {})
}

/// Let the owning daemon queue a value-free key review for the actual
/// authenticated caller, even if its single-use token has now been spent.
pub(crate) fn handle_with(
    store: &mut Store,
    req: &Request,
    autosync: Option<&crate::autosync::AutoSync>,
    applied: impl FnOnce(&mut Store, &Agent, &mut Reply),
) -> Reply {
    if let Err(r) = ready(store) {
        return r;
    }
    let relay = matches!(
        (req.method.as_str(), req.target.as_str()),
        ("POST", "/pending/decide") | ("GET", "/pending/reviews")
    );
    let agent = if relay {
        if req.agent_token.is_some() {
            return Reply::error(403, "Agents cannot use the approval relay");
        }
        None
    } else {
        match agent_of(store, req) {
            Ok(a) => Some(a),
            Err(r) => return r,
        }
    };
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let result = match &agent {
        None => {
            let owner = match autosync {
                Some(auto) => auto.sync(store).require_review_owner(store),
                None => vaultos_sync::approvals::require_review_owner(store),
            };
            owner.and_then(|()| relay_request(store, req, &body))
        }
        Some(a) => route(store, a, req, &body, &req.grants),
    };
    match result {
        Ok(v) => {
            let mut reply = Reply::ok(v);
            if let Some(agent) = &agent {
                applied(store, agent, &mut reply);
            }
            reply
        }
        Err(e) => Reply::from_error(&e),
    }
}

fn relay_request(store: &mut Store, req: &Request, body: &Map<String, Value>) -> Result<Value> {
    let presented = req.approver.as_deref().unwrap_or("");
    if req.method == "GET" {
        return to_json(&store.relay_reviews(presented)?);
    }
    let Some(approve) = body.get("approve").and_then(Value::as_bool) else {
        return Err(invalid("A review ID and approve (true/false) are required"));
    };
    let id = body.get("id").and_then(Value::as_str).unwrap_or("");
    // If an upgraded relay still sends display labels, refuse a mismatch.
    // A name is never a fallback selector for an old or missing review ID.
    if !id.is_empty() && (body.contains_key("project") || body.contains_key("key")) {
        let matches = store.relay_reviews(presented)?.into_iter().any(|r| {
            r.id == id
                && body.get("project").is_none_or(|p| p == &r.project)
                && body.get("key").is_none_or(|k| k == &r.key)
        });
        if !matches {
            return Err(Error::Conflict("This key changed. Review it again.".into()));
        }
    }
    to_json(&store.relay_decision(presented, id, approve)?)
}

/// One request, as `api.js` `route` handles it. A just-in-time grant adds its scopes on
/// its project only: everywhere else the agent has exactly what the human enrolled it with.
struct Ctx<'a> {
    agent: &'a Agent,
    lookup: Lookup,
    named_projects: Vec<&'a str>,
    actor: String,
    grants: Vec<&'a Grant>,
    /// Projects this request created, which the store has already granted this agent.
    created: std::cell::RefCell<Vec<String>>,
}

impl<'a> Ctx<'a> {
    fn new(
        store: &Store,
        agent: &'a Agent,
        grants: &'a [Grant],
        body: &Map<String, Value>,
    ) -> Result<Self> {
        let lookup = lookup(body)?;
        let named_projects = if lookup.environment.is_some() {
            agent
                .environment_grants
                .keys()
                .filter(|pid| agent.allows_lookup(store, pid, &lookup))
                .map(String::as_str)
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            agent,
            lookup,
            named_projects,
            actor: agent_ref(&agent.id),
            grants: grants.iter().filter(|g| g.belongs_to(agent)).collect(),
            created: std::cell::RefCell::default(),
        })
    }

    fn selection(&self, id: &str) -> Lookup {
        self.agent.restrict_lookup(id, &self.lookup)
    }

    fn environment_allowed(&self, id: &str) -> bool {
        if self.lookup.is_normal() {
            self.agent.allows_normal(id)
        } else {
            self.named_projects.contains(&id)
        }
    }

    /// The agent has `name` somewhere: enrolled with it, or granted it on some project.
    fn scope(&self, name: &str) -> Result<()> {
        if self.agent.has_scope(name)
            || self.agent.scoped(None, Some(name))
            || self
                .grants
                .iter()
                .any(|g| g.scopes.iter().any(|s| s == name))
        {
            Ok(())
        } else {
            Err(missing_scope(name))
        }
    }

    fn can(&self, id: &str, scope: &str) -> bool {
        (self.agent.has_scope(scope)
            && self.environment_allowed(id)
            && (self.agent.allowed_project(id) || self.created.borrow().iter().any(|c| c == id)))
            || (self.lookup.is_normal()
                && (self.agent.scoped(Some(id), Some(scope))
                    || self.grants.iter().any(|g| g.use_for(id, scope))))
    }

    /// The agent has `name` on this project.
    fn scope_in(&self, name: &str, id: &str) -> Result<()> {
        self.scope(name)?;
        if self.can(id, name) {
            Ok(())
        } else {
            Err(missing_scope(name))
        }
    }

    fn allowed(&self, id: Option<&str>, scope: &str) -> bool {
        id.is_some_and(|id| self.can(id, scope))
    }

    /// The project's id and name, if it exists and this agent may use it. Unknown and
    /// unapproved projects are refused alike, so an agent cannot probe for names.
    fn project(&self, store: &Store, name: Option<&str>) -> Result<(String, String)> {
        let found = match name {
            Some(n) => store.find_project(n)?,
            None => None,
        };
        match found {
            Some((id, name))
                if (self.agent.allowed_project(&id) && self.environment_allowed(&id))
                    || (self.lookup.is_normal() && (self.agent.scoped(Some(&id), None)
                    || self.grants.iter().any(|g| g.project_id == id))) =>
            {
                Ok((id, name))
            }
            _ if !self.lookup.is_normal() => Err(deny("Project or environment is not approved for this agent. Ask the owner for an explicit environment grant.")),
            _ => Err(deny(format!(
                "Project is not approved for this agent. {ASK}"
            ))),
        }
    }

    /// [`Ctx::project`] for one scope, checked as before grants existed: the scope first.
    fn project_for(
        &self,
        store: &Store,
        name: Option<&str>,
        scope: &str,
    ) -> Result<(String, String)> {
        self.scope(scope)?;
        let (id, name) = self.project(store, name)?;
        self.scope_in(scope, &id)?;
        Ok((id, name))
    }

    fn file(&self, store: &Store, target: Option<&Value>) -> Result<std::path::PathBuf> {
        let target = target
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("An absolute file path is required"))?;
        self.agent.file_target(target, store.data_dir())
    }

    /// Creates a project and grants it to this agent in one save. Only an agent enrolled with
    /// the add scope may: a just-in-time grant covers its own project, never new ones.
    fn create_project(&self, store: &mut Store, name: Option<&Value>) -> Result<(String, String)> {
        if !self.lookup.is_normal() {
            return Err(deny("Only the human can configure project environments"));
        }
        if !self.agent.has_scope("add") {
            return Err(missing_scope("add"));
        }
        let name = name
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Invalid project name"))?;
        let agent_id = self.agent.id.clone();
        let actor = self.actor.clone();
        let (id, name) = store.batch(|s| {
            let (id, name) = s.create_project(name, &actor)?;
            s.grant_project(&agent_id, &id)?;
            Ok((id, name))
        })?;
        self.created.borrow_mut().push(id.clone());
        Ok((id, name))
    }

    fn write_secret(&self, store: &mut Store, project: &str, fields: &Fields) -> Result<Value> {
        match store.find_item(project, &fields.key)? {
            None => self.scope_in("add", project)?,
            Some(item) if item.owner == self.actor => self.scope_in("edit:own", project)?,
            Some(_) => self.scope_in("edit:delegated", project)?,
        }
        let mut out = to_json(&store.set_item_in(
            project,
            fields,
            self.lookup.environment.as_deref(),
            &self.actor,
        )?)?;
        if let Some(name) = &self.lookup.environment {
            out["environment"] = json!(name);
        }
        Ok(out)
    }
}

fn route(
    store: &mut Store,
    agent: &Agent,
    req: &Request,
    body: &Map<String, Value>,
    grants: &[Grant],
) -> Result<Value> {
    let cx = Ctx::new(store, agent, grants, body)?;
    let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
    let m = req.method.as_str();
    match (m, path) {
        ("GET", "/whoami") => {
            let mut identity = json!({
                "identity": cx.actor,
                "name": agent.name,
                "scopes": agent.scopes,
                "projects": agent.projects,
                "roots": agent.roots,
                "allProjects": agent.all_projects,
                "anyRoot": agent.any_root,
                "runCommands": agent.run_commands,
                "grants": cx.grants,
                "projectAccess": agent.project_access(store),
                "credentialExpiresAt": agent.credential_expiry(),
                "oneUse": agent.one_use(),
            });
            if !agent.environment_grants.is_empty() {
                identity["environmentGrants"] = json!(agent.environment_grants);
            }
            return Ok(identity);
        }
        ("GET", "/projects") => {
            cx.scope("read")?;
            let all = store.list_projects_as(&cx.actor)?;
            let mine: Vec<_> = all
                .iter()
                .filter(|p| cx.allowed(Some(&p.id), "read"))
                .collect();
            return to_json(&mine);
        }
        ("POST", "/projects") => {
            let (id, name) = cx.create_project(store, body.get("name"))?;
            return Ok(json!({ "id": id, "name": name }));
        }
        ("GET", "/search") => {
            cx.scope("read")?;
            let q = query_param(query, "q").unwrap_or_default();
            let mut out = Vec::new();
            for hit in store.search(&q)? {
                let name = match &hit {
                    vaultos_core::store::SearchHit::Project { project }
                    | vaultos_core::store::SearchHit::Secret { project, .. } => project,
                };
                let id = store.find_project(name)?.map(|(id, _)| id);
                if cx.allowed(id.as_deref(), "read") {
                    out.push(hit);
                }
            }
            return to_json(&out);
        }
        ("GET", "/pending") => {
            cx.scope("read")?;
            let mut out = Vec::new();
            for p in store.pending_approvals_as(&cx.actor)? {
                if p.owner != cx.actor {
                    continue;
                }
                let id = store.find_project(&p.project)?.map(|(id, _)| id);
                if cx.allowed(id.as_deref(), "read") {
                    out.push(p);
                }
            }
            return to_json(&out);
        }
        ("POST", "/reveal") => {
            let project = body.get("project").and_then(Value::as_str);
            let (id, _) = cx.project_for(store, project, "reveal")?;
            let key = text(body, "key", "key name")?;
            let r = store.reveal_in(&id, key, &cx.selection(&id), &cx.actor)?;
            let mut out = json!({
                "key": r.key,
                "value": r.value.expose(),
                "provider": r.provider,
                "username": r.username,
                "email": r.email,
                "password": r.password.expose(),
                "url": r.url,
            });
            if r.origin.explicit() {
                out["origin"] = json!(r.origin);
                out["linked"] = json!(r.origin.linked);
            }
            return Ok(out);
        }
        ("GET", "/compare") => {
            cx.scope("reveal")?;
            let mut mine = Vec::new();
            for p in store.list_projects_as(&cx.actor)? {
                if cx.can(&p.id, "reveal") {
                    mine.extend(store.fingerprints_in(
                        &cx.actor,
                        Some(&p.id),
                        &cx.selection(&p.id),
                    )?);
                }
            }
            return to_json(&mine);
        }
        ("POST", "/inject") => return inject(store, &cx, body),
        ("POST", "/import") => return import(store, &cx, body),
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("/projects/") {
        let mut parts = rest.split('/');
        let (Some(p), Some("secrets"), key, None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::NotFound("Not found".into()));
        };
        let (id, _) = cx.project(store, Some(&decode(p)?))?;
        match (m, key) {
            ("GET", None) => {
                cx.scope_in("read", &id)?;
                // Archived items are kept out of agents' way, as out of inject.
                let mut items = store.list_items_in(&id, &cx.selection(&id))?;
                if vaultos_core::model::is_agent(&cx.actor) {
                    items.retain(|i| !i.archived);
                }
                return to_json(&items);
            }
            ("POST", None) => return cx.write_secret(store, &id, &fields_from(body)?),
            ("DELETE", Some(k)) if !k.is_empty() => {
                cx.scope_in("delete:own", &id)?;
                let key = match &cx.lookup.environment {
                    Some(env) => store.clear_override(&id, &decode(k)?, env, &cx.actor)?,
                    None => store.delete_item(&id, &decode(k)?, &cx.actor)?,
                };
                return Ok(json!({ "ok": true, "key": key }));
            }
            _ => {}
        }
    }
    Err(Error::NotFound("Not found".into()))
}

fn key_list(body: &Map<String, Value>) -> Result<Option<Vec<String>>> {
    match body.get("keys") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => Ok(Some(
            a.iter()
                .map(|k| k.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| invalid("keys must be a list of names"))?,
        )),
        Some(_) => Err(invalid("keys must be a list of names")),
    }
}

/// What the owner may start. The grant data lets the owner recheck a job without
/// keeping an agent token, the command's arguments, or any values in its registry.
#[derive(Debug)]
pub struct RunPlan {
    pub program: Program,
    pub timeout: Duration,
    pub project: String,
    pub(crate) purpose: String,
    pub held_for_approval: Vec<String>,
    pub origins: Vec<Origin>,
    /// Keys left out because their values are too short to mask in the output.
    pub too_short: Vec<String>,
    pub(crate) grant: RunGrant,
}

#[derive(Debug)]
pub(crate) struct RunGrant {
    pub agent_id: String,
    pub agent_name: String,
    token_hash: SecretString,
    pub(crate) deadline: Option<std::time::Instant>,
    credit: Option<Grant>,
    project_id: String,
    lookup: Lookup,
    binding: [u8; 32],
    cwd: PathBuf,
    entry: String,
    keys: std::collections::HashSet<String>,
}

impl RunGrant {
    pub(crate) fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|until| until <= std::time::Instant::now())
            || self.credit.as_ref().is_some_and(Grant::revoked)
    }

    pub(crate) fn valid(&self, store: &Store, agent: &Agent, grants: &[Grant]) -> bool {
        !self.expired()
            && agent.id == self.agent_id
            && agent.revoked_at.is_none()
            && agent.credential_hash() == Some(self.token_hash.expose())
            && agent.run_commands.contains(&self.entry)
            && (agent.any_root || agent.roots.iter().any(|r| self.cwd.starts_with(r)))
            && ((agent.has_scope("run")
                && agent.allows_lookup(store, &self.project_id, &self.lookup))
                || (self.lookup.is_normal()
                    && (agent.scoped(Some(&self.project_id), Some("run"))
                        || self.credit.is_some()
                        || grants.iter().any(|g| {
                            !g.once && g.belongs_to(agent) && g.allows(&self.project_id, "run")
                        }))))
            && store.run_binding(
                &self.project_id,
                &self.keys,
                &agent.restrict_lookup(&self.project_id, &self.lookup),
            ) == Some(self.binding)
    }
}

/// The run scope, checked under the store: one of the agent's allowed commands, in an
/// approved folder, with the project's approved values. The owner starts it (see
/// `server.rs`), so the values go only to that program, never to the agent. Recorded with
/// the matching allowed command, not the full arguments.
pub fn run_plan(
    store: &mut Store,
    req: &Request,
    mode: RunMode,
) -> std::result::Result<RunPlan, Reply> {
    run_plan_with_admission(store, req, mode, |_| Ok(()))
}

/// Check job capacity under the same store lock as authorization and startup.
pub(crate) fn run_plan_with_admission(
    store: &mut Store,
    req: &Request,
    mode: RunMode,
    admit: impl FnOnce(&str) -> std::result::Result<(), Reply>,
) -> std::result::Result<RunPlan, Reply> {
    authorized_plan(store, req, |store, cx, body| {
        plan(store, cx, body, mode, admit)
    })
}

/// Local exec uses the same project and approval checks as a temporary inject.
/// Its values may only go to the requesting process over the one-use socket.
pub(crate) fn exec_plan(
    store: &mut Store,
    req: &Request,
) -> std::result::Result<(vaultos_core::store::EnvValues, bool), Reply> {
    authorized_plan(store, req, |store, cx, body| {
        let (id, _) =
            cx.project_for(store, body.get("project").and_then(Value::as_str), "inject")?;
        let keys = key_list(body)?;
        let env = store.env_values_in(
            &id,
            keys.as_deref(),
            &cx.selection(&id),
            "vaultos-agent exec",
            &cx.actor,
        )?;
        Ok((env, body.get("files") == Some(&Value::Bool(true))))
    })
}

fn authorized_plan<T>(
    store: &mut Store,
    req: &Request,
    build: impl FnOnce(&mut Store, &Ctx<'_>, &Map<String, Value>) -> std::result::Result<T, Reply>,
) -> std::result::Result<T, Reply> {
    ready(store)?;
    let agent = agent_of(store, req)?;
    let body = parse_body(req)?;
    let cx = Ctx::new(store, &agent, &req.grants, &body)?;
    build(store, &cx, &body)
}

fn plan(
    store: &mut Store,
    cx: &Ctx<'_>,
    body: &Map<String, Value>,
    mode: RunMode,
    admit: impl FnOnce(&str) -> std::result::Result<(), Reply>,
) -> std::result::Result<RunPlan, Reply> {
    let (id, _) = cx.project_for(store, body.get("project").and_then(Value::as_str), "run")?;
    let argv: Vec<String> = body
        .get("command")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().map(|x| x.as_str().map(str::to_owned)).collect())
        .filter(|a: &Vec<String>| !a.is_empty() && a.len() <= 256)
        .ok_or_else(|| invalid("command must be a list: the program, then its arguments"))?;
    let entry = cx.agent.run_entry(&argv).ok_or_else(|| {
        deny("This command is not one the human allowed this agent to run with secrets")
    })?;
    let dir = body
        .get("cwd")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("cwd must be an absolute folder path"))?;
    let cwd = cx.agent.work_dir(dir, store.data_dir())?;
    let keys = key_list(body)?;
    let timeout = mode
        .timeout(body.get("timeout_seconds"))
        .map_err(Error::Invalid)?;
    // The caller's PATH finds the program, as it would in the caller's shell, less the
    // folders an agent could put a program of the same name in.
    let path = match body.get("path") {
        None | Some(Value::Null) => None,
        Some(Value::String(p))
            if !p.is_empty()
                && p.len() <= 4096
                && p.split(':').all(|d| Path::new(d).is_absolute()) =>
        {
            Some(p.clone())
        }
        Some(_) => return Err(invalid("path must list absolute folders, separated by :").into()),
    };
    let dirs = search_path(path.as_deref(), &cwd, cx.agent, store.data_dir());
    let program = find_program(&argv[0], &dirs, &cwd)?;
    // Only authorized commands may learn which jobs are occupying slots. Refuse a
    // busy start before opening values or writing a misleading run audit entry.
    admit(&cx.agent.id)?;
    let purpose = format!("{entry} in {} (as {})", cwd.display(), program.display());
    let lookup = cx.selection(&id);
    let env = store.env_values_in(&id, keys.as_deref(), &lookup, &purpose, &cx.actor)?;
    // The restricted run scope must mask even embedded values. Keep withholding
    // values for which local exec can only mask whole tokens.
    let (pairs, short): (Vec<_>, Vec<_>) = env
        .pairs
        .into_iter()
        .partition(|(_, v)| v.len() >= vaultos_core::mask::MIN_LEN);
    let mut argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    argv[0] = program.into_os_string();
    let path = if dirs.is_empty() {
        "/usr/bin:/bin".to_owned()
    } else {
        dirs.iter()
            .filter_map(|d| d.to_str())
            .collect::<Vec<_>>()
            .join(":")
    };
    let credit = cx
        .grants
        .iter()
        .copied()
        .find(|g| g.allows(&id, "run") && g.claimed())
        .cloned();
    let temporary = cx
        .grants
        .iter()
        .filter(|g| g.allows(&id, "run") && (!g.once || g.claimed()))
        .map(|g| g.expires_in())
        .max();
    let start = std::time::Instant::now();
    let deadline = cx
        .agent
        .access_window(&id, "run", temporary)
        .map(|ttl| start + ttl);
    if deadline.is_some_and(|d| d <= std::time::Instant::now()) {
        return Err(deny("Run permission expired").into());
    }
    let keys = pairs.iter().map(|(k, _)| k.clone()).collect();
    let binding = store
        .run_binding(&id, &keys, &lookup)
        .ok_or_else(|| Reply::error(403, "Run authorization changed"))?;
    Ok(RunPlan {
        grant: RunGrant {
            agent_id: cx.agent.id.clone(),
            agent_name: cx.agent.name.clone(),
            token_hash: SecretString::new(
                cx.agent
                    .credential_hash()
                    .ok_or_else(|| deny("Enrollment expired"))?,
            ),
            deadline,
            credit,
            project_id: id,
            lookup,
            cwd: cwd.clone(),
            entry: entry.to_owned(),
            keys,
            binding,
        },
        program: Program {
            argv,
            cwd: Some(cwd),
            env: pairs,
            plain: vec![("PATH".to_owned(), path)],
        },
        timeout: Duration::from_secs(timeout),
        project: env.project,
        purpose,
        held_for_approval: env.held_for_approval,
        origins: env.origins,
        too_short: short.into_iter().map(|(k, _)| k).collect(),
    })
}

/// The folders an agent's command and its children may be found in: the caller's PATH, else
/// this process's, else the system's, less any that are missing, relative, temporary or
/// writable by other users, or inside the working folder, the agent's folders or the vault's
/// data. An agent could put a program named like an allowed command in any of those.
fn search_path(given: Option<&str>, cwd: &Path, agent: &Agent, data_dir: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let own = std::env::var("PATH").ok();
    let list = given
        .or(own.as_deref())
        .filter(|p| !p.is_empty())
        .unwrap_or("/usr/bin:/bin:/usr/sbin:/sbin");
    let avoid: Vec<PathBuf> = [
        std::env::temp_dir(),
        "/tmp".into(),
        "/var/tmp".into(),
        "/dev/shm".into(),
        cwd.to_path_buf(),
        data_dir.to_path_buf(),
    ]
    .into_iter()
    .chain(agent.roots.iter().map(PathBuf::from))
    .filter_map(|p| std::fs::canonicalize(p).ok())
    .collect();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in list.split(':').filter(|d| Path::new(d).is_absolute()) {
        let Ok(dir) = std::fs::canonicalize(entry) else {
            continue;
        };
        let shared = std::fs::metadata(&dir)
            .map(|m| !m.is_dir() || m.permissions().mode() & 0o002 != 0)
            .unwrap_or(true);
        let plain = dir.to_str().is_some_and(|d| !d.contains(':'));
        if !shared && plain && !avoid.iter().any(|a| dir.starts_with(a)) && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// The program an agent's command starts: a path as given (against the working folder when
/// relative), or the first one of that name in `dirs`.
fn find_program(name: &str, dirs: &[PathBuf], cwd: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.contains('/') {
        let p = cwd.join(name);
        return if runnable(&p) {
            Ok(p)
        } else {
            Err(invalid(&format!("{name} is not a program that can be run")))
        };
    }
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| runnable(p))
        .ok_or_else(|| {
            invalid(&format!(
                "{name} was not found in the PATH folders an agent's command may come from \
                 (not temporary, shared or agent folders); the human can allow it by its \
                 absolute path"
            ))
        })
}

fn inject(store: &mut Store, cx: &Ctx<'_>, body: &Map<String, Value>) -> Result<Value> {
    let (id, _) = cx.project_for(store, body.get("project").and_then(Value::as_str), "inject")?;
    let keys = key_list(body)?;
    let merge = match body.get("merge") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(invalid("merge must be boolean")),
    };
    let format = match body.get("format") {
        None | Some(Value::Null) => Format::Dotenv,
        Some(Value::String(s)) if s.is_empty() => Format::Dotenv,
        Some(Value::String(s)) => Format::parse(s)?,
        Some(_) => return Err(invalid("Unsupported format")),
    };
    if body.get("temporary") == Some(&Value::Bool(true)) {
        return inject_temporary(store, cx, body, &id, format, keys.as_deref());
    }
    let target = cx.file(store, body.get("target_path"))?;
    to_json(&store.inject_in(
        &id,
        &target,
        InjectOptions {
            format,
            merge,
            keys: keys.as_deref(),
            lookup: &cx.selection(&id),
        },
        &cx.actor,
    )?)
}

pub const TEMPORARY_DEFAULT_SECONDS: u64 = 600;
pub const TEMPORARY_MAX_SECONDS: u64 = 3600;

/// `inject` with `temporary: true`: the owner, not the agent, picks the file, in a new private
/// folder in the one secrets folder ([`vaultos_core::scratch`]), and removes it after
/// `ttl_seconds` (default ten minutes) unless the process that holds it is still running.
fn inject_temporary(
    store: &mut Store,
    cx: &Ctx<'_>,
    body: &Map<String, Value>,
    id: &str,
    format: Format,
    keys: Option<&[String]>,
) -> Result<Value> {
    if body.get("target_path").is_some_and(|t| !t.is_null()) {
        return Err(invalid(
            "A temporary inject picks its own file; leave out target_path",
        ));
    }
    let ttl = match body.get("ttl_seconds") {
        None | Some(Value::Null) => TEMPORARY_DEFAULT_SECONDS,
        Some(v) => v
            .as_u64()
            .filter(|t| (1..=TEMPORARY_MAX_SECONDS).contains(t))
            .ok_or_else(|| invalid("ttl_seconds must be 1 to 3600"))?,
    };
    let base = vaultos_core::scratch::secrets_dir(store.data_dir());
    vaultos_core::scratch::sweep(&base);
    let dir = vaultos_core::scratch::new_use_dir(&base, Duration::from_secs(ttl))?;
    let name = match format {
        Format::Dotenv => "values.env",
        Format::Shell => "values.sh",
        Format::Json => "values.json",
    };
    let injected = store.inject_in(
        id,
        &dir.join(name),
        InjectOptions {
            format,
            merge: false,
            keys,
            lookup: &cx.selection(id),
        },
        &cx.actor,
    );
    if injected.is_err() {
        vaultos_core::scratch::remove(&dir);
    }
    let mut out = to_json(&injected?)?;
    out["temporary"] = json!(true);
    out["deleteAfterSeconds"] = json!(ttl);
    sweep_later(base);
    Ok(out)
}

/// Sweeps the secrets folder every 15 seconds until nothing is left in it, so a temporary file
/// is removed soon after it expires (or after the process holding it ends). One sweeper runs
/// at a time.
pub(crate) fn sweep_later(base: std::path::PathBuf) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("vaultos-secrets-sweep".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(15));
                if vaultos_core::scratch::sweep(&base) > 0 {
                    continue;
                }
                RUNNING.store(false, Ordering::SeqCst);
                // A use added after that sweep, while this one still ran, is this sweeper's.
                if vaultos_core::scratch::sweep(&base) == 0 || RUNNING.swap(true, Ordering::SeqCst)
                {
                    break;
                }
            }
        });
    if spawned.is_err() {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

fn import(store: &mut Store, cx: &Ctx<'_>, body: &Map<String, Value>) -> Result<Value> {
    cx.scope("add")?;
    let create = match body.get("createProject") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(invalid("createProject must be boolean")),
    };
    let source = cx.file(store, body.get("env_path"))?;
    let pairs = env::read_env_file(&source)?;
    let name = body.get("project").and_then(Value::as_str);
    let exists = match name {
        Some(n) => store.find_project(n)?.is_some(),
        None => false,
    };
    let (id, pname) = if create && !exists {
        cx.create_project(store, body.get("project"))?
    } else {
        cx.project(store, name)?
    };
    let (keys, refused) = store.batch(|s| {
        let (mut keys, mut refused) = (Vec::new(), Vec::new());
        for (key, value) in &pairs {
            let fields = Fields {
                key: key.clone(),
                value: Some(SecretString::new(value.as_str())),
                ..Default::default()
            };
            match cx.write_secret(s, &id, &fields) {
                Ok(_) => keys.push(key.clone()),
                Err(_) => refused.push(key.clone()),
            }
        }
        Ok((keys, refused))
    })?;
    store.audit_keys(
        "import",
        &cx.actor,
        &pname,
        keys.iter().map(String::as_str),
        if refused.is_empty() {
            vaultos_core::activity::Outcome::Success
        } else {
            vaultos_core::activity::Outcome::Recorded
        },
    )?;
    let mut out = json!({ "project": pname, "keys": keys, "refused": refused });
    if let Some(name) = &cx.lookup.environment {
        out["environment"] = json!(name);
    }
    Ok(out)
}

/// `/status`: answered without the session token, so it says nothing about the vault's
/// contents.
pub fn status(unlocked: bool, sync: Value) -> Value {
    json!({
        "app": "VaultOS-Preview",
        "ok": true,
        "server": "vaultosd",
        "projectValues": true,
        "locked": !unlocked,
        "unlocked": unlocked,
        "formatVersion": vaultos_core::format::VERSION,
        "deployment": deployment(),
        "sync": sync,
    })
}

pub fn deployment() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "formatVersion": vaultos_core::format::VERSION,
        "minReaderVersion": vaultos_core::format::VERSION,
    })
}
