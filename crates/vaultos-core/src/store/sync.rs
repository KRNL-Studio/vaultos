//! What sync needs from the store: every record with its hash, the trusted peers, this
//! machine's sync keys (sealed in the vault with everything else, never in files beside it),
//! and one save that applies a merge.

use super::*;
use crate::canon::canonical_json;
use crate::environments::{check_name, Catalog, MAX_ENVIRONMENTS};

/// Stable within a project, so the first two writers merge the same catalog. Native item ids are random hex. A legacy id collision blocks creation.
pub(super) const CATALOG_ID: &str = "vaultos-environments-v1";

fn catalog_record(c: &Catalog) -> Record {
    let mut r = Record::default();
    r.id = CATALOG_ID.to_owned();
    r.key = "Project environments".to_owned();
    r.owner = HUMAN.to_owned();
    r.created_by = HUMAN.to_owned();
    r.modified_by = HUMAN.to_owned();
    r.updated_at.clone_from(&c.updated_at);
    r.rev = c.rev;
    r.environment_catalog = Some(c.clone());
    r
}

fn check_extensions(r: &Record) -> Result<()> {
    let invalid = || Error::invalid("Invalid project value metadata");
    // This field is derived when splitting a record for local storage. Letting it
    // arrive through flattened extras could replace the authenticated selection.
    if r.extra.contains_key("overrideIds") {
        return Err(invalid());
    }
    if let Some(c) = &r.environment_catalog {
        if (c.environments.is_empty() && c.retired.is_empty())
            || c.environments.len() > MAX_ENVIRONMENTS
            || crate::model::parse_iso(&c.updated_at).is_none()
            || c.rev == 0
            || *r != catalog_record(c)
        {
            return Err(invalid());
        }
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for e in &c.environments {
            check_name(&e.name)?;
            check_id(&e.id)?;
            if !ids.insert(&e.id) || !names.insert(&e.name) {
                return Err(invalid());
            }
        }
        for (id, name) in c.retired.iter().chain(&c.merged) {
            check_id(id)?;
            check_name(name)?;
            if !ids.insert(id) || (c.merged.contains_key(id) && !names.contains(name)) {
                return Err(invalid());
            }
        }
    }
    if r.overrides.len() > MAX_ENVIRONMENTS || r.shares.len() > super::links::MAX_SHARES {
        return Err(invalid());
    }
    let mut ids = std::collections::HashSet::new();
    for v in &r.overrides {
        check_id(&v.id)?;
        validate::text(&v.value, "override", 65536, true)?;
        if v.value.is_empty() || !ids.insert(&v.id) {
            return Err(invalid());
        }
    }
    let check_pointer = |pid: &str, iid: &str, approval: &str| -> Result<()> {
        check_id(pid)?;
        check_id(iid)?;
        if approval.len() != 32 || !approval.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        Ok(())
    };
    if let Some(l) = &r.link {
        if l.project_id.is_empty() && l.item_id.is_empty() {
            if l.approval.len() != 64 || !l.approval.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
        } else {
            check_pointer(&l.project_id, &l.item_id, &l.approval)?;
        }
        if r.owner != HUMAN
            || !r.editable_by.is_empty()
            || !r.shares.is_empty()
            || !r.value.is_empty()
            || !r.password.is_empty()
            || !r.fields.is_empty()
            || !r.overrides.is_empty()
            || !r.kind.is_empty()
        {
            return Err(invalid());
        }
    }
    let mut approvals = std::collections::HashSet::new();
    for s in &r.shares {
        check_pointer(&s.project_id, &s.item_id, &s.approval)?;
        if !approvals.insert(&s.approval) || s.environments.len() > MAX_ENVIRONMENTS {
            return Err(invalid());
        }
        let mut names = std::collections::HashSet::new();
        for m in &s.environments {
            check_name(&m.name)?;
            check_id(&m.source)?;
            check_id(&m.destination)?;
            if !names.insert(&m.name) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

/// A record as sync carries it: with its project, and the hash peers compare.
#[derive(Clone, Debug)]
pub struct SyncRecord {
    pub project_id: String,
    pub project_name: String,
    pub record: Record,
    pub hash: String,
}

/// A merge, applied in one save or not at all.
#[derive(Clone, Debug, Default)]
pub struct SyncChanges {
    /// Records to add or replace, each in the project it names.
    pub upsert: Vec<SyncRecord>,
    /// `project:record` references deleted elsewhere, with who deleted them.
    pub delete: Vec<(String, String)>,
    /// Projects deleted elsewhere; each is removed here once it holds no records.
    pub delete_projects: Vec<String>,
    /// Verified local policy, never supplied by a record from the repository.
    pub excluded_link_projects: Option<Vec<String>>,
}

/// Additional operations for an explicitly confirmed merge. The displaced
/// versions belong to the original item, never to a new copy. Permanent
/// deletions still remove history and use the existing tombstone format.
#[derive(Debug, Default)]
pub struct SyncRecovery {
    pub versions: Vec<SyncRecord>,
    pub deleted_at: std::collections::BTreeMap<String, String>,
}

/// The rules a record from a peer must meet, as for one typed here.
pub fn check_record(r: &Record) -> Result<()> {
    check_id(&r.id)?;
    check_extensions(r)?;
    let opt = |s: &str| Some(s.to_owned());
    validate::fields(&Fields {
        key: r.key.clone(),
        value: Some(SecretString::new(r.value.as_str())),
        password: Some(SecretString::new(r.password.as_str())),
        note: opt(&r.note),
        username: opt(&r.username),
        email: opt(&r.email),
        url: opt(&r.url),
        provider: opt(&r.provider),
        permission: opt(&r.permission),
        expires_at: opt(&r.expires_at),
        kind: (!r.kind.is_empty()).then(|| r.kind.clone()),
        tags: Some(r.tags.clone()),
        favorite: None,
        archived: None,
        fields: Some(
            r.fields
                .iter()
                .map(|f| validate::FieldInput {
                    id: f.id.clone(),
                    section: f.section.clone(),
                    label: f.label.clone(),
                    kind: f.kind.clone(),
                    value: Some(SecretString::new(f.value.as_str())),
                })
                .collect(),
        ),
    })?;
    // Two fields with one id would merge their values; two attachments with one id would
    // share a file, so removing one would delete the other's.
    let mut field_ids = std::collections::HashSet::new();
    if r.fields
        .iter()
        .any(|f| f.id.is_empty() || !field_ids.insert(f.id.as_str()))
    {
        return Err(Error::invalid("Invalid field id"));
    }
    if r.attachments.len() > crate::store::MAX_ATTACHMENTS {
        return Err(Error::invalid("Too many attachments"));
    }
    let mut attachment_ids = std::collections::HashSet::new();
    for a in &r.attachments {
        check_id(&a.id)?;
        validate::text(&a.name, "attachment name", 255, false)?;
        if a.sha256.len() != 64
            || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || a.size > crate::store::MAX_ATTACHMENT_BYTES as u64
            || !attachment_ids.insert(a.id.as_str())
            || (!a.added_at.is_empty() && crate::model::parse_iso(&a.added_at).is_none())
        {
            return Err(Error::invalid("Invalid attachment"));
        }
    }
    for (name, v) in [
        ("trash date", &r.trashed_at),
        ("change date", &r.secret_changed_at),
    ] {
        validate::text(v, name, 64, true)?;
        // An unreadable trash date would hide the item and never let it be purged.
        if !v.is_empty() && crate::model::parse_iso(v).is_none() {
            return Err(Error::invalid(format!("Invalid {name}")));
        }
    }
    for (name, v) in [
        ("owner", &r.owner),
        ("creator", &r.created_by),
        ("modifier", &r.modified_by),
    ] {
        validate::text(v, name, 256, false)?;
    }
    if r.rev == 0 {
        return Err(Error::invalid("Invalid record revision"));
    }
    Ok(())
}

impl Store {
    /// Every record, values included. Drop the result as soon as possible.
    pub fn sync_records(&self) -> Result<Vec<SyncRecord>> {
        let keys = &self.open()?.keys;
        let mut out = Vec::new();
        for p in &self.state()?.projects {
            if let Some(catalog) = &p.meta.environment_catalog {
                let record = catalog_record(catalog);
                out.push(SyncRecord {
                    project_id: p.id.clone(),
                    project_name: p.meta.name.clone(),
                    hash: record_hash(&record),
                    record,
                });
            }
            for i in &p.items {
                let record = keys.record(p, i)?;
                out.push(SyncRecord {
                    project_id: p.id.clone(),
                    project_name: p.meta.name.clone(),
                    hash: record_hash(&record),
                    record,
                });
            }
        }
        Ok(out)
    }

    /// An older index remembers only the whole-record hash. During upgrade,
    /// recover the exact ancestor from a local edit, never by guessing which
    /// value changed. An absent/pruned version leaves the conflict for review.
    pub fn sync_ancestor(
        &self,
        local: &SyncRecord,
        matches: impl Fn(&str) -> bool,
    ) -> Result<Option<Record>> {
        let keys = &self.open()?.keys;
        for entry in self.state()?.history.iter().rev().filter(|e| {
            e.project.as_deref() == Some(&local.project_name)
                && e.key.as_deref() == Some(&local.record.key)
                && matches!(
                    e.action.as_str(),
                    "create_secret" | "update_secret" | "move_secret" | "delete_secret"
                )
        }) {
            let payload = history::open_payload(&keys.vk, &keys.vault_id, entry)?;
            for side in [payload.before, payload.after].into_iter().flatten() {
                if let Ok(r) = serde_json::from_value::<Record>(side) {
                    if r.id == local.record.id && matches(&record_hash(&r)) {
                        return Ok(Some(r));
                    }
                }
            }
        }
        Ok(None)
    }

    pub fn excluded_link_projects(&self) -> Result<&[String]> {
        Ok(&self.state()?.meta.excluded_link_projects)
    }

    /// One hash over every record, equal on two devices holding the same records.
    pub fn content_fingerprint(&self) -> Result<String> {
        let mut rows: Vec<Value> = self
            .sync_records()?
            .into_iter()
            .map(|r| json!([r.project_id, r.record.key, r.hash]))
            .collect();
        rows.sort_by_key(|v| v.to_string());
        Ok(sha256_hex(
            canonical_json(&json!({ "records": rows })).as_bytes(),
        ))
    }

    /// The peers this vault trusts, by machine id.
    pub fn sync_trust(&self) -> Result<Map<String, Value>> {
        Ok(match &self.state()?.meta.sync_trust {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        })
    }

    pub fn set_sync_trust(&mut self, trust: Map<String, Value>) -> Result<()> {
        self.mutate(|_, st| {
            st.meta.sync_trust = Some(Value::Object(trust));
            Ok(())
        })
    }

    /// This machine's sync identity and private keys, if it has joined a sync group.
    pub fn sync_keys(&self) -> Result<Option<crate::secret::SecretValue>> {
        Ok(self.state()?.meta.sync_keys.clone())
    }

    pub fn set_sync_keys(&mut self, keys: crate::secret::SecretValue) -> Result<()> {
        self.mutate(|_, st| {
            st.meta.sync_keys = Some(keys);
            Ok(())
        })
    }

    /// A verified secret merge is independent of the local activity
    /// file. If even quarantine fails, preserve the vault's old anchor
    /// and the warning. Normal audit writes must still retry the reset.
    fn commit_sync(&mut self, next: State) -> Result<()> {
        if self.reset_audit_if_needed().is_err() {
            let open = self.open.as_mut().ok_or(Error::Locked)?;
            open.audit_head.clone_from(&open.saved_anchor);
        }
        self.save_anchored(next)
    }

    /// Applies a merge in one save. A record whose project or key name is already taken by a
    /// different project or record is refused, and then nothing changes. Returns the projects
    /// removed, as (id, name).
    pub fn apply_sync(&mut self, changes: &SyncChanges) -> Result<Vec<(String, String)>> {
        self.apply_reviewed_sync(changes, &SyncRecovery::default())
    }

    /// The encrypted file we actually opened, including non-record changes.
    /// Used only inside a keyed review digest.
    pub fn sync_snapshot(&self) -> Result<&str> {
        self.open()?;
        self.disk_hash.as_deref().ok_or(Error::Stale)
    }

    pub fn apply_reviewed_sync(
        &mut self,
        changes: &SyncChanges,
        recovery: &SyncRecovery,
    ) -> Result<Vec<(String, String)>> {
        for r in changes.upsert.iter().chain(&recovery.versions) {
            check_record(&r.record)?;
            check_id(&r.project_id)?;
            validate::text(&r.project_name, "project name", 256, false)?;
        }
        // An attachment id belongs to one item, here and across the pull.
        let mut owners: std::collections::HashMap<String, String> = self
            .state()?
            .projects
            .iter()
            .flat_map(|p| &p.items)
            .flat_map(|i| {
                i.meta
                    .attachments
                    .iter()
                    .map(|a| (a.id.clone(), i.id.clone()))
            })
            .collect();
        for r in &changes.upsert {
            for a in &r.record.attachments {
                let owner = owners
                    .entry(a.id.clone())
                    .or_insert_with(|| r.record.id.clone());
                if *owner != r.record.id {
                    return Err(Error::invalid("Invalid attachment"));
                }
            }
        }
        self.mutate_with(Self::commit_sync, |k, st| {
            let now = now_iso();
            if let Some(excluded) = &changes.excluded_link_projects {
                st.meta.excluded_link_projects.clone_from(excluded);
            }
            let mut renames = std::collections::BTreeMap::new();
            let mut touched = std::collections::HashSet::new();
            for inc in &changes.upsert {
                let pi = match st.projects.iter().position(|p| p.id == inc.project_id) {
                    Some(i) => i,
                    None => {
                        let lower = inc.project_name.to_lowercase();
                        if st
                            .projects
                            .iter()
                            .any(|p| p.meta.name.to_lowercase() == lower)
                        {
                            return Err(Error::Conflict(
                                "Project name collision; resolve it before merging".into(),
                            ));
                        }
                        let (pk, wrapped_pk) = k.new_project_key(&inc.project_id);
                        st.projects.push(Project {
                            id: inc.project_id.clone(),
                            pk,
                            wrapped_pk,
                            meta: ProjectMeta {
                                environment_catalog: None,
                                name: inc.project_name.clone(),
                                owner: HUMAN.to_owned(),
                                created_at: now.clone(),
                                updated_at: now.clone(),
                                extra: Map::new(),
                            },
                            sealed_meta: None,
                            items: Vec::new(),
                        });
                        st.projects.len() - 1
                    }
                };
                if let Some(c) = &inc.record.environment_catalog {
                    let p = &mut st.projects[pi];
                    if p.items.iter().any(|i| i.id == CATALOG_ID) {
                        return Err(Error::Conflict("Environment catalog id collision".into()));
                    }
                    p.meta.environment_catalog = Some(c.clone());
                    p.meta.updated_at.clone_from(&now);
                    p.sealed_meta = None;
                    continue;
                }
                let existing = &st.projects[pi];
                if inc.record.id == CATALOG_ID && existing.meta.environment_catalog.is_some() {
                    return Err(Error::Conflict("Environment catalog id collision".into()));
                }
                touched.insert(pi);
                let item = k.item_from_record(existing, &inc.record)?;
                let p = &mut st.projects[pi];
                match p.items.iter().position(|i| i.id == inc.record.id) {
                    Some(ii) => {
                        let old = &p.items[ii].meta.key;
                        if old != &item.meta.key {
                            renames
                                .insert((p.meta.name.clone(), old.clone()), item.meta.key.clone());
                        }
                        p.items[ii] = item;
                    }
                    None => p.items.push(item),
                }
                p.meta.updated_at = now.clone();
                p.sealed_meta = None;
                st.untombstone(&format!("{}:{}", inc.project_id, inc.record.id));
            }
            let mut deleted = Vec::new();
            for (reference, by) in &changes.delete {
                if let Some((pid, rid)) = reference.split_once(':') {
                    if let Some(p) = st.projects.iter_mut().find(|p| p.id == pid) {
                        let catalog =
                            rid == CATALOG_ID && p.meta.environment_catalog.take().is_some();
                        let before = p.items.len();
                        if !catalog {
                            p.items.retain(|i| i.id != rid);
                            deleted.push(rid.to_owned());
                        }
                        if catalog || p.items.len() != before {
                            p.meta.updated_at = now.clone();
                            p.sealed_meta = None;
                        }
                    } else if rid != CATALOG_ID {
                        deleted.push(rid.to_owned());
                    }
                }
                st.tombstone(reference.clone(), by, label(&[("via", "pull")]));
                if let Some(at) = recovery.deleted_at.get(reference) {
                    if crate::model::parse_iso(at).is_none() {
                        return Err(Error::invalid("Invalid deletion time"));
                    }
                    if let Some(tomb) = st.meta.tombstones.last_mut() {
                        tomb.deleted_at.clone_from(at);
                    }
                }
            }
            for previous in &recovery.versions {
                let p = st
                    .projects
                    .iter()
                    .find(|p| p.id == previous.project_id)
                    .ok_or(Error::Stale)?;
                let item = p
                    .items
                    .iter()
                    .find(|i| i.id == previous.record.id)
                    .ok_or(Error::Stale)?;
                let (project, key) = (p.meta.name.clone(), item.meta.key.clone());
                k.history_entry(
                    st,
                    HUMAN,
                    "conflict_version",
                    Some(&project),
                    Some(&key),
                    Payload {
                        before: None,
                        after: Some(to_value(&previous.record)),
                    },
                    None,
                )?;
            }
            // Only the complete transaction needs unique names. An addition
            // may reuse a renamed or purged key, and whole cycles can be swapped.
            // IDs share the lookup namespace with names.
            for pi in touched {
                let mut used = std::collections::HashSet::new();
                let mut names = std::collections::HashSet::new();
                for item in &st.projects[pi].items {
                    if !names.insert(&item.meta.key) {
                        return Err(Error::secret_name_collision(
                            &st.projects[pi].meta.name,
                            &item.meta.key,
                        ));
                    }
                    if !used.insert(&item.id)
                        || (item.id != item.meta.key && !used.insert(&item.meta.key))
                    {
                        return Err(Error::Conflict(
                            "Secret name or id collision; resolve it before merging".into(),
                        ));
                    }
                }
            }
            st.rename_key_history(renames);
            // An item deleted elsewhere and held by no project now was purged (a move leaves
            // a tombstone too, but its item lives on): its earlier versions here go as well,
            // so nothing can restore what another device deleted for good.
            deleted.retain(|id| {
                !st.projects
                    .iter()
                    .any(|p| p.items.iter().any(|i| i.id == *id))
            });
            super::items::forget_history(k, st, &deleted, &[]);
            let mut removed = Vec::new();
            for pid in &changes.delete_projects {
                let Some(i) = st.projects.iter().position(|p| {
                    p.id == *pid && p.items.is_empty() && p.meta.environment_catalog.is_none()
                }) else {
                    continue;
                };
                let p = st.projects.remove(i);
                st.tombstone(
                    format!("project:{pid}"),
                    "sync",
                    label(&[("project", &p.meta.name), ("via", "pull")]),
                );
                removed.push((p.id, p.meta.name));
            }
            st.reconcile_links()?;
            st.prune_environment_grants();
            Ok(removed)
        })
    }
}
