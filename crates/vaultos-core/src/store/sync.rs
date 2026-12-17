//! What sync needs from the store: every record with its hash, the trusted peers, this
//! machine's sync keys (sealed in the vault with everything else, never in files beside it),
//! and one save that applies a merge.

use super::*;
use crate::canon::canonical_json;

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
        self.mutate(|k, st| {
            let now = now_iso();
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
                let item = k.item_from_record(&st.projects[pi], &inc.record)?;
                let p = &mut st.projects[pi];
                match p.items.iter().position(|i| i.id == inc.record.id) {
                    Some(ii) => p.items[ii] = item,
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
                        let before = p.items.len();
                        p.items.retain(|i| i.id != rid);
                        if p.items.len() != before {
                            p.meta.updated_at = now.clone();
                            p.sealed_meta = None;
                        }
                    }
                    deleted.push(rid.to_owned());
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
            // Check final names, including renames of existing IDs, after all
            // moves. This also permits two items to exchange names in one save.
            for p in &st.projects {
                let mut names = std::collections::HashSet::new();
                if p.items.iter().any(|i| !names.insert(&i.meta.key)) {
                    return Err(Error::Conflict(
                        "Secret name collision; resolve it before merging".into(),
                    ));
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
                let Some(i) = st
                    .projects
                    .iter()
                    .position(|p| p.id == *pid && p.items.is_empty())
                else {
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
            Ok(removed)
        })
    }
}
