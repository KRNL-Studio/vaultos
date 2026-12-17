//! Guided review is a view of the ordinary verified pull. Only metadata and
//! keyed review IDs leave this module. A choice never supplies record contents,
//! a project, a path, a writer or an authority decision.
use super::*;
use vaultos_core::model::{iso, HUMAN};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Local,
    Remote,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    Local,
    Remote,
    Both,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictChoice {
    pub id: String,
    pub choice: Choice,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictSide {
    pub project: String,
    pub key: String,
    pub device_id: String,
    pub device: String,
    pub updated_at: String,
    pub state: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    pub id: String,
    pub local: ConflictSide,
    pub remote: ConflictSide,
    pub differences: Vec<&'static str>,
    pub changed_custom_fields: Vec<String>,
    /// Disputed value slots only. No contents, fingerprints or source IDs.
    pub environments: Vec<Value>,
    pub value: &'static str,
    pub password: &'static str,
    pub concealed_fields: &'static str,
    pub newer: Choice,
    pub separate_items: bool,
    pub both_name: String,
    pub copy_omits_attachments: bool,
}

#[derive(Debug, Serialize)]
pub struct ConflictReview {
    pub digest: String,
    pub conflicts: Vec<Conflict>,
}

/// A fresh review is not a partial save. The caller may carry over choices
/// only for the exact per-pair IDs that survived the refresh.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Resolution {
    Changed {
        review: ConflictReview,
    },
    Saved {
        resolved: usize,
        delivered: bool,
        warning: Option<String>,
    },
}

fn comparison(same: bool) -> &'static str {
    if same {
        "same"
    } else {
        "different"
    }
}

fn state(record: Option<&Record>) -> &'static str {
    match record {
        None => "deleted",
        Some(r) if !r.trashed_at.is_empty() => "trashed",
        Some(_) => "edited",
    }
}

fn differences(a: Option<&Record>, b: Option<&Record>) -> Vec<&'static str> {
    let (Some(a), Some(b)) = (a, b) else {
        return vec!["Deletion"];
    };
    [
        ("Name", a.key != b.key),
        ("Type", a.kind != b.kind),
        ("Provider", a.provider != b.provider),
        ("Note", a.note != b.note),
        ("Username", a.username != b.username),
        ("Email", a.email != b.email),
        ("Website", a.url != b.url),
        ("Permissions", a.permission != b.permission),
        ("Expiration", a.expires_at != b.expires_at),
        ("Owner", a.owner != b.owner),
        ("Created by", a.created_by != b.created_by),
        ("Changed by", a.modified_by != b.modified_by),
        ("Delegated agents", a.editable_by != b.editable_by),
        ("Injection approval", a.inject_approved != b.inject_approved),
        ("Tags", a.tags != b.tags),
        ("Favorite", a.favorite != b.favorite),
        ("Archive", a.archived != b.archived),
        ("Trash", a.trashed_at != b.trashed_at),
        ("Custom fields", a.fields != b.fields),
        ("Attachments", a.attachments != b.attachments),
        ("Environment values", a.overrides != b.overrides),
        ("Linked key", a.link != b.link),
        ("Link approvals", a.shares != b.shares),
        (
            "Last value change",
            a.secret_changed_at != b.secret_changed_at,
        ),
        ("Created", a.created_at != b.created_at),
        ("Edited", a.updated_at != b.updated_at),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect()
}

// Use stable field IDs to match fields, but expose only their display names.
// A changed label can be found by either name. Values stay behind Reveal.
fn changed_custom_fields(a: Option<&Record>, b: Option<&Record>) -> Vec<String> {
    let mut fields = BTreeMap::new();
    for f in a.into_iter().flat_map(|r| &r.fields) {
        fields.insert(&f.id, (Some(f), None));
    }
    for f in b.into_iter().flat_map(|r| &r.fields) {
        fields.entry(&f.id).or_default().1 = Some(f);
    }
    fields
        .into_values()
        .filter(|(local, remote)| local != remote)
        .flat_map(|(local, remote)| local.into_iter().chain(remote))
        .map(|f| {
            if f.section.is_empty() {
                f.label.clone()
            } else {
                format!("{} / {}", f.section, f.label)
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

// Reserve against both sides and earlier suggestions, including archived and
// trashed names. Keep environment variable names usable and respect UTF-16 limits.
fn copy_name(key: &str, used: &mut BTreeSet<String>) -> String {
    for n in 1.. {
        let suffix = if n == 1 {
            "_COPY".to_owned()
        } else {
            format!("_COPY_{n}")
        };
        let mut room = 256 - suffix.len();
        let mut name = String::new();
        for c in key.chars() {
            if c.len_utf16() > room {
                break;
            }
            room -= c.len_utf16();
            name.push(c);
        }
        name.push_str(&suffix);
        if used.insert(name.clone()) {
            return name;
        }
    }
    unreachable!("more keys than fit in the vault")
}

impl Merge {
    /// Check both possible paths, including an opaque companion to a
    /// readable tombstone. A pending handoff is not permission to edit.
    fn writer(&self, d: &Dispute) -> Result<(&str, &str)> {
        let auth = self
            .checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        auth.require_member(&self.keys)?;
        let tag = scope::tomb_tag(&d.reference)?;
        let denied = || {
            scope_error(
                "This device cannot change that item. Review it on a current project device.",
            )
        };
        if !self.checked.scopes.allows(&tag, &self.keys.machine_id) {
            return Err(denied());
        }
        if let Some(reference) = &d.local_creation {
            // The second ID must really be local-only. Never overwrite an
            // unreadable file or a deletion belonging to another writer.
            let name = opaque(reference);
            if scope::tomb_tag(reference)? != tag
                || ["records", "tombstones"].iter().any(|dir| {
                    self.checked
                        .files
                        .contains_key(&format!("{dir}/{name}.age"))
                })
            {
                return Err(denied());
            }
        }
        let name = opaque(&d.reference);
        let mut writer = None;
        for (dir, readable) in [
            ("records", self.remote.contains_key(&d.reference)),
            ("tombstones", self.remote_tombs.contains_key(&d.reference)),
        ] {
            let path = format!("{dir}/{name}.age");
            let Some(entry) = self.checked.files.get(&path) else {
                continue;
            };
            // A current writer who also held the previous key can finish
            // rotating this exact signed file during the ordinary push.
            let waiting = auth
                .rotations
                .get(&tag)
                .is_some_and(|rotation| rotation.needs_holder(&path, entry, &self.keys.machine_id));
            if !readable
                || entry.project != tag
                || (entry.epoch != self.checked.scopes.epoch(&tag) && !waiting)
            {
                return Err(denied());
            }
            if (dir == "tombstones") == d.remote_deleted {
                // An older, verified file can outlive its writer's removal.
                // Attribute it from signed history, never from a payload label.
                let label = auth
                    .devices
                    .get(&entry.by)
                    .map(|w| &w.label)
                    .or_else(|| auth.removed.get(&entry.by).map(|w| &w.label))
                    .ok_or_else(denied)?;
                writer = Some((entry.by.as_str(), label.as_str()));
            }
        }
        if writer.is_none()
            && self.value_choices.contains_key(&d.reference)
            && !self.remote.contains_key(&d.reference)
            && !d.remote_deleted
        {
            // A local-only key can conflict with a signed remote catalog
            // removal. Authenticate and attribute that catalog, not the key.
            let pid = d.reference.split_once(':').ok_or_else(denied)?.0;
            let catalog = self
                .remote
                .values()
                .find(|p| p.project_id == pid && p.record.environment_catalog.is_some())
                .ok_or_else(denied)?;
            if catalog.reference == d.reference {
                return Err(denied());
            }
            return self.writer(&Dispute {
                reference: catalog.reference.clone(),
                local_creation: None,
                remote_deleted: false,
                remote_wins: true,
            });
        }
        writer.ok_or_else(denied)
    }

    fn records(&self, d: &Dispute) -> (Option<&Record>, Option<&Record>) {
        if d.local_creation.is_none() && !d.remote_deleted {
            if let Some((here, there)) = self.value_choices.get(&d.reference) {
                return (Some(here), Some(there));
            }
        }
        let local = self.local.get(d.local_reference()).map(|r| &r.record);
        let remote = self
            .remote
            .get(&d.reference)
            .filter(|_| !d.remote_deleted)
            .map(|r| &r.record);
        (local, remote)
    }

    fn describe(&self, d: &Dispute, used: &mut BTreeSet<String>, key: &Key32) -> Result<Conflict> {
        let (writer, label) = self.writer(d)?;
        let (a, b) = self.records(d);
        let named = a
            .or(b)
            .ok_or_else(|| SyncError::plain("Missing conflict item"))?;
        let here = self.local.get(d.local_reference());
        let there = self.remote.get(&d.reference);
        let project = here
            .map(|r| &r.project_name)
            .or_else(|| there.map(|r| &r.project_name))
            .ok_or_else(|| SyncError::plain("Missing conflict project"))?;
        let local = ConflictSide {
            project: project.clone(),
            key: a.unwrap_or(named).key.clone(),
            device_id: self.keys.machine_id.clone(),
            device: self.keys.label.clone(),
            updated_at: a
                .map(|r| &r.updated_at)
                .or_else(|| self.local_tombs.get(d.local_reference()))
                .ok_or_else(|| SyncError::plain("Missing local deletion"))?
                .clone(),
            state: state(a),
        };
        let remote = ConflictSide {
            project: there.map_or(project, |r| &r.project_name).clone(),
            key: b.unwrap_or(named).key.clone(),
            device_id: writer.to_owned(),
            device: label.to_owned(),
            updated_at: b
                .map(|r| &r.updated_at)
                .or_else(|| self.remote_tombs.get(&d.reference).map(|t| &t.deleted_at))
                .ok_or_else(|| SyncError::plain("Missing remote deletion"))?
                .clone(),
            state: state(b),
        };
        let (lt, rt) = (
            ms_or_epoch(&local.updated_at),
            ms_or_epoch(&remote.updated_at),
        );
        let newer = if later(rt, lt) || (!later(lt, rt) && d.remote_wins) {
            Choice::Remote
        } else {
            Choice::Local
        };
        let copy = if d.remote_deleted || (remote.state == "trashed" && local.state == "edited") {
            a
        } else {
            b
        }
        .ok_or_else(|| SyncError::plain("Missing version to copy"))?;
        let mut fields = differences(a, b);
        if local.project != remote.project {
            fields.push("Project name");
        }
        fn secret_fields(record: &Record) -> BTreeMap<&str, &str> {
            record
                .fields
                .iter()
                .filter(|f| f.is_secret())
                .map(|f| (f.id.as_str(), f.value.as_str()))
                .collect()
        }
        let mut row = Conflict {
            id: String::new(),
            separate_items: d.local_creation.is_some(),
            both_name: copy_name(&copy.key, used),
            copy_omits_attachments: d.local_creation.is_none() && !copy.attachments.is_empty(),
            changed_custom_fields: changed_custom_fields(a, b),
            environments: self.plan.conflicts.iter()
                .filter(|v| v["ref"] == d.reference && v["environment"].is_string())
                .map(|v| json!({"name": v["environment"], "local": v["localState"], "remote": v["remoteState"]}))
                .collect(),
            local,
            remote,
            differences: fields,
            value: comparison(a.map(|r| &r.value) == b.map(|r| &r.value)),
            password: comparison(a.map(|r| &r.password) == b.map(|r| &r.password)),
            concealed_fields: comparison(a.map(secret_fields) == b.map(secret_fields)),
            newer,
        };
        // The public ID is specific to this device and this comparison. It
        // cannot be used to guess a password from a low-entropy difference.
        let epoch = self.checked.scopes.epoch(&scope::tomb_tag(&d.reference)?);
        let bytes = Zeroizing::new(
            serde_json::to_vec(&(
                &d.reference,
                epoch,
                a,
                b,
                here.map(|l| &l.hash),
                there.map(|r| &r.hash),
                &row,
            ))
            .map_err(|_| SyncError::plain("Cannot prepare the conflict review"))?,
        );
        row.id = hex(&hmac_sha256(key, &bytes)[..16]);
        Ok(row)
    }

    /// Apply one-sided moves first. Check for any other collisions that no
    /// choice can fix before asking the owner to confirm the whole batch.
    pub(super) fn check_names(&self) -> Result<()> {
        let mut items: BTreeMap<_, _> = self
            .local
            .iter()
            .map(|(reference, r)| (reference, (&r.project_id, &r.project_name, &r.record.key)))
            .collect();
        for r in self.plan.updated.iter().chain(&self.plan.added) {
            items.insert(
                &r.reference,
                (&r.project_id, &r.project_name, &r.record.key),
            );
        }
        for reference in &self.plan.deleted {
            items.remove(reference);
        }
        for d in &self.disputes {
            let (a, b) = self.records(d);
            if d.local_creation.is_some() || a.map(|r| &r.key) != b.map(|r| &r.key) {
                items.remove(&d.reference);
            }
        }
        let mut names = BTreeSet::new();
        for (pid, project, key) in items.into_values() {
            if !names.insert((pid, key)) {
                return Err(vaultos_core::Error::secret_name_collision(project, key).into());
            }
        }
        Ok(())
    }

    fn rows(&self) -> Result<Vec<Conflict>> {
        self.check_names()?;
        let mut names: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (pid, r) in self
            .local
            .values()
            .map(|l| (&l.project_id, &l.record))
            .chain(self.remote.values().map(|r| (&r.project_id, &r.record)))
        {
            names
                .entry(pid)
                .or_default()
                .extend([r.id.clone(), r.key.clone()]);
        }
        let key = self.keys.index_key("conflict-item");
        let mut conflicts = Vec::new();
        for d in &self.disputes {
            let (pid, _) = d
                .reference
                .split_once(':')
                .ok_or_else(|| scope_error("Invalid conflict reference"))?;
            conflicts.push(self.describe(d, names.entry(pid).or_default(), &key)?);
        }
        Ok(conflicts)
    }

    fn review(&self, store: &Store, git: &GitRepo) -> Result<ConflictReview> {
        let conflicts = self.rows()?;
        let heads = if git.is_repo() {
            Some((
                git.head()
                    .ok_or_else(|| SyncError::plain("Missing local commit"))?,
                git.remote_head()
                    .ok_or_else(|| SyncError::plain("Missing remote commit"))?,
            ))
        } else {
            None
        };
        let snapshot = serde_json::to_vec(&(
            store.sync_snapshot()?,
            heads,
            self.checked.authority.as_ref().map(Authority::head),
            &self.checked.files,
            &self.checked.latest,
            &conflicts,
        ))
        .map_err(|_| SyncError::plain("Cannot prepare the conflict review"))?;
        let digest = hex(&hmac_sha256(
            &self.keys.index_key("conflict-set"),
            &snapshot,
        ));
        Ok(ConflictReview { digest, conflicts })
    }
}

/// A chosen edit must outrank both versions, including a tombstone written
/// by a peer whose clock is fast. Do not wrap a revision or timestamp.
fn resolution_time(row: &Conflict) -> Result<String> {
    let mut stamp = now_ms();
    for side in [&row.local, &row.remote] {
        let at =
            ms_or_epoch(&side.updated_at).ok_or_else(|| SyncError::plain("Invalid edit time"))?;
        stamp = stamp.max(at + 1);
    }
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(stamp * 1_000_000)
        .map_err(|_| SyncError::plain("Edit time out of range"))?;
    Ok(iso(t))
}

impl Merge {
    /// The legacy shortcut uses revision, time and the deterministic tie
    /// breaker from pull. Persist these winners just like explicit choices.
    pub(super) fn accept_winners(&mut self) -> Result<SyncRecovery> {
        let rows = self.rows()?;
        let choices: Vec<_> = rows
            .iter()
            .zip(&self.disputes)
            .map(|(row, d)| ConflictChoice {
                id: row.id.clone(),
                choice: if d.remote_wins {
                    Choice::Remote
                } else {
                    Choice::Local
                },
            })
            .collect();
        self.resolve(&rows, &choices)
    }

    fn resolve(&mut self, rows: &[Conflict], choices: &[ConflictChoice]) -> Result<SyncRecovery> {
        let selection: BTreeMap<_, _> = choices.iter().map(|c| (&c.id, c.choice)).collect();
        if choices.is_empty()
            || choices.len() != self.disputes.len()
            || choices.len() != selection.len()
            || rows.iter().any(|c| !selection.contains_key(&c.id))
        {
            return Err(SyncError::new(
                "INVALID_CHOICES",
                "Choose one version for each listed conflict, once each.",
            ));
        }
        // Remove the automatic winners from this plan only. Non-conflicting
        // incoming changes still participate in the same atomic save.
        let refs: BTreeSet<_> = self.disputes.iter().map(|d| &d.reference).collect();
        self.plan.added.retain(|p| !refs.contains(&p.reference));
        self.plan.updated.retain(|p| !refs.contains(&p.reference));
        self.plan.deleted.retain(|r| !refs.contains(r));
        let mut recovery = SyncRecovery::default();
        for (d, row) in self.disputes.iter().zip(rows) {
            self.writer(d)?;
            let choice = selection[&row.id];
            let (a, b) = self.records(d);
            // If one side deleted the item, 'both' preserves the deletion
            // at the original ID and gives the edited version a new name.
            let remote = match choice {
                Choice::Local => false,
                Choice::Remote => true,
                Choice::Both => {
                    d.remote_deleted
                        || (row.remote.state == "trashed" && row.local.state == "edited")
                }
            };
            let (keep, other) = if remote { (b, a) } else { (a, b) };
            let (pid, _) = d
                .reference
                .split_once(':')
                .ok_or_else(|| scope_error("Invalid conflict reference"))?;
            let stamp = resolution_time(row)?;
            let rev = a.into_iter().chain(b).map(|r| r.rev).max().unwrap_or(0);
            let payload = |record: Record| Payload {
                reference: format!("{pid}:{}", record.id),
                project_id: pid.to_owned(),
                project_name: row.local.project.clone(),
                hash: record_hash(&record),
                pushed_by: self.keys.machine_id.clone(),
                pushed_at: stamp.clone(),
                record,
            };
            let mut copy = None;
            if let Some(loser) = other {
                if choice == Choice::Both || row.separate_items {
                    let mut record = loser.clone();
                    record.key.clone_from(&row.both_name);
                    record.updated_at.clone_from(&stamp);
                    record.owner = HUMAN.to_owned();
                    record.editable_by.clear();
                    if row.separate_items {
                        // The second item already has its own ID, history
                        // and attachments. A rename keeps them recoverable.
                        record.rev = record
                            .rev
                            .checked_add(1)
                            .ok_or_else(|| SyncError::plain("Record revision exhausted"))?;
                        record.modified_by = HUMAN.to_owned();
                        if choice != Choice::Both {
                            record.trashed_at.clone_from(&stamp);
                        }
                    } else {
                        record.id = vaultos_core::crypto::random_id();
                        record.rev = 1;
                        record.created_at.clone_from(&stamp);
                        record.created_by = HUMAN.to_owned();
                        // Attachment boxes are bound to the original ID.
                        record.attachments.clear();
                        // Source grants are bound to the original item ID.
                        record.shares.clear();
                    }
                    copy = Some(payload(record));
                } else if keep.is_some() {
                    recovery.versions.push(SyncRecord {
                        project_id: pid.to_owned(),
                        project_name: row.local.project.clone(),
                        hash: record_hash(loser),
                        record: loser.clone(),
                    });
                }
            }
            if let Some(keep) = keep {
                let mut record = keep.clone();
                record.rev = rev
                    .checked_add(1)
                    .ok_or_else(|| SyncError::plain("Record revision exhausted"))?;
                record.updated_at.clone_from(&stamp);
                record.modified_by = HUMAN.to_owned();
                let updated = payload(record);
                self.plan.updated.push(updated);
            } else {
                recovery.deleted_at.insert(d.reference.clone(), stamp);
                self.plan.deleted.push(d.reference.clone());
            }
            if let Some(copy) = copy {
                self.plan.added.push(copy);
            }
        }
        self.restore_selected_environments()?;
        Ok(recovery)
    }
}

impl Sync {
    /// Hold the repo only during an operation, never while the owner decides.
    /// As with pull, finish a previous interrupted push before trusting files.
    fn refreshed_merge(&self, store: &mut Store) -> Result<Merge> {
        store.reload_if_changed()?;
        if self.git.is_repo() {
            self.commit_leftovers(store)?;
            if let Err(error) = self.fetch_and_prepare(store) {
                let _ = self.flush_control_audit(store);
                return Err(error);
            }
            store.reload_if_changed()?;
        }
        self.prepare_merge(store, true)
    }

    pub fn conflicts(&self, store: &mut Store) -> Result<ConflictReview> {
        let _held = self.try_hold()?;
        self.refreshed_merge(store)?.review(store, &self.git)
    }

    /// Only the human clients expose this operation. Never return a record
    /// or a secret as part of the ordinary comparison or the decision reply.
    pub fn reveal_conflict(&self, store: &mut Store, id: &str, side: Side) -> Result<SecretValue> {
        let _held = self.try_hold()?;
        let merge = self.refreshed_merge(store)?;
        let review = merge.review(store, &self.git)?;
        let (d, row) = merge
            .disputes
            .iter()
            .zip(&review.conflicts)
            .find(|(_, row)| row.id == id)
            .ok_or_else(|| {
                SyncError::new("REVIEW_CHANGED", "This item changed. Review it again.")
            })?;
        let (a, b) = merge.records(d);
        let r = match side {
            Side::Local => a,
            Side::Remote => b,
        }
        .ok_or_else(|| SyncError::plain("A permanent deletion has no value to show"))?;
        store.audit(
            "reveal",
            &format!("{}/{} (sync review)", row.local.project, r.key),
            HUMAN,
        )?;
        let mut fields: Vec<Value> = r
            .fields
            .iter()
            .filter(|f| f.is_secret())
            .map(|f| json!({"label": f.label, "value": f.value}))
            .collect();
        let mut values = json!({"value": r.value, "password": r.password});
        let pid = d
            .reference
            .split_once(':')
            .ok_or_else(|| SyncError::plain("Invalid reference"))?
            .0;
        if let Some(catalog) = merge.catalogs.get(pid) {
            for v in &r.overrides {
                let name = catalog
                    .environments
                    .iter()
                    .find(|e| e.id == v.id)
                    .map(|e| &e.name)
                    .or_else(|| catalog.retired.get(&v.id))
                    .or_else(|| catalog.merged.get(&v.id));
                if let Some(name) = name {
                    fields.push(json!({"label": format!("Environment {name}"), "value": v.value}));
                }
            }
        }
        values["fields"] = Value::Array(fields);
        Ok(SecretValue::new(values))
    }

    /// Re-read and verify everything, decide the whole set, then use a normal
    /// signed push. An undelivered commit is retried as a push, never by
    /// silently replaying decisions.
    pub fn resolve_conflicts(
        &self,
        store: &mut Store,
        digest: &str,
        choices: &[ConflictChoice],
    ) -> Result<Resolution> {
        self.resolve_conflicts_if(store, digest, choices, || true)
    }

    /// A desktop lock can arrive during the fetch. Check the original
    /// human session again at the last point before saving the choices.
    pub fn resolve_conflicts_if(
        &self,
        store: &mut Store,
        digest: &str,
        choices: &[ConflictChoice],
        confirmed: impl FnOnce() -> bool,
    ) -> Result<Resolution> {
        let _held = self.try_hold()?;
        let mut merge = self.refreshed_merge(store)?;
        let review = merge.review(store, &self.git)?;
        if digest != review.digest {
            return Ok(Resolution::Changed { review });
        }
        // A pending access proposal has its own signed checkout. Its delivery
        // would not publish the records below, and choosing a version must
        // never double as confirmation of a change to the device list.
        if let Some(message) = self.read_index(&merge.keys)?.blocked_review() {
            return Err(SyncError::new("CONTROL_PENDING", message));
        }
        let recovery = merge.resolve(&review.conflicts, choices)?;
        if !confirmed() {
            return Err(SyncError::locked());
        }
        let before = store.change_count();
        if let Err(error) = self.apply_merge(store, merge, Some(recovery)) {
            // An index write or durability check may fail after the vault
            // file was installed. Never present this as an unapplied choice.
            if store.change_count() != before {
                return Ok(Resolution::Saved {
                    resolved: choices.len(),
                    delivered: false,
                    warning: Some(error.message),
                });
            }
            if error.code == "VAULT_BUSY" && store.reload_if_changed()? {
                let review = self.refreshed_merge(store)?.review(store, &self.git)?;
                return Ok(Resolution::Changed { review });
            }
            return Err(error);
        }
        let (delivered, warning) = match self.push_and_audit(store, None) {
            Ok(out) => (
                out["delivered"] == true,
                out["error"]
                    .as_str()
                    .or_else(|| out["warning"].as_str())
                    .map(str::to_owned),
            ),
            Err(e) => (false, Some(e.message)),
        };
        Ok(Resolution::Saved {
            resolved: choices.len(),
            delivered,
            warning,
        })
    }
}

impl Index {
    pub(super) fn blocked_review(&self) -> Option<String> {
        let transition = self.transition.as_ref()?;
        if let Some(plan) = transition.control.as_ref().and_then(|p| p.void.as_ref()) {
            if plan.kind == control::VoidKind::Dismiss {
                return Some(format!(
                    "Finish the pending dismissal with vaultos sync dismiss {}. Then review the conflicts again.",
                    plan.target
                ));
            }
        }
        Some("Cancel the pending access change with vaultos sync cancel. Resolve the conflicts, then review the access change again.".into())
    }
}
