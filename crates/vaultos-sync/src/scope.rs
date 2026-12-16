//! A project starts open to all paired machines. Its first explicit set selects a
//! controller. Only that device can change the set, and it must remain a member.
//! Its current signed manifest is authoritative. Other snapshots and the local
//! MACed index are witnesses, never sources of authority.

use super::*;

pub(super) type Recipients = BTreeMap<String, age::x25519::Recipient>;

pub(super) fn project_tag(pid: &str) -> String {
    opaque(&format!("project:{pid}"))
}

pub(super) fn tomb_tag(reference: &str) -> Result<String> {
    match reference.split_once(':') {
        Some(("project", pid)) => Ok(project_tag(pid)),
        Some((pid, _)) => Ok(project_tag(pid)),
        None => Err(scope_error("Invalid tombstone reference")),
    }
}

pub(super) fn scope_error(message: &str) -> SyncError {
    SyncError::new("PROJECT_SCOPE", message)
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Devices {
    All,
    Only(BTreeSet<String>),
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Scope {
    controller: String,
    epoch: u64,
    devices: Devices,
}

impl Scope {
    fn permits(&self, id: &str) -> bool {
        match &self.devices {
            Devices::All => true,
            Devices::Only(ids) => ids.contains(id),
        }
    }

    fn succeeds(&self, old: &Scope) -> bool {
        self == old
            || (self.controller == old.controller
                && self.epoch > old.epoch
                && old.permits(&self.controller))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Scopes(BTreeMap<String, Scope>);

impl Scopes {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn allows(&self, tag: &str, id: &str) -> bool {
        self.0.get(tag).is_none_or(|s| s.permits(id))
    }

    pub(super) fn epoch(&self, tag: &str) -> u64 {
        self.0.get(tag).map_or(0, |s| s.epoch)
    }

    pub(super) fn authorized(&self, entry: &Entry) -> bool {
        self.allows(&entry.project, &entry.by) && self.epoch(&entry.project) == entry.epoch
    }

    pub(super) fn recipients<'a>(
        &self,
        tag: &str,
        keys: &'a Recipients,
    ) -> Result<Vec<&'a age::x25519::Recipient>> {
        if let Some(Scope {
            devices: Devices::Only(ids),
            ..
        }) = self.0.get(tag)
        {
            return ids
                .iter()
                .map(|id| {
                    keys.get(id).ok_or_else(|| {
                        scope_error("Missing paired recipient for a restricted project")
                    })
                })
                .collect();
        }
        Ok(keys.values().collect())
    }

    pub(super) fn check_removal(&self, id: &str, pinned: &Scopes) -> Result<()> {
        // A peer confirming a removal can be several scope changes behind.
        // A signed narrowing by the pinned controller supersedes its old set.
        for (tag, old) in &pinned.0 {
            if !self.0.get(tag).is_some_and(|s| s.succeeds(old)) {
                return Err(scope_error(
                    "Cannot remove a device with a missing or rolled-back project scope",
                ));
            }
        }
        for scope in self.0.values() {
            if scope.controller == id {
                return Err(scope_error("Cannot remove a project scope controller. Re-enrol remaining devices in a new repository"));
            }
            if matches!(&scope.devices, Devices::Only(ids) if ids.contains(id)) {
                return Err(scope_error(
                    "Remove this device from its project scopes on the controller first",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn verify(
    accepted: &[Accepted],
    idx: &Index,
    migrating: bool,
    problem: &mut impl FnMut(String),
) -> Scopes {
    let mut current = Scopes::default();
    for a in accepted {
        if a.legacy {
            // Migrating advances the writer's counter and snapshots every old
            // manifest digest. The remaining devices upgrade on their next push.
            let mut upgraded = accepted.iter().filter(|b| !b.legacy).peekable();
            if !migrating
                && (upgraded.peek().is_none()
                    || !upgraded
                        .all(|b| b.frozen.get(&a.id) == Some(&a.hash) && b.saw(&a.id, a.counter)))
            {
                problem(
                    "Mixed sync formats: unexpected format 2 manifest. Upgrade all devices".into(),
                );
            }
            continue;
        }
        if migrating {
            problem("Mixed sync formats: cannot migrate a format 3 manifest".into());
        }
        for (tag, s) in &a.scopes.0 {
            if !is_hex(tag, 64)
                || !is_hex(&s.controller, 16)
                || s.epoch == 0
                || !s.permits(&s.controller)
                || !a.saw(&s.controller, s.epoch)
                || matches!(&s.devices, Devices::Only(ids) if ids.iter().any(|id| !is_hex(id,16)))
            {
                problem("Invalid project scope or controller".into());
            }
            if s.controller == a.id && current.0.insert(tag.clone(), s.clone()).is_some() {
                problem("Conflicting project scope controllers".into());
            }
        }
        for e in a.files.values() {
            if !a.scopes.authorized(e) || !a.saw(&e.by, e.counter) {
                problem("Unauthorized file writer or stale project scope".into());
            }
        }
    }
    for (tag, old) in &idx.scopes.0 {
        if !current.0.get(tag).is_some_and(|new| new.succeeds(old)) {
            problem("ROLLBACK or unauthorized change of project scope".into());
        }
    }
    for a in accepted {
        for (tag, old) in &a.scopes.0 {
            if !current.0.get(tag).is_some_and(|new| new.succeeds(old)) {
                problem("Unauthorized project scope change or missing controller".into());
            }
        }
        for (tag, s) in &current.0 {
            if a.saw(&s.controller, s.epoch) && a.scopes.0.get(tag) != Some(s) {
                problem("A signed manifest dropped or changed a project scope".into());
            }
        }
    }
    current
}

/// Re-encryption cannot use the ordinary names-only push journal. Some
/// tombstones only exist in the checkout. Stage the new age files privately,
/// then authenticate both sides of the replacement in the local index.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Transition {
    signed: Value,
    previous: Option<String>,
    marker: Value,
    old: BTreeMap<String, String>,
}

fn digest_if_present(path: &Path) -> Result<Option<String>> {
    if regular_file(path, true, MAX_MANIFEST)?.is_none() {
        return Ok(None);
    }
    Ok(Some(sha256_hex(&read_regular(path, MAX_MANIFEST)?)))
}

fn resolve(devices: &[String], trusted: &Map<String, Value>) -> Result<Devices> {
    if matches!(devices, [s] if s == "all") {
        return Ok(Devices::All);
    }
    let mut ids = BTreeSet::new();
    for name in devices {
        let mut found = trusted
            .iter()
            .filter(|(id, peer)| name == *id || str_of(peer, "label") == name);
        let Some((id, _)) = found.next() else {
            return Err(scope_error("Unknown device. Check vaultos sync devices"));
        };
        if found.next().is_some() || !ids.insert(id.clone()) {
            return Err(scope_error(
                "Ambiguous or repeated device. Use distinct device ids",
            ));
        }
    }
    if ids.is_empty() {
        return Err(scope_error("Specify at least one device"));
    }
    Ok(Devices::Only(ids))
}

fn project(store: &Store, name: &str) -> Result<(String, String)> {
    if let Some(project) = store.find_project(name)? {
        return Ok(project);
    }
    // An owner can still rotate a deleted project's tombstones by id.
    if store
        .tombstones()?
        .iter()
        .any(|t| t.reference == format!("project:{name}"))
    {
        return Ok((name.to_owned(), name.to_owned()));
    }
    Err(scope_error("No such local project"))
}

impl Sync {
    /// Show the verified policy in this checkout. A missing policy is the
    /// default, but a missing previously witnessed policy is a rollback.
    pub fn scope_show(&self, store: &Store, name: &str) -> Result<Value> {
        let _lock = self.hold();
        let (pid, name) = project(store, name)?;
        self.ensure_dirs()?;
        let checked = self.check(store, true, &BTreeSet::new())?;
        if !checked.problems.is_empty() {
            return Err(SyncError::refusal(&checked.problems));
        }
        let tag = project_tag(&pid);
        let s = checked.scopes.0.get(&tag);
        let members = match s.map(|s| &s.devices) {
            Some(Devices::Only(ids)) => json!(ids),
            _ => json!("all"),
        };
        Ok(json!({
            "project":name, "projectId":pid, "devices":members,
            "controller":s.map(|s| &s.controller),
            "thisDevice":checked.scopes.allows(&tag, &self.keys(store)?.machine_id)
        }))
    }

    /// Change the audience of the current repository snapshot. Do not push
    /// unrelated local edits while the owner is still setting up restrictions.
    pub fn scope_set(&self, store: &mut Store, name: &str, devices: &[String]) -> Result<Value> {
        let _lock = self.hold();
        let (pid, _) = project(store, name)?;
        let selected = resolve(devices, &store.sync_trust()?)?;
        self.update_scope(store, Some((project_tag(&pid), selected)))
    }

    /// Explicit, repository-only migration. The encrypted vault does not change format.
    pub fn migrate(&self, store: &mut Store) -> Result<Value> {
        let _lock = self.hold();
        self.update_scope(store, None)
    }

    fn update_scope(&self, store: &mut Store, change: Option<(String, Devices)>) -> Result<Value> {
        let keys = self.keys(store)?;
        self.finish_transition(&keys)?;
        let migrating = change.is_none();
        if self.git.is_repo() && self.git.head().is_some() {
            self.fetch()?;
        }
        self.ensure_version(if migrating { 2 } else { MARKER_VERSION })?;
        if self.journal_path().exists() {
            return Err(scope_error(
                "Finish the interrupted push before changing sync format or scope",
            ));
        }
        let mut checked = self.check_version(store, !migrating, &BTreeSet::new(), migrating)?;
        if !checked.problems.is_empty() {
            return Err(SyncError::refusal(&checked.problems));
        }
        let mut idx = self.read_index(&keys)?;
        let counter = checked.next_counter(&keys, &idx)?;
        let recipients = self.recipients(store)?;
        let (records, tombs, unreadable) = self.decode(&keys, &checked)?;
        if !unreadable.is_empty() {
            return Err(scope_error(
                "Migration requires a device that can decrypt every format 2 file",
            ));
        }
        // Only the encrypted payload can identify a format 2 file's project.
        // Check the binding of every file to be rewrapped before writing anything.
        let mut tags = BTreeMap::new();
        for (reference, r) in records {
            tags.insert(
                format!("records/{}.age", opaque(&reference)),
                project_tag(&r.project_id),
            );
        }
        for reference in tombs.keys() {
            tags.insert(
                format!("tombstones/{}.age", opaque(reference)),
                tomb_tag(reference)?,
            );
        }
        let mut old = BTreeMap::new();
        let staged = self.data_dir.join("sync-rotation");
        let (action, detail) = if let Some((tag, devices)) = change {
            let scope = Scope {
                controller: keys.machine_id.clone(),
                epoch: counter,
                devices,
            };
            if !scope.permits(&keys.machine_id)
                || checked
                    .scopes
                    .0
                    .get(&tag)
                    .is_some_and(|prior| !scope.succeeds(prior))
            {
                return Err(scope_error("Only the project scope controller can change devices and it must stay in the set"));
            }
            let detail = format!("{tag} {}", json!(scope.devices));
            checked.scopes.0.insert(tag.clone(), scope);
            let audience = checked.scopes.recipients(&tag, &recipients)?;
            vaultos_core::fs_safe::private_dir(&staged)?;
            for (path, e) in &mut checked.files {
                if e.project != tag {
                    continue;
                }
                if tags.get(path) != Some(&tag) {
                    return Err(scope_error(
                        "Cannot rotate a file without its decryption key",
                    ));
                }
                let bytes = read_regular(&self.rel(path), MAX_SYNC_FILE)?;
                if sha256_hex(&bytes) != e.digest {
                    return Err(scope_error("Ciphertext modified during rotation"));
                }
                let plain = Zeroizing::new(
                    age::decrypt(&keys.age, &bytes)
                        .map_err(|_| scope_error("Cannot open a file for rotation"))?,
                );
                let encrypted = Self::encrypt(&audience, &plain)?;
                old.insert(path.clone(), e.digest.clone());
                e.digest = sha256_hex(&encrypted);
                e.epoch = counter;
                e.by = keys.machine_id.clone();
                e.counter = counter;
                atomic_write(&staged.join(&e.digest), &encrypted)?;
            }
            ("sync_scope", detail)
        } else {
            for (path, e) in &mut checked.files {
                e.project = tags
                    .remove(path)
                    .ok_or_else(|| scope_error("Cannot identify format 2 project"))?;
                e.by = keys.machine_id.clone();
                e.counter = counter;
            }
            ("sync_migrate", "2 to 3".to_owned())
        };
        let files = checked
            .files
            .iter()
            .map(|(p, e)| (p.clone(), e.to_json()))
            .collect();
        let signed = checked.sign(&keys, counter, files, self.sync_files("records").len());
        if serde_json::to_vec_pretty(&signed).map_or(true, |v| v.len() as u64 >= MAX_MANIFEST) {
            return Err(scope_error("Sync manifest too large"));
        }
        let wrote = Wrote {
            counter,
            written: old.len(),
            reencrypted_for_new_recipients: !migrating,
            ..Wrote::default()
        };
        store.audit(action, &detail, "human")?;
        idx.transition = Some(Transition {
            signed,
            previous: digest_if_present(
                &self
                    .dir("manifests")
                    .join(format!("{}.json", keys.machine_id)),
            )?,
            marker: json!({"app":APP, "version":MARKER_VERSION, "generation":hex(&random_array::<16>())}),
            old,
        });
        self.write_index(&keys, &mut idx)?;
        self.finish_transition(&keys)?;
        let problems = self.verify_manifests(store, true)?;
        if !problems.is_empty() {
            return Err(SyncError::refusal(&problems));
        }
        let staged = self.commit_push(store, Some(action), wrote)?;
        Ok(self.deliver(&staged))
    }

    pub(super) fn finish_transition(&self, keys: &Keys) -> Result<()> {
        let mut idx = self.read_index(keys)?;
        let Some(t) = idx.transition.take() else {
            return Ok(());
        };
        // Recovery can run before the normal version check, including on
        // either side of the migration's marker write. Recheck path safety.
        match read_json(&self.dir(MARKER), 1024)?["version"].as_u64() {
            Some(2) if t.old.is_empty() => self.ensure_version(2)?,
            _ => self.ensure_dirs()?,
        }
        let manifest = &t.signed["manifest"];
        let next = Accepted::parse(&keys.machine_id, manifest).map_err(scope_error)?;
        let target = self
            .dir("manifests")
            .join(format!("{}.json", keys.machine_id));
        if digest_if_present(&target)? != t.previous
            && read_json(&target, MAX_MANIFEST)? != t.signed
        {
            return Err(scope_error(
                "Manifest changed during interrupted sync update",
            ));
        }
        let staged = self.data_dir.join("sync-rotation");
        if !t.old.is_empty() {
            vaultos_core::fs_safe::private_dir(&staged)?;
        }
        for (rel, original) in &t.old {
            let new = next
                .files
                .get(rel)
                .ok_or_else(|| scope_error("Invalid pending rotation"))?;
            let actual = file_digest(&self.rel(rel))?;
            if actual == new.digest {
                continue;
            }
            let bytes = read_regular(&staged.join(&new.digest), MAX_SYNC_FILE)?;
            if &actual != original || sha256_hex(&bytes) != new.digest {
                return Err(scope_error("Modified file during interrupted rotation"));
            }
            atomic_write(&self.rel(rel), &bytes)?;
        }
        write_json(&target, &t.signed)?;
        write_json(&self.dir(MARKER), &t.marker)?;
        idx.last_push = Some(LastPush {
            counter: next.counter,
            at: next.pushed_at.clone(),
        });
        idx.sync_version = Some(MARKER_VERSION);
        idx.scopes = next.scopes;
        idx.seen_manifests.insert(
            next.id,
            Seen {
                counter: next.counter,
                hash: next.hash,
                at: next.pushed_at,
            },
        );
        self.write_index(keys, &mut idx)?;
        for rel in t.old.keys() {
            let _ = std::fs::remove_file(staged.join(&next.files[rel].digest));
        }
        Ok(())
    }
}

impl Checked {
    pub(super) fn next_counter(&self, keys: &Keys, idx: &Index) -> Result<u64> {
        idx.last_push
            .as_ref()
            .map_or(0, |p| p.counter)
            .max(self.latest.get(&keys.machine_id).copied().unwrap_or(0))
            .checked_add(1)
            .ok_or_else(|| scope_error("Sync counter exhausted"))
    }
}
