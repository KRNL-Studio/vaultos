//! An owner can change any project, including an opaque one. Format 4
//! authorizes the policy in the signed device history. Format 3 controllers
//! are consulted only when verifying and migrating that old snapshot.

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
pub(super) enum Devices {
    All,
    Only(BTreeSet<String>),
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Scope {
    // Format 3 called this the controller. In format 4 it records the last author only.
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Scopes(BTreeMap<String, Scope>);

impl Scopes {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn allows(&self, tag: &str, id: &str) -> bool {
        self.0.get(tag).is_none_or(|s| s.permits(id))
    }

    pub(super) fn open(&self, tag: &str) -> bool {
        self.0.get(tag).is_none_or(|s| s.devices == Devices::All)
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

    pub(super) fn devices_for(&self, tag: &str) -> Devices {
        self.0.get(tag).map_or(Devices::All, |s| s.devices.clone())
    }

    pub(super) fn covers(&self, pinned: &Scopes) -> bool {
        pinned.0.iter().all(|(tag, old)| {
            self.0
                .get(tag)
                .is_some_and(|s| s == old || s.epoch > old.epoch)
        })
    }

    // In format 3 only a tag's original controller can advance its epoch.
    fn succeeds(&self, pinned: &Scopes) -> bool {
        pinned
            .0
            .iter()
            .all(|(tag, old)| self.0.get(tag).is_some_and(|new| new.succeeds(old)))
    }

    pub(super) fn check_removal(&self, id: &str, pinned: &Scopes) -> Result<()> {
        if !self.covers(pinned) {
            return Err(scope_error(
                "Cannot remove a device with a rolled-back project scope",
            ));
        }
        for scope in self.0.values() {
            if matches!(&scope.devices, Devices::Only(ids) if ids.contains(id)) {
                return Err(scope_error(
                    "Remove this device from explicit project scopes first",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn migration_owners(&self, signer: &str) -> Result<BTreeSet<String>> {
        let mut owners: BTreeSet<_> = self.0.values().map(|s| s.controller.clone()).collect();
        if owners.is_empty() {
            owners.insert(signer.to_owned());
        } else if !owners.contains(signer) {
            return Err(scope_error(
                "A verified format 3 controller must start the migration",
            ));
        }
        Ok(owners)
    }

    pub(super) fn advance(&mut self, tag: &str, by: &str, devices: Devices) -> Result<()> {
        if !is_hex(tag, 64) {
            return Err(scope_error("Invalid project tag"));
        }
        let epoch = self
            .epoch(tag)
            .checked_add(1)
            .ok_or_else(|| scope_error("Scope epoch exhausted"))?;
        self.0.insert(
            tag.to_owned(),
            Scope {
                controller: by.to_owned(),
                epoch,
                devices,
            },
        );
        Ok(())
    }

    pub(super) fn validate_devices(&self, devices: &BTreeMap<String, Device>) -> Result<()> {
        for (tag, scope) in &self.0 {
            if !is_hex(tag, 64)
                || scope.epoch == 0
                || matches!(&scope.devices, Devices::Only(ids) if ids.is_empty()
                    || ids.iter().any(|id| !devices.contains_key(id)))
            {
                return Err(scope_error("Invalid project scope or unpaired recipient"));
            }
        }
        Ok(())
    }
}

/// An owner outside the old set can authorize an audience, but cannot read
/// the old ciphertext. Freeze exactly those entries until the next push by
/// a holder. If the sets are disjoint, the old set gets a single last
/// rotation, confined to those paths and its immediately next counter.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rotation {
    waiting: BTreeMap<String, Pending>,
    handoff: BTreeMap<String, Entry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    entry: Entry,
    // If owners change the audience twice while a holder is offline, it
    // is still the first audience that can open these exact bytes.
    holders: BTreeSet<String>,
    relay: BTreeMap<String, u64>,
}

impl Rotation {
    fn pending(&self, path: &str, entry: &Entry) -> Option<&Pending> {
        self.waiting.get(path).filter(|p| p.entry == *entry)
    }

    pub(super) fn needs_holder(&self, path: &str, entry: &Entry, id: &str) -> bool {
        self.pending(path, entry)
            .is_some_and(|p| p.holders.contains(id))
    }

    pub(super) fn is_relay(&self, path: &str, entry: &Entry, scopes: &Scopes) -> bool {
        self.waiting.get(path).is_some_and(|pending| {
            pending.entry.project == entry.project
                && entry.epoch == scopes.epoch(&entry.project)
                && pending.relay.get(&entry.by) == Some(&entry.counter)
        })
    }

    pub(super) fn permits(&self, path: &str, entry: &Entry, scopes: &Scopes) -> bool {
        self.pending(path, entry).is_some()
            || self.handoff.get(path) == Some(entry)
            || self.is_relay(path, entry, scopes)
    }
}

pub(super) fn verify_legacy(
    accepted: &[Accepted],
    idx: &Index,
    migrating: bool,
    problem: &mut impl FnMut(String),
) -> Scopes {
    let mut current = Scopes::default();
    for a in accepted {
        if a.version == 2 {
            // Migrating advances the writer's counter and snapshots every old
            // manifest digest. The remaining devices upgrade on their next push.
            let mut upgraded = accepted.iter().filter(|b| b.version == 3).peekable();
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
        if migrating || a.version != 3 {
            problem("Mixed sync formats: unexpected manifest during migration".into());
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
    if !current.succeeds(&idx.scopes) {
        problem("ROLLBACK or unauthorized change of project scope".into());
    }
    for a in accepted {
        if !current.succeeds(&a.scopes) {
            problem("Unauthorized project scope change or missing controller".into());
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
    pub(super) marker: Value,
    pub(super) old: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<History>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_history: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) control: Option<control::Pending>,
}

fn digest_if_present(path: &Path) -> Result<Option<String>> {
    if regular_file(path, true, MAX_MANIFEST)?.is_none() {
        return Ok(None);
    }
    Ok(Some(sha256_hex(&read_regular(path, MAX_MANIFEST)?)))
}

pub(super) fn resolve(devices: &[String], trusted: &Map<String, Value>) -> Result<Devices> {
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
    /// Project tags let an owner administer an opaque project without
    /// publishing its name or making that owner a recipient.
    pub fn scope_list(&self, store: &Store) -> Result<Value> {
        let _lock = self.try_hold()?;
        let checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let id = self.keys(store)?.machine_id;
        let projects: Vec<_> = checked
            .project_names(store)?
            .into_iter()
            .map(|(tag, name)| checked.scope_info(&tag, name.as_deref(), &id))
            .collect();
        Ok(json!({ "projects": projects }))
    }

    pub fn scope_show(&self, store: &Store, name: &str) -> Result<Value> {
        let _lock = self.try_hold()?;
        let checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let tag = checked.tag(store, name)?;
        let local = project(store, name).ok();
        let mut info = checked.scope_info(
            &tag,
            local.as_ref().map(|p| p.1.as_str()),
            &self.keys(store)?.machine_id,
        );
        info["projectId"] = json!(local.map(|p| p.0));
        Ok(info)
    }

    /// Change the audience of the verified repository snapshot, without
    /// publishing unrelated local edits.
    pub fn scope_set(&self, store: &mut Store, name: &str, devices: &[String]) -> Result<Value> {
        self.change_scope(store, name, Some(devices))
    }

    /// The reviewed project list is an upper bound on the initial audience.
    /// Recheck each restriction after fetching and again at admission, even
    /// if other owners published changes while the person was deciding.
    pub fn pair_server(
        &self,
        store: &mut Store,
        id: &str,
        code: &str,
        reviewed: &[String],
        restrict: &[String],
    ) -> Result<Value> {
        self.verify_request(store, id, code)?;
        let mut permitted: BTreeSet<_> = reviewed.iter().cloned().collect();
        let selected: BTreeSet<_> = restrict.iter().collect();
        for tag in &selected {
            if !is_hex(tag, 64) || !permitted.remove(*tag) {
                return Err(scope_error("Choose projects from the pairing review"));
            }
        }
        for tag in selected {
            let result = self.change_scope(store, &format!("tag:{tag}"), None)?;
            if result["code"] == "REMOTE_CHANGED" {
                return Err(SyncError::new("REMOTE_CHANGED", control::RETRY));
            }
            if result["delivered"] != true || result["pendingRotation"] != 0 {
                return Err(scope_error("Pairing stopped before admission. Finish and verify the project restriction first"));
            }
        }
        self.approve_checked(store, id, code, Role::AgentServer, Some(&permitted))
    }

    fn change_scope(
        &self,
        store: &mut Store,
        name: &str,
        devices: Option<&[String]>,
    ) -> Result<Value> {
        let _lock = self.try_hold()?;
        let keys = self.keys(store)?;
        self.refresh_control(store, &keys)?;
        let mut checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let tag = checked.tag(store, name)?;
        let auth = checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        auth.require_owner(&keys.machine_id)?;
        let selected = if let Some(list) = devices {
            resolve(list, &auth.trusted())?
        } else {
            if !checked.scopes.open(&tag) {
                return Err(scope_error(
                    "The project is already restricted. Review its membership before pairing",
                ));
            }
            Devices::Only(
                auth.devices
                    .values()
                    .filter(|d| d.role == Role::Owner)
                    .map(|d| d.id.clone())
                    .collect(),
            )
        };
        let recipients = self.recipients(&keys, &auth.trusted())?;
        let counter = checked.next_counter(&keys, &self.read_index(&keys)?)?;
        let previous = checked.scopes.clone();
        let mut next = previous.clone();
        next.advance(&tag, &keys.machine_id, selected.clone())?;
        let audience = next.recipients(&tag, &recipients)?;
        let mut rotation = Rotation::default();
        let mut old = BTreeMap::new();
        for (path, entry) in &mut checked.files {
            if entry.project != tag {
                continue;
            }
            let original = entry.digest.clone();
            let pending = auth
                .rotations
                .get(&tag)
                .and_then(|r| r.pending(path, entry));
            let holder = pending.map_or_else(
                || previous.allows(&tag, &keys.machine_id),
                |p| p.holders.contains(&keys.machine_id),
            );
            if !holder || !self.rewrap(&keys, path, entry, &audience, counter, next.epoch(&tag))? {
                let mut holders = pending.map(|p| p.holders.clone()).unwrap_or_else(|| {
                    auth.devices
                        .keys()
                        .filter(|id| previous.allows(&tag, id))
                        .cloned()
                        .collect()
                });
                holders.retain(|id| auth.devices.contains_key(id));
                // A disjoint transfer needs one final re-encryption from
                // an old holder, confined to this path and the next push.
                let mut relay = BTreeMap::new();
                if !holders.iter().any(|id| next.allows(&tag, id)) {
                    for id in &holders {
                        if let Some(n) = checked.latest.get(id).copied().unwrap_or(0).checked_add(1)
                        {
                            relay.insert(id.clone(), n);
                        }
                    }
                }
                rotation.waiting.insert(
                    path.clone(),
                    Pending {
                        entry: entry.clone(),
                        holders,
                        relay,
                    },
                );
                continue;
            }
            old.insert(path.clone(), original);
            if !next.allows(&tag, &keys.machine_id) {
                rotation.handoff.insert(path.clone(), entry.clone());
            }
        }
        let waiting = rotation.waiting.len();
        let auth = checked
            .authority
            .as_mut()
            .ok_or_else(authority::owner_required)?;
        auth.append(
            &keys,
            Change::Scope {
                tag,
                devices: selected,
                rotation,
            },
        )?;
        checked.scopes = next;
        let mut out = self.commit_control(store, &keys, &checked, "sync_scope", old)?;
        out["pendingRotation"] = json!(waiting);
        Ok(out)
    }

    /// Verify the old group first. A v3 migration does not need access to
    /// unrelated opaque projects: their tags and writers are already signed.
    pub fn migrate(&self, store: &mut Store) -> Result<Value> {
        let _lock = self.try_hold()?;
        let mut keys = self.keys(store)?;
        let idx = self.read_index(&keys)?;
        if let Some(t) = &idx.transition {
            if t.control.is_some() {
                return Err(scope_error(
                    "Finish the pending change with vaultos sync push first",
                ));
            }
            if keys.group.is_none() {
                let auth = t
                    .history
                    .clone()
                    .ok_or_else(|| scope_error("Finish the old rotation first"))?
                    .verify()?;
                if auth.starter() != keys.machine_id {
                    return Err(scope_error("Invalid interrupted migration"));
                }
                keys.group = Some(auth.root().to_owned());
                keys.anchor = keys.group.clone();
                store.set_sync_keys(keys.to_value())?;
            }
            self.finish_transition(&keys)?;
            return self.resume_migration(store, &keys);
        }
        if self.git.is_repo() && self.git.head().is_some() {
            self.fetch_and_prepare(store)?;
        }
        let version = read_json(&self.dir(MARKER), 1024)?["version"]
            .as_u64()
            .unwrap_or_default();
        if !matches!(version, 2 | 3) {
            self.ensure_version(3)?;
        }
        self.ensure_version(version)?;
        let mut checked = self
            .check_version(store, &keys, false, &BTreeSet::new(), version)?
            .require_clean()?;
        let owners = checked.scopes.migration_owners(&keys.machine_id)?;
        let devices: Vec<_> = store
            .sync_trust()?
            .into_iter()
            .map(|(id, peer)| {
                Device::new(
                    &peer,
                    if owners.contains(&id) {
                        Role::Owner
                    } else {
                        Role::AgentServer
                    },
                )
            })
            .collect::<Result<_>>()?;
        let (records, tombs, unreadable) = self.decode(&keys, &checked)?;
        if !unreadable.is_empty() {
            return Err(scope_error(
                "Migration requires a device that can decrypt every format 2 file",
            ));
        }
        if version == 2 {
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
            let counter = checked.next_counter(&keys, &idx)?;
            for (path, e) in &mut checked.files {
                e.project = tags
                    .remove(path)
                    .ok_or_else(|| scope_error("Cannot identify format 2 project"))?;
                e.by.clone_from(&keys.machine_id);
                e.counter = counter;
            }
        }
        let mut auth = Authority::default();
        auth.append(
            &keys,
            Change::Start {
                from: version,
                devices,
                scopes: checked.scopes.clone(),
                frozen: checked.frozen.clone(),
                retired: checked.retired.clone(),
            },
        )?;
        keys.group = Some(auth.root().to_owned());
        keys.anchor = keys.group.clone();
        let migration_code = code(auth.root());
        checked.authority = Some(auth);
        store.audit(
            "sync_migrate",
            &format!("{version} to {MARKER_VERSION}"),
            "human",
        )?;
        let mut out =
            self.commit_control(store, &keys, &checked, "sync_migrate", BTreeMap::new())?;
        out["migrationCode"] = json!(migration_code);
        Ok(out)
    }

    fn resume_migration(&self, store: &Store, keys: &Keys) -> Result<Value> {
        let auth = self.authority(keys)?;
        let staged = self.stage_push(store, Some("sync_migrate"))?;
        let mut out = self.deliver(&staged);
        out["migrationCode"] = json!(code(auth.root()));
        Ok(out)
    }

    /// A role-less legacy device must compare the exact signed genesis with
    /// the migrating owner and confirm the exact proposed owner set. Merely
    /// receiving a self-signed root over Git cannot confer owner authority.
    pub fn confirm_migration(
        &self,
        store: &mut Store,
        confirmed: &str,
        owners: &[String],
    ) -> Result<Value> {
        self.confirm_migration_with_review(store, confirmed, |review| review.verify_owners(owners))
    }

    /// Verify the proposed migration snapshot, code and readable ciphertexts,
    /// then require `review` to accept the proposed roles and project counts
    /// under the same checkout lock before pinning the new sync group.
    pub fn confirm_migration_with_review(
        &self,
        store: &mut Store,
        confirmed: &str,
        review: impl FnOnce(&MigrationReview) -> Result<()>,
    ) -> Result<Value> {
        let _lock = self.try_hold()?;
        let mut keys = self.keys(store)?;
        if keys.group.is_some() {
            return Err(scope_error("This device already pinned a sync group"));
        }
        if self.git.is_repo() {
            self.fetch_refs()?;
            if self.git.divergence().is_ok_and(|d| d.behind > 0) {
                let remote_auth = self.read_remote_history()?;
                let trusted = store.sync_trust()?;
                if !matches!(remote_auth.origin(), 2 | 3) || !remote_auth.matches_legacy(&trusted) {
                    return Err(scope_error(
                        "Migration does not match the trusted legacy devices",
                    ));
                }
                self.merge_fetched()?;
            }
        }
        self.ensure_dirs()?;
        let auth = self.read_history()?;
        let trusted = store.sync_trust()?;
        if !matches!(auth.origin(), 2 | 3) || !auth.matches_legacy(&trusted) {
            return Err(scope_error(
                "Migration does not match the trusted legacy devices",
            ));
        }
        // Compare with genesis, not the current format 4 policy. Later
        // owner-signed scope changes may legitimately have a new author.
        if !auth
            .initial_scopes()
            .succeeds(&self.read_index(&keys)?.scopes)
        {
            return Err(scope_error(
                "Migration changed or rolled back a pinned format 3 project controller or scope",
            ));
        }
        auth.require_member(&keys)?;
        keys.group = Some(auth.root().to_owned());
        keys.anchor = Some(auth.head().to_owned());
        // Check the proposed pin against the complete snapshot and the old
        // local counters before persisting it. A bad checkout must leave
        // this device able to retry confirmation with its legacy identity.
        let checked = self
            .check_version(store, &keys, false, &BTreeSet::new(), MARKER_VERSION)?
            .require_clean()?;
        pairing::compare(&code(auth.root()), confirmed)?;
        self.decode(&keys, &checked)?;
        review(&checked.migration_review(&auth))?;
        store.audit("sync_migrate", "confirmed signed device history", "human")?;
        store.set_sync_keys(keys.to_value())?;
        self.check(store, true, &BTreeSet::new())?.require_clean()?;
        Ok(json!({"confirmed":true, "role":auth.devices[&keys.machine_id].role}))
    }

    pub(super) fn commit_control(
        &self,
        store: &mut Store,
        keys: &Keys,
        checked: &Checked,
        action: &str,
        old: BTreeMap<String, String>,
    ) -> Result<Value> {
        let wrote = Wrote {
            written: old.len(),
            reencrypted_for_new_recipients: action == "sync_scope",
            counter: self.stage_control(keys, checked, old)?,
            ..Wrote::default()
        };
        if action == "sync_migrate" {
            store.set_sync_keys(keys.to_value())?;
        }
        let prepared = self.prepare_control(store, Some(action));
        self.flush_control_audit(store)?;
        if let Some(staged) = prepared? {
            let result = self.deliver(&staged);
            self.flush_control_audit(store)?;
            return Ok(result);
        }
        if action != "sync_migrate" {
            let auth = checked
                .authority
                .as_ref()
                .ok_or_else(authority::owner_required)?;
            let change = control::AccessChange::from_history(auth)?;
            store.audit(change.key().0, &json!(change).to_string(), "human")?;
        }
        self.finish_transition(keys)?;
        self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let staged = self.commit_push(store, Some(action), wrote)?;
        let mut result = self.deliver(&staged);
        if action != "sync_migrate" {
            result["delivered"] = json!(true);
            result["pending"] = json!(false);
            result["discarded"] = json!(false);
        }
        Ok(result)
    }

    pub(super) fn stage_control(
        &self,
        keys: &Keys,
        checked: &Checked,
        old: BTreeMap<String, String>,
    ) -> Result<u64> {
        self.stage_control_with_void(keys, checked, old, None, None)
    }

    /// Stage a control transition (normal access change or planned `Void`) in
    /// one atomic index write. When `replace_pending` is provided, replacing an
    /// existing pending control transition with its `Void` and persisting the
    /// tracked canceling entry happen in that same index write.
    pub(super) fn stage_control_with_void(
        &self,
        keys: &Keys,
        checked: &Checked,
        old: BTreeMap<String, String>,
        void: Option<control::VoidPlan>,
        replace_pending: Option<(control::AccessChange, Vec<control::AbandonedHead>)>,
    ) -> Result<u64> {
        let mut idx = self.read_index(keys)?;
        let replacing_superseded = void.is_some()
            && idx
                .transition
                .as_ref()
                .and_then(|t| t.control.as_ref())
                .is_some_and(|p| p.superseded);
        if self.journal_path().exists()
            || (replace_pending.is_none() && !replacing_superseded && idx.transition.is_some())
        {
            return Err(scope_error(
                "Finish the interrupted push before changing sync settings",
            ));
        }
        if let Some((change, heads)) = replace_pending {
            idx.record_discard(change, heads, true, false)?;
        }
        let auth = checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        let counter = checked.next_counter(keys, &idx)?;
        // A disjoint transfer is authorized at exactly the next counter.
        // Signing a different change first would strand the old ciphertext.
        if checked.files.iter().any(|(path, entry)| {
            auth.rotations
                .get(&entry.project)
                .and_then(|r| r.pending(path, entry))
                .is_some_and(|p| p.relay.get(&keys.machine_id) == Some(&counter))
        }) {
            return Err(scope_error(
                "Run vaultos sync push to finish a pending project transfer before changing sync settings",
            ));
        }
        let files = checked
            .files
            .iter()
            .map(|(p, e)| (p.clone(), e.to_json()))
            .collect();
        let signed = checked.sign(keys, counter, files, self.sync_files("records").len());
        self.stage_transition(keys, &mut idx, signed, old, Some(auth), void)?;
        Ok(counter)
    }

    fn stage_transition(
        &self,
        keys: &Keys,
        idx: &mut Index,
        signed: Value,
        old: BTreeMap<String, String>,
        authority: Option<&Authority>,
        void: Option<control::VoidPlan>,
    ) -> Result<()> {
        if serde_json::to_vec_pretty(&signed).map_or(true, |v| v.len() as u64 >= MAX_MANIFEST) {
            return Err(scope_error("Sync manifest too large"));
        }
        // A migration keeps its separate resumable enrollment protocol.
        let control = match authority {
            Some(auth) if !matches!(auth.last_change(), Change::Start { .. }) => {
                self.control_base(void)?
            }
            _ => None,
        };
        idx.transition = Some(Transition {
            control,
            signed,
            previous: digest_if_present(
                &self
                    .dir("manifests")
                    .join(format!("{}.json", keys.machine_id)),
            )?,
            marker: if authority.is_some() {
                json!({"app":APP, "version":MARKER_VERSION, "generation":hex(&random_array::<16>())})
            } else {
                read_json(&self.dir(MARKER), 1024)?
            },
            prior_history: digest_if_present(&self.dir(AUTHORITY))?,
            history: authority.map(|auth| auth.history.clone()),
            old,
        });
        self.write_index(keys, idx)
    }

    fn rewrap(
        &self,
        keys: &Keys,
        path: &str,
        e: &mut Entry,
        audience: &[&age::x25519::Recipient],
        counter: u64,
        epoch: u64,
    ) -> Result<bool> {
        let Some(opened) = self.decrypt(keys, path, e)? else {
            return Ok(false);
        };
        let encrypted = Self::encrypt(audience, &opened.plain)?;
        let staged = self.data_dir.join("sync-rotation");
        vaultos_core::fs_safe::private_dir(&staged)?;
        e.digest = sha256_hex(&encrypted);
        atomic_write(&staged.join(&e.digest), &encrypted)?;
        e.epoch = epoch;
        e.by.clone_from(&keys.machine_id);
        e.counter = counter;
        Ok(true)
    }

    /// Rewrap the verified remote bytes on a recipient change or an
    /// outstanding scope rotation. This includes files, such as deletion
    /// markers, which may only exist in the checkout.
    pub(super) fn rotate_waiting(
        &self,
        keys: &Keys,
        checked: &mut Checked,
        refresh: bool,
    ) -> Result<usize> {
        let auth = checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        if !refresh && !auth.rotations.values().any(|r| !r.waiting.is_empty()) {
            return Ok(0);
        }
        let mut idx = self.read_index(keys)?;
        let counter = checked.next_counter(keys, &idx)?;
        let recipients = self.recipients(keys, &auth.trusted())?;
        let mut old = BTreeMap::new();
        for (path, entry) in &mut checked.files {
            let tag = entry.project.clone();
            let pending = auth
                .rotations
                .get(&tag)
                .and_then(|r| r.pending(path, entry))
                .is_some_and(|p| {
                    checked.scopes.allows(&tag, &keys.machine_id)
                        || p.relay.get(&keys.machine_id) == Some(&counter)
                });
            if !(pending || refresh && checked.scopes.open(&tag)) {
                continue;
            }
            let audience = checked.scopes.recipients(&tag, &recipients)?;
            let original = entry.digest.clone();
            if self.rewrap(
                keys,
                path,
                entry,
                &audience,
                counter,
                checked.scopes.epoch(&tag),
            )? {
                old.insert(path.clone(), original);
            }
        }
        let written = old.len();
        if written > 0 {
            let files = checked
                .files
                .iter()
                .map(|(p, e)| (p.clone(), e.to_json()))
                .collect();
            let signed = checked.sign(keys, counter, files, self.sync_files("records").len());
            self.stage_transition(keys, &mut idx, signed, old, None, None)?;
            self.finish_transition(keys)?;
        }
        Ok(written)
    }

    pub(super) fn finish_transition(&self, keys: &Keys) -> Result<()> {
        self.apply_transition(keys, self)
    }

    pub(super) fn apply_transition(&self, keys: &Keys, source: &Sync) -> Result<()> {
        let mut idx = self.read_index(keys)?;
        let Some(t) = idx.transition.take() else {
            return Ok(());
        };
        // Git control changes run in their private checkout. Until remote
        // receipt, the live checkout and its rollback pins stay at the base.
        if t.control.is_some() {
            return Ok(());
        }
        // Recovery can run before the normal version check, including on
        // either side of the migration's marker write. Recheck path safety.
        match read_json(&self.dir(MARKER), 1024)?["version"].as_u64() {
            Some(v @ (2 | 3)) if t.old.is_empty() => self.ensure_version(v)?,
            _ => self.ensure_dirs()?,
        }
        let manifest = &t.signed["manifest"];
        let next = Accepted::parse(&keys.machine_id, manifest).map_err(scope_error)?;
        let auth = match &t.history {
            Some(history) => {
                let auth = history.clone().verify()?;
                let path = self.dir(AUTHORITY);
                if digest_if_present(&path)? != t.prior_history
                    && read_json(&path, MAX_MANIFEST)? != json!(history)
                {
                    return Err(scope_error(
                        "Device history changed during interrupted rotation",
                    ));
                }
                auth
            }
            None => self.read_history()?,
        };
        auth.verify_pin(keys, &idx)?;
        if next.authority.as_deref() != Some(auth.head()) || next.scopes != auth.scopes {
            return Err(scope_error("Invalid pending sync update"));
        }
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
        let staged = source.data_dir.join("sync-rotation");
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
        if let Some(history) = &t.history {
            if idx.recipients_hash.is_none() {
                idx.recipients_hash = Some(file_digest(&self.dir("recipients.txt"))?);
            }
            write_json(&self.dir(AUTHORITY), history)?;
            self.finish_membership(&auth, &mut idx)?;
        }
        idx.authority = next.authority;
        write_json(&target, &t.signed)?;
        write_json(&self.dir(MARKER), &t.marker)?;
        idx.last_push = Some(LastPush {
            counter: next.counter,
            at: next.pushed_at.clone(),
        });
        idx.sync_version = Some(MARKER_VERSION);
        idx.scopes = next.scopes;
        idx.unverified_pull = None;
        idx.seen_manifests.insert(
            next.id,
            Seen {
                counter: next.counter,
                hash: next.hash,
                at: next.pushed_at,
            },
        );
        self.write_index(keys, &mut idx)?;
        if self.data_dir == source.data_dir {
            t.clear_rotation(source);
        }
        Ok(())
    }
}

impl Transition {
    pub(super) fn control_history(&self) -> Result<Authority> {
        self.history
            .clone()
            .ok_or_else(|| scope_error("Missing pending device history"))?
            .verify()
    }

    pub(super) fn rebind_to(&mut self, stage: &Sync, machine_id: &str) -> Result<()> {
        self.prior_history = digest_if_present(&stage.dir(AUTHORITY))?;
        self.previous =
            digest_if_present(&stage.dir("manifests").join(format!("{machine_id}.json")))?;
        Ok(())
    }

    pub(super) fn clear_rotation(&self, source: &Sync) {
        let staged = source.data_dir.join("sync-rotation");
        for rel in self.old.keys() {
            let digest = str_of(&self.signed["manifest"]["files"][rel], "digest");
            if is_hex(digest, 64) {
                let _ = std::fs::remove_file(staged.join(digest));
            }
        }
    }
}

/// Verified roles and project counts presented before pinning a migration.
#[derive(Clone, Debug)]
pub struct MigrationReview {
    summary: String,
    owners: BTreeSet<String>,
    devices: BTreeMap<String, String>,
}

impl MigrationReview {
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Match an explicit noninteractive owner list (device ids or unique
    /// labels) against the exact set of proposed owners.
    pub fn verify_owners(&self, expected: &[String]) -> Result<()> {
        if expected.is_empty() {
            return Err(scope_error(
                "Specify the reviewed owners with --owners ID,...",
            ));
        }
        let mut ids = BTreeSet::new();
        for item in expected {
            let item = item.trim();
            let mut matches = self
                .devices
                .iter()
                .filter(|(id, label)| item == id.as_str() || item == label.as_str());
            let Some((id, _)) = matches.next() else {
                return Err(scope_error(
                    "Unknown device in --owners. Review the proposed owners and specify their ids",
                ));
            };
            if matches.next().is_some() || !ids.insert(id.clone()) {
                return Err(scope_error(
                    "Ambiguous or repeated device in --owners. Specify distinct device ids",
                ));
            }
        }
        if ids != self.owners {
            return Err(scope_error(
                "Reviewed --owners does not match the proposed owners",
            ));
        }
        Ok(())
    }
}

impl Checked {
    fn migration_review(&self, auth: &Authority) -> MigrationReview {
        let owners = auth
            .devices
            .values()
            .filter(|d| d.role == Role::Owner)
            .map(|d| d.id.clone())
            .collect();
        let devices = auth
            .devices
            .values()
            .map(|d| (d.id.clone(), d.label.clone()))
            .collect();
        MigrationReview {
            summary: self.migration_summary(auth),
            owners,
            devices,
        }
    }

    fn migration_summary(&self, auth: &Authority) -> String {
        let devices = |role| {
            let names: Vec<_> = auth
                .devices
                .values()
                .filter(|device| device.role == role)
                .map(|device| format!("{:?} ({})", device.label, device.id))
                .collect();
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            }
        };
        let projects: BTreeSet<_> = self
            .scopes
            .0
            .keys()
            .chain(self.files.values().map(|e| &e.project))
            .collect();
        let open = projects.iter().filter(|tag| self.scopes.open(tag)).count();
        format!(
            "Proposed owners (owner)    {}\nAgent servers (agent-server)    {}\nProject access    {open} open to all, {} restricted",
            devices(Role::Owner),
            devices(Role::AgentServer),
            projects.len() - open,
        )
    }

    pub(super) fn project_names(&self, store: &Store) -> Result<BTreeMap<String, Option<String>>> {
        let mut tags: BTreeMap<_, _> = self
            .scopes
            .0
            .keys()
            .chain(self.files.values().map(|e| &e.project))
            .map(|tag| (tag.clone(), None))
            .collect();
        for p in store.list_projects()? {
            tags.insert(project_tag(&p.id), Some(p.name));
        }
        for tomb in store.tombstones()? {
            tags.entry(tomb_tag(&tomb.reference)?).or_default();
        }
        Ok(tags)
    }

    fn tag(&self, store: &Store, name: &str) -> Result<String> {
        if let Some(tag) = name.strip_prefix("tag:").filter(|tag| is_hex(tag, 64)) {
            if self.project_names(store)?.contains_key(tag) {
                return Ok(tag.to_owned());
            }
            return Err(scope_error("Unknown project tag"));
        }
        if let Ok((pid, _)) = project(store, name) {
            return Ok(project_tag(&pid));
        }
        for tag in [name.to_owned(), project_tag(name)] {
            if self.scopes.0.contains_key(&tag) || self.files.values().any(|e| e.project == tag) {
                return Ok(tag);
            }
        }
        Err(scope_error(
            "Unknown project. Use a name or a tag from vaultos sync scope list",
        ))
    }

    fn scope_info(&self, tag: &str, name: Option<&str>, id: &str) -> Value {
        let s = self.scopes.0.get(tag);
        let members = match s.map(|s| &s.devices) {
            Some(Devices::Only(ids)) => json!(ids),
            _ => json!("all"),
        };
        let waiting = self
            .files
            .values()
            .filter(|e| e.project == tag && e.epoch != self.scopes.epoch(tag))
            .count();
        json!({
            "project": name, "tag": tag, "devices": members,
            "changedBy": s.map(|s| &s.controller), "pendingRotation": waiting,
            "thisDevice": self.scopes.allows(tag, id)
        })
    }

    pub(super) fn next_counter(&self, keys: &Keys, idx: &Index) -> Result<u64> {
        idx.last_push
            .as_ref()
            .map_or(0, |p| p.counter)
            .max(self.latest.get(&keys.machine_id).copied().unwrap_or(0))
            .max(
                idx.seen_manifests
                    .get(&keys.machine_id)
                    .map_or(0, |s| s.counter),
            )
            .checked_add(1)
            .ok_or_else(|| scope_error("Sync counter exhausted"))
    }
}
