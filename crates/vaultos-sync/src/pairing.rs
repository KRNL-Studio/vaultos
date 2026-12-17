//! Out-of-band verification pins a group on the joining device. Until an
//! existing owner also compares its code and signs its device record, a new
//! device can publish only its public request, never records or a recipient.

use super::*;

const REQUEST_CONTEXT: &[u8] = b"vaultos/v4/sync-request/4\0";

impl Keys {
    pub(super) fn identity(&self) -> Value {
        json!({
            "id": self.machine_id,
            "label": self.label,
            "signingPublicKey": self.signing_public(),
            "agePublicKey": self.age_public(),
        })
    }

    fn request(&self) -> Value {
        let mut request = self.identity();
        request["group"] = json!(self.group);
        request["signature"] = json!(self.sign(REQUEST_CONTEXT, &request));
        request
    }
}

fn fingerprint(identity: &Value, group: &str) -> String {
    // A code for the correct public key in a substitute group must not match.
    sha256_hex(
        canonical_json(&json!({
            "group": group, "identity": identity_entry(identity)
        }))
        .as_bytes(),
    )
}

pub(super) fn compare(expected: &str, confirmed: &str) -> Result<()> {
    let plain = |s: &str| {
        s.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_uppercase()
    };
    if plain(expected) != plain(confirmed) {
        return Err(SyncError::plain(
            "The codes do not match. Compare with the code shown on the other device",
        ));
    }
    Ok(())
}

impl Sync {
    pub fn init(&self, store: &mut Store, label: &str) -> Result<Value> {
        self.init_group(store, label, false)
    }

    fn init_group(&self, store: &mut Store, label: &str, require_group: bool) -> Result<Value> {
        let _held = self.try_hold()?;
        validate::text(label, "machine label", 100, false)?;
        if label.contains(char::is_control) {
            return Err(SyncError::plain("Invalid machine label"));
        }
        let fresh = !self.dir(MARKER).exists();
        if require_group && fresh {
            return Err(SyncError::plain("Expected an existing sync repository"));
        }
        self.ensure_dirs()?;
        if store.sync_keys()?.is_some() {
            let keys = self.keys(store)?;
            if fresh || keys.label != label {
                return Err(SyncError::plain("This vault already has a sync identity"));
            }
            return self.identity(store);
        }
        let mut keys = Keys::generate(label);
        keys.activity_start = store.activity_head().ok();
        let auth = if fresh {
            let mut auth = Authority::default();
            auth.append(
                &keys,
                Change::Start {
                    from: MARKER_VERSION,
                    devices: vec![Device::new(&keys.identity(), Role::Owner)?],
                    scopes: Scopes::default(),
                    frozen: BTreeMap::new(),
                    retired: BTreeMap::new(),
                },
            )?;
            keys.anchor = Some(auth.head().to_owned());
            auth
        } else {
            self.read_history()?
        };
        keys.group = Some(auth.root().to_owned());
        if self.index_path().exists() {
            std::fs::rename(
                self.index_path(),
                self.data_dir.join("sync-index.before-enrolment.json"),
            )
            .map_err(|e| SyncError::plain(format!("cannot set aside the old sync index: {e}")))?;
        }
        self.set_aside_activity()?;
        store.set_sync_keys(keys.to_value())?;
        if fresh {
            write_json(&self.dir(AUTHORITY), &auth.history)?;
            self.write_recipients(&auth)?;
        }
        write_json(&self.machine(&keys.machine_id), &keys.request())?;
        self.identity(store)
    }

    fn machine(&self, id: &str) -> PathBuf {
        self.dir("machines").join(format!("{id}.json"))
    }

    fn parse_request(id: &str, group: &str, mut file: Value) -> Result<Value> {
        let invalid = || SyncError::plain("Invalid or missing pairing request");
        if !is_hex(id, 16) {
            return Err(invalid());
        }
        let signature = file
            .as_object_mut()
            .and_then(|v| v.remove("signature"))
            .ok_or_else(invalid)?;
        let mut identity = Device::new(&file, Role::AgentServer)?.identity();
        identity["group"] = json!(group);
        if id != str_of(&identity, "id")
            || file != identity
            || !verify_signed(
                str_of(&file, "signingPublicKey"),
                REQUEST_CONTEXT,
                &file,
                signature.as_str().unwrap_or_default(),
            )
        {
            return Err(invalid());
        }
        Ok(identity_entry(&file))
    }

    fn request(&self, id: &str, group: &str) -> Result<Value> {
        let invalid = || SyncError::plain("Invalid or missing pairing request");
        let file = read_json(&self.machine(id), MAX_SMALL).map_err(|_| invalid())?;
        Self::parse_request(id, group, file)
    }

    pub fn identity(&self, store: &Store) -> Result<Value> {
        let keys = self.keys(store)?;
        let mut out = keys.identity();
        let Some(group) = &keys.group else {
            return Err(SyncError::new(
                "UNSUPPORTED_REPOSITORY",
                "Run vaultos sync migrate first",
            ));
        };
        let auth = self.read_history()?;
        if auth.root() != group {
            return Err(SyncError::new("SIGNATURE_INVALID", "Sync group changed"));
        }
        if keys.anchor.is_some() {
            auth.verify_pin(&keys, &self.read_index(&keys)?)?;
            out["role"] = json!(auth.devices.get(&keys.machine_id).map(|d| d.role));
            if auth.origin() < MARKER_VERSION && auth.starter() == keys.machine_id {
                // The initiator can show the code again after an interrupted delivery.
                out["migrationCode"] = json!(code(auth.root()));
            }
        }
        let fp = fingerprint(&out, group);
        out["code"] = json!(code(&fp));
        out["fingerprint"] = json!(fp);
        out["group"] = json!(group);
        Ok(out)
    }

    /// Local, verified progress for the headless setup command. An admission
    /// pin alone is insufficient. The first verified pull also records the
    /// recipient list in the authenticated index.
    pub fn server_info(&self, store: &Store) -> Result<Value> {
        let _held = self.try_hold()?;
        let mut info = json!({
            "repo": self.repo,
            "autoSync": store.settings()?.get("autoSync").is_some_and(|a| a["enabled"] == true),
        });
        if store.sync_keys()?.is_some() {
            let keys = self.keys(store)?;
            info["identity"] = self.identity(store)?;
            info["needsSponsor"] = json!(keys.anchor.is_none());
            info["synced"] = json!(self.read_index(&keys)?.recipients_hash.is_some());
        }
        Ok(info)
    }

    /// Resume between cloning an existing group and saving our identity.
    /// Never repoint a checkout or bootstrap an owner on the server.
    pub fn join_server(&self, store: &mut Store, url: &str, label: &str) -> Result<()> {
        if !self.git.is_repo() {
            self.prepare_pairing(store, url, label, true)?;
        } else {
            let url = git::validate_url(url).map_err(SyncError::plain)?;
            if !self.git.matches_origin(url) || !self.dir(MARKER).is_file() {
                return Err(SyncError::plain(
                    "Expected the existing sync group at the same Git address",
                ));
            }
            self.git.ensure_author().map_err(SyncError::plain)?;
            self.init_group(store, label, true)?;
        }
        Ok(())
    }

    /// init saves the secret keys before writing the signed public request.
    /// Recover just that missing file after interruption, never an existing
    /// request, a retired device, or a member of the group.
    pub fn resume_request(&self, store: &Store) -> Result<()> {
        let _held = self.try_hold()?;
        let keys = self.keys(store)?;
        let file = self.machine(&keys.machine_id);
        if regular_file(&file, true, MAX_SMALL)?.is_none() {
            let auth = self.read_history()?;
            if keys.group.as_deref() != Some(auth.root())
                || auth.retired.contains_key(&keys.machine_id)
                || auth.devices.contains_key(&keys.machine_id)
            {
                return Err(SyncError::plain("This device cannot request pairing"));
            }
            write_json(&file, &keys.request())?;
        }
        Ok(())
    }

    pub fn setup(&self, store: &mut Store, url: &str, label: &str) -> Result<Value> {
        self.prepare_pairing(store, url, label, false)
    }

    /// Supplying a sponsor's id or code means joining an existing group.
    /// An empty remote must never turn that into a first-owner data push.
    pub fn prepare_pairing(
        &self,
        store: &mut Store,
        url: &str,
        label: &str,
        require_group: bool,
    ) -> Result<Value> {
        validate::text(label, "machine label", 100, false)?;
        if store.sync_keys()?.is_some() {
            return Err(SyncError::plain("This vault already has a sync identity"));
        }
        let joined = git::prepare(&self.repo, url, require_group).map_err(SyncError::plain)?;
        let identity = self.init_group(store, label, joined || require_group)?;
        Ok(json!({ "joined": joined, "identity": identity }))
    }

    fn remote_request(&self, id: &str, group: &str) -> Result<Value> {
        let bytes = self
            .git
            .remote_file(&format!("machines/{id}.json"), MAX_SMALL as usize)
            .map_err(|_| SyncError::plain("Invalid or missing pairing request"))?;
        let file: Value = serde_json::from_slice(&bytes)
            .map_err(|_| SyncError::plain("Invalid or missing pairing request"))?;
        Self::parse_request(id, group, file)
    }

    fn remote_is_ahead(&self) -> bool {
        self.git.is_repo()
            && self.git.remote_head().is_some()
            && self.git.divergence().is_ok_and(|d| d.behind > 0)
    }

    /// On a new device show only possible sponsors. On an owner show
    /// self-signed requests. Neither a label nor a request grants access.
    pub fn pending(&self, store: &Store) -> Result<Value> {
        let keys = self.keys(store)?;
        self.ensure_dirs()?;
        let from_remote = self.remote_is_ahead();
        let auth = if from_remote {
            self.read_remote_history()?
        } else {
            self.read_history()?
        };
        let mut out = Vec::new();
        let mut show = |entry: Value| {
            out.push(json!({
                "id": entry["id"], "label": entry["label"],
                "code": code(&fingerprint(&entry, auth.root())),
            }));
        };
        let joining = keys.anchor.is_none();
        if joining {
            for device in auth
                .devices
                .values()
                .filter(|d| d.role == Role::Owner && d.id != keys.machine_id)
            {
                show(device.identity());
            }
        } else {
            auth.verify_pin(&keys, &self.read_index(&keys)?)?;
            if auth.require_owner(&keys.machine_id).is_ok() {
                let files = if from_remote {
                    self.git
                        .remote_list_dir("machines")
                        .map_err(SyncError::plain)?
                        .into_iter()
                        .filter(|f| sync_file(&format!("machines/{f}")))
                        .collect()
                } else {
                    self.sync_files("machines")
                };
                for file in files {
                    let id = &file[..16];
                    if !auth.devices.contains_key(id) && !auth.retired.contains_key(id) {
                        let req = if from_remote {
                            self.remote_request(id, auth.root())
                        } else {
                            self.request(id, auth.root())
                        };
                        if let Ok(entry) = req {
                            show(entry);
                        }
                    }
                }
            }
        }
        Ok(json!({ "pending": out, "joining": joining,
            "awaitingApproval": !joining && !auth.devices.contains_key(&keys.machine_id) }))
    }

    /// A guided server setup collects the code before stopping the service.
    /// Use it to select a unique sponsor without prompting while stopped.
    /// approve_role verifies the code against the current signed record again.
    pub fn sponsor_for_code(waiting: &Value, confirmed: &str) -> Option<String> {
        let mut matches = waiting["pending"].as_array()?.iter().filter_map(|device| {
            compare(device["code"].as_str()?, confirmed).ok()?;
            device["id"].as_str()
        });
        let id = matches.next()?;
        matches.next().is_none().then(|| id.to_owned())
    }

    /// Check the request before offering any scope changes. Admission
    /// repeats this check, so a substituted file never inherits approval.
    pub fn verify_request(&self, store: &Store, id: &str, confirmed: &str) -> Result<()> {
        let keys = self.keys(store)?;
        let from_remote = self.remote_is_ahead();
        let auth = if from_remote {
            let remote = self.read_remote_history()?;
            remote.verify_pin(&keys, &self.read_index(&keys)?)?;
            remote
        } else {
            self.authority(&keys)?
        };
        auth.require_member(&keys)?;
        auth.require_owner(&keys.machine_id)?;
        if auth.devices.contains_key(id) || auth.retired.contains_key(id) {
            return Err(SyncError::plain("This device is not awaiting pairing"));
        }
        let identity = if from_remote {
            self.remote_request(id, auth.root())?
        } else {
            self.request(id, auth.root())?
        };
        compare(&code(&fingerprint(&identity, auth.root())), confirmed)
    }

    /// Compare the code at the point of use, including the group hash.
    /// A joining device can only pin an existing owner. No signing decision
    /// is delegated to the joining device or to a renderer.
    pub fn approve(&self, store: &mut Store, id: &str, confirmed: &str) -> Result<Value> {
        self.approve_role(store, id, confirmed, Role::AgentServer)
    }

    pub fn approve_role(
        &self,
        store: &mut Store,
        id: &str,
        confirmed: &str,
        role: Role,
    ) -> Result<Value> {
        self.approve_checked(store, id, confirmed, role, None)
    }

    pub(super) fn approve_checked(
        &self,
        store: &mut Store,
        id: &str,
        confirmed: &str,
        role: Role,
        reviewed: Option<&BTreeSet<String>>,
    ) -> Result<Value> {
        let _held = self.try_hold()?;
        let mut keys = self.keys(store)?;
        if keys.anchor.is_some() {
            // A pairing prompt can stay open across many peer pushes.
            // Re-read the signed request and review against the latest state.
            self.refresh_control(store, &keys)?;
        } else if self.git.is_repo() {
            self.fetch_refs()?;
            if self.git.divergence().is_ok_and(|d| d.behind > 0) {
                self.read_remote_history()?;
                self.merge_fetched()?;
            }
        }
        self.ensure_dirs()?;
        let auth = self.read_history()?;
        if keys.group.as_deref() != Some(auth.root()) || id == keys.machine_id {
            return Err(SyncError::plain("Wrong sync group or device"));
        }
        let joining = keys.anchor.is_none();
        let identity = if joining {
            auth.require_owner(id)?;
            auth.devices[id].identity()
        } else {
            auth.verify_pin(&keys, &self.read_index(&keys)?)?;
            auth.require_member(&keys)?;
            auth.require_owner(&keys.machine_id)?;
            self.request(id, auth.root())?
        };
        let fp = fingerprint(&identity, auth.root());
        compare(&code(&fp), confirmed)?;
        if joining {
            keys.anchor = Some(auth.head().to_owned());
            store.set_sync_keys(keys.to_value())?;
            self.remember_admission(&keys, &auth)?;
            store.audit("sync_verify_owner", id, "human")?;
        } else {
            let mut checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
            if let Some(tags) = reviewed {
                if checked
                    .project_names(store)?
                    .keys()
                    .any(|tag| checked.scopes.open(tag) && !tags.contains(tag))
                {
                    return Err(scope_error(
                        "Project access changed during pairing. Review the projects again before approving",
                    ));
                }
            }
            checked
                .authority
                .as_mut()
                .ok_or_else(authority::owner_required)?
                .append(
                    &keys,
                    Change::Pair {
                        device: Device::new(&identity, role)?,
                    },
                )?;
            if !self.git.is_repo() {
                let change = control::AccessChange::Trust {
                    id: id.to_owned(),
                    role,
                };
                store.audit(change.key().0, &json!(change).to_string(), "human")?;
            }
            self.save_membership(&keys, &checked)?;
        }
        let pending = joining || self.read_index(&keys)?.control_pending();
        Ok(json!({ "id": id, "fingerprint": fp, "joining": joining,
            "pending": pending, "delivered": !pending,
            "role": if joining { Role::Owner } else { role } }))
    }

    /// The file must name the same signed request (or sponsor) and a
    /// separately supplied code must still match at the point of approval.
    pub fn trust(
        &self,
        store: &mut Store,
        identity: &Value,
        confirmed: &str,
        role: Role,
    ) -> Result<Value> {
        let device = Device::new(identity, role)?;
        let auth = self.read_history()?;
        compare(&code(&fingerprint(identity, auth.root())), confirmed)?;
        self.approve_role(store, &device.id, confirmed, role)
    }

    pub(super) fn remember_admission(&self, keys: &Keys, auth: &Authority) -> Result<()> {
        let mut idx = self.read_index(keys)?;
        idx.authority = Some(auth.head().to_owned());
        idx.confirmed.extend(auth.removed.keys().cloned());
        self.write_index(keys, &mut idx)
    }

    /// Prior to approval this is the only kind of push. Only the request
    /// file is committed. There is no recipient or data manifest for it.
    pub(super) fn publish_request(&self, store: &Store, keys: &Keys) -> Result<Value> {
        let auth = self.authority(keys)?;
        if auth.retired.contains_key(&keys.machine_id)
            || auth.devices.contains_key(&keys.machine_id)
            || self.request(&keys.machine_id, auth.root())? != keys.identity()
        {
            return Err(SyncError::plain("This device cannot request pairing"));
        }
        if !self.git.is_repo() {
            return Ok(json!({"delivered":false,"pending":true}));
        }
        let file = format!("machines/{}.json", keys.machine_id);
        let commit = self
            .git
            .commit_paths(&[file], "vault sync: pairing request", &[]);
        if !commit.ok {
            return Err(SyncError::new("COMMIT_FAILED", commit.error));
        }
        let pushed = self.git.push();
        if !pushed.ok {
            return Err(SyncError::new(pushed.code, pushed.error));
        }
        if let Some(nudges) = nudge::Targets::verified(self, store) {
            nudges.send();
        }
        Ok(json!({"delivered":true,"pending":true,"written":0}))
    }

    pub fn devices(&self, store: &Store) -> Result<Value> {
        let keys = self.keys(store)?;
        let auth = self.authority(&keys)?;
        let idx = self.read_index(&keys)?;
        let devices: Vec<_> = auth.devices.values().map(|device| {
            let fp = fingerprint(&device.identity(), auth.root());
            json!({
                "id": device.id, "label": device.label, "role": device.role,
                "fingerprint": fp, "code": code(&fp), "thisDevice": device.id == keys.machine_id,
            })
        }).collect();
        let removed: Vec<_> = auth
            .removed
            .iter()
            .map(|(id, r)| {
                json!({
                    "id": id, "label": r.label, "removedOn": r.by_label,
                    "confirmedHere": idx.confirmed.contains(id),
                })
            })
            .collect();
        Ok(json!({ "devices": devices, "removed": removed }))
    }

    fn write_recipients(&self, auth: &Authority) -> Result<()> {
        let text: String = auth
            .devices
            .values()
            .map(|d| format!("# {}\n{}\n", d.label, d.age_public_key))
            .collect();
        if text.len() as u64 > MAX_SMALL {
            return Err(SyncError::plain("Too many sync devices"));
        }
        Ok(atomic_write(&self.dir("recipients.txt"), text.as_bytes())?)
    }

    /// The same authenticated transition that publishes the device change
    /// signs the verified snapshot. Otherwise deleting the only manifest
    /// that saw a retiring device's last push would orphan those files.
    fn save_membership(&self, keys: &Keys, checked: &Checked) -> Result<()> {
        self.stage_control(keys, checked, BTreeMap::new())?;
        self.finish_transition(keys)
    }

    pub(super) fn finish_membership(&self, auth: &Authority, idx: &mut Index) -> Result<()> {
        match auth.last_change() {
            Change::Pair { .. } => {}
            Change::Remove { id, .. } => {
                for dir in ["machines", "manifests", "peers"] {
                    match std::fs::remove_file(self.dir(dir).join(format!("{id}.json"))) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            return Err(SyncError::plain("Cannot remove retired device files"))
                        }
                    }
                }
                idx.seen_manifests.remove(id);
                idx.confirmed.insert(id.clone());
            }
            _ => return Ok(()),
        }
        self.write_recipients(auth)
    }

    /// Assign a role without changing the encryption audience.
    pub fn set_role(&self, store: &mut Store, id: &str, role: Role) -> Result<Value> {
        let _held = self.try_hold()?;
        let keys = self.keys(store)?;
        self.refresh_control(store, &keys)?;
        let mut checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let auth = checked
            .authority
            .as_mut()
            .ok_or_else(authority::owner_required)?;
        auth.require_owner(&keys.machine_id)?;
        if !auth.devices.contains_key(id) {
            return Err(SyncError::plain(
                "Use a device id from vaultos sync devices",
            ));
        }
        auth.append(
            &keys,
            Change::Role {
                id: id.to_owned(),
                role,
            },
        )?;
        self.commit_control(store, &keys, &checked, "sync_role", BTreeMap::new())
    }

    /// Only an owner may authorize a removal. Other devices can acknowledge
    /// the signed removal locally without signing any group changes.
    pub fn untrust(&self, store: &mut Store, id: &str) -> Result<Value> {
        let _held = self.try_hold()?;
        self.remove_or_confirm(store, id)
    }

    fn remove_or_confirm(&self, store: &mut Store, id: &str) -> Result<Value> {
        let keys = self.keys(store)?;
        let reconciled = self.reconcile_control(&keys, control::Intent::Publish);
        self.flush_control_audit(store)?;
        reconciled?;
        if !is_hex(id, 16) || id == keys.machine_id {
            return Err(SyncError::plain(
                "Specify another device's id from vaultos sync devices",
            ));
        }
        let mut auth = self.authority(&keys)?;
        auth.require_member(&keys)?;
        if let Some(r) = auth.removed.get(id) {
            let mut idx = self.read_index(&keys)?;
            idx.confirmed.insert(id.to_owned());
            idx.seen_manifests.remove(id);
            idx.clear_discard_removal(id, &auth)?;
            idx.authority = Some(auth.head().to_owned());
            self.write_index(&keys, &mut idx)?;
            store.audit("sync_confirm_removal", id, "human")?;
            return Ok(
                json!({"id":id, "label":r.label, "removed":true, "delivered":true, "pending":false, "confirmedRemovalFrom":r.by_label}),
            );
        }
        // When verify-before-move leaves the checkout untouched because a peer's
        // removal on the remote awaits confirmation, inspect the fetched remote
        // history directly so confirming it does not require moving HEAD first.
        if self.remote_is_ahead() {
            let remote_auth = self.read_remote_history()?;
            let mut idx = self.read_index(&keys)?;
            remote_auth.verify_pin(&keys, &idx)?;
            remote_auth.require_member(&keys)?;
            if let Some(r) = remote_auth.removed.get(id) {
                idx.confirmed.insert(id.to_owned());
                idx.seen_manifests.remove(id);
                idx.clear_remote_confirmed_removal(id);
                self.write_index(&keys, &mut idx)?;
                store.audit("sync_confirm_removal", id, "human")?;
                return Ok(
                    json!({"id":id, "label":r.label, "removed":true, "delivered":true, "pending":false, "confirmedRemovalFrom":r.by_label}),
                );
            }
        }
        auth.require_owner(&keys.machine_id)?;
        let label = auth
            .devices
            .get(id)
            .ok_or_else(|| SyncError::plain("No device with that id"))?
            .label
            .clone();
        self.recover_push(store)?;
        let mut checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        if checked.files.iter().any(|(path, entry)| {
            auth.rotations
                .get(&entry.project)
                .is_some_and(|r| r.needs_holder(path, entry, id))
        }) {
            return Err(scope_error(
                "Finish pending project rotations before removing a previous recipient",
            ));
        }
        if checked.needed_writers.contains(id) {
            return Err(scope_error(
                "Have a current recipient pull and push the transferred project before removing its last writer",
            ));
        }
        let last = checked.latest.remove(id).unwrap_or_default();
        auth.append(
            &keys,
            Change::Remove {
                id: id.to_owned(),
                last,
            },
        )?;
        checked.retired.insert(id.to_owned(), last);
        checked.frozen.remove(id);
        checked.authority = Some(auth);
        if !self.git.is_repo() {
            let change = control::AccessChange::Remove { id: id.to_owned() };
            store.audit(change.key().0, &json!(change).to_string(), "human")?;
        }
        self.save_membership(&keys, &checked)?;
        let pending = self.read_index(&keys)?.control_pending();
        Ok(
            json!({"id":id, "label":label, "removed":!pending, "pending":pending, "delivered":!pending, "discarded":false, "confirmedRemovalFrom":null}),
        )
    }

    pub fn untrust_remote(&self, store: &mut Store, id: &str) -> Result<Value> {
        let _held = self.try_hold()?;
        let fetch_error = if self.git.is_repo() {
            self.commit_leftovers(store)?;
            self.fetch_and_prepare(store).err().map(|e| e.message)
        } else {
            None
        };
        let mut out = self.remove_or_confirm(store, id)?;
        if out["confirmedRemovalFrom"].is_null() {
            let staged = self.stage_push(store, Some("vault sync: removed device"))?;
            out["push"] = self.deliver(&staged);
            self.flush_control_audit(store)?;
            if self.git.is_repo() {
                let delivered = out["push"]["delivered"] == true;
                let discarded = out["push"]["discarded"] == true;
                out["removed"] = json!(delivered);
                out["delivered"] = json!(delivered);
                out["pending"] = json!(!delivered && !discarded);
                out["discarded"] = json!(discarded);
            }
        }
        if let Some(e) = fetch_error {
            out["fetchError"] = json!(e);
        }
        Ok(out)
    }
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::AgentServer => "agent-server",
        }
    }
}
