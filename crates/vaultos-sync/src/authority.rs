//! The owner-signed device records form one hash chain. Each signature is
//! checked against the roles *before* its change. The encrypted vault pins
//! admission, the MACed index pins progress, and manifests witness a prefix.
//! An ordinary data writer can neither replace the root nor fork a known head.

use super::*;

pub(super) const AUTHORITY: &str = "devices.json";
const CONTEXT: &[u8] = b"vaultos/v4/sync-devices/4\0";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Owner,
    AgentServer,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Device {
    pub id: String,
    pub label: String,
    pub signing_public_key: String,
    pub age_public_key: String,
    pub role: Role,
}

impl Device {
    pub fn new(identity: &Value, role: Role) -> Result<Self> {
        let mut entry = identity_entry(identity);
        entry["role"] = json!(role);
        let device: Self = serde_json::from_value(entry).map_err(|_| invalid())?;
        device.validate()?;
        Ok(device)
    }

    fn validate(&self) -> Result<()> {
        if !is_hex(&self.id, 16)
            || self.label.contains(char::is_control)
            || validate::text(&self.label, "machine label", 100, false).is_err()
            || !self
                .age_public_key
                .parse::<age::x25519::Recipient>()
                .is_ok_and(|k| k.to_string() == self.age_public_key)
            || !unb64_array::<32>(&self.signing_public_key, "key")
                .is_ok_and(|k| b64(&k) == self.signing_public_key)
        {
            return Err(SyncError::plain("Invalid peer identity"));
        }
        Ok(())
    }

    pub fn identity(&self) -> Value {
        identity_entry(&json!(self))
    }

    pub fn matches(&self, keys: &Keys) -> bool {
        self.id == keys.machine_id
            && self.signing_public_key == keys.signing_public()
            && self.age_public_key == keys.age_public()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(super) enum Change {
    Start {
        from: u64,
        devices: Vec<Device>,
        scopes: Scopes,
        frozen: BTreeMap<String, String>,
        retired: BTreeMap<String, u64>,
    },
    Pair {
        device: Device,
    },
    Role {
        id: String,
        role: Role,
    },
    Remove {
        id: String,
        last: u64,
    },
    Scope {
        tag: String,
        devices: scope::Devices,
        rotation: scope::Rotation,
    },
    /// Owner-signed no-op entry that occupies the position of a prepared,
    /// abandoned access change so no peer can accept the withheld entry later.
    Void {
        abandoned: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    previous: String,
    by: String,
    change: Change,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    record: Record,
    signature: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct History(Vec<Signed>);

#[derive(Debug, Default)]
pub(super) struct Authority {
    pub history: History,
    pub devices: BTreeMap<String, Device>,
    pub scopes: Scopes,
    pub frozen: BTreeMap<String, String>,
    pub retired: BTreeMap<String, u64>,
    pub removed: BTreeMap<String, Revocation>,
    pub rotations: BTreeMap<String, scope::Rotation>,
    // Head hashes at which each id was admitted or removed.
    admitted: BTreeMap<String, usize>,
    positions: BTreeMap<String, usize>,
    root: String,
    head: String,
}

fn invalid() -> SyncError {
    SyncError::new("SIGNATURE_INVALID", "Invalid owner-signed device history")
}

pub(super) fn owner_required() -> SyncError {
    SyncError::new(
        "OWNER_REQUIRED",
        "Only an owner device can pair or remove devices, assign roles or change project scopes",
    )
}

impl History {
    pub fn verify(self) -> Result<Authority> {
        if self.0.is_empty() {
            return Err(invalid());
        }
        let mut state = Authority::default();
        for signed in self.0 {
            state.apply(signed)?;
        }
        Ok(state)
    }
}

impl Authority {
    pub fn head(&self) -> &str {
        &self.head
    }

    pub fn previous_head(&self) -> &str {
        &self
            .history
            .0
            .last()
            .expect("verified history")
            .record
            .previous
    }

    pub fn contains_head(&self, head: &str) -> bool {
        self.positions.contains_key(head)
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn last_change(&self) -> &Change {
        &self
            .history
            .0
            .last()
            .expect("verified history")
            .record
            .change
    }

    /// Return the scope policy for `tag` immediately before the final entry in
    /// this verified history, defaulting to `Devices::All` when unrestricted.
    pub fn previous_scope(&self, tag: &str) -> scope::Devices {
        let len = self.history.0.len();
        if len <= 1 {
            return scope::Devices::All;
        }
        for signed in self.history.0[..len - 1].iter().rev() {
            match &signed.record.change {
                Change::Scope {
                    tag: t, devices, ..
                } if t == tag => return devices.clone(),
                Change::Start { scopes, .. } => return scopes.devices_for(tag),
                _ => {}
            }
        }
        scope::Devices::All
    }

    pub fn starter(&self) -> &str {
        &self.history.0[0].record.by
    }

    pub fn matches_legacy(&self, trusted: &Map<String, Value>) -> bool {
        let Change::Start { devices, .. } = &self.history.0[0].record.change else {
            return false;
        };
        devices.len() == trusted.len()
            && devices
                .iter()
                .all(|d| trusted.get(&d.id) == Some(&d.identity()))
    }

    pub fn initial_scopes(&self) -> &Scopes {
        match &self.history.0[0].record.change {
            Change::Start { scopes, .. } => scopes,
            _ => unreachable!("verified genesis"),
        }
    }

    pub fn origin(&self) -> u64 {
        match self.history.0[0].record.change {
            Change::Start { from, .. } => from,
            _ => unreachable!("verified genesis"),
        }
    }

    pub fn require_owner(&self, id: &str) -> Result<()> {
        if self.devices.get(id).is_some_and(|d| d.role == Role::Owner) {
            Ok(())
        } else {
            Err(owner_required())
        }
    }

    /// A publisher cannot select an audience from before its own admission.
    pub(super) fn activity_position(&self, publisher: &str, head: &str) -> Option<usize> {
        let position = *self.positions.get(head)?;
        (*self.admitted.get(publisher)? <= position).then_some(position)
    }

    /// Resolve an audience against a verified prefix of the device history.
    /// An owner added later cannot open segments sealed before admission.
    pub(super) fn owner_at(&self, id: &str, head: &str) -> Option<bool> {
        let end = *self.positions.get(head)?;
        let role =
            self.history.0[..=end]
                .iter()
                .rev()
                .find_map(|signed| match &signed.record.change {
                    Change::Start { devices, .. } => {
                        devices.iter().find(|d| d.id == id).map(|d| d.role)
                    }
                    Change::Pair { device } if device.id == id => Some(device.role),
                    Change::Role { id: target, role } if target == id => Some(*role),
                    Change::Remove { id: target, .. } if target == id => Some(Role::AgentServer),
                    _ => None,
                });
        Some(role == Some(Role::Owner))
    }

    /// Historical signing identities for already archived activity. Removed
    /// devices are never recipients or sources of new traffic.
    pub(super) fn audit_devices(&self) -> BTreeMap<String, Device> {
        let mut all = self.devices.clone();
        for signed in &self.history.0 {
            let devices = match &signed.record.change {
                Change::Start { devices, .. } => devices.as_slice(),
                Change::Pair { device } => std::slice::from_ref(device),
                _ => continue,
            };
            for device in devices {
                if self.removed.contains_key(&device.id) {
                    all.insert(device.id.clone(), device.clone());
                }
            }
        }
        all
    }

    pub fn trusted(&self) -> Map<String, Value> {
        self.devices
            .iter()
            .map(|(id, d)| (id.clone(), d.identity()))
            .collect()
    }

    pub fn verify_pin(&self, keys: &Keys, idx: &Index) -> Result<()> {
        let Some(anchor) = &keys.anchor else {
            return Err(SyncError::new(
                "PAIRING_REQUIRED",
                if keys.group.is_some() {
                    "Compare the owner device's pairing code with vaultos sync pair first"
                } else {
                    "Confirm the migration using vaultos sync migrate --code CODE from the migrating owner"
                },
            ));
        };
        if keys.group.as_deref() != Some(&self.root)
            || !self.positions.contains_key(anchor)
            || idx
                .authority
                .as_ref()
                .is_some_and(|h| !self.positions.contains_key(h))
        {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                "ROLLBACK or fork of the signed device history",
            ));
        }
        if idx
            .abandoned_heads
            .iter()
            .any(|a| self.positions.contains_key(&a.head))
        {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                "ROLLBACK or replay of an abandoned access change",
            ));
        }
        if let Some(d) = self.devices.get(&keys.machine_id) {
            if !d.matches(keys) {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn require_member(&self, keys: &Keys) -> Result<()> {
        if let Some(r) = self.removed.get(&keys.machine_id) {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                format!(
                    "This device was removed from sync on {}. Its local vault keeps its records.",
                    r.by_label
                ),
            ));
        }
        if !self
            .devices
            .get(&keys.machine_id)
            .is_some_and(|d| d.matches(keys))
        {
            return Err(SyncError::new(
                "PAIRING_REQUIRED",
                "Waiting for an owner device to approve this device with vaultos sync pair",
            ));
        }
        Ok(())
    }

    pub fn append(&mut self, keys: &Keys, change: Change) -> Result<()> {
        let record = Record {
            previous: self.head.clone(),
            by: keys.machine_id.clone(),
            change,
        };
        let signature = keys.sign(CONTEXT, &json!(record));
        self.apply(Signed { record, signature })?;
        self.history.check_size()
    }

    fn add(&mut self, device: &Device) -> Result<()> {
        device.validate()?;
        if self.admitted.contains_key(&device.id)
            || self.retired.contains_key(&device.id)
            || self.devices.values().any(|known| {
                known.signing_public_key == device.signing_public_key
                    || known.age_public_key == device.age_public_key
            })
        {
            return Err(SyncError::plain(
                "Device id or key already used in this sync group",
            ));
        }
        self.admitted
            .insert(device.id.clone(), self.history.0.len());
        self.devices.insert(device.id.clone(), device.clone());
        Ok(())
    }

    fn apply(&mut self, signed: Signed) -> Result<()> {
        let record = &signed.record;
        let by = &record.by;
        if record.previous != self.head {
            return Err(invalid());
        }
        let signer = match &record.change {
            Change::Start { devices, .. } if self.head.is_empty() => devices
                .iter()
                .find(|d| d.id == *by && d.role == Role::Owner)
                .ok_or_else(invalid)?,
            Change::Start { .. } => return Err(invalid()),
            _ => {
                self.require_owner(by)?;
                &self.devices[by]
            }
        };
        let value = json!(record);
        if !verify_signed(
            &signer.signing_public_key,
            CONTEXT,
            &value,
            &signed.signature,
        ) {
            return Err(invalid());
        }
        let next = sha256_hex(canonical_json(&value).as_bytes());
        match &record.change {
            Change::Start {
                from,
                devices,
                scopes,
                frozen,
                retired,
            } => {
                if !matches!(from, 2..=4)
                    || (*from == 4
                        && (devices.len() != 1 || !frozen.is_empty() || !retired.is_empty()))
                    || (*from != 3 && !scopes.is_empty())
                {
                    return Err(invalid());
                }
                let owners = scopes.migration_owners(by)?;
                self.retired = retired.clone();
                for d in devices {
                    if (d.role == Role::Owner) != owners.contains(&d.id) {
                        return Err(invalid());
                    }
                    self.add(d)?;
                }
                if !owners.iter().all(|id| self.devices.contains_key(id)) {
                    return Err(invalid());
                }
                scopes.validate_devices(&self.devices)?;
                self.frozen = frozen.clone();
                self.scopes = scopes.clone();
                self.root = next.clone();
            }
            Change::Pair { device } => self.add(device)?,
            Change::Role { id, role } => {
                self.devices.get_mut(id).ok_or_else(invalid)?.role = *role;
            }
            Change::Remove { id, last } => {
                if id == by {
                    return Err(invalid());
                }
                self.scopes.check_removal(id, &Scopes::default())?;
                let device = self.devices.remove(id).ok_or_else(invalid)?;
                self.retired.insert(id.clone(), *last);
                self.removed.insert(
                    id.clone(),
                    Revocation {
                        label: device.label,
                        by: by.clone(),
                        by_label: self.devices[by].label.clone(),
                        last_counter: *last,
                    },
                );
            }
            Change::Scope {
                tag,
                devices,
                rotation,
            } => {
                self.scopes.advance(tag, by, devices.clone())?;
                self.scopes.validate_devices(&self.devices)?;
                self.rotations.insert(tag.clone(), rotation.clone());
            }
            Change::Void { abandoned } => {
                if !is_hex(abandoned, 64) || self.positions.contains_key(abandoned) {
                    return Err(invalid());
                }
            }
        }
        if !self.devices.values().any(|d| d.role == Role::Owner) {
            return Err(SyncError::plain(
                "The last owner cannot be demoted or removed",
            ));
        }
        self.positions.insert(next.clone(), self.history.0.len());
        self.head = next;
        self.history.0.push(signed);
        Ok(())
    }

    // Reconstruct the exact scope snapshot at each referenced prefix in one pass.
    // A server cannot sign a different scope, even with a perfectly valid data key.
    pub fn verify_snapshots(
        &self,
        accepted: &[Accepted],
        idx: &Index,
        problem: &mut impl FnMut(String),
    ) {
        let mut at = BTreeMap::<usize, Vec<&Accepted>>::new();
        for a in accepted {
            let Some(head) = &a.authority else {
                if self.frozen.get(&a.id) != Some(&a.hash) {
                    problem("Mixed sync formats: changed legacy manifest".into());
                }
                continue;
            };
            let Some(&position) = self.positions.get(head) else {
                problem("ROLLBACK or fork of the signed device history".into());
                continue;
            };
            if self
                .admitted
                .get(&a.id)
                .is_none_or(|start| *start > position)
            {
                problem("Manifest predates device approval".into());
            }
            at.entry(position).or_default().push(a);
        }
        let mut scopes = Scopes::default();
        let mut rotations = BTreeMap::new();
        for (i, signed) in self.history.0.iter().enumerate() {
            match &signed.record.change {
                Change::Start { scopes: old, .. } => scopes = old.clone(),
                Change::Scope {
                    tag,
                    devices,
                    rotation,
                } => {
                    if scopes
                        .advance(tag, &signed.record.by, devices.clone())
                        .is_err()
                    {
                        problem("Invalid project scope".into());
                    }
                    rotations.insert(tag.clone(), rotation);
                }
                _ => {}
            }
            for a in at.get(&i).into_iter().flatten() {
                if a.scopes != scopes {
                    problem("Unauthorized project scope change".into());
                }
                for (path, entry) in &a.files {
                    if !a.saw(&entry.by, entry.counter)
                        || (!scopes.authorized(entry)
                            && !rotations
                                .get(&entry.project)
                                .is_some_and(|r| r.permits(path, entry, &scopes)))
                    {
                        problem("Unauthorized file writer or stale project scope".into());
                    }
                }
            }
        }
        if !self.scopes.covers(&idx.scopes) {
            problem("ROLLBACK of project scope".into());
        }
    }

    pub fn authorizes(&self, path: &str, entry: &Entry) -> bool {
        self.scopes.authorized(entry)
            || self
                .rotations
                .get(&entry.project)
                .is_some_and(|r| r.permits(path, entry, &self.scopes))
    }
}

impl History {
    fn check_size(&self) -> Result<()> {
        if serde_json::to_vec_pretty(self).map_or(true, |b| b.len() as u64 >= MAX_MANIFEST) {
            return Err(SyncError::plain("Signed device history too large"));
        }
        Ok(())
    }
}

impl Sync {
    pub(super) fn read_history(&self) -> Result<Authority> {
        let raw = read_json(&self.dir(AUTHORITY), MAX_MANIFEST)?;
        let history: History = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
        // Reject extra fields and alternate interpretations before verifying.
        if raw != json!(history) {
            return Err(invalid());
        }
        history.verify()
    }

    pub(super) fn read_remote_history(&self) -> Result<Authority> {
        let bytes = self
            .git
            .remote_file(AUTHORITY, MAX_MANIFEST as usize)
            .map_err(|_| invalid())?;
        let raw: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let history: History = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
        if raw != json!(history) {
            return Err(invalid());
        }
        history.verify()
    }

    pub(super) fn authority(&self, keys: &Keys) -> Result<Authority> {
        self.ensure_dirs()?;
        let auth = self.read_history()?;
        auth.verify_pin(keys, &self.read_index(keys)?)?;
        Ok(auth)
    }
}
