//! Receipts live outside Git and outside the mandatory sync index. Store
//! each original, owner-encrypted segment once. A sealed directory pins the
//! certified audit key, accepted watermark and exact ciphertext digests even
//! after the sender rolls its window or leaves the group.
use super::*;
use vaultos_core::crypto::{open_raw, seal_raw};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Receipt {
    pub signed: SignedHead,
    pub parts: Vec<Part>,
    pub gap: Option<Problem>,
    pub excluded: u64,
    pub skew: bool,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Archive {
    pub received: BTreeMap<String, Receipt>,
    pub published: Option<SignedHead>,
    pub problems: BTreeMap<String, Problem>,
}

impl Archive {
    pub fn load(dir: &Path, keys: &Keys) -> Result<Self> {
        let file = dir.join(STATE_FILE);
        if regular_file(&file, true, MAX_VAULT_BYTES)?.is_none() {
            return Ok(Self::default());
        }
        let bytes = read_regular(&file, MAX_VAULT_BYTES)?;
        let plain = open_raw(
            &keys.index_key("activity"),
            keys.group.as_deref().unwrap_or_default().as_bytes(),
            &bytes,
        )?;
        serde_json::from_slice(plain.expose())
            .map_err(|_| SyncError::plain("Invalid activity receipts"))
    }

    pub fn save(&self, sync: &Sync, keys: &Keys) -> Result<()> {
        let plain = Zeroizing::new(
            serde_json::to_vec(self)
                .map_err(|_| SyncError::plain("Cannot encode activity receipts"))?,
        );
        let sealed = seal_raw(
            &keys.index_key("activity"),
            keys.group.as_deref().unwrap_or_default().as_bytes(),
            &plain,
        );
        if sealed.len() as u64 > MAX_VAULT_BYTES {
            return Err(SyncError::plain("Activity receipt limit reached"));
        }
        Ok(atomic_write(&sync.data_dir.join(STATE_FILE), &sealed)?)
    }
}

fn checkpoint_issue() -> Problem {
    Problem::new(1, "The private activity archive could not be read or saved")
}

impl Sync {
    pub(super) fn cached_part(&self, part: &Part) -> PathBuf {
        self.data_dir
            .join(CACHE_DIR)
            .join(format!("{}.age", part.digest))
    }

    /// Validate the complete advertised window, even parts already received.
    /// Only authenticated bytes enter the archive. A gap is permanent evidence
    /// and never erases the prefix this owner can still verify.
    fn receive_device(
        &self,
        keys: &Keys,
        auth: &Authority,
        device: &Device,
        archive: &mut Archive,
    ) -> std::result::Result<bool, Problem> {
        let old = archive.received.get(&device.id);
        let previous = old.map(|r| &r.signed.head);
        let Some(signed) = self.activity_head(auth, device, previous)? else {
            return Ok(false);
        };
        let h = &signed.head;
        let anchor = previous.map_or(&h.origin, |p| &p.through);
        let mut after = Some(anchor.clone());
        let mut expected = anchor.seq + 1;
        let mut gap = old.and_then(|r| r.gap.clone());
        let mut excluded = old.map_or(0, |r| r.excluded);
        let mut added = Vec::new();
        for part in &h.parts {
            let bytes = part.read(&self.rel(&part.path(&device.id)))?;
            if part.last < expected {
                continue;
            }
            if part.first > expected {
                gap.get_or_insert_with(|| {
                    Problem::new(
                        expected,
                        "Activity missing during a pause or outside the retained window",
                    )
                });
                after = None;
            }
            expected = part.last + 1;
            let owner = auth
                .owner_at(&keys.machine_id, &part.authority)
                .ok_or_else(|| Problem::new(part.first, "Unknown activity recipient history"))?;
            if !owner {
                // A device joining or promoted later cannot read earlier
                // ranges. Confirm that boundary in the owner-signed history.
                excluded += part.last - part.first + 1;
                after = None;
                continue;
            }
            let signed_batch = h.open(keys, part, &bytes)?.ok_or_else(|| {
                Problem::new(part.first, "This range was not encrypted for this owner")
            })?;
            let b = signed_batch.batch;
            if after.as_ref().is_some_and(|p| p != &b.previous)
                || (b.previous.seq == 0 && b.previous.hash != "0".repeat(64))
            {
                return Err(Problem::new(
                    part.first,
                    "The activity chain does not continue the previous segment",
                ));
            }
            after = Some(b.last);
            let cache = self.data_dir.join(CACHE_DIR);
            vaultos_core::fs_safe::private_dir(&cache).map_err(|_| checkpoint_issue())?;
            atomic_write(&self.cached_part(part), &bytes).map_err(|_| checkpoint_issue())?;
            added.push(part.clone());
        }
        if previous == Some(h) {
            return Ok(false);
        }
        let skew = ms(&h.at).is_some_and(|t| (now_ms() - t).abs() > SKEW_MS);
        let state = archive
            .received
            .entry(device.id.clone())
            .or_insert_with(|| Receipt {
                signed: signed.clone(),
                parts: Vec::new(),
                gap: None,
                excluded: 0,
                skew: false,
            });
        state.signed = signed;
        state.parts.extend(added);
        state.gap = gap;
        state.excluded = excluded;
        state.skew = skew;
        Ok(true)
    }

    fn receive(&self, keys: &Keys, auth: &Authority) -> Result<Vec<Problem>> {
        if auth.require_owner(&keys.machine_id).is_err() {
            return Ok(Vec::new());
        }
        let mut archive = Archive::load(&self.data_dir, keys)?;
        let mut problems = Vec::new();
        let mut changed = false;
        for device in auth.devices.values().filter(|d| d.id != keys.machine_id) {
            let problem = match self.receive_device(keys, auth, device, &mut archive) {
                Ok(saved) => {
                    changed |= saved || archive.problems.contains_key(&device.id);
                    archive.problems.remove(&device.id);
                    archive.received.get(&device.id).and_then(|r| r.gap.clone())
                }
                Err(p) => {
                    changed |= archive.problems.get(&device.id) != Some(&p);
                    archive.problems.insert(device.id.clone(), p.clone());
                    Some(p)
                }
            };
            if let Some(mut p) = problem {
                p.message = format!(
                    "{} ({}), entry {}. {}",
                    device.label, device.id, p.from, p.message
                );
                problems.push(p);
            }
        }
        if changed {
            archive.save(self, keys)?;
        }
        Ok(problems)
    }

    pub(crate) fn receive_activity(&self, keys: &Keys, auth: &Authority) -> Vec<Problem> {
        self.receive(keys, auth)
            .unwrap_or_else(|_| vec![checkpoint_issue()])
    }
}
