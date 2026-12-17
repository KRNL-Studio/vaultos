//! Receipts live outside Git and outside the mandatory sync index. Store
//! each original, owner-encrypted segment once. A sealed directory pins the
//! certified audit key, accepted watermark and exact ciphertext digests even
//! after the sender rolls its window or leaves the group.
use super::*;
use vaultos_core::crypto::{open_raw, seal_raw};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Receipt {
    pub signed: SignedHead,
    #[serde(default)]
    pub observed_authority: Option<String>,
    pub parts: Vec<Part>,
    // Kept for receipt files saved before range-aware coverage reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<Problem>,
    #[serde(default)]
    pub gaps: Vec<Gap>,
    #[serde(default)]
    pub restarts: Vec<Restart>,
    pub excluded: u64,
    pub skew: bool,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Archive {
    pub received: BTreeMap<String, Receipt>,
    pub published: Option<SignedHead>,
    #[serde(default)]
    pub published_commit: Option<String>,
    #[serde(default)]
    pub lost: bool,
    #[serde(default)]
    pub reports: BTreeMap<String, Progress>,
    #[serde(default)]
    pub acknowledged: BTreeMap<String, Vec<Restart>>,
    #[serde(default, deserialize_with = "read_problems")]
    pub problems: BTreeMap<String, Vec<Problem>>,
}

fn read_problems<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<BTreeMap<String, Vec<Problem>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum History {
        One(Problem),
        Several(Vec<Problem>),
    }
    Ok(BTreeMap::<String, History>::deserialize(de)?
        .into_iter()
        .map(|(id, h)| {
            (
                id,
                match h {
                    History::One(p) => vec![p],
                    History::Several(ps) => ps,
                },
            )
        })
        .collect())
}

impl Receipt {
    pub fn coverage(&self) -> Vec<Gap> {
        let mut gaps = self.gaps.clone();
        if let Some(p) = &self.gap {
            let next = self.parts.iter().find(|part| part.first > p.from);
            gaps.push(Gap {
                from: p.from,
                to: next.map_or(p.from, |part| part.first - 1),
                message: p.message.clone(),
            });
        }
        gaps
    }
}

impl Archive {
    pub(super) fn restart_problems(&self, id: &str, restarts: &[Restart]) -> Vec<Problem> {
        restarts
            .iter()
            .filter(|r| !self.acknowledged.get(id).is_some_and(|ack| ack.contains(r)))
            .map(Restart::problem)
            .collect()
    }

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

pub(super) fn missing_archive() -> Problem {
    Problem::new(1, "The private activity archive was lost. Restore a trusted backup to recover earlier receipts, including removed devices")
}

fn checkpoint_issue() -> Problem {
    Problem::new(1, "The private activity archive could not be read or saved")
}

impl Sync {
    /// Human owner only. Remember the exact authenticated boundary on
    /// this owner, without advancing any receipt or hiding other problems.
    pub fn acknowledge_restart(&self, store: &Store, device: &str, entry: u64) -> Result<Value> {
        let _guard = self.try_hold()?;
        let keys = self.keys(store)?;
        let auth = self.authority(&keys)?;
        auth.require_owner(&keys.machine_id)?;
        let mut archive = self.activity_archive(&keys, false)?;
        let invalid =
            || SyncError::plain("No unacknowledged restart at that entry for this device");
        let devices = auth.audit_devices();
        let writer = devices.get(device).ok_or_else(invalid)?;
        let (signed, restarts) = if device == keys.machine_id {
            let published = archive.published.as_ref().ok_or_else(invalid)?;
            (published, &published.head.restarts)
        } else {
            let receipt = archive.received.get(device).ok_or_else(invalid)?;
            (&receipt.signed, &receipt.restarts)
        };
        if !signed.verify(writer, auth.root()) {
            return Err(invalid());
        }
        let boundary = restarts
            .iter()
            .find(|r| r.previous.seq + 1 == entry)
            .ok_or_else(invalid)?;
        let acknowledged = archive.acknowledged.entry(device.to_owned()).or_default();
        if acknowledged.contains(boundary) {
            return Err(invalid());
        }
        acknowledged.push(boundary.clone());
        archive.save(self, &keys)?;
        Ok(json!({"device": device, "acknowledged": entry}))
    }

    // A server can reconstruct its outgoing pin from the signed
    // checkout. Owner history cannot be reconstructed from a rolling
    // window, so preserve the damaged file and persist the loss warning.
    pub(super) fn activity_archive(&self, keys: &Keys, writing: bool) -> Result<Archive> {
        let expected = self.read_index(keys)?.activity_archive_expected;
        let mut archive = match Archive::load(&self.data_dir, keys) {
            Ok(a) => a,
            Err(_) if writing => {
                let file = self.data_dir.join(STATE_FILE);
                let backup = self.data_dir.join(format!(
                    "activity-damaged-{}.enc",
                    hex(&random_array::<8>())
                ));
                std::fs::rename(file, backup).map_err(|_| publish::unavailable())?;
                Archive::default()
            }
            Err(e) => return Err(e),
        };
        archive.lost |= expected && archive.received.is_empty();
        Ok(archive)
    }

    /// A replacement identity cannot authenticate the old receipts. Preserve
    /// both the index and ciphertexts together, without traversing any links.
    pub(crate) fn set_aside_activity(&self) -> Result<()> {
        let backup = self.data_dir.join(format!(
            "activity-before-enrolment-{}",
            hex(&random_array::<8>())
        ));
        for name in [STATE_FILE, CACHE_DIR] {
            let from = self.data_dir.join(name);
            match std::fs::symlink_metadata(&from) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(SyncError::plain("Cannot inspect the old activity archive")),
                Ok(_) => {}
            }
            private_mkdir(&backup)?;
            std::fs::rename(from, backup.join(name))
                .map_err(|_| SyncError::plain("Cannot set aside the old activity archive"))?;
        }
        Ok(())
    }

    pub(super) fn cached_part(&self, part: &Part) -> PathBuf {
        self.data_dir
            .join(CACHE_DIR)
            .join(format!("{}.age", part.digest))
    }

    /// Check every file in the signed window, including ones already
    /// received. A bad checkpoint cannot hide damage to the pinned files.
    pub(super) fn check_parts(&self, h: &Head) -> Vec<Problem> {
        if real_dir(&self.dir(DIR)).is_err() {
            return vec![Problem::new(h.origin.seq + 1, "Unsafe activity directory")];
        }
        h.parts
            .iter()
            .filter_map(|p| p.read(&self.rel(&p.path(&h.device))).err())
            .collect()
    }

    /// Pin only a completely authenticated window. Expected coverage gaps
    /// and signed restart boundaries remain separate from failures.
    fn receive_device(
        &self,
        keys: &Keys,
        auth: &Authority,
        device: &Device,
        archive: &mut Archive,
        problems: &mut Vec<Problem>,
    ) -> std::result::Result<bool, Problem> {
        let old = archive.received.get(&device.id);
        let previous = old.map(|r| &r.signed.head);
        let signed = match self.activity_head(
            auth,
            device,
            previous,
            old.and_then(|r| r.observed_authority.as_deref()),
        ) {
            Ok(Some(s)) => s,
            Ok(None) => return Ok(false),
            Err(p) => {
                if let Some(h) = previous {
                    problems.extend(self.check_parts(h));
                }
                return Err(p);
            }
        };
        let h = &signed.head;
        let anchor = previous.map_or(&h.origin, |p| &p.through);
        let mut after = Some(anchor.clone());
        let mut expected = anchor.seq + 1;
        let mut gaps = old.map(Receipt::coverage).unwrap_or_default();
        let mut excluded = old.map_or(0, |r| r.excluded);
        let mut added = Vec::new();
        let owner_at = |seq, authority: &str| {
            auth.owner_at(&keys.machine_id, authority)
                .ok_or_else(|| Problem::new(seq, "Unknown activity recipient history"))
        };
        if let Some(expired) = &h.expired {
            if expected <= expired.through {
                if owner_at(expected, &expired.authority)? {
                    gaps.push(Gap {
                        from: expected,
                        to: expired.through,
                        message: "Outside the retained activity window".into(),
                    });
                } else {
                    excluded += expired.through - expected + 1;
                }
                after = None;
                expected = expired.through + 1;
            }
        }
        for (index, part) in h.parts.iter().enumerate() {
            let bytes = match part.read(&self.rel(&part.path(&device.id))) {
                Ok(bytes) => bytes,
                Err(p) => {
                    problems.push(p);
                    expected = expected.max(part.last + 1);
                    after = None;
                    continue;
                }
            };
            if part.last < expected {
                continue;
            }
            let next = expected;
            expected = part.last + 1;
            if !owner_at(part.first, &part.authority)? {
                // Owner-signed membership history excludes these ranges.
                excluded += part.last - next + 1;
                after = None;
                continue;
            }
            let batch = match h.open(keys, part, &bytes, &h.restarts) {
                Ok(Some(batch)) => batch,
                result => {
                    problems.push(result.err().unwrap_or_else(|| {
                        Problem::new(part.first, "This range was not encrypted for this owner")
                    }));
                    after = None;
                    continue;
                }
            };
            if part.first > next {
                // The resume event is inside the audit-signed batch. A
                // missing internal segment is never assumed to be a pause.
                let message = if batch
                    .events
                    .first()
                    .is_some_and(|e| e.action == "share_activity")
                {
                    Some("Activity sharing was paused")
                } else if index == 0 && h.expired.is_none() && h.full_window() {
                    Some("Outside the retained activity window")
                } else {
                    None
                };
                if let Some(message) = message {
                    gaps.push(Gap {
                        from: next,
                        to: part.first - 1,
                        message: message.into(),
                    });
                } else {
                    problems.push(Problem::new(next, "Unexpected gap in the activity chain"));
                }
                after = None;
            }
            let previous_hash = restart_at(&h.restarts, part.first)
                .filter(|r| r.previous.seq + 1 == part.first)
                .map_or(&batch.previous, |r| &r.previous);
            if after.as_ref().is_some_and(|p| p != previous_hash) {
                problems.push(Problem::new(
                    part.first,
                    "The activity chain does not continue the previous segment",
                ));
            }
            after = Some(batch.last);
            if problems.is_empty() {
                let cache = self.data_dir.join(CACHE_DIR);
                vaultos_core::fs_safe::private_dir(&cache).map_err(|_| checkpoint_issue())?;
                atomic_write(&self.cached_part(part), &bytes).map_err(|_| checkpoint_issue())?;
                added.push(part.clone());
            }
        }
        if !problems.is_empty() {
            return Ok(false);
        }
        if previous == Some(h) {
            if let Some(r) = archive.received.get_mut(&device.id) {
                if r.observed_authority.as_deref() != Some(auth.head()) {
                    r.observed_authority = Some(auth.head().into());
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let skew = ms(&h.at).is_some_and(|t| t > now_ms() + SKEW_MS);
        let state = archive
            .received
            .entry(device.id.clone())
            .or_insert_with(|| Receipt {
                signed: signed.clone(),
                observed_authority: None,
                parts: Vec::new(),
                restarts: Vec::new(),
                gap: None,
                gaps: Vec::new(),
                excluded: 0,
                skew: false,
            });
        for r in &h.restarts {
            if !state.restarts.contains(r) {
                state.restarts.push(r.clone());
            }
        }
        state.signed = signed;
        state.observed_authority = Some(auth.head().into());
        state.parts.extend(added);
        state.gap = None;
        state.gaps = gaps;
        state.excluded = excluded;
        state.skew = skew;
        Ok(true)
    }

    fn receive(&self, keys: &Keys, auth: &Authority) -> Result<Vec<Problem>> {
        if auth.require_owner(&keys.machine_id).is_err() {
            return Ok(Vec::new());
        }
        let mut archive = self.activity_archive(keys, true)?;
        let mut index = self.read_index(keys)?;
        let mut warnings = Vec::new();
        if archive.lost {
            warnings.push(missing_archive());
        }
        let mut changed = false;
        for device in auth.devices.values().filter(|d| d.id != keys.machine_id) {
            let mut problems = Vec::new();
            match self.receive_device(keys, auth, device, &mut archive, &mut problems) {
                Ok(saved) => changed |= saved,
                Err(p) => problems.insert(0, p),
            }
            let head = archive.received.get(&device.id).map(|r| &r.signed.head);
            if problems.is_empty() {
                let status =
                    self.progress(device, head, index.seen_manifests.get(&device.id), &archive);
                problems.extend(status.problem);
                if let Some(report) = status.report {
                    if archive.reports.get(&device.id) != Some(&report) {
                        archive.reports.insert(device.id.clone(), report);
                        changed = true;
                    }
                }
            }
            if problems.is_empty() {
                changed |= archive.problems.remove(&device.id).is_some();
            } else if archive.problems.get(&device.id) != Some(&problems) {
                archive.problems.insert(device.id.clone(), problems.clone());
                changed = true;
            }
            if let Some(receipt) = archive.received.get(&device.id) {
                problems.extend(archive.restart_problems(&device.id, &receipt.restarts));
            }
            for mut p in problems {
                p.message = format!(
                    "{} ({}), entry {}. {}",
                    device.label, device.id, p.from, p.message
                );
                warnings.push(p);
            }
        }
        if changed {
            archive.save(self, keys)?;
        }
        if !archive.received.is_empty() && !index.activity_archive_expected {
            index.activity_archive_expected = true;
            self.write_index(keys, &mut index)?;
        }
        Ok(warnings)
    }

    pub(crate) fn receive_activity(&self, keys: &Keys, auth: &Authority) -> Vec<Problem> {
        self.receive(keys, auth)
            .unwrap_or_else(|_| vec![checkpoint_issue()])
    }
}
