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
        let signed = match self.activity_head(auth, device, previous) {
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
        if previous == Some(h) || !problems.is_empty() {
            return Ok(false);
        }
        let skew = ms(&h.at).is_some_and(|t| (now_ms() - t).abs() > SKEW_MS);
        let state = archive
            .received
            .entry(device.id.clone())
            .or_insert_with(|| Receipt {
                signed: signed.clone(),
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
        let mut archive = Archive::load(&self.data_dir, keys)?;
        let index = self.read_index(keys)?;
        let mut warnings = Vec::new();
        let mut changed = false;
        for device in auth.devices.values().filter(|d| d.id != keys.machine_id) {
            let mut problems = Vec::new();
            match self.receive_device(keys, auth, device, &mut archive, &mut problems) {
                Ok(saved) => changed |= saved,
                Err(p) => problems.insert(0, p),
            }
            if let Some(receipt) = archive.received.get(&device.id) {
                problems.extend(
                    receipt
                        .signed
                        .head
                        .stalled(index.seen_manifests.get(&device.id)),
                );
            } else if problems.is_empty() {
                problems.extend(missing_report(index.seen_manifests.get(&device.id)));
            }
            if problems.is_empty() {
                changed |= archive.problems.remove(&device.id).is_some();
            } else if archive.problems.get(&device.id) != Some(&problems) {
                archive.problems.insert(device.id.clone(), problems.clone());
                changed = true;
            }
            if let Some(receipt) = archive.received.get(&device.id) {
                problems.extend(receipt.restarts.iter().map(Restart::problem));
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
        Ok(warnings)
    }

    pub(crate) fn receive_activity(&self, keys: &Keys, auth: &Authority) -> Vec<Problem> {
        self.receive(keys, auth)
            .unwrap_or_else(|_| vec![checkpoint_issue()])
    }
}
