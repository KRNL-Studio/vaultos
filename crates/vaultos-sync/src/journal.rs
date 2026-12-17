//! Restore an interrupted push before comparing records. The journal
//! authorizes repair of specific paths, never a review of a partial snapshot.
use super::*;
use vaultos_core::fs_safe::{private_dir, sync_dir};

#[derive(Serialize, Deserialize)]
pub(super) struct Journal {
    format: u64,
    names: BTreeSet<String>,
    // Older journals only authenticated the names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    counter: Option<u64>,
    mac: String,
}

impl Journal {
    fn mac(&self, keys: &Keys) -> String {
        let mut body = json!({"format": FORMAT, "names": self.names});
        if let Some(counter) = self.counter {
            body["counter"] = json!(counter);
        }
        b64(&hmac_sha256(
            &keys.index_key("journal"),
            canonical_json(&body).as_bytes(),
        ))
    }
}

impl Sync {
    pub(super) fn journal_path(&self) -> PathBuf {
        self.data_dir.join(JOURNAL_FILE)
    }

    pub(super) fn read_journal(&self, keys: &Keys) -> Option<Journal> {
        let bytes = read_regular(&self.journal_path(), MAX_MANIFEST).ok()?;
        let j = serde_json::from_slice::<Journal>(&bytes).ok()?;
        let sound = j.format == FORMAT
            && j.mac == j.mac(keys)
            && !j.names.is_empty()
            && j.names.iter().all(|n| {
                (n.starts_with("records/") || n.starts_with("tombstones/")) && sync_file(n)
            });
        sound.then_some(j)
    }

    pub(super) fn write_journal(
        &self,
        keys: &Keys,
        names: &BTreeSet<String>,
        counter: Option<u64>,
    ) -> Result<()> {
        let mut j = Journal {
            format: FORMAT,
            names: names.clone(),
            counter,
            mac: String::new(),
        };
        j.mac = j.mac(keys);
        let bytes = json_bytes(&j)?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err(SyncError::plain("Sync push journal too large"));
        }
        atomic_write(&self.journal_path(), &bytes)?;
        #[cfg(all(test, debug_assertions))]
        vaultos_core::fs_safe::test_io::step("journal_write");
        Ok(())
    }

    /// HEAD usually has all the old bytes. A local folder, a first commit,
    /// or a signed but uncommitted change (including a rotation) may not.
    /// Save just those ciphertexts privately before publishing the journal.
    pub(super) fn begin_push(
        &self,
        keys: &Keys,
        checked: &Checked,
        names: &BTreeSet<String>,
        counter: u64,
    ) -> Result<()> {
        let mut committed = BTreeSet::new();
        if self.git.is_repo() && names.iter().any(|name| checked.files.contains_key(name)) {
            committed = self
                .git
                .tracked_paths(&["records", "tombstones"])
                .map_err(SyncError::plain)?;
            for path in self.git.changed_paths().map_err(SyncError::plain)? {
                committed.remove(&path);
            }
        }
        let saved = self.data_dir.join("sync-push");
        for name in names {
            let Some(entry) = checked.files.get(name) else {
                continue;
            };
            if committed.contains(name) {
                continue;
            }
            private_dir(&saved)?;
            let bytes = read_regular(&self.rel(name), MAX_SYNC_FILE)?;
            if sha256_hex(&bytes) != entry.digest {
                return Err(SyncError::refusal(&["Modified ciphertext".into()]));
            }
            atomic_write(&saved.join(&entry.digest), &bytes)?;
            #[cfg(test)]
            fault::after("backup")?;
        }
        self.write_journal(keys, names, Some(counter))
    }

    pub(super) fn clear_journal(&self) -> Result<()> {
        remove_if_present(&self.journal_path())?;
        let saved = self.data_dir.join("sync-push");
        if saved.exists() && private_dir(&saved).is_ok() {
            for name in list_dir(&saved).into_iter().filter(|n| is_hex(n, 64)) {
                let _ = std::fs::remove_file(saved.join(name));
            }
            let _ = std::fs::remove_dir(saved);
        }
        Ok(())
    }

    pub(super) fn remove_ciphertext(&self, name: &str) -> Result<()> {
        let path = self.rel(name);
        regular_file(&path, true, MAX_SYNC_FILE)?;
        remove_if_present(&path)
    }

    /// A restore can itself be interrupted. Each step either leaves the
    /// existing signed bytes alone or installs a complete, signed original.
    /// Keep the journal and all saved ciphertexts until full verification.
    pub(super) fn recover_push(&self, store: &Store) -> Result<()> {
        // Git runs after the signed snapshot and journal are complete.
        // Check even a clean checkout: a killed commit can leave HEAD.lock
        // after moving the branch. A surviving writer must finish before a
        // new push rewrites any of its files or a pull rebases the branch.
        if self.dir(MARKER).is_file() {
            self.git
                .recover_commit()
                .map_err(|e| SyncError::new("COMMIT_FAILED", e))?;
        }
        if !self.journal_path().exists() {
            return Ok(());
        }
        let keys = self.keys(store)?;
        let Some(j) = self.read_journal(&keys) else {
            return Ok(());
        };
        self.ensure_dirs()?;
        let partial = self.check(store, false, &j.names)?.require_clean()?;
        let latest = partial.latest.get(&keys.machine_id).copied().unwrap_or(0);
        if j.counter.is_none_or(|counter| latest < counter) {
            let legacy = self.restore_files(&j, &partial)?;
            if !legacy.is_empty() {
                let checked = self.check(store, true, &legacy)?.require_clean()?;
                let local = store
                    .sync_records()?
                    .into_iter()
                    .map(|r| (format!("{}:{}", r.project_id, r.record.id), r))
                    .collect();
                self.write_push(store, keys, checked, local, &legacy, None)?;
                return Ok(());
            }
        }
        // A signed manifest is a committed snapshot for rollback purposes,
        // even when Git has not committed it yet. Finish only its index writes.
        let checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        #[cfg(test)]
        fault::after("recovery verification")?;
        // A peer in a shared folder may already have extended the snapshot.
        // Our signed counter still identifies the entries we actually wrote.
        let signed = j
            .counter
            .or(checked.current_snapshot)
            .filter(|c| checked.latest.get(&keys.machine_id) == Some(c));
        if let Some(counter) = signed {
            self.finish_push_index(&keys, &checked, &j.names, counter)?;
        }
        self.clear_journal()
    }

    fn restore_files(&self, j: &Journal, partial: &Checked) -> Result<BTreeSet<String>> {
        let mut legacy = BTreeSet::new();
        for name in &j.names {
            let path = self.rel(name);
            let present = regular_file(&path, true, MAX_SYNC_FILE)?.is_some();
            let Some(entries) = partial.originals.get(name) else {
                // A newly created file had no signed predecessor.
                if present {
                    self.remove_ciphertext(name)?;
                    #[cfg(test)]
                    fault::after("restore")?;
                }
                continue;
            };
            let signed = |digest: &str| entries.iter().any(|entry| entry.digest == digest);
            if present && signed(&file_digest(&path)?) {
                continue;
            }
            let saved = self.data_dir.join("sync-push");
            let bytes = if saved.exists() {
                private_dir(&saved)?;
                entries
                    .iter()
                    .map(|entry| saved.join(&entry.digest))
                    .find(|p| p.exists())
                    .map(|p| read_regular(&p, MAX_SYNC_FILE))
                    .transpose()?
            } else {
                None
            };
            let bytes = match bytes {
                Some(bytes) => bytes,
                None if self.git.is_repo() => self
                    .git
                    .committed_file("HEAD", name, MAX_SYNC_FILE as usize)
                    .map_err(SyncError::plain)?,
                None if j.counter.is_none() => {
                    // Legacy folders did not save the old bytes. Finish only
                    // the damaged files, never unrelated post-crash edits.
                    legacy.insert(name.clone());
                    continue;
                }
                None => {
                    return Err(SyncError::plain(
                        "Missing saved ciphertext for interrupted push",
                    ))
                }
            };
            if !signed(&sha256_hex(&bytes)) {
                return Err(SyncError::refusal(&[
                    "Invalid interrupted push ciphertext".into()
                ]));
            }
            atomic_write(&path, &bytes)?;
            #[cfg(test)]
            fault::after("restore")?;
        }
        Ok(legacy)
    }

    fn finish_push_index(
        &self,
        keys: &Keys,
        checked: &Checked,
        names: &BTreeSet<String>,
        counter: u64,
    ) -> Result<()> {
        let mut idx = self.read_index(keys)?;
        if idx
            .last_push
            .as_ref()
            .is_some_and(|last| last.counter >= counter)
        {
            return Ok(());
        }
        for name in names {
            let Some(entry) = checked.files.get(name) else {
                // Do not mistake a subsequent peer deletion for our own.
                if checked.current_snapshot != Some(counter) {
                    continue;
                }
                if let Some(rel) = name.strip_prefix("records/") {
                    idx.records.remove(rel.trim_end_matches(".age"));
                } else if let Some(rel) = name.strip_prefix("tombstones/") {
                    idx.tombstones.remove(rel.trim_end_matches(".age"));
                }
                continue;
            };
            if entry.by != keys.machine_id || entry.counter != counter {
                continue;
            }
            let opened = self
                .decrypt(keys, name, entry)?
                .ok_or_else(|| SyncError::plain("Cannot read this device's interrupted push"))?;
            match opened.payload {
                BoundFile::Record(r) => {
                    idx.records
                        .insert(opaque(&r.reference), keys.keyed(&r.hash));
                }
                BoundFile::Tombstone(reference, t) => {
                    idx.tombstones.insert(opaque(&reference), t.deleted_at);
                }
            }
        }
        let seen = idx
            .seen_manifests
            .get(&keys.machine_id)
            .filter(|seen| seen.counter == counter)
            .ok_or_else(|| SyncError::plain("Sync index changed during recovery"))?;
        idx.last_push = Some(LastPush {
            counter,
            at: seen.at.clone(),
        });
        if checked.current_snapshot == Some(counter) {
            idx.recipients_hash = Some(file_digest(&self.dir("recipients.txt"))?);
        }
        self.write_index(keys, &mut idx)?;
        #[cfg(test)]
        fault::after("finish index")?;
        Ok(())
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            #[cfg(all(test, debug_assertions))]
            vaultos_core::fs_safe::test_io::step("remove");
            Ok(sync_dir(path.parent().unwrap_or(Path::new(".")))?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SyncError::plain(format!(
            "Cannot finish an interrupted push: {e}"
        ))),
    }
}

#[cfg(test)]
pub(super) mod fault {
    use super::super::*;
    use std::cell::Cell;

    thread_local! {
        static STOP: Cell<Option<(&'static str, usize)>> = const { Cell::new(None) };
    }

    pub(crate) fn after(step: &'static str) -> Result<()> {
        if let Some((wanted, remaining)) = STOP.get() {
            if wanted == step {
                if remaining == 1 {
                    STOP.set(None);
                    return Err(SyncError::new("INTERRUPTED", step));
                }
                STOP.set(Some((wanted, remaining - 1)));
            }
        }
        Ok(())
    }

    pub(crate) fn interrupt<T>(step: &'static str, n: usize, run: impl FnOnce() -> Result<T>) {
        STOP.set(Some((step, n)));
        let Err(error) = run() else {
            panic!("did not reach {step} #{n}");
        };
        assert_eq!(error.code, "INTERRUPTED", "{step} #{n}: {error}");
        assert_eq!(STOP.get(), None);
    }
}
