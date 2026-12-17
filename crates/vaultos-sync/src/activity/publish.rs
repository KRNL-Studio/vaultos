//! Attach optional activity to an ordinary heartbeat. Automatic polls never
//! force an early heartbeat. An explicit push also flushes waiting activity.
use super::*;
use archive::Archive;

struct Edit {
    path: String,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
}

impl Edit {
    fn apply(&self, sync: &Sync, bytes: Option<&[u8]>) -> Result<()> {
        let path = sync.rel(&self.path);
        match bytes {
            Some(bytes) => atomic_write(&path, bytes)?,
            None => std::fs::remove_file(path).map_err(|_| unavailable())?,
        }
        Ok(())
    }
}

fn unavailable() -> SyncError {
    SyncError::plain("Activity sharing failed. Check Activity for this device")
}

impl Sync {
    fn prepare_activity(
        &self,
        store: &Store,
        keys: &Keys,
        auth: &Authority,
        archive: &Archive,
        heartbeat_changed: bool,
    ) -> Result<(SignedHead, Vec<Edit>)> {
        auth.require_member(keys)?;
        let device = &auth.devices[&keys.machine_id];
        let current = store.activity_head()?;
        let sharing = store.shares_activity()?;
        let prior = archive.published.as_ref().map(|p| &p.head);
        let old = self
            .activity_head(auth, device, prior)
            .map_err(|_| unavailable())?;
        // New installations start at pairing. On upgrade, establish a
        // checkpoint at the first push instead of publishing old history.
        let baseline = keys
            .activity_start
            .clone()
            .unwrap_or_else(|| current.clone());
        let mut h = old.as_ref().map(|s| s.head.clone()).unwrap_or(Head {
            group: auth.root().to_owned(),
            device: device.id.clone(),
            vault: store.vault_id()?.to_owned(),
            audit_key: store.activity_key()?.to_owned(),
            origin: baseline.clone(),
            revision: 0,
            at: now_iso(),
            sharing,
            through: baseline,
            parts: Vec::new(),
        });
        if h.audit_key != store.activity_key()?
            || h.vault != store.vault_id()?
            || current.seq < h.through.seq
            || (current.seq == h.through.seq && current != h.through)
        {
            return Err(unavailable());
        }
        for part in &h.parts {
            part.read(&self.rel(&part.path(&device.id)))
                .map_err(|_| unavailable())?;
        }
        if let Some(previous) = &old {
            if h.sharing == sharing && (!sharing || h.through == current) {
                return Ok((previous.clone(), Vec::new()));
            }
        }
        if !real_dir(&self.dir(DIR))? {
            private_mkdir(&self.dir(DIR))?;
        }
        let mut edits = Vec::new();
        if sharing && h.through != current {
            let batches = store.activity_batches(&h.group, &h.device, &h.through, PER_ROUND)?;
            // Access decisions are logged just *after* Git confirms delivery.
            // Don't turn a push immediately following that receipt into a
            // second commit. The next heartbeat or other event carries it.
            if let Some(previous) = &old {
                if !heartbeat_changed
                    && h.sharing == sharing
                    && batches.iter().flat_map(|b| &b.batch.events).all(|e| {
                        matches!(
                            e.action.as_str(),
                            "sync_trust"
                                | "sync_role"
                                | "sync_scope"
                                | "sync_untrust"
                                | "sync_discard"
                        )
                    })
                {
                    return Ok((previous.clone(), Vec::new()));
                }
            }
            // Never use recipients.txt or the project audience for activity.
            let owners: Vec<_> = auth
                .devices
                .values()
                .filter(|d| d.role == Role::Owner)
                .map(|d| {
                    d.age_public_key
                        .parse::<age::x25519::Recipient>()
                        .map_err(|_| unavailable())
                })
                .collect::<Result<_>>()?;
            let recipients: Vec<_> = owners.iter().collect();
            for signed in batches {
                // No adaptive compression of private names mixed with
                // agent-controlled text. Amortize signatures, then bucket
                // plaintext sizes before age encryption.
                let mut bytes =
                    Zeroizing::new(serde_json::to_vec(&signed).map_err(|_| unavailable())?);
                let padded = bytes.len().next_multiple_of(256);
                if padded > MAX_BATCH_BYTES {
                    return Err(unavailable());
                }
                bytes.resize(padded, b' ');
                let cipher = Self::encrypt(&recipients, &bytes)?;
                if cipher.len() as u64 > MAX_CIPHER {
                    return Err(unavailable());
                }
                let part = Part {
                    first: signed.batch.previous.seq + 1,
                    last: signed.batch.last.seq,
                    digest: sha256_hex(&cipher),
                    authority: auth.head().into(),
                };
                let path = part.path(&device.id);
                if regular_file(&self.rel(&path), true, MAX_CIPHER)?.is_some() {
                    // Never adopt a stray file in this checkout.
                    return Err(unavailable());
                }
                edits.push(Edit {
                    path,
                    before: None,
                    after: Some(cipher),
                });
                h.through = signed.batch.last;
                h.parts.push(part);
            }
        }
        while h.parts.len() > RETAIN {
            let expired = h.parts.remove(0);
            let path = expired.path(&device.id);
            let before = expired.read(&self.rel(&path)).map_err(|_| unavailable())?;
            edits.push(Edit {
                path,
                before: Some(before),
                after: None,
            });
        }
        h.revision += 1;
        h.sharing = sharing;
        h.at = now_iso();
        let signed = SignedHead {
            signature: keys.sign(CONTEXT, &json!(h)),
            head: h,
        };
        let path = SignedHead::path(&device.id);
        let before = old
            .map(|_| read_regular(&self.rel(&path), MAX_SMALL))
            .transpose()?;
        let bytes = serde_json::to_vec(&signed).map_err(|_| unavailable())?;
        if bytes.len() as u64 > MAX_SMALL {
            return Err(unavailable());
        }
        edits.push(Edit {
            path,
            before,
            after: Some(bytes),
        });
        Ok((signed, edits))
    }

    /// Commit *only* paths just produced above. If Git ignores or transforms
    /// one of them, restore the optional edits and retry the heartbeat alone.
    fn share_activity(
        &self,
        store: &Store,
        keys: &Keys,
        beat: Option<(&str, &str)>,
        heartbeat_changed: bool,
    ) -> Result<Option<git::Commit>> {
        let auth = self.authority(keys)?;
        // A detached control checkout must still honor the live device's
        // published pin. Its provisional head isn't accepted until delivery.
        let mut archive = Archive::load(store.data_dir(), keys)?;
        let (signed, edits) =
            self.prepare_activity(store, keys, &auth, &archive, heartbeat_changed)?;
        let mut commit = None;
        if !edits.is_empty() {
            let mut paths = Vec::new();
            let result = (|| {
                for edit in &edits {
                    paths.push(edit.path.clone());
                    edit.apply(self, edit.after.as_deref())?;
                }
                if let Some((heartbeat, message)) = beat {
                    paths.push(heartbeat.into());
                    let c = self.git.commit_paths(&paths, message, &[]);
                    if !c.ok {
                        return Err(unavailable());
                    }
                    commit = Some(c);
                }
                Ok(())
            })();
            if result.is_err() {
                for edit in edits.iter().take(paths.len()).rev() {
                    let _ = edit.apply(self, edit.before.as_deref());
                }
                return Err(unavailable());
            }
        }
        if self.data_dir == store.data_dir() && archive.published.as_ref() != Some(&signed) {
            archive.published = Some(signed);
            archive.save(self, keys)?;
        }
        Ok(commit)
    }

    pub(crate) fn activity_heartbeat(
        &self,
        store: &Store,
        keys: &Keys,
        refreshed: bool,
        manual: bool,
        wrote: &mut Wrote,
    ) -> git::Commit {
        let path = format!("peers/{}.json", keys.machine_id);
        let message = format!("heartbeat: {}", keys.machine_id);
        if refreshed || manual {
            match self.share_activity(store, keys, Some((&path, &message)), refreshed) {
                Ok(Some(c)) => return c,
                Ok(None) => {}
                Err(_) => wrote.activity_warning = Some(unavailable().message),
            }
        }
        self.git.commit_paths(&[path], &message, &[])
    }

    pub(crate) fn local_activity(&self, store: &Store, keys: &Keys, wrote: &mut Wrote) {
        if self.share_activity(store, keys, None, true).is_err() {
            wrote.activity_warning = Some(unavailable().message);
        }
    }
}
