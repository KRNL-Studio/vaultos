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

pub(super) fn unavailable() -> SyncError {
    SyncError::plain("Activity sharing failed. Check Activity for this device")
}

impl Head {
    /// A valid restored chain may be shorter or may have already passed
    /// the old sequence on another branch. Only a complete verification
    /// can establish a restart. Never use this to skip a bad signature.
    fn next_batches(&mut self, store: &Store, current: &AuditHead) -> Result<Vec<SignedBatch>> {
        let previous = self.local_through();
        match store.activity_batches(&self.group, &self.device, &previous, PER_ROUND) {
            Ok(batches) => return Ok(batches),
            Err(vaultos_core::Error::Audit(_)) => {}
            Err(e) => return Err(e.into()),
        }
        let genesis = AuditHead {
            seq: 0,
            hash: "0".repeat(64),
        };
        // Different chains can contain the same local number. Match a
        // complete checkpoint, including its hash, across all known chains.
        let mut candidates = BTreeSet::from([(self.origin.seq, &self.origin.hash)]);
        for r in &self.restarts {
            candidates.insert((r.start.seq, &r.start.hash));
        }
        for part in &self.parts {
            if let Some(hash) = &part.anchor {
                let seq = restart_at(&self.restarts, part.first)
                    .map_or(Some(part.last), |r| r.local(part.last))
                    .ok_or_else(unavailable)?;
                candidates.insert((seq, hash));
            }
        }
        let mut last = genesis.clone();
        let mut common = (self.origin == genesis).then_some(genesis.clone());
        let mut intact = previous == genesis;
        let problem = store.visit_activity(|event, head| {
            if head.seq == 1 && event.action == "audit_log_reset" {
                common = Some(genesis.clone());
            }
            if candidates.contains(&(head.seq, &head.hash)) {
                common = Some(head.clone());
            }
            intact |= *head == previous;
            last = head.clone();
        })?;
        if problem.is_some() || intact || last != *current {
            return Err(unavailable());
        }
        // With no proof that an older prefix was ever shared (e.g. a
        // backup from before pairing), do not upload it retroactively.
        let start = common.unwrap_or(last);
        let batches = store.activity_batches(&self.group, &self.device, &start, PER_ROUND)?;
        let at = batches
            .first()
            .and_then(|b| b.batch.events.first())
            .map_or_else(now_iso, |event| event.at.clone());
        self.restarts.push(Restart {
            previous: self.through.clone(),
            start,
            at,
        });
        Ok(batches)
    }

    pub(super) fn paths(&self) -> Vec<String> {
        std::iter::once(SignedHead::path(&self.device))
            .chain(self.parts.iter().map(|p| p.path(&self.device)))
            .collect()
    }
}

impl Sync {
    fn prepare_activity(
        &self,
        store: &Store,
        keys: &Keys,
        auth: &Authority,
        archive: &Archive,
        heartbeat_changed: bool,
        git: bool,
    ) -> Result<(SignedHead, Vec<Edit>)> {
        auth.require_member(keys)?;
        let device = &auth.devices[&keys.machine_id];
        let sharing = store.shares_activity()?;
        let current = store.activity_head().ok();
        let counter = self
            .read_index(keys)?
            .seen_manifests
            .get(&device.id)
            .map(|s| s.counter);
        let prior = archive.published.as_ref().map(|p| &p.head);
        let old = self
            .activity_head(auth, device, prior)
            .map_err(|_| unavailable())?;
        // New installations start at pairing. On upgrade, establish a
        // checkpoint at the first push instead of publishing old history.
        let baseline = keys
            .activity_start
            .clone()
            .or_else(|| current.clone())
            .or_else(|| old.as_ref().map(|s| s.head.origin.clone()))
            .ok_or_else(unavailable)?;
        let blocked = sharing && current.is_none();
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
            restarts: Vec::new(),
            expired: None,
            manifest_counter: counter,
            unavailable: blocked,
        });
        if h.audit_key != store.activity_key()? || h.vault != store.vault_id()? {
            return Err(unavailable());
        }
        for part in &h.parts {
            part.read(&self.rel(&part.path(&device.id)))
                .map_err(|_| unavailable())?;
        }
        if let Some(previous) = &old {
            if git && !self.git.committed_files(&h.paths()) {
                return Err(unavailable());
            }
            if h.sharing == sharing
                && h.unavailable == blocked
                && (!sharing
                    || blocked
                    || (Some(h.local_through()) == current && h.manifest_counter == counter))
            {
                return Ok((previous.clone(), Vec::new()));
            }
        }
        if !real_dir(&self.dir(DIR))? {
            private_mkdir(&self.dir(DIR))?;
        }
        if h.legacy_window() {
            if let Some(first) = h.parts.first().filter(|p| p.first > h.origin.seq + 1) {
                h.expired = Some(Expiry {
                    through: first.first - 1,
                    authority: first.authority.clone(),
                });
            }
        }
        let mut edits = Vec::new();
        if let Some(current) = current
            .filter(|head| sharing && (h.local_through() != *head || h.manifest_counter != counter))
        {
            let batches = h.next_batches(store, &current)?;
            // Access decisions are logged just *after* Git confirms delivery.
            // Don't turn a push immediately following that receipt into a
            // second commit. The next heartbeat or other event carries it.
            if let Some(previous) = &old {
                if !heartbeat_changed
                    && h.restarts == previous.head.restarts
                    && h.manifest_counter == counter
                    && h.sharing == sharing
                    && h.unavailable == blocked
                    && batches.iter().flat_map(|b| &b.batch.events).all(|e| {
                        matches!(
                            e.action.as_str(),
                            "sync_trust"
                                | "sync_role"
                                | "sync_scope"
                                | "sync_untrust"
                                | "sync_discard"
                                | "sync_cancel"
                                | "sync_dismiss"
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
                let global = |seq| {
                    h.restarts
                        .last()
                        .map_or(Some(seq), |r| r.project(seq))
                        .filter(|n| *n <= MAX_SEQUENCE)
                        .ok_or_else(unavailable)
                };
                let part = Part {
                    first: global(signed.batch.previous.seq)? + 1,
                    last: global(signed.batch.last.seq)?,
                    anchor: Some(signed.batch.last.hash.clone()),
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
                h.through = AuditHead {
                    seq: part.last,
                    hash: signed.batch.last.hash,
                };
                h.parts.push(part);
            }
        }
        while h.parts.len() > RETAIN {
            let expired = h.parts.remove(0);
            h.expired = Some(Expiry {
                through: expired.last,
                authority: expired.authority.clone(),
            });
            let path = expired.path(&device.id);
            let before = expired.read(&self.rel(&path)).map_err(|_| unavailable())?;
            edits.push(Edit {
                path,
                before: Some(before),
                after: None,
            });
        }
        // Keep the mapping for the oldest retained batch and each
        // subsequent restart. Owners keep all previously received mappings.
        if let Some(first) = h.parts.first() {
            let preceding = h.restarts.partition_point(|r| r.previous.seq < first.first);
            h.restarts.drain(..preceding.saturating_sub(1));
        }
        h.manifest_counter = counter;
        h.unavailable = blocked;
        h.revision += 1;
        h.sharing = sharing;
        h.at = now_iso();
        h.check_order(old.as_ref().map(|s| &s.head))
            .map_err(|_| unavailable())?;
        let signed = SignedHead {
            signature: keys.sign(CONTEXT, &json!(h)),
            head: h,
        };
        let path = SignedHead::path(&device.id);
        let before = old
            .map(|_| read_regular(&self.rel(&path), MAX_HEAD))
            .transpose()?;
        let bytes = serde_json::to_vec(&signed).map_err(|_| unavailable())?;
        if bytes.len() as u64 > MAX_HEAD {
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
        let (signed, edits) = self.prepare_activity(
            store,
            keys,
            &auth,
            &archive,
            heartbeat_changed,
            beat.is_some(),
        )?;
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
                if beat.is_some() {
                    self.recover_activity(keys);
                }
                return Err(unavailable());
            }
            if beat.is_some() && !self.git.committed_files(&signed.head.paths()) {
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
