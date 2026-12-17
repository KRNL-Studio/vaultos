//! Attach optional activity to an ordinary heartbeat. Automatic polls never
//! force an early heartbeat. An explicit push also flushes waiting activity.
use super::*;
use archive::Archive;

struct Round {
    current: Option<AuditHead>,
    refresh: Refresh,
    manual: bool,
    git: bool,
}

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
            Ok(batches) => {
                // A reset before the first upload still needs a signed
                // boundary, even though both chains start at genesis.
                if let Some(first) =
                    batches
                        .first()
                        .and_then(|b| b.batch.events.first())
                        .filter(|e| {
                            e.seq == 1
                                && e.action == vaultos_core::audit::RESET
                                && self.restarts.is_empty()
                        })
                {
                    self.restarts.push(Restart {
                        previous: self.through.clone(),
                        start: previous,
                        at: first.at.clone(),
                    });
                }
                return Ok(batches);
            }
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
        round: &Round,
    ) -> Result<(SignedHead, Vec<Edit>)> {
        auth.require_member(keys)?;
        let device = &auth.devices[&keys.machine_id];
        let sharing = store.shares_activity()?;
        let current = round.current.clone();
        let git = round.git;
        let counter = self
            .read_index(keys)?
            .seen_manifests
            .get(&device.id)
            .map(|s| s.counter);
        let prior = archive.published.as_ref().map(|p| &p.head);
        let old = self
            .activity_head(auth, device, prior, None)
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
            if h.sharing == sharing && h.unavailable == blocked {
                // Automatic secret pushes can refresh the heartbeat every
                // few seconds. Measure the interval from the last encrypted
                // window, independently of those material changes.
                let batching = !round.manual
                    && round.refresh != Refresh::Due
                    && ms(&h.at)
                        .is_some_and(|t| (0..HEARTBEAT_REFRESH_MS).contains(&(now_ms() - t)));
                if blocked
                    || current.is_none()
                    || (sharing
                        && (batching
                            || (Some(h.local_through()) == current
                                && h.manifest_counter == counter)))
                {
                    return Ok((previous.clone(), Vec::new()));
                }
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
        if let Some(current) =
            current.filter(|head| h.local_through() != *head || h.manifest_counter != counter)
        {
            let batches = h.next_batches(store, &current)?;
            // Access decisions are logged just *after* Git confirms delivery.
            // Don't turn a push immediately following that receipt into a
            // second commit. The next heartbeat or other event carries it.
            if let Some(previous) = &old {
                if !sharing
                    && !h.sharing
                    && batches.is_empty()
                    && h.restarts == previous.head.restarts
                {
                    return Ok((previous.clone(), Vec::new()));
                }
                if round.refresh == Refresh::Idle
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
                // With folder sync a crash can leave the next ciphertext
                // without a checkpoint. Never adopt it or touch a peer's
                // files. Regenerate only the next unclaimed slot.
                if self.rel(&path).symlink_metadata().is_ok() {
                    if git {
                        return Err(unavailable());
                    }
                    self.quarantine_activity(&BTreeSet::from([self.rel(&path)]))?;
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
        // Install the checkpoint before pruning. A folder reader can
        // always finish the old window until the new one is complete.
        edits.sort_by_key(|edit| edit.after.is_none());
        Ok((signed, edits))
    }

    /// Commit only paths just generated. If Git ignores or transforms
    /// one of them, restore the optional edits and report failure in the
    /// independently signed heartbeat.
    fn share_activity(
        &self,
        store: &Store,
        keys: &Keys,
        round: &Round,
        wrote: &mut Wrote,
    ) -> Result<Option<git::Commit>> {
        let auth = self.authority(keys)?;
        let live = self.data_dir == store.data_dir();
        let mut archive = if live {
            self.activity_archive(keys, true)?
        } else {
            // A detached control checkout must honor the live pin without
            // accepting its provisional publication before delivery.
            Archive::load(store.data_dir(), keys)?
        };
        let prepare = || self.prepare_activity(store, keys, &auth, &archive, round);
        let (signed, edits) = match prepare() {
            Ok(prepared) => prepared,
            Err(_) if round.git && live => {
                self.restore_published(keys, &auth, &archive)?;
                wrote.activity_warning =
                    Some("Recovered the previous signed activity window".into());
                prepare()?
            }
            Err(e) => return Err(e),
        };
        let h = &signed.head;
        let failed = h.unavailable || wrote.activity_warning.is_some();
        let report = Progress {
            revision: h.revision,
            latest: round
                .current
                .as_ref()
                .or(store.activity_head().ok().as_ref())
                .map_or_else(|| h.local_through().seq, |head| head.seq),
            failed,
        };
        // A control receipt written after delivery waits for the next
        // heartbeat. A retry must be able to clear a previous failure.
        if round.refresh != Refresh::Idle
            || !edits.is_empty()
            || failed
            || self
                .read_progress(&auth.devices[&keys.machine_id])
                .is_none_or(|(p, _, _)| p.failed || p.revision != report.revision)
        {
            self.sign_progress(keys, &report)?;
        }
        let mut commit = None;
        if !edits.is_empty() {
            let mut paths = Vec::new();
            let result = (|| {
                for edit in &edits {
                    paths.push(edit.path.clone());
                    edit.apply(self, edit.after.as_deref())?;
                }
                if round.git {
                    paths.push(format!("peers/{}.json", keys.machine_id));
                    let c = self.git.commit_paths(
                        &paths,
                        &format!("heartbeat: {}", keys.machine_id),
                        &[],
                    );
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
                if round.git {
                    self.recover_activity(keys);
                }
                return Err(unavailable());
            }
            if round.git && !self.git.committed_files(&signed.head.paths()) {
                return Err(unavailable());
            }
        }
        if live
            && (archive.published.as_ref() != Some(&signed)
                || (round.git && archive.published_commit.is_none()))
        {
            archive.published = Some(signed);
            archive.published_commit = if round.git { self.git.head() } else { None };
            archive.save(self, keys)?;
        }
        Ok(commit)
    }

    fn publish_activity(
        &self,
        store: &Store,
        keys: &Keys,
        refresh: Refresh,
        manual: bool,
        wrote: &mut Wrote,
    ) -> Option<git::Commit> {
        let round = Round {
            current: store.checked_activity_head().ok(),
            refresh,
            manual,
            git: self.git.is_repo(),
        };
        match self.share_activity(store, keys, &round, wrote) {
            Ok(commit) => commit,
            Err(_) => {
                wrote.activity_warning = Some(unavailable().message);
                let pin = Archive::load(store.data_dir(), keys)
                    .ok()
                    .and_then(|a| a.published);
                let report = Progress {
                    revision: pin.as_ref().map_or(0, |p| p.head.revision),
                    latest: round
                        .current
                        .or_else(|| store.activity_head().ok())
                        .map_or_else(
                            || pin.as_ref().map_or(0, |p| p.head.local_through().seq),
                            |h| h.seq,
                        ),
                    failed: true,
                };
                let _ = self.sign_progress(keys, &report);
                None
            }
        }
    }

    pub(crate) fn activity_heartbeat(
        &self,
        store: &Store,
        keys: &Keys,
        refresh: Refresh,
        manual: bool,
        wrote: &mut Wrote,
    ) -> git::Commit {
        let path = format!("peers/{}.json", keys.machine_id);
        let message = format!("heartbeat: {}", keys.machine_id);
        if refresh != Refresh::Idle || manual {
            if let Some(commit) = self.publish_activity(store, keys, refresh, manual, wrote) {
                return commit;
            }
        }
        self.git.commit_paths(&[path], &message, &[])
    }

    pub(crate) fn local_activity(&self, store: &Store, keys: &Keys, wrote: &mut Wrote) {
        match self.refresh_heartbeat(store) {
            Ok(refresh) => {
                self.publish_activity(store, keys, refresh, true, wrote);
            }
            Err(_) => wrote.activity_warning = Some(unavailable().message),
        }
    }
}
