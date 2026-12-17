//! A Git control change is speculative until its exact commit reaches the
//! remote. Keep its signed transition in the authenticated live index, but
//! apply it (including any data writes and counters) in a detached checkout
//! with its own index. A lost race never needs a rebase or a branch reset.

use super::*;

pub(super) const RETRY: &str =
    "The remote changed before delivery. The control change was discarded. Pull, review the latest state and run the change again.";

/// The local receipt contains only the reviewed access decision. It never
/// includes device keys, project names, ciphertext or record contents.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(super) enum AccessChange {
    Remove {
        id: String,
    },
    Trust {
        id: String,
        role: Role,
    },
    Role {
        id: String,
        role: Role,
    },
    Scope {
        tag: String,
        devices: scope::Devices,
    },
}

impl AccessChange {
    pub(super) fn from_history(auth: &Authority) -> Result<Self> {
        Ok(match auth.last_change() {
            Change::Remove { id, .. } => Self::Remove { id: id.clone() },
            Change::Pair { device } => Self::Trust {
                id: device.id.clone(),
                role: device.role,
            },
            Change::Role { id, role } => Self::Role {
                id: id.clone(),
                role: *role,
            },
            Change::Scope { tag, devices, .. } => Self::Scope {
                tag: tag.clone(),
                devices: devices.clone(),
            },
            Change::Start { .. } => return Err(scope_error("Unexpected pending group creation")),
        })
    }

    pub(super) fn key(&self) -> (&'static str, &str) {
        match self {
            Self::Remove { id } => ("sync_untrust", id),
            Self::Trust { id, .. } => ("sync_trust", id),
            Self::Role { id, .. } => ("sync_role", id),
            Self::Scope { tag, .. } => ("sync_scope", tag),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Outcome {
    change: AccessChange,
    delivered: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pending {
    base: String,
    branch: String,
    prepared: Option<Prepared>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    superseded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Prepared {
    commit: String,
    index_mac: String,
    wrote: Wrote,
}

/// A pre-authenticated choice of outcomes. Delivery can run without holding
/// the vault or carrying its signing seed across a network wait.
#[derive(Clone)]
pub(super) struct Delivery {
    base: String,
    branch: String,
    commit: String,
    original: String,
    accepted: Index,
    discarded: Index,
    dir: PathBuf,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("commit", &self.commit)
            .finish_non_exhaustive()
    }
}

pub(super) enum Intent {
    Observe,
    Publish,
}

fn diverged(message: impl Into<String>) -> SyncError {
    SyncError::new("GIT_HISTORY_DIVERGED", message)
}

impl Index {
    pub(super) fn control_pending(&self) -> bool {
        self.transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .is_some_and(|p| !p.superseded)
    }

    pub(super) fn clear_discard_removal(&mut self, id: &str) {
        self.discarded_changes
            .retain(|old| old.key() != ("sync_untrust", id));
    }

    fn record_outcome(&mut self, change: AccessChange, delivered: bool) {
        self.discarded_changes
            .retain(|old| old.key() != change.key());
        if !delivered {
            self.discarded_changes.push(change.clone());
        }
        self.control_audit.push(Outcome { change, delivered });
    }

    /// A receipt proves inclusion in Git, not that the proposed tree is
    /// still safe. Check the prospective pins against the authenticated live
    /// index, including when recovering a proposal from an older client.
    fn check_successor(&self, keys: &Keys, auth: &Authority, next: &Index) -> Result<()> {
        auth.verify_pin(keys, self)?;
        let manifests_covered = self.seen_manifests.iter().all(|(id, seen)| {
            match next.seen_manifests.get(id) {
                Some(new) => {
                    new.counter > seen.counter
                        || (new.counter == seen.counter && new.hash == seen.hash)
                }
                // A signed removal replaces the manifest with its final counter.
                None => {
                    next.confirmed.contains(id)
                        && auth
                            .retired
                            .get(id)
                            .is_some_and(|last| *last >= seen.counter)
                }
            }
        });
        if next.authority.as_deref() != Some(auth.head())
            || next.scopes != auth.scopes
            || !next.scopes.covers(&self.scopes)
            || next.sync_version < self.sync_version
            || next.last_push.as_ref().map(|p| p.counter)
                < self.last_push.as_ref().map(|p| p.counter)
            || !self.confirmed.is_subset(&next.confirmed)
            || !manifests_covered
            || self.relayed.iter().any(|(path, entry)| {
                next.scopes.epoch(&entry.project) == entry.epoch
                    && next.relayed.get(path) != Some(entry)
            })
        {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                "ROLLBACK of pinned sync state in a pending change",
            ));
        }
        Ok(())
    }
}

impl Delivery {
    fn check_base(&self, sync: &Sync) -> Result<()> {
        if sync.git.branch().as_deref() != Some(&self.branch)
            || sha256_hex(&read_regular(&sync.index_path(), MAX_VAULT_BYTES)?) != self.original
        {
            return Err(diverged(
                "The checkout or sync index changed during delivery",
            ));
        }
        Ok(())
    }

    fn finish(&self, sync: &Sync, delivered: bool) -> Result<()> {
        self.check_base(sync)?;
        if delivered {
            sync.git.fast_forward(&self.commit).map_err(diverged)?;
            write_json(&sync.index_path(), &self.accepted)?;
        } else {
            write_json(&sync.index_path(), &self.discarded)?;
        }
        sync.remove_stage(&self.dir)?;
        Ok(())
    }

    pub(super) fn deliver(&self, sync: &Sync) -> git::Remote {
        if let Err(e) = self.check_base(sync) {
            return git::Remote::fail(e.code, e.message);
        }
        if sync.git.head().as_ref() != Some(&self.base) {
            return git::Remote::fail(
                "GIT_HISTORY_DIVERGED",
                "The local branch changed before delivery",
            );
        }
        if !sync.unsent().is_some_and(|paths| paths.is_empty()) {
            return git::Remote::fail(
                "LOCAL_SYNC_REPO_DIRTY",
                "The sync checkout changed after approval. Review the local changes before pushing",
            );
        }
        let result = sync.git.push_control(&self.base, &self.commit);
        if result.ok || result.code == "REMOTE_CHANGED" {
            if let Err(e) = self.finish(sync, result.ok) {
                return git::Remote::fail(e.code, e.message);
            }
        }
        result
    }
}

impl Sync {
    /// The Git worker has no vault keys. It atomically records the outcome
    /// with the pins, then the next unlocked local step signs the audit entry.
    /// Call with the sync lock held, including after a failed push.
    pub fn flush_control_audit(&self, store: &mut Store) -> Result<()> {
        let keys = self.keys(store)?;
        let mut idx = self.read_index(&keys)?;
        if idx.control_audit.is_empty() {
            return Ok(());
        }
        for outcome in &idx.control_audit {
            let action = if outcome.delivered {
                outcome.change.key().0
            } else {
                "sync_discard"
            };
            store.audit(action, &json!(outcome.change).to_string(), "human")?;
        }
        idx.control_audit.clear();
        self.write_index(&keys, &mut idx)
    }

    pub fn discarded_changes(&self, store: &Store) -> Result<Vec<Value>> {
        let idx = self.read_index(&self.keys(store)?)?;
        Ok(idx.discarded_changes.iter().map(|c| json!(c)).collect())
    }

    /// Acknowledge just the specified device or project. This cannot grant
    /// access or cancel a live proposal.
    pub fn dismiss_discard(&self, store: &mut Store, target: &str) -> Result<Value> {
        let _held = self.try_hold()?;
        let target = target.strip_prefix("tag:").unwrap_or(target);
        let keys = self.keys(store)?;
        self.flush_control_audit(store)?;
        let mut idx = self.read_index(&keys)?;
        let before = idx.discarded_changes.len();
        idx.discarded_changes.retain(|c| c.key().1 != target);
        if idx.discarded_changes.len() == before {
            return Err(scope_error(
                "No discarded change for that device id or project tag",
            ));
        }
        store.audit("sync_dismiss", target, "human")?;
        self.write_index(&keys, &mut idx)?;
        Ok(json!({"dismissed":target}))
    }

    /// Cancel an undelivered pending access change and clean up its detached
    /// staging checkout. Refuses to cancel if the remote already received it.
    pub fn cancel_control(&self, store: &mut Store) -> Result<Value> {
        let _held = self.try_hold()?;
        let keys = self.keys(store)?;
        self.flush_control_audit(store)?;
        let mut idx = self.read_index(&keys)?;
        let Some(t) = idx.transition.as_ref() else {
            return Err(scope_error("No pending access change to cancel"));
        };
        let Some(pending) = &t.control else {
            return Err(scope_error(
                "Finish the interrupted sync rotation or migration with vaultos sync push",
            ));
        };
        let mut remote_checked = false;
        if self.git.is_repo() && !pending.superseded {
            if let Some(prepared) = &pending.prepared {
                let fetched = self.git.fetch();
                if !fetched.ok {
                    return Err(SyncError::new(
                        "REMOTE_UNREACHABLE",
                        format!(
                            "Cannot cancel a prepared access change while the remote is unreachable: {}. Reconnect and run vaultos sync cancel again.",
                            fetched.error
                        ),
                    ));
                }
                remote_checked = true;
                if matches!(
                    self.git
                        .control_state(&pending.base, Some(&prepared.commit)),
                    Ok(git::ControlState::Delivered(_))
                ) {
                    let delivery = self.delivery(&keys, idx)?;
                    delivery.finish(self, true)?;
                    self.flush_control_audit(store)?;
                    return Err(scope_error(
                        "The pending access change was already delivered to the remote",
                    ));
                }
            }
        }
        let change = AccessChange::from_history(&t.control_history()?)?;
        let dir = self.stage_dir(t)?;
        self.check_stage_dir(&dir)?;
        let t = idx.transition.take().expect("pending control");
        store.audit("sync_cancel", &json!(change).to_string(), "human")?;
        self.write_index(&keys, &mut idx)?;
        t.clear_rotation(self);
        self.remove_stage(&dir)?;
        Ok(json!({
            "canceled": true,
            "change": change,
            "remoteChecked": remote_checked,
        }))
    }

    pub(super) fn refresh_control(&self, store: &mut Store, keys: &Keys) -> Result<()> {
        self.commit_leftovers(store)?;
        if self.git.is_repo() && self.git.head().is_some() {
            self.fetch()?;
        }
        let result = self.reconcile_control(keys, Intent::Publish);
        self.flush_control_audit(store)?;
        if result?.transition.is_some() {
            return Err(scope_error(
                "Finish the pending change with vaultos sync push first",
            ));
        }
        Ok(())
    }

    pub(super) fn control_base(&self) -> Result<Option<Pending>> {
        if !self.git.is_repo() {
            return Ok(None);
        }
        let Some(base) = self.git.head() else {
            return Err(scope_error(
                "Push the initial sync setup before changing access",
            ));
        };
        let branch = self
            .git
            .branch()
            .ok_or_else(|| diverged("No sync branch"))?;
        if self.git.remote_head().as_ref() != Some(&base)
            || !self.unsent().is_some_and(|paths| paths.is_empty())
        {
            return Err(scope_error(
                "Pull and push outstanding sync changes before changing access",
            ));
        }
        Ok(Some(Pending {
            base,
            branch,
            prepared: None,
            superseded: false,
        }))
    }

    fn stage_dir(&self, t: &Transition) -> Result<PathBuf> {
        let id = str_of(&t.marker, "generation");
        if !is_hex(id, 32) {
            return Err(scope_error("Invalid control generation"));
        }
        Ok(self.data_dir.join(format!("sync-control-{id}")))
    }

    fn check_stage_dir(&self, dir: &Path) -> Result<PathBuf> {
        let valid_name = dir.parent() == Some(self.data_dir.as_path())
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|n| n.strip_prefix("sync-control-"))
                .is_some_and(|id| is_hex(id, 32));
        if !valid_name {
            return Err(scope_error(
                "Refusing to operate on a path outside VaultOS sync staging",
            ));
        }
        let data_meta = std::fs::symlink_metadata(&self.data_dir)
            .map_err(|e| SyncError::plain(format!("Cannot inspect VaultOS data directory: {e}")))?;
        if data_meta.file_type().is_symlink() || !data_meta.is_dir() {
            return Err(scope_error("VaultOS data directory must not be a symlink"));
        }
        match std::fs::symlink_metadata(dir) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            Ok(_) => {
                return Err(scope_error(
                    "Refusing to use or remove a symlinked sync staging directory",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SyncError::plain(format!(
                    "Cannot inspect sync staging directory: {e}"
                )))
            }
        }
        let checkout = dir.join("checkout");
        match std::fs::symlink_metadata(&checkout) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            Ok(_) => {
                return Err(scope_error(
                    "Refusing to use or remove a symlinked sync staging checkout",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SyncError::plain(format!(
                    "Cannot inspect sync staging checkout: {e}"
                )))
            }
        }
        match std::fs::symlink_metadata(checkout.join(".git")) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
            Ok(_) => {
                return Err(scope_error(
                    "Refusing to use an invalid or symlinked staging .git file",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SyncError::plain(format!(
                    "Cannot inspect sync staging .git file: {e}"
                )))
            }
        }
        Ok(checkout)
    }

    pub(super) fn remove_stage(&self, dir: &Path) -> Result<()> {
        let checkout = self.check_stage_dir(dir)?;
        if std::fs::symlink_metadata(dir).is_ok() {
            vaultos_core::fs_safe::private_dir(dir)?;
            if std::fs::symlink_metadata(checkout.join(".git"))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                let _ = self.git.remove_detached(&checkout);
            }
            std::fs::remove_dir_all(dir)
                .map_err(|e| SyncError::plain(format!("Cannot clean up sync staging: {e}")))?;
        }
        if self.git.is_repo() {
            self.git
                .unregister_detached(&checkout)
                .map_err(SyncError::plain)?;
        }
        Ok(())
    }

    fn delivery(&self, keys: &Keys, mut idx: Index) -> Result<Delivery> {
        // Bind both outcomes to the exact index whose pins we check, even
        // if it changes on disk while we validate the private checkout.
        let original = sha256_hex(&json_bytes(&idx)?);
        let t = idx
            .transition
            .take()
            .ok_or_else(|| scope_error("Missing control update"))?;
        let dir = self.stage_dir(&t)?;
        let checkout = self.check_stage_dir(&dir)?;
        let pending = t
            .control
            .ok_or_else(|| scope_error("Missing pending delivery"))?;
        if pending.superseded {
            return Err(SyncError::new("REMOTE_CHANGED", RETRY));
        }
        let prepared = pending
            .prepared
            .ok_or_else(|| scope_error("Missing prepared commit"))?;
        let stage = Sync::new(&dir, &checkout);
        let mut accepted = stage.read_index(keys)?;
        if accepted.mac.as_ref() != Some(&prepared.index_mac) {
            return Err(scope_error("Changed pending sync index"));
        }
        let auth = stage.read_history()?;
        idx.check_successor(keys, &auth, &accepted)?;
        let change = AccessChange::from_history(&auth)?;
        // Dismissals and audit writes may postdate the detached checkout.
        accepted
            .discarded_changes
            .clone_from(&idx.discarded_changes);
        accepted.control_audit.clone_from(&idx.control_audit);
        accepted.record_outcome(change.clone(), true);
        accepted.mac = Some(accepted.mac(keys)?);
        idx.record_outcome(change, false);
        idx.mac = Some(idx.mac(keys)?);
        Ok(Delivery {
            base: pending.base,
            branch: pending.branch,
            commit: prepared.commit,
            original,
            accepted,
            discarded: idx,
            dir,
        })
    }

    /// After a fetch, distinguish a lost push response (the remote includes
    /// the exact prepared commit) from a competing push off the old base.
    pub(super) fn reconcile_control(&self, keys: &Keys, intent: Intent) -> Result<Index> {
        let mut idx = self.read_index(keys)?;
        let Some(t) = idx.transition.as_ref() else {
            return Ok(idx);
        };
        let Some(pending) = &t.control else {
            return Ok(idx);
        };
        if self.git.branch().as_ref() != Some(&pending.branch) {
            return Err(diverged(
                "The sync branch changed during a pending control update",
            ));
        }
        let commit = pending.prepared.as_ref().map(|p| p.commit.as_str());
        let state = if pending.superseded {
            git::ControlState::Advanced
        } else {
            self.git
                .control_state(&pending.base, commit)
                .map_err(diverged)?
        };
        match state {
            git::ControlState::Delivered(_) => {
                let delivery = self.delivery(keys, idx)?;
                delivery.finish(self, true)?;
                Ok(delivery.accepted)
            }
            git::ControlState::Pending => {
                if self.git.head().as_ref() != Some(&pending.base) {
                    return Err(diverged(
                        "The local branch changed during a pending control update",
                    ));
                }
                Ok(idx)
            }
            // Record the lost race *before* a pull can pin newer state. A
            // later merge may include our commit with an older file tree.
            // Keep the refusal for the next push, including after a restart.
            git::ControlState::Advanced if matches!(intent, Intent::Observe) => {
                if !pending.superseded {
                    idx.record_outcome(AccessChange::from_history(&t.control_history()?)?, false);
                    idx.transition
                        .as_mut()
                        .and_then(|t| t.control.as_mut())
                        .expect("pending control")
                        .superseded = true;
                    self.write_index(keys, &mut idx)?;
                }
                Ok(idx)
            }
            git::ControlState::Advanced => {
                let dir = self.stage_dir(t)?;
                if !pending.superseded {
                    idx.record_outcome(AccessChange::from_history(&t.control_history()?)?, false);
                }
                let t = idx.transition.take().expect("pending control");
                self.write_index(keys, &mut idx)?;
                t.clear_rotation(self);
                self.remove_stage(&dir)?;
                Err(SyncError::new("REMOTE_CHANGED", RETRY))
            }
        }
    }

    /// Only this detached checkout sees the provisional authority, refreshed
    /// recipients, rotated ciphertext, new counters and merge baselines.
    fn build_control(
        &self,
        store: &Store,
        keys: &Keys,
        stage: &Sync,
        mut next: Index,
        message: Option<&str>,
    ) -> Result<Prepared> {
        let t = next.transition.as_mut().expect("pending control");
        let pending = t.control.take().expect("Git delivery");
        // A crash before recording the commit cannot have published it.
        self.remove_stage(&stage.data_dir)?;
        vaultos_core::fs_safe::private_dir(&stage.data_dir)?;
        self.git
            .add_detached(stage.repo(), &pending.base)
            .map_err(SyncError::plain)?;
        let written = t.old.len();
        stage.write_index(keys, &mut next)?;
        stage.apply_transition(keys, self)?;
        let checked = stage
            .check(store, true, &BTreeSet::new())?
            .require_clean()?;
        let auth = checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        let wrote = match auth.last_change() {
            Change::Pair { .. } | Change::Remove { .. } => stage.push_local(store)?,
            _ => Wrote {
                written,
                reencrypted_for_new_recipients: matches!(auth.last_change(), Change::Scope { .. }),
                counter: checked.latest[&keys.machine_id],
                ..Wrote::default()
            },
        };
        let staged = stage.commit_push(store, message, wrote)?;
        if let Some(error) = staged.failed {
            return Err(SyncError::new("COMMIT_FAILED", error));
        }
        stage
            .check(store, true, &BTreeSet::new())?
            .require_clean()?;
        Ok(Prepared {
            commit: stage
                .git
                .head()
                .ok_or_else(|| diverged("Missing control commit"))?,
            index_mac: stage
                .read_index(keys)?
                .mac
                .ok_or_else(|| scope_error("Missing staged index"))?,
            wrote: staged.wrote,
        })
    }

    pub(super) fn prepare_control(
        &self,
        store: &Store,
        message: Option<&str>,
    ) -> Result<Option<Staged>> {
        let keys = self.keys(store)?;
        let mut idx = self.reconcile_control(&keys, Intent::Publish)?;
        let Some(t) = &idx.transition else {
            return Ok(None);
        };
        let Some(pending) = &t.control else {
            return Ok(None);
        };
        let dir = self.stage_dir(t)?;
        let checkout = self.check_stage_dir(&dir)?;
        let stage = Sync::new(&dir, &checkout);
        let prepared = match &pending.prepared {
            Some(prepared) => {
                // The private checkout may have been on disk across a restart.
                // Never send a replacement commit or use unverified peer data.
                if stage.git.head().as_ref() != Some(&prepared.commit)
                    || !stage.unsent().is_some_and(|paths| paths.is_empty())
                {
                    return Err(diverged("The pending control checkout changed"));
                }
                stage
                    .check(store, false, &BTreeSet::new())?
                    .require_clean()?;
                prepared.clone()
            }
            None => {
                let prepared = self.build_control(store, &keys, &stage, idx.clone(), message)?;
                let pending = idx
                    .transition
                    .as_mut()
                    .and_then(|t| t.control.as_mut())
                    .expect("pending control");
                pending.prepared = Some(prepared.clone());
                // No network operation can send this commit until the live
                // index authenticates both its id and its prospective index.
                self.write_index(&keys, &mut idx)?;
                idx.transition
                    .as_ref()
                    .expect("pending control")
                    .clear_rotation(self);
                prepared
            }
        };
        let delivery = self.delivery(&keys, idx)?;
        Ok(Some(Staged {
            wrote: prepared.wrote,
            fingerprint: store.content_fingerprint()?,
            machine_id: keys.machine_id,
            no_git: false,
            failed: None,
            commit: Some(git::Commit {
                ok: true,
                committed: true,
                sha: Some(prepared.commit),
                error: String::new(),
            }),
            nudges: nudge::Targets::verified(&stage, store),
            control: Some(delivery),
        }))
    }
}
