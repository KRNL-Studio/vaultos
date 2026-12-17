//! A Git control change is speculative until its exact commit reaches the
//! remote. Keep its signed transition in the authenticated live index, but
//! apply it (including any data writes and counters) in a detached checkout
//! with its own index. A lost race never needs a rebase or a branch reset.

use super::*;

pub(super) const RETRY: &str =
    "The remote changed before delivery. The control change was discarded. Pull, review the latest state and run the change again.";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pending {
    base: String,
    branch: String,
    prepared: Option<Prepared>,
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
    pub(super) fn refresh_control(&self, store: &Store, keys: &Keys) -> Result<()> {
        self.commit_leftovers(store)?;
        if self.git.is_repo() && self.git.head().is_some() {
            self.fetch()?;
        }
        if self
            .reconcile_control(keys, Intent::Publish)?
            .transition
            .is_some()
        {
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
        }))
    }

    fn stage_dir(&self, t: &Transition) -> Result<PathBuf> {
        let id = str_of(&t.marker, "generation");
        if !is_hex(id, 32) {
            return Err(scope_error("Invalid control generation"));
        }
        Ok(self.data_dir.join(format!("sync-control-{id}")))
    }

    fn remove_stage(&self, dir: &Path) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        vaultos_core::fs_safe::private_dir(dir)?;
        let checkout = dir.join("checkout");
        if checkout.join(".git").exists() {
            self.git
                .remove_detached(&checkout)
                .map_err(SyncError::plain)?;
        }
        std::fs::remove_dir_all(dir)
            .map_err(|e| SyncError::plain(format!("Cannot clean up sync staging: {e}")))
    }

    fn delivery(&self, keys: &Keys, mut idx: Index) -> Result<Delivery> {
        let t = idx
            .transition
            .take()
            .ok_or_else(|| scope_error("Missing control update"))?;
        let dir = self.stage_dir(&t)?;
        let pending = t
            .control
            .ok_or_else(|| scope_error("Missing pending delivery"))?;
        let prepared = pending
            .prepared
            .ok_or_else(|| scope_error("Missing prepared commit"))?;
        let stage = Sync::new(&dir, &dir.join("checkout"));
        let accepted = stage.read_index(keys)?;
        if accepted.mac.as_ref() != Some(&prepared.index_mac) {
            return Err(scope_error("Changed pending sync index"));
        }
        idx.mac = Some(idx.mac(keys)?);
        Ok(Delivery {
            base: pending.base,
            branch: pending.branch,
            commit: prepared.commit,
            original: sha256_hex(&read_regular(&self.index_path(), MAX_VAULT_BYTES)?),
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
        match self
            .git
            .control_state(&pending.base, commit)
            .map_err(diverged)?
        {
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
            // A pull (including a nudge) can see a competing commit while
            // approval is waiting for Push. Leave the decision and the
            // retry notice for the caller that tries to publish the change.
            git::ControlState::Advanced if matches!(intent, Intent::Observe) => Ok(idx),
            git::ControlState::Advanced => {
                let dir = self.stage_dir(t)?;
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
        let stage = Sync::new(&dir, &dir.join("checkout"));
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
