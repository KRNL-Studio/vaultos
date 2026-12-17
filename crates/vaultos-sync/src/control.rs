//! A Git control change is speculative until its exact commit reaches the
//! remote. Keep its signed transition in the authenticated live index, but
//! apply it (including any data writes and counters) in a detached checkout
//! with its own index. A lost race never needs a rebase or a branch reset.
//!
//! Persisted state machine for any signed access entry `E = (head, previous)`
//! prepared for pushing:
//! - `Pending(E)`: awaiting delivery in `idx.transition`.
//! - `Tracked(E)`: recorded in `idx.discarded_changes` with `heads: [E]` until
//!   a verified pull or confirmed delivery pins either `E` itself or a
//!   different entry in `E`'s position (`Void`, retry, or another owner's
//!   change). Merely observing `E` or another entry on the remote never ends
//!   tracking.
//! - `PendingVoid(E)`: an owner-signed `Change::Void` staged with its
//!   `VoidPlan` in one atomic index write, delivered via the same detached
//!   worktree path. Losing a race clears only the `Void` transition while
//!   keeping `Tracked(E)` intact.
//! - Terminal 1 (`Abandoned`): a different entry at/past `previous` is pinned;
//!   `E.head` moves atomically to bounded `idx.abandoned_heads` and any future
//!   history containing it is refused.
//! - Terminal 2 (`DeliveredPinned`): `E` itself is verified and pinned in
//!   `idx.authority`; `E` moves to `delivered_on_remote: true` (naming its
//!   normal undo command) and blocks new data pushes until undone or
//!   acknowledged.

use super::*;

pub(super) const RETRY: &str =
    "The remote changed before delivery. The control change was discarded. Pull, review the latest state and run the change again.";

const VOID_RETRY: &str =
    "The remote changed before the signed abandonment could be delivered. Pull, review access, and try again.";

pub(super) const MAX_ABANDONED_HEADS: usize = 256;

/// One abandoned authority head paired with the history head it was signed on
/// top of, so pruning at `MAX_ABANDONED_HEADS` never drops a head that is still
/// live at the pinned authority tip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AbandonedHead {
    pub head: String,
    pub previous: String,
}

/// Records an in-flight pure fast-forward pull before verification succeeds,
/// so if the remote later withdraws a rejected/unverified commit the next
/// `pull` resets cleanly to `base` without manual Git intervention.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnverifiedPull {
    pub base: String,
    pub head: String,
}

/// The local receipt contains only the reviewed access decision. It never
/// includes device keys, project names, ciphertext or record contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<scope::Devices>,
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
                previous: Some(auth.previous_scope(tag)),
            },
            Change::Start { .. } | Change::Void { .. } => {
                return Err(scope_error("Unexpected non-access history change"))
            }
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

    pub(super) fn undo_command(&self, self_id: &str) -> String {
        match self {
            Self::Trust { id, .. } => format!("vaultos sync untrust {id}"),
            Self::Role { id, role } => {
                if id == self_id && *role == Role::AgentServer {
                    format!(
                        "this device was demoted to agent-server; ask another owner to run: vaultos sync role {id} owner"
                    )
                } else {
                    let opposite = match role {
                        Role::Owner => "agent-server",
                        Role::AgentServer => "owner",
                    };
                    format!("vaultos sync role {id} {opposite}")
                }
            }
            Self::Scope { tag, previous, .. } => match previous {
                Some(scope::Devices::All) => {
                    format!("vaultos sync scope set tag:{tag} --devices all")
                }
                Some(scope::Devices::Only(ids)) => format!(
                    "vaultos sync scope set tag:{tag} --devices {}",
                    ids.iter().cloned().collect::<Vec<_>>().join(",")
                ),
                None => format!(
                    "vaultos sync scope show tag:{tag} and vaultos sync scope set tag:{tag} --devices <all|device-ids>"
                ),
            },
            Self::Remove { id } => {
                format!(
                    "device {id} was removed (retired ids and keys cannot be re-enrolled); initialize a new device identity and pair it with vaultos sync pair if needed"
                )
            }
        }
    }
}

/// A discarded, canceling, or delivered-and-pinned access change tracked in
/// the authenticated index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Discarded {
    #[serde(flatten)]
    pub change: AccessChange,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<AbandonedHead>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub canceling: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delivered_on_remote: bool,
}

impl Discarded {
    pub(super) fn summary(&self, self_id: &str) -> Value {
        let mut v = json!(self.change);
        if self.canceling {
            v["cancelPending"] = json!(true);
        }
        if self.delivered_on_remote {
            v["deliveredOnRemote"] = json!(true);
            v["undoCommand"] = json!(self.change.undo_command(self_id));
        }
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum VoidKind {
    Cancel,
    Dismiss,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct VoidPlan {
    pub kind: VoidKind,
    pub target: String,
    pub replacing: Vec<Discarded>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewind_delivered: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub(super) enum Outcome {
    Delivered { change: AccessChange },
    Discarded { change: AccessChange },
    Canceled { change: AccessChange },
    Dismissed { target: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pending {
    base: String,
    branch: String,
    pub(super) prepared: Option<Prepared>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) superseded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) void: Option<VoidPlan>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Prepared {
    pub(super) commit: String,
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
    rewind_delivered: bool,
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

enum RemoteResolution {
    SeenOnRemote(Value),
    BehindRemote(Value),
    NeedsVoid(String),
}

fn diverged(message: impl Into<String>) -> SyncError {
    SyncError::new("GIT_HISTORY_DIVERGED", message)
}

pub(super) fn delivered_error(delivered: &[AccessChange], self_id: &str) -> SyncError {
    let hint = delivered
        .first()
        .map(|c| c.undo_command(self_id))
        .unwrap_or_else(|| "review vaultos sync devices and scopes".into());
    SyncError::new(
        "CONTROL_DELIVERED",
        format!(
            "An earlier canceled or discarded access change took effect on the remote and is now pinned. Undo it with: {hint} (or acknowledge with vaultos sync cancel / vaultos sync dismiss)."
        ),
    )
}

pub(super) fn unacknowledged_delivery_error(idx: &Index, self_id: &str) -> SyncError {
    let delivered: Vec<AccessChange> = idx
        .discarded_changes
        .iter()
        .filter(|d| d.delivered_on_remote)
        .map(|d| d.change.clone())
        .collect();
    delivered_error(&delivered, self_id)
}

struct VoidStatus<'a> {
    kind: VoidKind,
    target: &'a str,
    replacing: &'a [Discarded],
    remote_checked: bool,
    push: Option<Value>,
}

fn void_done_json(status: VoidStatus<'_>) -> Value {
    let mut out = match status.kind {
        VoidKind::Cancel => json!({
            "canceled": true,
            "cancelPending": false,
            "delivered": true,
            "change": status.replacing.first().map(|d| &d.change),
            "remoteChecked": status.remote_checked,
        }),
        VoidKind::Dismiss => json!({
            "dismissed": status.target,
            "dismissPending": false,
            "delivered": true,
            "remoteChecked": status.remote_checked,
        }),
    };
    if let Some(push) = status.push {
        out["push"] = push;
    }
    out
}

fn void_pending_json(status: VoidStatus<'_>, pending: bool, code: &str, error: &str) -> Value {
    let mut out = match status.kind {
        VoidKind::Cancel => json!({
            "canceled": false,
            "cancelPending": true,
            "delivered": false,
            "pending": pending,
            "change": status.replacing.first().map(|d| &d.change),
            "remoteChecked": status.remote_checked,
            "code": code,
            "error": error,
        }),
        VoidKind::Dismiss => json!({
            "dismissed": false,
            "dismissPending": true,
            "delivered": false,
            "pending": pending,
            "target": status.target,
            "remoteChecked": status.remote_checked,
            "code": code,
            "error": error,
        }),
    };
    if let Some(push) = status.push {
        out["push"] = push;
    }
    out
}

fn void_seen_on_remote_json(kind: VoidKind, target: &str, replacing: &[Discarded]) -> Value {
    let mut out = void_pending_json(
        VoidStatus {
            kind,
            target,
            replacing,
            remote_checked: true,
            push: None,
        },
        false,
        "CONTROL_SEEN_ON_REMOTE",
        "The prepared access change appeared on the remote before its abandonment could be delivered. Run vaultos sync pull to verify and pin the remote state, then undo it if it took effect or retry if it disappeared.",
    );
    out["seenOnRemote"] = json!(true);
    out
}

fn void_delivered_json(
    kind: VoidKind,
    target: &str,
    delivered: &[AccessChange],
    self_id: &str,
    acknowledged: bool,
) -> Value {
    let undo = delivered
        .first()
        .map(|c| c.undo_command(self_id))
        .unwrap_or_default();
    let message = format!(
        "The access change was already delivered to the remote and is pinned. Undo it with: {undo}"
    );
    match kind {
        VoidKind::Cancel => json!({
            "canceled": false,
            "cancelPending": false,
            "acknowledged": acknowledged,
            "delivered": true,
            "deliveredOnRemote": true,
            "pinned": true,
            "undoCommand": undo,
            "change": delivered.first(),
            "remoteChecked": true,
            "error": message,
        }),
        VoidKind::Dismiss => json!({
            "dismissed": false,
            "dismissPending": false,
            "acknowledged": acknowledged,
            "delivered": true,
            "deliveredOnRemote": true,
            "pinned": true,
            "undoCommand": undo,
            "target": target,
            "changes": delivered,
            "remoteChecked": true,
            "error": message,
        }),
    }
}

impl Index {
    pub(super) fn control_pending(&self) -> bool {
        self.transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .is_some_and(|p| !p.superseded)
    }

    pub(super) fn has_unacknowledged_delivery(&self) -> bool {
        self.discarded_changes.iter().any(|d| d.delivered_on_remote)
    }

    pub(super) fn clear_discard_removal(&mut self, id: &str, auth: &Authority) -> Result<()> {
        self.promote_superseded_discards(auth)?;
        self.discarded_changes.retain(|old| {
            let (kind, target) = old.change.key();
            if target != id {
                return true;
            }
            if kind == "sync_untrust" {
                return false;
            }
            !(old.delivered_on_remote && matches!(kind, "sync_trust" | "sync_role"))
        });
        Ok(())
    }

    pub(super) fn clear_remote_confirmed_removal(&mut self, id: &str) {
        self.discarded_changes.retain(|old| {
            let (kind, target) = old.change.key();
            if target != id {
                return true;
            }
            if kind == "sync_untrust" && old.heads.is_empty() {
                return false;
            }
            !(old.delivered_on_remote
                && matches!(kind, "sync_untrust" | "sync_trust" | "sync_role"))
        });
    }

    /// Record an abandoned authority head in the authenticated index, keeping
    /// the list bounded at `MAX_ABANDONED_HEADS`. Only entries already forked
    /// by a newer pinned authority head may be pruned when full; a live head at
    /// the current authority tip is never dropped.
    pub(super) fn record_abandoned_head(
        &mut self,
        entry: AbandonedHead,
        auth: Option<&Authority>,
    ) -> Result<()> {
        if !is_hex(&entry.head, 64) || !is_hex(&entry.previous, 64) {
            return Err(scope_error("Invalid abandoned history head"));
        }
        if self.abandoned_heads.iter().any(|a| a.head == entry.head) {
            return Ok(());
        }
        if self.abandoned_heads.len() >= MAX_ABANDONED_HEADS {
            let prune = self.abandoned_heads.iter().position(|a| {
                self.authority.as_deref() != Some(a.previous.as_str())
                    && auth.is_none_or(|au| {
                        au.head() != a.previous
                            && au.contains_head(&a.previous)
                            && !au.contains_head(&a.head)
                    })
            });
            let Some(pos) = prune else {
                return Err(scope_error(
                    "Too many abandoned access changes at the current device history head",
                ));
            };
            self.abandoned_heads.remove(pos);
        }
        self.abandoned_heads.push(entry);
        Ok(())
    }

    pub(super) fn record_discard(
        &mut self,
        change: AccessChange,
        heads: Vec<AbandonedHead>,
        canceling: bool,
        audit: bool,
    ) -> Result<()> {
        if heads.is_empty() {
            if let Some(existing) = self
                .discarded_changes
                .iter_mut()
                .find(|d| !d.delivered_on_remote && d.change == change && d.heads.is_empty())
            {
                existing.canceling |= canceling;
            } else {
                if self.discarded_changes.len() >= MAX_ABANDONED_HEADS {
                    return Err(scope_error(
                        "Too many discarded access changes pending in sync index",
                    ));
                }
                self.discarded_changes.push(Discarded {
                    change: change.clone(),
                    heads: Vec::new(),
                    canceling,
                    delivered_on_remote: false,
                });
            }
        } else {
            // Track one independent persisted state-machine entry per prepared
            // signed head so two entries for the same target (or a new entry
            // after a pinned delivery) can never overwrite or swallow each other.
            let mut seen = BTreeSet::new();
            for h in heads {
                if !seen.insert(h.head.clone()) {
                    continue;
                }
                if self.abandoned_heads.iter().any(|a| a.head == h.head) {
                    continue;
                }
                if let Some(existing) = self.discarded_changes.iter_mut().find(|d| {
                    !d.delivered_on_remote && d.heads.iter().any(|old| old.head == h.head)
                }) {
                    existing.canceling |= canceling;
                } else {
                    if self.discarded_changes.len() >= MAX_ABANDONED_HEADS {
                        return Err(scope_error(
                            "Too many discarded access changes pending in sync index",
                        ));
                    }
                    self.discarded_changes.push(Discarded {
                        change: change.clone(),
                        heads: vec![h],
                        canceling,
                        delivered_on_remote: false,
                    });
                }
            }
        }
        if audit {
            self.control_audit.push(Outcome::Discarded { change });
        }
        Ok(())
    }

    /// Any tracked head whose parent is now strictly behind the verified and
    /// pinned `auth` (and which did not itself land in `auth`) is
    /// cryptographically forked; promote it into `abandoned_heads` while
    /// keeping the visible notice until retried or dismissed/canceled.
    pub(super) fn promote_superseded_discards(&mut self, auth: &Authority) -> Result<()> {
        let mut to_abandon = Vec::new();
        for d in &mut self.discarded_changes {
            if d.delivered_on_remote {
                continue;
            }
            let mut keep = Vec::new();
            for h in std::mem::take(&mut d.heads) {
                if !auth.contains_head(&h.head)
                    && auth.contains_head(&h.previous)
                    && auth.head() != h.previous
                {
                    to_abandon.push(h);
                } else {
                    keep.push(h);
                }
            }
            d.heads = keep;
        }
        for h in to_abandon {
            self.record_abandoned_head(h, Some(auth))?;
        }
        Ok(())
    }

    /// Called only in the atomic index write of a fully verified pull that pins
    /// `auth`. Any tracked head that landed in `auth` is now permanently pinned
    /// in `idx.authority`; retain only the matched delivered head so `cancel`
    /// and `dismiss` can detect if a host later hides it, record its delivery
    /// audit, and leave a visible `delivered_on_remote` notice naming its undo
    /// command.
    pub(super) fn mark_delivered_discards(&mut self, auth: &Authority) -> Vec<AccessChange> {
        let mut delivered = Vec::new();
        for d in &mut self.discarded_changes {
            if !d.delivered_on_remote && d.heads.iter().any(|h| auth.contains_head(&h.head)) {
                d.heads.retain(|h| auth.contains_head(&h.head));
                d.delivered_on_remote = true;
                self.control_audit.push(Outcome::Delivered {
                    change: d.change.clone(),
                });
                delivered.push(d.change.clone());
            }
        }
        delivered
    }

    /// Read-only check used when `remember == false` (such as `commit_leftovers`).
    pub(super) fn check_withheld_delivered(&self, auth: &Authority, self_id: &str) -> Result<()> {
        let matched: Vec<AccessChange> = self
            .discarded_changes
            .iter()
            .filter(|d| {
                !d.delivered_on_remote && d.heads.iter().any(|h| auth.contains_head(&h.head))
            })
            .map(|d| d.change.clone())
            .collect();
        if !matched.is_empty() {
            return Err(delivered_error(&matched, self_id));
        }
        if let Some(plan) = self
            .transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .and_then(|p| p.void.as_ref())
        {
            let void_matched: Vec<AccessChange> = plan
                .replacing
                .iter()
                .filter(|d| {
                    !d.delivered_on_remote && d.heads.iter().any(|h| auth.contains_head(&h.head))
                })
                .map(|d| d.change.clone())
                .collect();
            if !void_matched.is_empty() {
                return Err(delivered_error(&void_matched, self_id));
            }
        }
        Ok(())
    }

    /// A receipt proves inclusion in Git, not that the proposed tree is
    /// still safe. Check the prospective pins against the authenticated live
    /// index, including when recovering a proposal from an older client.
    fn check_successor(
        &self,
        keys: &Keys,
        auth: &Authority,
        next: &Index,
        rewind_delivered: bool,
    ) -> Result<()> {
        let rewind_ok = rewind_delivered
            && matches!(
                auth.last_change(),
                Change::Void { abandoned }
                    if self.authority.as_deref() == Some(abandoned.as_str())
                        && self
                            .discarded_changes
                            .iter()
                            .filter(|d| d.delivered_on_remote)
                            .chain(&self.acknowledged_delivered)
                            .any(|d| {
                                d.heads.iter().any(|h| {
                                    h.head == *abandoned && h.previous == auth.previous_head()
                                })
                            })
                        && next.abandoned_heads.iter().any(|a| a.head == *abandoned)
            );
        if !rewind_ok {
            auth.verify_pin(keys, self)?;
        }
        auth.verify_pin(keys, next)?;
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
        let abandoned_covered = self.abandoned_heads.iter().all(|a| {
            next.abandoned_heads.contains(a)
                || (next.abandoned_heads.len() >= MAX_ABANDONED_HEADS
                    && auth.head() != a.previous
                    && auth.contains_head(&a.previous)
                    && !auth.contains_head(&a.head))
        });
        if next.authority.as_deref() != Some(auth.head())
            || next.scopes != auth.scopes
            || (!rewind_ok && !next.scopes.covers(&self.scopes))
            || next.sync_version < self.sync_version
            || next.last_push.as_ref().map(|p| p.counter)
                < self.last_push.as_ref().map(|p| p.counter)
            || !self.confirmed.is_subset(&next.confirmed)
            || !manifests_covered
            || !abandoned_covered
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
            if self.rewind_delivered {
                sync.git.reset_hard(&self.commit).map_err(diverged)?;
            } else {
                sync.git.fast_forward(&self.commit).map_err(diverged)?;
            }
            write_json(&sync.index_path(), &self.accepted)?;
            #[cfg(all(test, debug_assertions))]
            vaultos_core::fs_safe::test_io::step("index_write:delivery_accepted");
        } else {
            write_json(&sync.index_path(), &self.discarded)?;
            #[cfg(all(test, debug_assertions))]
            vaultos_core::fs_safe::test_io::step("index_write:delivery_discarded");
        }
        sync.remove_stage(&self.dir)?;
        Ok(())
    }

    pub(super) fn deliver(&self, sync: &Sync) -> git::Remote {
        if let Err(e) = self.check_base(sync) {
            return git::Remote::fail(e.code, e.message);
        }
        let head_ok = if self.rewind_delivered {
            sync.git
                .head()
                .is_some_and(|h| sync.git.contains(&h, &self.base) == Ok(true))
        } else {
            sync.git.head().as_ref() == Some(&self.base)
        };
        if !head_ok {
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

struct StageGuard<'a> {
    sync: &'a Sync,
    dir: PathBuf,
}

impl Drop for StageGuard<'_> {
    fn drop(&mut self) {
        let _ = self.sync.remove_stage(&self.dir);
    }
}

struct UnpushedBaseline {
    merge_base: String,
    own_manifest_seen: Option<Seen>,
    records: BTreeMap<String, Option<String>>,
    value_bases: BTreeMap<String, Option<project_values::Parts>>,
    tombs: BTreeMap<String, Option<String>>,
}

impl Sync {
    /// Remove any leftover `sync-control-<32hex>` staging directories whose
    /// generation is not the currently active transition. Prevents crash points
    /// from leaking orphaned detached worktrees or directories.
    pub(super) fn sweep_orphan_stages(&self, active_gen: Option<&str>) {
        let Ok(entries) = std::fs::read_dir(&self.data_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(id) = name.strip_prefix("sync-control-") else {
                continue;
            };
            if is_hex(id, 32) && active_gen != Some(id) {
                let _ = self.remove_stage(&entry.path());
            }
        }
    }

    /// Fetch remote refs once, verify the remote commit in a temporary
    /// detached worktree, and advance the live checkout only if verification
    /// succeeds.
    pub(super) fn fetch_and_prepare(&self, store: &Store) -> Result<bool> {
        if !self.git.is_repo() {
            return Ok(false);
        }
        let before = self.git.head();
        self.fetch_refs()?;
        self.prepare_ff(store)?;
        Ok(self.git.head() != before)
    }

    /// Purely local recovery after `git.fetch()`: if an earlier pull recorded
    /// `unverified_pull` and crashed before verification pinned it, and the
    /// remote later withdrew it in favor of a commit descending from the
    /// verified base, reset back to that base cleanly.
    pub(super) fn rewind_unverified_pull(&self, store: &Store) -> Result<()> {
        if !self.git.is_repo() {
            return Ok(());
        }
        let keys = self.keys(store)?;
        let mut idx = self.read_index(&keys)?;
        let Some(unv) = idx.unverified_pull.clone() else {
            return Ok(());
        };
        let clean = self.unsent().is_some_and(|paths| paths.is_empty());
        let local_head = self.git.head();
        let remote_head = self.git.remote_head();
        let mut changed = false;
        if local_head.as_deref() == Some(unv.head.as_str()) && unv.head != unv.base {
            if clean
                && remote_head.as_deref() != Some(unv.head.as_str())
                && remote_head
                    .as_deref()
                    .is_some_and(|r| self.git.contains(r, &unv.base) == Ok(true))
            {
                self.git.reset_hard(&unv.base).map_err(diverged)?;
                idx.unverified_pull = None;
                changed = true;
            }
        } else {
            idx.unverified_pull = None;
            changed = true;
        }
        if changed {
            self.write_index(&keys, &mut idx)?;
        }
        Ok(())
    }

    /// Verify that unpushed local commits (`merge_base..HEAD`) contain ONLY
    /// this device's own data, heartbeat, or pairing-request changes — never
    /// control/authority/format changes and never another device's commits or
    /// records — and recover the `merge_base` baseline so local vault edits
    /// will be regenerated for the new recipients after advancing to `remote_head`.
    fn inspect_own_unpushed_data(
        &self,
        keys: &Keys,
        remote_head: &str,
    ) -> Result<UnpushedBaseline> {
        let merge_base = self.git.merge_base("HEAD", remote_head).map_err(diverged)?;
        if self
            .git
            .touches_control_files(&merge_base, "HEAD")
            .map_err(diverged)?
        {
            return Err(diverged(
                "The local branch and remote diverged across an access or format change. See docs/RECOVERY.md.",
            ));
        }
        let changed = self.git.diff_paths(&merge_base, "HEAD").map_err(diverged)?;
        let my_manifest = format!("manifests/{}.json", keys.machine_id);
        let my_heartbeat = format!("peers/{}.json", keys.machine_id);
        let my_request = format!("machines/{}.json", keys.machine_id);
        let mut touches_data = false;
        for rel in &changed {
            let is_record = rel.starts_with("records/") && sync_file(rel);
            let is_tomb = rel.starts_with("tombstones/") && sync_file(rel);
            if is_record || is_tomb {
                touches_data = true;
            } else if rel != &my_manifest
                && rel != &my_heartbeat
                && rel != &my_request
                && !activity::is_own_path(rel, &keys.machine_id)
            {
                return Err(diverged(format!(
                    "Cannot drop unpushed local commits touching {rel}. See docs/RECOVERY.md."
                )));
            }
        }
        if touches_data {
            let signed = read_json(&self.rel(&my_manifest), MAX_MANIFEST).map_err(|_| {
                diverged("Local unpushed data commits are missing a valid own manifest")
            })?;
            let m = signed.get("manifest").cloned().unwrap_or(Value::Null);
            if str_of(&m, "machineId") != keys.machine_id
                || !verify_signed(
                    &keys.signing_public(),
                    manifest_context(&m),
                    &m,
                    str_of(&signed, "signature"),
                )
            {
                return Err(diverged(
                    "Local unpushed manifest failed signature verification",
                ));
            }
            let accepted = Accepted::parse(&keys.machine_id, &m).map_err(diverged)?;
            for rel in &changed {
                if (rel.starts_with("records/") || rel.starts_with("tombstones/"))
                    && self.rel(rel).exists()
                    && !accepted
                        .files
                        .get(rel)
                        .is_some_and(|e| e.by == keys.machine_id)
                {
                    return Err(diverged(format!(
                        "Cannot drop unpushed commit containing another device's file {rel}"
                    )));
                }
            }
        }
        let own_manifest_seen =
            match self
                .git
                .rev_file(&merge_base, &my_manifest, MAX_MANIFEST as usize)
            {
                Ok(bytes) => {
                    let signed: Value = serde_json::from_slice(&bytes)
                        .map_err(|_| diverged("Invalid own manifest at merge base"))?;
                    let m = signed.get("manifest").cloned().unwrap_or(Value::Null);
                    if str_of(&m, "machineId") != keys.machine_id
                        || !verify_signed(
                            &keys.signing_public(),
                            manifest_context(&m),
                            &m,
                            str_of(&signed, "signature"),
                        )
                    {
                        return Err(diverged("Invalid own manifest signature at merge base"));
                    }
                    let accepted = Accepted::parse(&keys.machine_id, &m).map_err(diverged)?;
                    Some(Seen {
                        counter: accepted.counter,
                        at: str_of(&m, "pushedAt").to_owned(),
                        hash: accepted.hash,
                    })
                }
                Err(_) => None,
            };
        let mut records = BTreeMap::new();
        let mut value_bases = BTreeMap::new();
        let mut tombs = BTreeMap::new();
        for rel in &changed {
            if let Some(name) = rel
                .strip_prefix("records/")
                .and_then(|s| s.strip_suffix(".age"))
            {
                let decoded = self
                    .git
                    .rev_file(&merge_base, rel, MAX_SYNC_FILE as usize)
                    .ok()
                    .and_then(|b| Self::decrypt_base_record(keys, &b));
                let (meta, parts) = match decoded {
                    Some((meta, parts)) => (Some(meta), parts),
                    None => (None, None),
                };
                records.insert(name.to_owned(), meta);
                value_bases.insert(name.to_owned(), parts);
            } else if let Some(name) = rel
                .strip_prefix("tombstones/")
                .and_then(|s| s.strip_suffix(".age"))
            {
                let meta = self
                    .git
                    .rev_file(&merge_base, rel, MAX_SYNC_FILE as usize)
                    .ok()
                    .and_then(|b| Self::decrypt_base_meta(keys, rel, &b));
                tombs.insert(name.to_owned(), meta);
            }
        }
        Ok(UnpushedBaseline {
            merge_base,
            own_manifest_seen,
            records,
            value_bases,
            tombs,
        })
    }

    /// Verify the already-fetched remote commit in a temporary detached
    /// worktree BEFORE moving the live checkout. Only if it verifies and
    /// extends pinned history does this advance `HEAD` in one recorded step
    /// (dropping this device's own unpushed data commits if needed so they are
    /// regenerated for current recipients, never dropping a signed control
    /// change or another device's record). A failed verification or locked
    /// vault leaves `HEAD` and `sync-index.json` untouched.
    pub fn prepare_ff(&self, store: &Store) -> Result<()> {
        if !self.git.is_repo() {
            return Ok(());
        }
        let keys = self.keys(store)?;
        self.recover_push(store)?;
        self.recover_activity(&keys);
        self.rewind_unverified_pull(store)?;
        let mut idx = self.reconcile_control(&keys, Intent::Observe)?;
        let active_gen = idx
            .transition
            .as_ref()
            .map(|t| str_of(&t.marker, "generation").to_owned());
        self.sweep_orphan_stages(active_gen.as_deref());
        let (Some(local_head), Some(remote_head)) = (self.git.head(), self.git.remote_head())
        else {
            return Ok(());
        };
        if local_head == remote_head {
            return Ok(());
        }
        let div = self.git.divergence().map_err(diverged)?;
        if div.behind == 0 {
            return Ok(());
        }
        if !self.unsent().is_some_and(|paths| paths.is_empty()) {
            return Err(SyncError::new(
                "LOCAL_SYNC_REPO_DIRTY",
                "Uncommitted changes block updating the sync checkout",
            ));
        }
        let unpushed = if div.ahead > 0 {
            Some(self.inspect_own_unpushed_data(&keys, &remote_head)?)
        } else {
            None
        };
        // Verify remote_head in a temporary detached worktree without touching
        // the live checkout or live index.
        let verify_dir = self
            .data_dir
            .join(format!("sync-control-{}", hex(&random_array::<16>())));
        let verify_checkout = self.check_stage_dir(&verify_dir)?;
        let _guard = StageGuard {
            sync: self,
            dir: verify_dir.clone(),
        };
        private_mkdir(&verify_dir)?;
        self.git
            .add_detached(&verify_checkout, &remote_head)
            .map_err(diverged)?;
        let stage = Sync::new(&verify_dir, &verify_checkout);
        let mut verify_idx = idx.clone();
        if let Some(base) = &unpushed {
            match &base.own_manifest_seen {
                Some(seen) => {
                    verify_idx
                        .seen_manifests
                        .insert(keys.machine_id.clone(), seen.clone());
                }
                None => {
                    verify_idx.seen_manifests.remove(&keys.machine_id);
                }
            }
        }
        verify_idx.format = FORMAT;
        verify_idx.mac = None;
        verify_idx.mac = Some(verify_idx.mac(&keys)?);
        write_json(&stage.index_path(), &verify_idx)?;
        let marker = read_json(&stage.dir(MARKER), 1024)?;
        if str_of(&marker, "app") != APP {
            return Err(SyncError::plain("Not a VaultOS sync repository"));
        }
        let version = marker
            .get("version")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        if version == MARKER_VERSION && keys.anchor.is_some() {
            let stage_auth = stage.authority(&keys)?;
            if !stage_auth.devices.contains_key(&keys.machine_id)
                && !stage_auth.retired.contains_key(&keys.machine_id)
            {
                let all = stage
                    .git
                    .tracked_paths(&["."])
                    .map_err(|_| SyncError::plain("Cannot list the sync repository's files"))?;
                let control: Vec<String> = all.into_iter().filter(|f| git_control(f)).collect();
                if !control.is_empty() {
                    return Err(SyncError::refusal(&[format!(
                        "Git control files in the sync repository change what it commits; remove them with git rm: {}",
                        quoted(&control)
                    )]));
                }
            } else {
                match stage.check_version(store, &keys, false, &BTreeSet::new(), version) {
                    Ok(checked) if !checked.problems.is_empty() => {
                        return Err(SyncError::refusal(&checked.problems));
                    }
                    Ok(_) => {}
                    Err(e) if e.code == "CONTROL_DELIVERED" => {}
                    Err(e) => return Err(e),
                }
            }
        } else {
            match stage.check_version(store, &keys, false, &BTreeSet::new(), version) {
                Ok(checked) if !checked.problems.is_empty() => {
                    return Err(SyncError::refusal(&checked.problems));
                }
                Ok(_) => {}
                Err(e) if e.code == "CONTROL_DELIVERED" => {}
                Err(e) => return Err(e),
            }
        }
        drop(_guard);
        // Verification succeeded. Move the live checkout in one recorded step.
        let base_commit = unpushed.as_ref().map_or_else(
            || {
                idx.unverified_pull
                    .as_ref()
                    .filter(|u| u.head == local_head)
                    .map_or_else(|| local_head.clone(), |u| u.base.clone())
            },
            |u| u.merge_base.clone(),
        );
        idx.unverified_pull = Some(UnverifiedPull {
            base: base_commit,
            head: remote_head.clone(),
        });
        if let Some(u) = &unpushed {
            match &u.own_manifest_seen {
                Some(seen) => {
                    idx.seen_manifests
                        .insert(keys.machine_id.clone(), seen.clone());
                }
                None => {
                    idx.seen_manifests.remove(&keys.machine_id);
                }
            }
            for (name, val) in &u.records {
                match val {
                    Some(v) => {
                        idx.records.insert(name.clone(), v.clone());
                    }
                    None => {
                        idx.records.remove(name);
                    }
                }
            }
            for (name, val) in &u.tombs {
                match val {
                    Some(v) => {
                        idx.tombstones.insert(name.clone(), v.clone());
                    }
                    None => {
                        idx.tombstones.remove(name);
                    }
                }
            }
            idx.restore_value_bases(&keys, &u.value_bases)?;
            // The dropped commits never reached the remote, so neither did their counters.
            // A final project transfer may only use the counter its owner signed, so give
            // it back. Otherwise the transfer could never finish after a lost race.
            let floor = u.own_manifest_seen.as_ref().map_or(0, |s| s.counter);
            idx.last_push = u.own_manifest_seen.as_ref().map(|s| LastPush {
                counter: s.counter,
                at: s.at.clone(),
            });
            idx.relayed
                .retain(|_, e| e.by != keys.machine_id || e.counter <= floor);
        }
        self.write_index(&keys, &mut idx)?;
        if let Some(u) = &unpushed {
            self.rollback_unpushed_activity(&keys, &u.merge_base);
            self.git.reset_hard(&remote_head).map_err(diverged)?;
        } else {
            self.git.fast_forward(&remote_head).map_err(diverged)?;
        }
        Ok(())
    }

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
            match outcome {
                Outcome::Delivered { change } => {
                    store.audit(change.key().0, &json!(change).to_string(), "human")?;
                }
                Outcome::Discarded { change } => {
                    store.audit("sync_discard", &json!(change).to_string(), "human")?;
                }
                Outcome::Canceled { change } => {
                    store.audit("sync_cancel", &json!(change).to_string(), "human")?;
                }
                Outcome::Dismissed { target } => {
                    store.audit("sync_dismiss", target, "human")?;
                }
            }
        }
        idx.control_audit.clear();
        self.write_index(&keys, &mut idx)
    }

    pub fn discarded_changes(&self, store: &Store) -> Result<Vec<Value>> {
        let keys = self.keys(store)?;
        let idx = self.read_index(&keys)?;
        Ok(idx
            .discarded_changes
            .iter()
            .map(|d| d.summary(&keys.machine_id))
            .collect())
    }

    /// Inspect the already-fetched remote device history against tracked
    /// entries. Never drops tracking or declares completion based on an
    /// unpinned remote observation alone: only a verified pull or confirmed
    /// delivery can pin either the entry itself or its replacement.
    fn resolve_remote_for_void(
        &self,
        keys: &Keys,
        idx: &Index,
        kind: VoidKind,
        target: &str,
        replacing: &[Discarded],
    ) -> Result<RemoteResolution> {
        let remote_auth = self.read_remote_history()?;
        remote_auth.verify_pin(keys, idx)?;
        if replacing
            .iter()
            .any(|d| d.heads.iter().any(|h| remote_auth.contains_head(&h.head)))
        {
            return Ok(RemoteResolution::SeenOnRemote(void_seen_on_remote_json(
                kind, target, replacing,
            )));
        }
        let mut live_head = None;
        for d in replacing {
            for h in &d.heads {
                if !remote_auth.contains_head(&h.previous) {
                    return Err(SyncError::new(
                        "SIGNATURE_INVALID",
                        "ROLLBACK or fork of the signed device history",
                    ));
                }
                if remote_auth.head() == h.previous && live_head.is_none() {
                    live_head = Some(h.head.clone());
                }
            }
        }
        if let Some(head) = live_head {
            return Ok(RemoteResolution::NeedsVoid(head));
        }
        Ok(RemoteResolution::BehindRemote(void_pending_json(
            VoidStatus {
                kind,
                target,
                replacing,
                remote_checked: true,
                push: None,
            },
            false,
            "BEHIND_REMOTE",
            "The remote device history advanced. Run vaultos sync pull to verify and pin the new state, then run this command again.",
        )))
    }

    fn deliver_pending_void(
        &self,
        store: &mut Store,
        keys: &Keys,
        plan: &VoidPlan,
        remote_checked: bool,
    ) -> Result<Value> {
        let message = match plan.kind {
            VoidKind::Cancel => "vault sync: canceled access change",
            VoidKind::Dismiss => "vault sync: dismissed discarded access change",
        };
        let prepared = match self.prepare_delivery(store, Some(message), Some(plan)) {
            Ok(p) => p,
            Err(e) if e.code == "REMOTE_CHANGED" => {
                self.flush_control_audit(store)?;
                let idx = self.read_index(keys)?;
                return match self.resolve_remote_for_void(
                    keys,
                    &idx,
                    plan.kind,
                    &plan.target,
                    &plan.replacing,
                )? {
                    RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => Ok(v),
                    RemoteResolution::NeedsVoid(_) => Ok(void_pending_json(
                        VoidStatus {
                            kind: plan.kind,
                            target: &plan.target,
                            replacing: &plan.replacing,
                            remote_checked,
                            push: None,
                        },
                        false,
                        "REMOTE_CHANGED",
                        VOID_RETRY,
                    )),
                };
            }
            Err(e) => {
                self.flush_control_audit(store)?;
                return Err(e);
            }
        };
        self.flush_control_audit(store)?;
        let Some(staged) = prepared else {
            // reconcile_control already confirmed remote delivery of this Void.
            return Ok(void_done_json(VoidStatus {
                kind: plan.kind,
                target: &plan.target,
                replacing: &plan.replacing,
                remote_checked,
                push: None,
            }));
        };
        let push = self.deliver(&staged);
        self.flush_control_audit(store)?;
        if push["delivered"] == true {
            return Ok(void_done_json(VoidStatus {
                kind: plan.kind,
                target: &plan.target,
                replacing: &plan.replacing,
                remote_checked: true,
                push: Some(push),
            }));
        }
        if push["code"] == "REMOTE_CHANGED" {
            let idx = self.read_index(keys)?;
            if plan.rewind_delivered {
                return Ok(void_pending_json(
                    VoidStatus {
                        kind: plan.kind,
                        target: &plan.target,
                        replacing: &plan.replacing,
                        remote_checked: true,
                        push: Some(push),
                    },
                    false,
                    "REMOTE_CHANGED",
                    VOID_RETRY,
                ));
            }
            return match self.resolve_remote_for_void(
                keys,
                &idx,
                plan.kind,
                &plan.target,
                &plan.replacing,
            )? {
                RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => Ok(v),
                RemoteResolution::NeedsVoid(_) => Ok(void_pending_json(
                    VoidStatus {
                        kind: plan.kind,
                        target: &plan.target,
                        replacing: &plan.replacing,
                        remote_checked: true,
                        push: Some(push),
                    },
                    false,
                    "REMOTE_CHANGED",
                    VOID_RETRY,
                )),
            };
        }
        let code = str_of(&push, "code").to_owned();
        let error = str_of(&push, "error").to_owned();
        Ok(void_pending_json(
            VoidStatus {
                kind: plan.kind,
                target: &plan.target,
                replacing: &plan.replacing,
                remote_checked,
                push: Some(push),
            },
            true,
            &code,
            &error,
        ))
    }

    fn void_checkout_block(&self) -> Option<(&'static str, &'static str)> {
        let local_head = self.git.head();
        let remote_head = self.git.remote_head();
        if local_head.is_none() || local_head != remote_head {
            if self
                .git
                .divergence()
                .is_ok_and(|d| d.ahead > 0 && d.behind == 0)
            {
                return Some((
                    "UNPUSHED_COMMITS",
                    "Push local sync commits with vaultos sync push, then run this command again so VaultOS can publish the signed abandonment.",
                ));
            }
            return Some((
                "BEHIND_REMOTE",
                "The remote has newer commits. Pull the latest sync state, then run this command again so VaultOS can publish the signed abandonment.",
            ));
        }
        if !self.unsent().is_some_and(|paths| paths.is_empty()) {
            return Some((
                "LOCAL_SYNC_REPO_DIRTY",
                "Commit or push local sync changes before canceling or dismissing so VaultOS can publish the signed abandonment.",
            ));
        }
        None
    }

    /// Resolve one or more `delivered_on_remote` notices for `cancel` / `dismiss`.
    /// - If the pinned change is genuinely present on `origin/<branch>` (or there
    ///   is no Git remote), acknowledge and clear the notice cleanly (`acknowledged: true`).
    /// - If the remote HID the pinned change back to its pre-change ancestor, NEVER
    ///   acknowledge-and-drop it (which would let the next `push` republish the
    ///   unwanted change); instead build and push an owner-signed `Void` rooted at
    ///   `remote_head`, rewind `HEAD` to that `Void`, and pin the hidden head in
    ///   `abandoned_heads`.
    fn resolve_pinned_delivered(
        &self,
        store: &mut Store,
        keys: &Keys,
        kind: VoidKind,
        target: &str,
        delivered: &[Discarded],
        superseded_stage: Option<(Transition, PathBuf)>,
    ) -> Result<Value> {
        let changes: Vec<AccessChange> = delivered.iter().map(|d| d.change.clone()).collect();
        let acknowledge =
            |idx: &mut Index, stage: Option<(Transition, PathBuf)>| -> Result<Value> {
                let retired = stage.is_some().then(|| idx.transition.take()).flatten();
                idx.discarded_changes.retain(|c| {
                    !(c.delivered_on_remote
                        && delivered
                            .iter()
                            .any(|d| d.change == c.change && d.heads == c.heads))
                });
                for d in delivered {
                    if !d.heads.is_empty()
                        && !idx
                            .acknowledged_delivered
                            .iter()
                            .any(|old| old.change == d.change && old.heads == d.heads)
                    {
                        if idx.acknowledged_delivered.len() >= MAX_ABANDONED_HEADS {
                            idx.acknowledged_delivered.remove(0);
                        }
                        idx.acknowledged_delivered.push(d.clone());
                    }
                }
                self.write_index(keys, idx)?;
                if let (Some(old_t), Some((_, old_dir))) = (retired, stage) {
                    old_t.clear_rotation(self);
                    let _ = self.remove_stage(&old_dir);
                }
                Ok(void_delivered_json(
                    kind,
                    target,
                    &changes,
                    &keys.machine_id,
                    true,
                ))
            };
        if !self.git.is_repo() {
            let mut idx = self.read_index(keys)?;
            return acknowledge(&mut idx, superseded_stage);
        }
        let fetched = self.git.fetch();
        if !fetched.ok {
            return Err(SyncError::new(
                "REMOTE_UNREACHABLE",
                format!(
                    "Cannot verify the pinned access change while the remote is unreachable: {}. Reconnect and try again.",
                    fetched.error
                ),
            ));
        }
        self.rewind_unverified_pull(store)?;
        let remote_auth = self.read_remote_history()?;
        let hidden = delivered
            .iter()
            .flat_map(|d| d.heads.iter())
            .find(|h| !remote_auth.contains_head(&h.head))
            .cloned();
        let Some(hidden) = hidden else {
            let mut idx = self.read_index(keys)?;
            return acknowledge(&mut idx, superseded_stage);
        };
        // The remote hid a pinned unwanted access change. Refuse to acknowledge
        // (which would unblock `push` and republish it). If the remote is cleanly
        // at the pre-change ancestor (`hidden.previous`), publish a signed `Void`
        // rooted at `remote_head` and rewind `HEAD` onto it.
        if !self.unsent().is_some_and(|paths| paths.is_empty()) {
            return Err(SyncError::new(
                "LOCAL_SYNC_REPO_DIRTY",
                "Commit or clean local sync changes before abandoning a hidden access change",
            ));
        }
        let (Some(_local_head), Some(remote_head)) = (self.git.head(), self.git.remote_head())
        else {
            return Err(diverged("Missing local or remote sync commit"));
        };
        let local_auth = self.read_history()?;
        let pre_change_clean = self
            .git
            .divergence()
            .is_ok_and(|d| d.ahead > 0 && d.behind == 0)
            && keys.group.as_deref() == Some(remote_auth.root())
            && remote_auth.head() == hidden.previous
            && local_auth.head() == hidden.head
            && remote_auth.require_owner(&keys.machine_id).is_ok();
        if !pre_change_clean {
            return Err(diverged(
                "The remote no longer contains the pinned access change and has diverged; cannot safely abandon it automatically. See docs/RECOVERY.md.",
            ));
        }
        let my_manifest = format!("manifests/{}.json", keys.machine_id);
        let my_heartbeat = format!("peers/{}.json", keys.machine_id);
        let my_request = format!("machines/{}.json", keys.machine_id);
        let diff = self
            .git
            .diff_paths(&remote_head, "HEAD")
            .map_err(diverged)?;
        let peer_touched = diff.iter().any(|rel| {
            (rel.starts_with("manifests/") && rel != &my_manifest)
                || (rel.starts_with("peers/") && rel != &my_heartbeat)
                || (rel.starts_with("machines/") && rel != &my_request)
                || (rel.starts_with("audit/") && !activity::is_own_path(rel, &keys.machine_id))
        });
        if peer_touched {
            return Err(diverged(
                "Another device's commits sit on top of the hidden access change; cannot rewind automatically. See docs/RECOVERY.md.",
            ));
        }
        self.start_and_deliver_rewind_void(
            store,
            keys,
            &remote_head,
            VoidPlan {
                kind,
                target: target.to_owned(),
                replacing: delivered.to_vec(),
                rewind_delivered: true,
            },
            hidden.head,
            superseded_stage
                .as_ref()
                .map(|(old_t, old_dir)| (old_t, old_dir.as_path())),
        )
    }

    fn inspect_rewind_baseline(&self, keys: &Keys, base: &str) -> Result<UnpushedBaseline> {
        let my_manifest = format!("manifests/{}.json", keys.machine_id);
        let own_manifest_seen = match self.git.rev_file(base, &my_manifest, MAX_MANIFEST as usize) {
            Ok(bytes) => {
                let signed: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| diverged("Invalid own manifest at remote base"))?;
                let m = signed.get("manifest").cloned().unwrap_or(Value::Null);
                if str_of(&m, "machineId") != keys.machine_id
                    || !verify_signed(
                        &keys.signing_public(),
                        manifest_context(&m),
                        &m,
                        str_of(&signed, "signature"),
                    )
                {
                    return Err(diverged("Invalid own manifest signature at remote base"));
                }
                let accepted = Accepted::parse(&keys.machine_id, &m).map_err(diverged)?;
                Some(Seen {
                    counter: accepted.counter,
                    at: str_of(&m, "pushedAt").to_owned(),
                    hash: accepted.hash,
                })
            }
            Err(_) => None,
        };
        let changed = self.git.diff_paths(base, "HEAD").map_err(diverged)?;
        let mut records = BTreeMap::new();
        let mut value_bases = BTreeMap::new();
        let mut tombs = BTreeMap::new();
        for rel in &changed {
            if let Some(name) = rel
                .strip_prefix("records/")
                .and_then(|s| s.strip_suffix(".age"))
            {
                let decoded = self
                    .git
                    .rev_file(base, rel, MAX_SYNC_FILE as usize)
                    .ok()
                    .and_then(|b| Self::decrypt_base_record(keys, &b));
                let (meta, parts) = match decoded {
                    Some((meta, parts)) => (Some(meta), parts),
                    None => (None, None),
                };
                records.insert(name.to_owned(), meta);
                value_bases.insert(name.to_owned(), parts);
            } else if let Some(name) = rel
                .strip_prefix("tombstones/")
                .and_then(|s| s.strip_suffix(".age"))
            {
                let meta = self
                    .git
                    .rev_file(base, rel, MAX_SYNC_FILE as usize)
                    .ok()
                    .and_then(|b| Self::decrypt_base_meta(keys, rel, &b));
                tombs.insert(name.to_owned(), meta);
            }
        }
        Ok(UnpushedBaseline {
            merge_base: base.to_owned(),
            own_manifest_seen,
            records,
            value_bases,
            tombs,
        })
    }

    fn start_and_deliver_rewind_void(
        &self,
        store: &mut Store,
        keys: &Keys,
        remote_head: &str,
        plan: VoidPlan,
        hidden_head: String,
        old_stage: Option<(&Transition, &Path)>,
    ) -> Result<Value> {
        let verify_dir = self
            .data_dir
            .join(format!("sync-control-{}", hex(&random_array::<16>())));
        let verify_checkout = self.check_stage_dir(&verify_dir)?;
        let _guard = StageGuard {
            sync: self,
            dir: verify_dir.clone(),
        };
        private_mkdir(&verify_dir)?;
        self.git
            .add_detached(&verify_checkout, remote_head)
            .map_err(diverged)?;
        let stage = Sync::new(&verify_dir, &verify_checkout);
        let base_auth = stage.read_history()?;
        let base = self.inspect_rewind_baseline(keys, remote_head)?;
        let mut stage_idx = self.read_index(keys)?;
        stage_idx.authority = Some(base_auth.head().to_owned());
        stage_idx.scopes = base_auth.scopes.clone();
        stage_idx.transition = None;
        stage_idx.discarded_changes.clear();
        match &base.own_manifest_seen {
            Some(seen) => {
                stage_idx
                    .seen_manifests
                    .insert(keys.machine_id.clone(), seen.clone());
            }
            None => {
                stage_idx.seen_manifests.remove(&keys.machine_id);
            }
        }
        stage_idx.format = FORMAT;
        stage_idx.mac = None;
        stage_idx.mac = Some(stage_idx.mac(keys)?);
        write_json(&stage.index_path(), &stage_idx)?;
        let mut checked = stage
            .check(store, false, &BTreeSet::new())?
            .require_clean()?;
        drop(_guard);
        let auth = checked
            .authority
            .as_mut()
            .ok_or_else(authority::owner_required)?;
        auth.require_owner(&keys.machine_id)?;
        auth.append(
            keys,
            Change::Void {
                abandoned: hidden_head,
            },
        )?;
        self.stage_control_with_void(keys, &checked, BTreeMap::new(), Some(plan.clone()), None)?;
        if let Some((old_t, old_dir)) = old_stage {
            old_t.clear_rotation(self);
            let _ = self.remove_stage(old_dir);
        }
        self.deliver_pending_void(store, keys, &plan, true)
    }

    fn start_and_deliver_void(
        &self,
        store: &mut Store,
        keys: &Keys,
        plan: VoidPlan,
        live_head: String,
        replace_pending: Option<(AccessChange, Vec<AbandonedHead>)>,
        old_stage: Option<(&Transition, &Path)>,
    ) -> Result<Value> {
        if let Some((code, msg)) = self.void_checkout_block() {
            return Ok(void_pending_json(
                VoidStatus {
                    kind: plan.kind,
                    target: &plan.target,
                    replacing: &plan.replacing,
                    remote_checked: true,
                    push: None,
                },
                false,
                code,
                msg,
            ));
        }
        let mut checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        let auth = checked
            .authority
            .as_mut()
            .ok_or_else(authority::owner_required)?;
        auth.require_owner(&keys.machine_id)?;
        auth.append(
            keys,
            Change::Void {
                abandoned: live_head,
            },
        )?;
        // One atomic index write stores both the Void transition and its VoidPlan
        // (and, for cancel, transitions the previous pending control to tracked).
        self.stage_control_with_void(
            keys,
            &checked,
            BTreeMap::new(),
            Some(plan.clone()),
            replace_pending,
        )?;
        if let Some((old_t, old_dir)) = old_stage {
            old_t.clear_rotation(self);
            let _ = self.remove_stage(old_dir);
        }
        self.deliver_pending_void(store, keys, &plan, true)
    }

    /// Acknowledge discarded access changes for a device id or project tag.
    /// If any discarded change was prepared for pushing and has not yet been
    /// superseded by a pinned replacement, publish an owner-signed `Void`
    /// replacement and keep the notice visible until delivered and pinned.
    pub fn dismiss_discard(&self, store: &mut Store, target: &str) -> Result<Value> {
        let _held = self.try_hold()?;
        let target = target.strip_prefix("tag:").unwrap_or(target);
        let keys = self.keys(store)?;
        self.flush_control_audit(store)?;
        let mut idx = self.read_index(&keys)?;
        if let Some(plan) = idx
            .transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .and_then(|p| p.void.as_ref())
            .cloned()
        {
            if plan.kind == VoidKind::Dismiss && plan.target == target {
                let fetched = self.git.fetch();
                if !fetched.ok {
                    return Err(SyncError::new(
                        "REMOTE_UNREACHABLE",
                        format!(
                            "Cannot dismiss a prepared discarded change while the remote is unreachable: {}. Reconnect and run vaultos sync dismiss again.",
                            fetched.error
                        ),
                    ));
                }
                self.rewind_unverified_pull(store)?;
                return self.deliver_pending_void(store, &keys, &plan, true);
            }
            if plan.kind == VoidKind::Cancel {
                return Err(scope_error(
                    "A cancellation replacement is already pending delivery. Run vaultos sync push or vaultos sync cancel to finish it",
                ));
            }
        }
        let matching: Vec<Discarded> = idx
            .discarded_changes
            .iter()
            .filter(|c| c.change.key().1 == target)
            .cloned()
            .collect();
        if matching.is_empty() {
            return Err(scope_error(
                "No discarded change for that device id or project tag",
            ));
        }
        let superseded_stage = match idx.transition.as_ref() {
            Some(t) if t.control.as_ref().is_some_and(|p| p.superseded) => {
                let dir = self.stage_dir(t)?;
                self.check_stage_dir(&dir)?;
                Some((t.clone(), dir))
            }
            _ => None,
        };
        let pinned_delivered: Vec<Discarded> = matching
            .iter()
            .filter(|d| d.delivered_on_remote)
            .cloned()
            .collect();
        if !pinned_delivered.is_empty() {
            return self.resolve_pinned_delivered(
                store,
                &keys,
                VoidKind::Dismiss,
                target,
                &pinned_delivered,
                superseded_stage,
            );
        }
        let has_heads = matching.iter().any(|d| !d.heads.is_empty());
        if !self.git.is_repo() || !has_heads {
            let retired = superseded_stage
                .is_some()
                .then(|| idx.transition.take())
                .flatten();
            idx.discarded_changes.retain(|c| c.change.key().1 != target);
            store.audit("sync_dismiss", target, "human")?;
            self.write_index(&keys, &mut idx)?;
            if let (Some(old_t), Some((_, old_dir))) = (retired, superseded_stage) {
                old_t.clear_rotation(self);
                let _ = self.remove_stage(&old_dir);
            }
            return Ok(void_done_json(VoidStatus {
                kind: VoidKind::Dismiss,
                target,
                replacing: &matching,
                remote_checked: false,
                push: None,
            }));
        }
        if idx.transition.is_some() && superseded_stage.is_none() {
            return Err(scope_error(
                "Finish or cancel the pending access change before dismissing this discarded change",
            ));
        }
        let fetched = self.git.fetch();
        if !fetched.ok {
            return Err(SyncError::new(
                "REMOTE_UNREACHABLE",
                format!(
                    "Cannot dismiss a prepared discarded change while the remote is unreachable: {}. Reconnect and run vaultos sync dismiss again.",
                    fetched.error
                ),
            ));
        }
        self.rewind_unverified_pull(store)?;
        let idx = self.read_index(&keys)?;
        match self.resolve_remote_for_void(&keys, &idx, VoidKind::Dismiss, target, &matching)? {
            RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => Ok(v),
            RemoteResolution::NeedsVoid(live_head) => self.start_and_deliver_void(
                store,
                &keys,
                VoidPlan {
                    kind: VoidKind::Dismiss,
                    target: target.to_owned(),
                    replacing: matching,
                    rewind_delivered: false,
                },
                live_head,
                None,
                superseded_stage
                    .as_ref()
                    .map(|(old_t, old_dir)| (old_t, old_dir.as_path())),
            ),
        }
    }

    /// Cancel an undelivered pending access change and clean up its detached
    /// staging checkout. If a signed entry was prepared for pushing, require a
    /// live remote check and publish an owner-signed `Void` replacement in its
    /// place before reporting cancellation complete.
    pub fn cancel_control(&self, store: &mut Store) -> Result<Value> {
        let _held = self.try_hold()?;
        let keys = self.keys(store)?;
        self.flush_control_audit(store)?;
        let mut idx = self.read_index(&keys)?;
        if idx.transition.is_none() {
            let canceling: Vec<Discarded> = idx
                .discarded_changes
                .iter()
                .filter(|d| d.canceling)
                .cloned()
                .collect();
            if canceling.is_empty() {
                let delivered: Vec<Discarded> = idx
                    .discarded_changes
                    .iter()
                    .filter(|d| d.delivered_on_remote)
                    .cloned()
                    .collect();
                if delivered.is_empty() {
                    if self.git.is_repo() && !idx.acknowledged_delivered.is_empty() {
                        let fetched = self.git.fetch();
                        if fetched.ok {
                            if let (Ok(local_auth), Ok(remote_auth)) =
                                (self.read_history(), self.read_remote_history())
                            {
                                let hidden_ack: Vec<Discarded> = idx
                                    .acknowledged_delivered
                                    .iter()
                                    .filter(|d| {
                                        d.heads.iter().any(|h| {
                                            local_auth.contains_head(&h.head)
                                                && !remote_auth.contains_head(&h.head)
                                        })
                                    })
                                    .cloned()
                                    .collect();
                                if !hidden_ack.is_empty() {
                                    let target = hidden_ack[0].change.key().1.to_owned();
                                    return self.resolve_pinned_delivered(
                                        store,
                                        &keys,
                                        VoidKind::Cancel,
                                        &target,
                                        &hidden_ack,
                                        None,
                                    );
                                }
                            }
                        }
                    }
                    return Err(scope_error("No pending access change to cancel"));
                }
                let target = delivered[0].change.key().1.to_owned();
                return self.resolve_pinned_delivered(
                    store,
                    &keys,
                    VoidKind::Cancel,
                    &target,
                    &delivered,
                    None,
                );
            }
            let target = canceling[0].change.key().1.to_owned();
            let pinned_delivered: Vec<Discarded> = canceling
                .iter()
                .filter(|d| d.delivered_on_remote)
                .cloned()
                .collect();
            if !pinned_delivered.is_empty() {
                return self.resolve_pinned_delivered(
                    store,
                    &keys,
                    VoidKind::Cancel,
                    &target,
                    &pinned_delivered,
                    None,
                );
            }
            let has_heads = canceling.iter().any(|d| !d.heads.is_empty());
            if !self.git.is_repo() || !has_heads {
                idx.discarded_changes.retain(|d| !d.canceling);
                for d in &canceling {
                    store.audit("sync_cancel", &json!(d.change).to_string(), "human")?;
                }
                self.write_index(&keys, &mut idx)?;
                return Ok(void_done_json(VoidStatus {
                    kind: VoidKind::Cancel,
                    target: &target,
                    replacing: &canceling,
                    remote_checked: false,
                    push: None,
                }));
            }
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
            self.rewind_unverified_pull(store)?;
            let idx = self.read_index(&keys)?;
            return match self.resolve_remote_for_void(
                &keys,
                &idx,
                VoidKind::Cancel,
                &target,
                &canceling,
            )? {
                RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => Ok(v),
                RemoteResolution::NeedsVoid(live_head) => self.start_and_deliver_void(
                    store,
                    &keys,
                    VoidPlan {
                        kind: VoidKind::Cancel,
                        target,
                        replacing: canceling,
                        rewind_delivered: false,
                    },
                    live_head,
                    None,
                    None,
                ),
            };
        }

        let t = idx.transition.as_ref().expect("transition");
        let Some(pending) = &t.control else {
            return Err(scope_error(
                "Finish the interrupted sync rotation or migration with vaultos sync push",
            ));
        };
        if let Some(plan) = pending.void.clone() {
            if plan.kind != VoidKind::Cancel {
                return Err(scope_error(
                    "A dismissal replacement is already pending delivery. Run vaultos sync push or vaultos sync dismiss to finish it",
                ));
            }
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
            self.rewind_unverified_pull(store)?;
            return self.deliver_pending_void(store, &keys, &plan, true);
        }

        let staged_auth = t.control_history()?;
        let change = AccessChange::from_history(&staged_auth)?;
        let dir = self.stage_dir(t)?;
        self.check_stage_dir(&dir)?;

        if pending.superseded {
            let target = change.key().1.to_owned();
            let prepared_head = pending.prepared.as_ref().map(|_| AbandonedHead {
                head: staged_auth.head().to_owned(),
                previous: staged_auth.previous_head().to_owned(),
            });
            let tracked = match &prepared_head {
                Some(h) => idx
                    .discarded_changes
                    .iter()
                    .find(|d| d.heads.iter().any(|old| old.head == h.head))
                    .or_else(|| {
                        idx.discarded_changes
                            .iter()
                            .find(|d| d.change == change && d.heads.is_empty())
                    })
                    .cloned(),
                None => idx
                    .discarded_changes
                    .iter()
                    .find(|d| d.change == change && d.heads.is_empty())
                    .cloned(),
            };
            let mut entry = if let Some(found) = tracked {
                found
            } else if let Some(h) = prepared_head.filter(|h| {
                !idx.abandoned_heads.iter().any(|a| a.head == h.head)
                    && idx.authority.as_deref() != Some(h.head.as_str())
            }) {
                Discarded {
                    change: change.clone(),
                    heads: vec![h],
                    canceling: true,
                    delivered_on_remote: false,
                }
            } else {
                let old_t = idx.transition.take().expect("pending control");
                self.write_index(&keys, &mut idx)?;
                old_t.clear_rotation(self);
                self.remove_stage(&dir)?;
                return Ok(json!({
                    "canceled": true,
                    "cancelPending": false,
                    "delivered": true,
                    "change": change,
                    "remoteChecked": false,
                }));
            };
            if entry.delivered_on_remote {
                let old_t = idx.transition.clone().expect("pending control");
                return self.resolve_pinned_delivered(
                    store,
                    &keys,
                    VoidKind::Cancel,
                    &target,
                    std::slice::from_ref(&entry),
                    Some((old_t, dir)),
                );
            }
            if !self.git.is_repo() || entry.heads.is_empty() {
                let old_t = idx.transition.take().expect("pending control");
                idx.discarded_changes.retain(|d| d != &entry);
                store.audit("sync_cancel", &json!(entry.change).to_string(), "human")?;
                self.write_index(&keys, &mut idx)?;
                old_t.clear_rotation(self);
                self.remove_stage(&dir)?;
                return Ok(void_done_json(VoidStatus {
                    kind: VoidKind::Cancel,
                    target: &target,
                    replacing: std::slice::from_ref(&entry),
                    remote_checked: false,
                    push: None,
                }));
            }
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
            self.rewind_unverified_pull(store)?;
            let mut idx = self.read_index(&keys)?;
            entry.canceling = true;
            let heads = entry.heads.clone();
            let replacing = vec![entry];
            return match self.resolve_remote_for_void(
                &keys,
                &idx,
                VoidKind::Cancel,
                &target,
                &replacing,
            )? {
                RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => {
                    let old_t = idx.transition.take().expect("pending control");
                    idx.record_discard(change, heads, true, false)?;
                    self.write_index(&keys, &mut idx)?;
                    old_t.clear_rotation(self);
                    self.remove_stage(&dir)?;
                    Ok(v)
                }
                RemoteResolution::NeedsVoid(live_head) => {
                    if let Some((code, msg)) = self.void_checkout_block() {
                        let old_t = idx.transition.take().expect("pending control");
                        idx.record_discard(change, heads, true, false)?;
                        self.write_index(&keys, &mut idx)?;
                        old_t.clear_rotation(self);
                        self.remove_stage(&dir)?;
                        return Ok(void_pending_json(
                            VoidStatus {
                                kind: VoidKind::Cancel,
                                target: &target,
                                replacing: &replacing,
                                remote_checked: true,
                                push: None,
                            },
                            false,
                            code,
                            msg,
                        ));
                    }
                    let old_t = idx.transition.clone().expect("pending control");
                    self.start_and_deliver_void(
                        store,
                        &keys,
                        VoidPlan {
                            kind: VoidKind::Cancel,
                            target,
                            replacing,
                            rewind_delivered: false,
                        },
                        live_head,
                        Some((change, heads)),
                        Some((&old_t, &dir)),
                    )
                }
            };
        }

        if !self.git.is_repo() || pending.prepared.is_none() {
            let t = idx.transition.take().expect("pending control");
            idx.discarded_changes.retain(|old| {
                !(old.change == change && old.heads.is_empty() && !old.delivered_on_remote)
            });
            store.audit("sync_cancel", &json!(change).to_string(), "human")?;
            self.write_index(&keys, &mut idx)?;
            t.clear_rotation(self);
            self.remove_stage(&dir)?;
            return Ok(json!({
                "canceled": true,
                "cancelPending": false,
                "delivered": true,
                "change": change,
                "remoteChecked": false,
            }));
        }

        let prepared = pending.prepared.as_ref().expect("prepared").clone();
        let pending_base = pending.base.clone();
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
        self.rewind_unverified_pull(store)?;
        let mut idx = self.read_index(&keys)?;
        if self.git.head().as_deref() == Some(prepared.commit.as_str())
            || matches!(
                self.git
                    .control_state(&pending_base, Some(&prepared.commit)),
                Ok(git::ControlState::Delivered(_))
            )
        {
            let delivery = self.delivery(&keys, idx)?;
            delivery.finish(self, true)?;
            self.flush_control_audit(store)?;
            return Ok(void_delivered_json(
                VoidKind::Cancel,
                change.key().1,
                std::slice::from_ref(&change),
                &keys.machine_id,
                false,
            ));
        }

        let head = AbandonedHead {
            head: staged_auth.head().to_owned(),
            previous: staged_auth.previous_head().to_owned(),
        };
        let target = change.key().1.to_owned();
        let entry = Discarded {
            change: change.clone(),
            heads: vec![head.clone()],
            canceling: true,
            delivered_on_remote: false,
        };
        let replacing = vec![entry];
        let resolution =
            self.resolve_remote_for_void(&keys, &idx, VoidKind::Cancel, &target, &replacing)?;
        match resolution {
            RemoteResolution::SeenOnRemote(v) | RemoteResolution::BehindRemote(v) => {
                // Keep the prepared head tracked in one atomic index write
                // while retiring the dead pending transition.
                let t = idx.transition.take().expect("pending control");
                idx.record_discard(change, vec![head], true, false)?;
                self.write_index(&keys, &mut idx)?;
                t.clear_rotation(self);
                self.remove_stage(&dir)?;
                Ok(v)
            }
            RemoteResolution::NeedsVoid(live_head) => {
                if let Some((code, msg)) = self.void_checkout_block() {
                    let t = idx.transition.take().expect("pending control");
                    idx.record_discard(change, vec![head], true, false)?;
                    self.write_index(&keys, &mut idx)?;
                    t.clear_rotation(self);
                    self.remove_stage(&dir)?;
                    return Ok(void_pending_json(
                        VoidStatus {
                            kind: VoidKind::Cancel,
                            target: &target,
                            replacing: &replacing,
                            remote_checked: true,
                            push: None,
                        },
                        false,
                        code,
                        msg,
                    ));
                }
                let old_t = idx.transition.clone().expect("pending control");
                self.start_and_deliver_void(
                    store,
                    &keys,
                    VoidPlan {
                        kind: VoidKind::Cancel,
                        target,
                        replacing,
                        rewind_delivered: false,
                    },
                    live_head,
                    Some((change, vec![head])),
                    Some((&old_t, &dir)),
                )
            }
        }
    }

    pub(super) fn refresh_control(&self, store: &mut Store, keys: &Keys) -> Result<()> {
        self.commit_leftovers(store)?;
        if self.git.is_repo() && self.git.head().is_some() {
            self.fetch_and_prepare(store)?;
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

    pub(super) fn control_base(&self, void: Option<VoidPlan>) -> Result<Option<Pending>> {
        if !self.git.is_repo() {
            return Ok(None);
        }
        let branch = self
            .git
            .branch()
            .ok_or_else(|| diverged("No sync branch"))?;
        if void.as_ref().is_some_and(|p| p.rewind_delivered) {
            let Some(remote_base) = self.git.remote_head() else {
                return Err(diverged("No remote sync commit to rewind to"));
            };
            if !self
                .git
                .divergence()
                .is_ok_and(|d| d.ahead > 0 && d.behind == 0)
                || !self.unsent().is_some_and(|paths| paths.is_empty())
            {
                return Err(diverged(
                    "Local checkout or remote changed before abandoning the hidden access change",
                ));
            }
            return Ok(Some(Pending {
                base: remote_base,
                branch,
                prepared: None,
                superseded: false,
                void,
            }));
        }
        let Some(base) = self.git.head() else {
            return Err(scope_error(
                "Push the initial sync setup before changing access",
            ));
        };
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
            void,
        }))
    }

    pub(super) fn stage_dir(&self, t: &Transition) -> Result<PathBuf> {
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

    pub(super) fn cleanup_transition(&self, t: &Transition) {
        t.clear_rotation(self);
        if let Ok(dir) = self.stage_dir(t) {
            let _ = self.remove_stage(&dir);
        }
    }

    pub(super) fn remove_stage(&self, dir: &Path) -> Result<()> {
        let checkout = self.check_stage_dir(dir)?;
        let present = std::fs::symlink_metadata(dir).is_ok();
        if present {
            vaultos_core::fs_safe::private_dir(dir)?;
        }
        // Check for a surviving Git writer before deleting either side of
        // this private worktree, including on retry after a killed CLI.
        if self.git.is_repo() {
            self.git
                .unregister_detached(&checkout)
                .map_err(SyncError::plain)?;
        }
        if present {
            std::fs::remove_dir_all(dir)
                .map_err(|e| SyncError::plain(format!("Cannot clean up sync staging: {e}")))?;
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
        let rewind_delivered = pending.void.as_ref().is_some_and(|p| p.rewind_delivered);
        // Dismissals and audit writes may postdate the detached checkout.
        accepted
            .discarded_changes
            .clone_from(&idx.discarded_changes);
        accepted
            .acknowledged_delivered
            .clone_from(&idx.acknowledged_delivered);
        accepted.control_audit.clone_from(&idx.control_audit);
        accepted.unverified_pull = idx
            .unverified_pull
            .as_ref()
            .filter(|u| u.head != prepared.commit)
            .map(|u| UnverifiedPull {
                base: prepared.commit.clone(),
                head: u.head.clone(),
            });
        match pending.void {
            Some(plan) => {
                if !matches!(auth.last_change(), Change::Void { .. }) {
                    return Err(scope_error("Invalid pending abandonment history"));
                }
                for replaced in &plan.replacing {
                    for h in &replaced.heads {
                        accepted.record_abandoned_head(h.clone(), Some(&auth))?;
                    }
                    accepted.discarded_changes.retain(|old| {
                        !((!old.delivered_on_remote || plan.rewind_delivered)
                            && old.change == replaced.change
                            && old.heads.iter().all(|h| replaced.heads.contains(h)))
                    });
                    if plan.rewind_delivered {
                        accepted.acknowledged_delivered.retain(|old| {
                            !(old.change == replaced.change
                                && old.heads.iter().all(|h| replaced.heads.contains(h)))
                        });
                    }
                }
                accepted.promote_superseded_discards(&auth)?;
                match plan.kind {
                    VoidKind::Cancel => {
                        for replaced in &plan.replacing {
                            accepted.control_audit.push(Outcome::Canceled {
                                change: replaced.change.clone(),
                            });
                        }
                    }
                    VoidKind::Dismiss => {
                        accepted.control_audit.push(Outcome::Dismissed {
                            target: plan.target.clone(),
                        });
                    }
                }
                if !plan.rewind_delivered {
                    for replaced in &plan.replacing {
                        idx.record_discard(
                            replaced.change.clone(),
                            replaced.heads.clone(),
                            replaced.canceling,
                            false,
                        )?;
                    }
                }
            }
            None => {
                let change = AccessChange::from_history(&auth)?;
                let head = AbandonedHead {
                    head: auth.head().to_owned(),
                    previous: auth.previous_head().to_owned(),
                };
                accepted.promote_superseded_discards(&auth)?;
                accepted.discarded_changes.retain(|old| {
                    old.change.key() != change.key()
                        && !(old.delivered_on_remote && old.change.key().1 == change.key().1)
                });
                accepted.control_audit.push(Outcome::Delivered {
                    change: change.clone(),
                });
                idx.record_discard(change, vec![head], false, true)?;
            }
        }
        idx.check_successor(keys, &auth, &accepted, rewind_delivered)?;
        accepted.mac = Some(accepted.mac(keys)?);
        idx.mac = Some(idx.mac(keys)?);
        Ok(Delivery {
            base: pending.base,
            branch: pending.branch,
            commit: prepared.commit,
            original,
            accepted,
            discarded: idx,
            dir,
            rewind_delivered,
        })
    }

    /// After a fetch, distinguish a lost push response (the remote includes
    /// the exact prepared commit) from a competing push off the old base.
    pub(super) fn reconcile_control(&self, keys: &Keys, intent: Intent) -> Result<Index> {
        let mut idx = self.read_index(keys)?;
        let Some(t) = idx.transition.as_ref() else {
            self.sweep_orphan_stages(None);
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
        if !pending.superseded && commit.is_some_and(|c| self.git.head().as_deref() == Some(c)) {
            // Crash recovery: `Delivery::finish` already fast-forwarded `HEAD`
            // to our confirmed commit before the atomic index write completed.
            let delivery = self.delivery(keys, idx)?;
            delivery.finish(self, true)?;
            return Ok(delivery.accepted);
        }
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
                let rewind_delivered = pending.void.as_ref().is_some_and(|p| p.rewind_delivered);
                let head_ok = if rewind_delivered {
                    self.git
                        .head()
                        .is_some_and(|h| self.git.contains(&h, &pending.base) == Ok(true))
                } else {
                    self.git.head().as_ref() == Some(&pending.base)
                };
                if !head_ok {
                    return Err(diverged(
                        "The local branch changed during a pending control update",
                    ));
                }
                Ok(idx)
            }
            git::ControlState::Advanced if pending.void.is_some() => {
                // A Void replacement lost a race; clear its stale transition so
                // the device is never wedged, while preserving the original
                // discarded/canceling record and its prepared heads.
                let dir = self.stage_dir(t)?;
                self.check_stage_dir(&dir)?;
                let t = idx.transition.take().expect("pending void");
                let plan = t.control.as_ref().and_then(|p| p.void.clone());
                if let Some(plan) = plan.filter(|p| !p.rewind_delivered) {
                    for replaced in plan.replacing {
                        idx.record_discard(
                            replaced.change,
                            replaced.heads,
                            replaced.canceling,
                            false,
                        )?;
                    }
                }
                self.write_index(keys, &mut idx)?;
                t.clear_rotation(self);
                self.remove_stage(&dir)?;
                match intent {
                    Intent::Observe => Ok(idx),
                    Intent::Publish => Err(SyncError::new("REMOTE_CHANGED", VOID_RETRY)),
                }
            }
            // Record the lost race *before* a pull can pin newer state. A
            // later merge may include our commit with an older file tree.
            // Keep the refusal for the next push, including after a restart.
            git::ControlState::Advanced if matches!(intent, Intent::Observe) => {
                if !pending.superseded {
                    let staged_auth = t.control_history()?;
                    let change = AccessChange::from_history(&staged_auth)?;
                    let heads = if pending.prepared.is_some() {
                        vec![AbandonedHead {
                            head: staged_auth.head().to_owned(),
                            previous: staged_auth.previous_head().to_owned(),
                        }]
                    } else {
                        Vec::new()
                    };
                    idx.record_discard(change, heads, false, true)?;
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
                self.check_stage_dir(&dir)?;
                if !pending.superseded {
                    let staged_auth = t.control_history()?;
                    let change = AccessChange::from_history(&staged_auth)?;
                    let heads = if pending.prepared.is_some() {
                        vec![AbandonedHead {
                            head: staged_auth.head().to_owned(),
                            previous: staged_auth.previous_head().to_owned(),
                        }]
                    } else {
                        Vec::new()
                    };
                    idx.record_discard(change, heads, false, true)?;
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
    pub(super) fn build_control(
        &self,
        store: &Store,
        keys: &Keys,
        stage: &Sync,
        mut next: Index,
        message: Option<&str>,
    ) -> Result<Prepared> {
        let t = next.transition.as_mut().expect("pending control");
        let pending = t.control.take().expect("Git delivery");
        if pending.void.is_none() {
            // An explicit retry of a discarded access change can reproduce the
            // exact deterministic head; clear only that exact head in the
            // private staging index so stage.check does not flag our own retry.
            let staged_auth = t.control_history()?;
            let change = AccessChange::from_history(&staged_auth)?;
            let staged_head = staged_auth.head().to_owned();
            next.discarded_changes.retain(|d| {
                !d.heads.iter().any(|h| h.head == staged_head)
                    && !(d.heads.is_empty() && d.change == change && !d.delivered_on_remote)
            });
        }
        // A crash before recording the commit cannot have published it.
        self.remove_stage(&stage.data_dir)?;
        vaultos_core::fs_safe::private_dir(&stage.data_dir)?;
        self.git
            .add_detached(stage.repo(), &pending.base)
            .map_err(SyncError::plain)?;
        let written = t.old.len();
        if let Some(plan) = pending.void.as_ref().filter(|p| p.rewind_delivered) {
            let base_auth = stage.read_history()?;
            let base = self.inspect_rewind_baseline(keys, &pending.base)?;
            if let Some(tr) = next.transition.as_mut() {
                tr.rebind_to(stage, &keys.machine_id)?;
            }
            next.authority = Some(base_auth.head().to_owned());
            next.scopes = base_auth.scopes;
            next.discarded_changes.retain(|old| {
                !(old.delivered_on_remote
                    && plan
                        .replacing
                        .iter()
                        .any(|r| r.change == old.change && r.heads == old.heads))
            });
            match &base.own_manifest_seen {
                Some(seen) => {
                    next.seen_manifests
                        .insert(keys.machine_id.clone(), seen.clone());
                }
                None => {
                    next.seen_manifests.remove(&keys.machine_id);
                }
            }
            for (name, val) in &base.records {
                match val {
                    Some(v) => {
                        next.records.insert(name.clone(), v.clone());
                    }
                    None => {
                        next.records.remove(name);
                    }
                }
            }
            for (name, val) in &base.tombs {
                match val {
                    Some(v) => {
                        next.tombstones.insert(name.clone(), v.clone());
                    }
                    None => {
                        next.tombstones.remove(name);
                    }
                }
            }
            next.restore_value_bases(keys, &base.value_bases)?;
        }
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
        self.prepare_delivery(store, message, None)
    }

    fn prepare_delivery(
        &self,
        store: &Store,
        message: Option<&str>,
        abandonment: Option<&VoidPlan>,
    ) -> Result<Option<Staged>> {
        let keys = self.keys(store)?;
        let mut idx = self.reconcile_control(&keys, Intent::Publish)?;
        let Some(t) = &idx.transition else {
            return Ok(None);
        };
        let Some(pending) = &t.control else {
            return Ok(None);
        };
        if let Some(plan) = abandonment {
            // Explicit cancel/dismiss must remain possible during a dispute or rewind.
            // Only the matching signed Void can proceed, with no data changes.
            if !pending
                .void
                .as_ref()
                .is_some_and(|v| v.kind == plan.kind && v.target == plan.target)
                || !t.old.is_empty()
                || !matches!(t.control_history()?.last_change(), Change::Void { .. })
            {
                return Err(scope_error("Invalid pending abandonment"));
            }
        } else {
            // Check the live audience and records before preparing or retrying
            // a private checkout. A proposed access change can hide a dispute.
            let checked = self
                .check(store, false, &BTreeSet::new())?
                .require_clean()?;
            self.compare(store, checked)?.require_resolved()?;
        }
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
