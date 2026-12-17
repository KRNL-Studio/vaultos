//! A Git control change is speculative until its exact commit reaches the
//! remote. Keep its signed transition in the authenticated live index, but
//! apply it (including any data writes and counters) in a detached checkout
//! with its own index. A lost race never needs a rebase or a branch reset.
//!
//! Once a signed access entry has been prepared for pushing, abandoning it via
//! cancel or dismiss publishes an owner-signed `Void` replacement at the same
//! history position through the same pending-until-delivered path, and records
//! the abandoned head in the authenticated index so neither this device nor any
//! peer can accept the withheld entry later.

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
}

/// A discarded or canceling access change tracked in the authenticated index.
/// Prepared heads stay attached until a replacement (`Void`, retry, or another
/// owner's authority entry) supersedes them or the withheld entry lands on the
/// remote.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Discarded {
    #[serde(flatten)]
    pub change: AccessChange,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<AbandonedHead>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub canceling: bool,
}

impl Discarded {
    pub(super) fn summary(&self) -> Value {
        let mut v = json!(self.change);
        if self.canceling {
            v["cancelPending"] = json!(true);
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
    prepared: Option<Prepared>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    superseded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) void: Option<VoidPlan>,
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

enum RemoteResolution {
    Responded(Value),
    NeedsVoid(String),
}

fn diverged(message: impl Into<String>) -> SyncError {
    SyncError::new("GIT_HISTORY_DIVERGED", message)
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

fn void_delivered_json(kind: VoidKind, target: &str, delivered: &[AccessChange]) -> Value {
    match kind {
        VoidKind::Cancel => json!({
            "canceled": false,
            "cancelPending": false,
            "delivered": true,
            "deliveredOnRemote": true,
            "change": delivered.first(),
            "remoteChecked": true,
            "error": "The pending access change was already delivered to the remote. Pull, review access, and undo it with a normal removal or change if unwanted.",
        }),
        VoidKind::Dismiss => json!({
            "dismissed": false,
            "dismissPending": false,
            "delivered": true,
            "deliveredOnRemote": true,
            "target": target,
            "changes": delivered,
            "remoteChecked": true,
            "error": "The discarded access change was already delivered to the remote. Pull, review access, and undo it with a normal removal or change if unwanted.",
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

    pub(super) fn clear_discard_removal(&mut self, id: &str, auth: &Authority) -> Result<()> {
        self.promote_superseded_discards(auth)?;
        self.discarded_changes
            .retain(|old| old.change.key() != ("sync_untrust", id));
        Ok(())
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

    fn record_discard(
        &mut self,
        change: AccessChange,
        heads: Vec<AbandonedHead>,
        canceling: bool,
        audit: bool,
    ) -> Result<()> {
        if let Some(existing) = self
            .discarded_changes
            .iter_mut()
            .find(|d| d.change.key() == change.key())
        {
            existing.change = change.clone();
            existing.canceling |= canceling;
            for h in heads {
                if !existing.heads.iter().any(|old| old.head == h.head) {
                    if existing.heads.len() >= MAX_ABANDONED_HEADS {
                        return Err(scope_error(
                            "Too many discarded access changes pending for this target",
                        ));
                    }
                    existing.heads.push(h);
                }
            }
        } else {
            let mut unique = Vec::new();
            for h in heads {
                if !unique.iter().any(|old: &AbandonedHead| old.head == h.head) {
                    unique.push(h);
                }
            }
            self.discarded_changes.push(Discarded {
                change: change.clone(),
                heads: unique,
                canceling,
            });
        }
        if audit {
            self.control_audit.push(Outcome::Discarded { change });
        }
        Ok(())
    }

    /// Any discarded head whose parent is now strictly behind `auth` (and which
    /// did not itself land in `auth`) is cryptographically forked; promote it
    /// into `abandoned_heads` while keeping the visible discard notice until
    /// retried or dismissed.
    pub(super) fn promote_superseded_discards(&mut self, auth: &Authority) -> Result<()> {
        let mut to_abandon = Vec::new();
        for d in &mut self.discarded_changes {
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

    /// Refuse to silently accept a pulled history that contains a discarded or
    /// canceling prepared change before its replacement was delivered.
    pub(super) fn check_withheld_delivered(&self, auth: &Authority) -> Result<()> {
        for d in &self.discarded_changes {
            if d.heads.iter().any(|h| auth.contains_head(&h.head)) {
                return Err(SyncError::new(
                    "CONTROL_DELIVERED",
                    "An abandoned or discarded access change appeared on the remote. Run vaultos sync cancel or vaultos sync dismiss to acknowledge delivery, then review access and undo it with a normal removal or change if unwanted.",
                ));
            }
        }
        if let Some(plan) = self
            .transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .and_then(|p| p.void.as_ref())
        {
            for d in &plan.replacing {
                if d.heads.iter().any(|h| auth.contains_head(&h.head)) {
                    return Err(SyncError::new(
                        "CONTROL_DELIVERED",
                        "The access change you were canceling or dismissing appeared on the remote. Run vaultos sync cancel or vaultos sync dismiss to acknowledge delivery, then undo it with a normal removal or change if unwanted.",
                    ));
                }
            }
        }
        Ok(())
    }

    /// A receipt proves inclusion in Git, not that the proposed tree is
    /// still safe. Check the prospective pins against the authenticated live
    /// index, including when recovering a proposal from an older client.
    fn check_successor(&self, keys: &Keys, auth: &Authority, next: &Index) -> Result<()> {
        auth.verify_pin(keys, self)?;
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
            || !next.scopes.covers(&self.scopes)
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
        let idx = self.read_index(&self.keys(store)?)?;
        Ok(idx
            .discarded_changes
            .iter()
            .map(Discarded::summary)
            .collect())
    }

    /// Inspect the already-fetched remote device history against a set of
    /// discarded/canceling entries to decide whether any withheld head already
    /// took effect, all heads are already forked by a newer authority entry, or
    /// a `Void` replacement must be published at the current remote head.
    fn resolve_remote_for_void(
        &self,
        store: &mut Store,
        keys: &Keys,
        idx: &mut Index,
        kind: VoidKind,
        target: &str,
        replacing: &[Discarded],
    ) -> Result<RemoteResolution> {
        let remote_auth = self.read_remote_history()?;
        remote_auth.verify_pin(keys, idx)?;
        let mut delivered = Vec::new();
        let mut live_head = None;
        for d in replacing {
            if d.heads.iter().any(|h| remote_auth.contains_head(&h.head)) {
                delivered.push(d.change.clone());
            }
        }
        if !delivered.is_empty() {
            for d in replacing {
                for h in &d.heads {
                    if !remote_auth.contains_head(&h.head)
                        && remote_auth.contains_head(&h.previous)
                        && remote_auth.head() != h.previous
                    {
                        idx.record_abandoned_head(h.clone(), Some(&remote_auth))?;
                    }
                }
                idx.discarded_changes
                    .retain(|old| old.change.key() != d.change.key());
            }
            for change in &delivered {
                store.audit(change.key().0, &json!(change).to_string(), "human")?;
            }
            self.write_index(keys, idx)?;
            return Ok(RemoteResolution::Responded(void_delivered_json(
                kind, target, &delivered,
            )));
        }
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
        // Every head is already forked by a newer authority entry on the remote.
        for d in replacing {
            for h in &d.heads {
                idx.record_abandoned_head(h.clone(), Some(&remote_auth))?;
            }
            idx.discarded_changes
                .retain(|old| old.change.key() != d.change.key());
        }
        match kind {
            VoidKind::Cancel => {
                for d in replacing {
                    store.audit("sync_cancel", &json!(d.change).to_string(), "human")?;
                }
            }
            VoidKind::Dismiss => {
                store.audit("sync_dismiss", target, "human")?;
            }
        }
        self.write_index(keys, idx)?;
        Ok(RemoteResolution::Responded(void_done_json(VoidStatus {
            kind,
            target,
            replacing,
            remote_checked: true,
            push: None,
        })))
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
                let mut idx = self.read_index(keys)?;
                return match self.resolve_remote_for_void(
                    store,
                    keys,
                    &mut idx,
                    plan.kind,
                    &plan.target,
                    &plan.replacing,
                )? {
                    RemoteResolution::Responded(v) => Ok(v),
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
            let mut idx = self.read_index(keys)?;
            return match self.resolve_remote_for_void(
                store,
                keys,
                &mut idx,
                plan.kind,
                &plan.target,
                &plan.replacing,
            )? {
                RemoteResolution::Responded(v) => Ok(v),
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

    fn start_and_deliver_void(
        &self,
        store: &mut Store,
        keys: &Keys,
        kind: VoidKind,
        target: String,
        replacing: Vec<Discarded>,
        live_head: String,
    ) -> Result<Value> {
        let local_head = self.git.head();
        let remote_head = self.git.remote_head();
        if local_head.is_none() || local_head != remote_head {
            return Ok(void_pending_json(
                VoidStatus {
                    kind,
                    target: &target,
                    replacing: &replacing,
                    remote_checked: true,
                    push: None,
                },
                false,
                "BEHIND_REMOTE",
                "The remote has newer commits. Pull the latest sync state, then run this command again so VaultOS can publish the signed abandonment.",
            ));
        }
        if !self.unsent().is_some_and(|paths| paths.is_empty()) {
            return Ok(void_pending_json(
                VoidStatus {
                    kind,
                    target: &target,
                    replacing: &replacing,
                    remote_checked: true,
                    push: None,
                },
                false,
                "LOCAL_SYNC_REPO_DIRTY",
                "Commit or push local sync changes before canceling or dismissing so VaultOS can publish the signed abandonment.",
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
        self.stage_control(keys, &checked, BTreeMap::new())?;
        let plan = VoidPlan {
            kind,
            target,
            replacing,
        };
        let mut idx = self.read_index(keys)?;
        idx.transition
            .as_mut()
            .and_then(|t| t.control.as_mut())
            .expect("pending void")
            .void = Some(plan.clone());
        self.write_index(keys, &mut idx)?;
        self.deliver_pending_void(store, keys, &plan, true)
    }

    /// Acknowledge discarded access changes for a device id or project tag.
    /// If any discarded change was prepared for pushing and is still live at
    /// the remote's device history head, publish an owner-signed `Void`
    /// replacement first and keep the notice visible until delivered.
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
            .filter(|plan| plan.kind == VoidKind::Dismiss && plan.target == target)
            .cloned()
        {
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
            return self.deliver_pending_void(store, &keys, &plan, true);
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
        let has_heads = matching.iter().any(|d| !d.heads.is_empty());
        if !self.git.is_repo() || !has_heads {
            idx.discarded_changes.retain(|c| c.change.key().1 != target);
            store.audit("sync_dismiss", target, "human")?;
            self.write_index(&keys, &mut idx)?;
            return Ok(void_done_json(VoidStatus {
                kind: VoidKind::Dismiss,
                target,
                replacing: &matching,
                remote_checked: false,
                push: None,
            }));
        }
        if idx.transition.is_some() {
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
        match self.resolve_remote_for_void(
            store,
            &keys,
            &mut idx,
            VoidKind::Dismiss,
            target,
            &matching,
        )? {
            RemoteResolution::Responded(v) => Ok(v),
            RemoteResolution::NeedsVoid(live_head) => self.start_and_deliver_void(
                store,
                &keys,
                VoidKind::Dismiss,
                target.to_owned(),
                matching,
                live_head,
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
                return Err(scope_error("No pending access change to cancel"));
            }
            let target = canceling[0].change.key().1.to_owned();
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
            return match self.resolve_remote_for_void(
                store,
                &keys,
                &mut idx,
                VoidKind::Cancel,
                &target,
                &canceling,
            )? {
                RemoteResolution::Responded(v) => Ok(v),
                RemoteResolution::NeedsVoid(live_head) => self.start_and_deliver_void(
                    store,
                    &keys,
                    VoidKind::Cancel,
                    target,
                    canceling,
                    live_head,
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
            return self.deliver_pending_void(store, &keys, &plan, true);
        }

        let staged_auth = t.control_history()?;
        let change = AccessChange::from_history(&staged_auth)?;
        let dir = self.stage_dir(t)?;
        self.check_stage_dir(&dir)?;

        if !self.git.is_repo() || pending.prepared.is_none() {
            let t = idx.transition.take().expect("pending control");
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

        let prepared = pending.prepared.as_ref().expect("prepared");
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
        if !pending.superseded
            && matches!(
                self.git
                    .control_state(&pending.base, Some(&prepared.commit)),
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
            ));
        }

        let head = AbandonedHead {
            head: staged_auth.head().to_owned(),
            previous: staged_auth.previous_head().to_owned(),
        };
        let remote_auth = self.read_remote_history()?;
        remote_auth.verify_pin(&keys, &idx)?;
        if remote_auth.contains_head(&head.head) {
            let t = idx.transition.take().expect("pending control");
            idx.discarded_changes
                .retain(|old| old.change.key() != change.key());
            store.audit(change.key().0, &json!(change).to_string(), "human")?;
            self.write_index(&keys, &mut idx)?;
            t.clear_rotation(self);
            self.remove_stage(&dir)?;
            return Ok(void_delivered_json(
                VoidKind::Cancel,
                change.key().1,
                std::slice::from_ref(&change),
            ));
        }
        if !remote_auth.contains_head(&head.previous) {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                "ROLLBACK or fork of the signed device history",
            ));
        }
        if remote_auth.head() != head.previous {
            let t = idx.transition.take().expect("pending control");
            idx.record_abandoned_head(head, Some(&remote_auth))?;
            idx.discarded_changes
                .retain(|old| old.change.key() != change.key());
            store.audit("sync_cancel", &json!(change).to_string(), "human")?;
            self.write_index(&keys, &mut idx)?;
            t.clear_rotation(self);
            self.remove_stage(&dir)?;
            return Ok(json!({
                "canceled": true,
                "cancelPending": false,
                "delivered": true,
                "change": change,
                "remoteChecked": true,
            }));
        }

        // The prepared entry is still live at the remote's current history head.
        // Retire the staged commit, persist the canceling record so restarts
        // never lose track of the head, and publish a signed Void replacement.
        let t = idx.transition.take().expect("pending control");
        let target = change.key().1.to_owned();
        let entry = Discarded {
            change: change.clone(),
            heads: vec![head.clone()],
            canceling: true,
        };
        idx.record_discard(change, vec![head.clone()], true, false)?;
        self.write_index(&keys, &mut idx)?;
        t.clear_rotation(self);
        self.remove_stage(&dir)?;
        self.start_and_deliver_void(
            store,
            &keys,
            VoidKind::Cancel,
            target,
            vec![entry],
            head.head,
        )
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
            void: None,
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
        // Dismissals and audit writes may postdate the detached checkout.
        accepted
            .discarded_changes
            .clone_from(&idx.discarded_changes);
        accepted.control_audit.clone_from(&idx.control_audit);
        match pending.void {
            Some(plan) => {
                if !matches!(auth.last_change(), Change::Void { .. }) {
                    return Err(scope_error("Invalid pending abandonment history"));
                }
                for replaced in &plan.replacing {
                    for h in &replaced.heads {
                        accepted.record_abandoned_head(h.clone(), Some(&auth))?;
                    }
                    accepted
                        .discarded_changes
                        .retain(|old| old.change.key() != replaced.change.key());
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
                for replaced in &plan.replacing {
                    idx.record_discard(
                        replaced.change.clone(),
                        replaced.heads.clone(),
                        replaced.canceling,
                        false,
                    )?;
                }
            }
            None => {
                let change = AccessChange::from_history(&auth)?;
                let head = AbandonedHead {
                    head: auth.head().to_owned(),
                    previous: auth.previous_head().to_owned(),
                };
                accepted.promote_superseded_discards(&auth)?;
                accepted
                    .discarded_changes
                    .retain(|old| old.change.key() != change.key());
                accepted.control_audit.push(Outcome::Delivered {
                    change: change.clone(),
                });
                idx.record_discard(change, vec![head], false, true)?;
            }
        }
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
            git::ControlState::Advanced if pending.void.is_some() => {
                // A Void replacement lost a race; clear its stale transition so
                // the device is never wedged, while preserving the original
                // discarded/canceling record and its prepared heads.
                let dir = self.stage_dir(t)?;
                self.check_stage_dir(&dir)?;
                let t = idx.transition.take().expect("pending void");
                let plan = t.control.as_ref().and_then(|p| p.void.clone());
                if let Some(plan) = plan {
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
        if pending.void.is_none() {
            // An explicit retry of a discarded access change can reproduce the
            // exact deterministic head; clear only that target in the private
            // staging index so stage.check does not flag our own retry.
            let change = AccessChange::from_history(&t.control_history()?)?;
            next.discarded_changes
                .retain(|d| d.change.key() != change.key());
        }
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
        let checked = self
            .check(store, false, &BTreeSet::new())?
            .require_clean()?;
        if let Some(plan) = abandonment {
            // Explicit cancel/dismiss must remain possible during a dispute.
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
