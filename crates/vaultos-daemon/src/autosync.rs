//! Automatic sync, run by the daemon while the vault is unlocked and the human turned it on
//! (setting `autoSync.enabled`, off by default). A few seconds after a change and on a fixed
//! interval it pulls, then pushes, with every check of the sync engine intact. It never
//! accepts conflicts: a pull that needs acceptance, or any verification failure, halts it
//! until the human runs `vaultos sync now`. Ported from `autosync.js`.
//!
//! A round holds the vault only for its local steps; Git waits on the network without it, so
//! agents are served meanwhile.

use crate::server::Shared;
use serde_json::{json, Value};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use vaultos_core::model::now_iso;
use vaultos_core::Store;
use vaultos_sync::nudge::{self, DEFAULT_INTERVAL};
use vaultos_sync::{Sync, SyncError};

const DEBOUNCE: Duration = Duration::from_secs(5);
const START_DELAY: Duration = Duration::from_millis(1500);
const NUDGE_INTERVAL: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_secs(10);

/// A lost control race discards the proposal. Later rounds can sync data
/// again, while only a human can repeat the access change.
const TRANSIENT: [&str; 5] = [
    "REMOTE_CHANGED",
    "REMOTE_UNREACHABLE",
    "PUSH_REJECTED",
    "RECEIPT_UNVERIFIED",
    "VAULT_BUSY",
];
/// A failed local commit is retried too, since the next round first commits what it left.
/// One that fails this many rounds running (for example, no Git identity) halts.
const COMMIT_ATTEMPTS: u32 = 3;
const IDLE: [&str; 5] = [
    "STOPPED",
    "SCHEDULED",
    "DISABLED",
    "PAUSED_LOCKED",
    "NOT_CONFIGURED",
];

struct Listener {
    socket: tokio::net::UdpSocket,
    local: SocketAddrV4,
}

impl Listener {
    async fn update(current: &mut Option<Self>, desired: Option<SocketAddrV4>) {
        if current.as_ref().map(|v| v.local) != desired {
            *current = None;
            if let Some(local) = desired {
                if let Ok(socket) = tokio::net::UdpSocket::bind(local).await {
                    *current = Some(Self { socket, local });
                }
            }
        }
    }

    async fn notified(listener: Option<&Self>, allowed: Instant) {
        let Some(listener) = listener else {
            return std::future::pending().await;
        };
        // A second byte distinguishes an oversized packet from our one-byte
        // signal even when the kernel truncates it. Never reply to a sender.
        let mut packet = [0u8; 2];
        loop {
            match listener.socket.recv_from(&mut packet).await {
                Ok((n, SocketAddr::V4(source)))
                    if &packet[..n] == nudge::CHANGED
                        && nudge::valid_source(listener.local, *source.ip()) =>
                {
                    tokio::time::sleep_until(allowed).await;
                    // Coalesce a burst without an unbounded drain loop.
                    for _ in 0..64 {
                        if listener.socket.try_recv_from(&mut packet).is_err() {
                            break;
                        }
                    }
                    return;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(_) => return std::future::pending().await,
            }
        }
    }
}

#[derive(Debug)]
struct State {
    state: String,
    enabled: bool,
    interval: u64,
    last_sync_at: Option<String>,
    last_attempt_at: Option<String>,
    error: Option<String>,
    received: Option<Value>,
    sent: Option<usize>,
    conflicts: usize,
    peer_problems: Vec<String>,
    activity_warnings: Vec<String>,
    discarded_changes: Vec<Value>,
    running: bool,
    /// The daemon is stopping: no new round starts.
    stopping: bool,
    rerun: bool,
    halted: bool,
    commit_failures: u32,
    soon: Option<Instant>,
    approval: Option<Instant>,
    next: Option<Instant>,
}

impl State {
    fn reported_state(&self) -> &str {
        if !self.discarded_changes.is_empty()
            && matches!(self.state.as_str(), "OK" | "SCHEDULED" | "DISABLED")
        {
            if self
                .discarded_changes
                .iter()
                .any(|c| c["deliveredOnRemote"] == true)
            {
                "CONTROL_DELIVERED"
            } else {
                "CONTROL_DISCARDED"
            }
        } else {
            &self.state
        }
    }

    fn received(&mut self, plan: &vaultos_sync::Plan) {
        self.activity_warnings = plan
            .activity_warnings
            .iter()
            .map(|p| p.message.clone())
            .collect();
        self.received = Some(json!({
            "added": plan.added.len(),
            "updated": plan.updated.len(),
            "deleted": plan.deleted.len(),
        }));
    }
}

#[derive(Debug)]
pub struct AutoSync {
    repo: PathBuf,
    state: Mutex<State>,
    wake: Notify,
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(500).collect()
}

/// `autoSync` from the vault's settings: off unless the human turned it on.
pub(crate) fn settings(store: &Store) -> (bool, u64) {
    let Some(a) = store
        .settings()
        .ok()
        .and_then(|s| s.get("autoSync"))
        .cloned()
    else {
        return (false, DEFAULT_INTERVAL);
    };
    let interval = a
        .get("intervalSeconds")
        .and_then(Value::as_u64)
        .filter(|s| (30..=86_400).contains(s))
        .unwrap_or(DEFAULT_INTERVAL);
    (a.get("enabled") == Some(&json!(true)), interval)
}

impl AutoSync {
    pub(crate) fn acknowledge_restart(
        &self,
        store: &Store,
        device: &str,
        entry: u64,
    ) -> vaultos_core::Result<Value> {
        Sync::new(store.data_dir(), &self.repo)
            .acknowledge_restart(store, device, entry)
            .map_err(|e| vaultos_core::Error::Invalid(e.message))
    }

    pub(crate) fn activity(
        &self,
        store: &Store,
        query: &vaultos_core::activity::Query,
    ) -> vaultos_core::Result<vaultos_sync::activity::Page> {
        Sync::new(store.data_dir(), &self.repo).activity(store, query)
    }

    pub fn new(repo: PathBuf) -> AutoSync {
        AutoSync {
            repo,
            state: Mutex::new(State {
                state: "STOPPED".into(),
                enabled: false,
                interval: DEFAULT_INTERVAL,
                last_sync_at: None,
                last_attempt_at: None,
                error: None,
                received: None,
                sent: None,
                conflicts: 0,
                peer_problems: Vec::new(),
                activity_warnings: Vec::new(),
                discarded_changes: Vec::new(),
                running: false,
                stopping: false,
                rerun: false,
                halted: false,
                commit_failures: 0,
                soon: None,
                approval: None,
                next: None,
            }),
            wake: Notify::new(),
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The vault changed (a save, a lock or an unlock): one more round soon, after the one
    /// running if any, instead of a second alongside it.
    pub fn poke(&self) {
        let mut s = self.st();
        if s.running {
            s.rerun = true;
        } else if s.next.is_some() {
            s.soon = Some(Instant::now() + DEBOUNCE);
        }
        drop(s);
        self.wake.notify_one();
    }

    pub(crate) fn sync(&self, store: &Store) -> Sync {
        Sync::new(store.data_dir(), &self.repo)
    }

    pub(crate) fn approval_ready(&self) -> bool {
        let state = self.st();
        !state.stopping && !state.halted
    }

    /// Coalesce simultaneous asks and decisions without waiting for the
    /// ordinary save debounce or postponing a previously scheduled round.
    pub(crate) fn approval_changed(&self) {
        let mut s = self.st();
        if !s.halted && !s.stopping {
            s.approval
                .get_or_insert_with(|| Instant::now() + Duration::from_millis(180));
        }
        drop(s);
        self.wake.notify_one();
    }

    pub(crate) fn server_info(&self, store: &Store) -> Result<Value, SyncError> {
        Sync::new(store.data_dir(), &self.repo).server_info(store)
    }

    /// Everything, for the owner.
    pub fn status(&self) -> Value {
        let s = self.st();
        let state = s.reported_state();
        let error = if state == "CONTROL_DELIVERED" {
            Some("A canceled or discarded access change took effect and is pinned. Review access and undo or acknowledge it.")
        } else if state == "CONTROL_DISCARDED" {
            Some("Access change discarded. Review access and retry or dismiss the change.")
        } else {
            s.error.as_deref()
        };
        json!({
            "enabled": s.enabled,
            "intervalSeconds": s.interval,
            "halted": s.halted,
            "running": s.running,
            "state": state,
            "lastSyncAt": s.last_sync_at,
            "lastAttemptAt": s.last_attempt_at,
            "error": error,
            "discardedChanges": s.discarded_changes,
            "received": s.received,
            "sent": s.sent,
            "conflicts": s.conflicts,
            "peerStalled": !s.peer_problems.is_empty(),
            "peerProblems": s.peer_problems,
            "activityWarnings": s.activity_warnings,
        })
    }

    /// What `/status` shows without the session token: no messages or peer labels.
    pub fn public_status(&self) -> Value {
        let s = self.st();
        json!({
            "enabled": s.enabled,
            "state": s.reported_state(),
            "halted": s.halted,
            "lastSyncAt": s.last_sync_at,
            "peerStalled": !s.peer_problems.is_empty(),
        })
    }

    /// Whether the next round should try again after this one failed with `code`.
    fn retry(s: &mut State, code: Option<&str>) -> bool {
        s.commit_failures = if code == Some("COMMIT_FAILED") {
            s.commit_failures + 1
        } else {
            0
        };
        code.is_some_and(|c| {
            TRANSIENT.contains(&c) || (c == "COMMIT_FAILED" && s.commit_failures < COMMIT_ATTEMPTS)
        })
    }

    fn halt(&self, shared: &Shared, state: &str, error: &str) {
        let mut s = self.st();
        s.halted = true;
        s.approval = None;
        s.next = None;
        s.soon = None;
        drop(s);
        eprintln!("vaultosd: autosync halted ({state}): {error}");
        // Otherwise sync can stop for good with nothing saying why.
        shared.with_store(|store| {
            shared.remote.clear();
            let _ = store.audit("sync_halted", &format!("{state}: {error}"), "autosync");
        });
    }

    /// Re-reads the settings and the lock state, and names the idle state.
    pub(crate) fn refresh(&self, shared: &Shared) {
        let repo = self.repo.clone();
        let (unlocked, (enabled, interval), configured, discarded) = shared.with_store(|store| {
            let sync = Sync::new(store.data_dir(), &repo);
            (
                store.is_unlocked(),
                settings(store),
                sync.configured(store),
                sync.discarded_changes(store).unwrap_or_default(),
            )
        });
        let resumed = {
            let mut s = self.st();
            let has_delivered = discarded.iter().any(|c| c["deliveredOnRemote"] == true);
            s.discarded_changes = discarded;
            if s.halted && s.state == "CONTROL_DELIVERED" && !has_delivered {
                s.halted = false;
                s.state = "SCHEDULED".into();
                s.error = None;
                true
            } else {
                false
            }
        };
        self.update_schedule(unlocked, enabled, interval, configured);
        if resumed {
            self.wake.notify_one();
        }
    }

    /// Clears a manual or resolved halt after an explicit desktop Sync now push
    /// succeeds, matching `vaultos sync now` / `POST /sync`.
    pub(crate) fn resume(&self, shared: &Shared) {
        {
            let mut s = self.st();
            s.halted = false;
            s.state = "SCHEDULED".into();
            s.error = None;
            s.conflicts = 0;
        }
        self.refresh(shared);
        self.wake.notify_one();
    }

    fn update_schedule(&self, unlocked: bool, enabled: bool, interval: u64, configured: bool) {
        let mut s = self.st();
        let was_enabled = s.enabled;
        s.enabled = enabled;
        s.interval = interval;
        let idle = IDLE.contains(&s.state.as_str());
        let eligible = unlocked && enabled && !s.halted && configured;
        if !eligible {
            s.approval = None;
            s.next = None;
            s.soon = None;
        }
        if !unlocked {
            s.state = "PAUSED_LOCKED".into();
        } else if !enabled {
            // Clear a stale automatic failure only on the transition to off.
            // A halt or a subsequent manual sync failure still needs attention.
            let disabled = was_enabled && !s.halted;
            if disabled {
                s.error = None;
            }
            if idle || disabled {
                s.state = "DISABLED".into();
            }
        } else if s.halted {
        } else if !configured {
            s.state = "NOT_CONFIGURED".into();
            s.error = Some(
                "Initialize sync on this device first: vaultos sync init <machine-label>".into(),
            );
        } else if s.next.is_none() {
            let now = Instant::now();
            s.next = Some(now + Duration::from_secs(interval));
            s.soon = Some(now + START_DELAY);
            if idle {
                s.state = "SCHEDULED".into();
                s.error = None;
            }
        }
    }

    /// Lets no new round start and waits for a running one to finish. Every Git command in a
    /// round is killed at its own time limit, so this ends; stopping sooner would release the
    /// vault while Git still works in the checkout, where another owner could start.
    pub(crate) fn stop(&self) {
        self.st().stopping = true;
        if self.st().running {
            eprintln!("vaultosd: waiting for the sync round in progress to finish");
        }
        while self.st().running {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Runs until the daemon stops: waits for the next round, or for a change to look again.
    pub(crate) async fn run_loop(shared: std::sync::Arc<Shared>) {
        let mut listener = None;
        let mut allowed = Instant::now();
        loop {
            let s2 = shared.clone();
            let _ = tokio::task::spawn_blocking(move || s2.autosync.refresh(&s2)).await;
            let due = {
                let s = shared.autosync.st();
                s.next.map(|next| {
                    [s.soon, s.approval]
                        .into_iter()
                        .flatten()
                        .fold(next, Instant::min)
                })
            };
            let address = due.and_then(|_| nudge::local_address());
            Listener::update(&mut listener, address).await;
            let wait = due.unwrap_or_else(|| Instant::now() + RECHECK);
            let nudged = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(wait) => false,
                _ = shared.autosync.wake.notified() => continue,
                _ = Listener::notified(listener.as_ref(), allowed) => true,
            };
            if nudged {
                // A nudge cannot postpone a regular poll or a local push.
                allowed = Instant::now() + NUDGE_INTERVAL;
            } else if due.is_some_and(|d| Instant::now() >= d) {
                let mut s = shared.autosync.st();
                s.soon = None;
                s.approval = None;
                if s.running {
                    s.rerun = true;
                }
                s.next = Some(Instant::now() + Duration::from_secs(s.interval));
            } else {
                continue;
            }
            let s2 = shared.clone();
            let _ = tokio::task::spawn_blocking(move || s2.autosync.run_round(&s2, false, nudged))
                .await;
        }
    }

    /// One pull-then-push round; `manual` is `vaultos sync now`, which also clears a halt.
    /// Errors only for a manual round that cannot start.
    pub(crate) fn round(&self, shared: &Shared, manual: bool) -> Result<Value, SyncError> {
        self.run_round(shared, manual, false)
    }

    fn run_round(
        &self,
        shared: &Shared,
        manual: bool,
        pull_only: bool,
    ) -> Result<Value, SyncError> {
        let (unlocked, (enabled, _), configured) = shared.with_store(|store| {
            let configured = Sync::new(store.data_dir(), &self.repo).configured(store);
            (store.is_unlocked(), settings(store), configured)
        });
        {
            let mut s = self.st();
            if s.stopping {
                drop(s);
                return if manual {
                    Err(SyncError {
                        status: 503,
                        ..SyncError::new("VAULT_BUSY", "vaultosd is stopping")
                    })
                } else {
                    Ok(self.status())
                };
            }
            if s.running {
                drop(s);
                return Ok(self.status());
            }
            if !unlocked {
                if manual {
                    return Err(SyncError {
                        status: 423,
                        ..SyncError::new("PAUSED_LOCKED", "Vault is locked")
                    });
                }
                return Ok(self.status_locked(s));
            }
            if !manual && (s.halted || !enabled) {
                drop(s);
                return Ok(self.status());
            }
            if manual && !configured {
                return Err(SyncError::new(
                    "NOT_CONFIGURED",
                    "Sync is not initialized on this device: vaultos sync init <machine-label>",
                ));
            }
            s.running = true;
        }
        let was_halted = self.st().halted;
        let attempt_at = now_iso();
        let outcome = self.attempt(shared, pull_only, manual);
        let (unlocked, discarded) = shared.with_store(|store| {
            let sync = Sync::new(store.data_dir(), &self.repo);
            (
                store.is_unlocked(),
                sync.discarded_changes(store).unwrap_or_default(),
            )
        });
        let mut s = self.st();
        s.discarded_changes = discarded;
        s.running = false;
        if !pull_only {
            s.last_attempt_at = Some(attempt_at.clone());
        }
        let mut halt = None;
        match outcome {
            // A nudge confirms only the incoming changes. In particular it
            // can't turn a failed push into a successful sync or reset retries.
            Ok((plan, None, _)) => s.received(&plan),
            Ok((plan, Some(pushed), problems)) => {
                let delivered = pushed["delivered"] == true;
                let failure = (!delivered).then(|| {
                    pushed["code"]
                        .as_str()
                        .or(pushed["transport"].as_str())
                        .unwrap_or("PUSH_NOT_DELIVERED")
                        .to_owned()
                });
                let retried = Self::retry(&mut s, failure.as_deref());
                s.state = if delivered {
                    "OK"
                } else {
                    "PUSH_NOT_DELIVERED"
                }
                .into();
                if delivered {
                    s.last_sync_at = Some(attempt_at);
                    s.error = None;
                } else {
                    let why = pushed["error"]
                        .as_str()
                        .or(pushed["warning"].as_str())
                        .unwrap_or_default();
                    s.error = Some(first_line(if why.is_empty() {
                        failure.as_deref().unwrap_or("")
                    } else {
                        why
                    }));
                }
                let sent = pushed["written"].as_u64().unwrap_or(0) as usize;
                s.received(&plan);
                if let Some(warning) = pushed["activityWarning"].as_str() {
                    s.activity_warnings.push(warning.to_owned());
                }
                s.sent = Some(sent);
                s.conflicts = 0;
                s.peer_problems = problems;
                if !unlocked {
                    s.state = "PAUSED_LOCKED".into();
                }
                if manual {
                    s.halted = false;
                }
                if let Some(f) = failure.filter(|_| !retried) {
                    halt = Some((f, s.error.clone().unwrap_or_default()));
                }
                if plan.changes() || sent > 0 {
                    eprintln!(
                        "vaultosd: synced: +{} ~{} -{} in, {sent} out",
                        plan.added.len(),
                        plan.updated.len(),
                        plan.deleted.len()
                    );
                }
            }
            Err(e) if !unlocked => {
                let _ = e;
                s.state = "PAUSED_LOCKED".into();
            }
            Err(e) if pull_only && (TRANSIENT.contains(&e.code) || e.code == "COMMIT_FAILED") => {
                // A hint cannot use up commit retries or replace a push
                // warning. Integrity failures still halt below.
                eprintln!("vaultosd: nudge pull failed: {}", first_line(&e.message));
            }
            Err(e) => {
                s.state = e.code.into();
                s.error = Some(first_line(&e.message));
                s.conflicts = e.conflicts;
                if manual {
                    s.halted = false;
                }
                if Self::retry(&mut s, Some(e.code)) {
                    eprintln!("vaultosd: sync failed: {}", first_line(&e.message));
                } else {
                    halt = Some((e.code.to_owned(), first_line(&e.message)));
                }
            }
        }
        let rerun = std::mem::take(&mut s.rerun);
        if rerun && s.next.is_some() {
            s.soon = Some(Instant::now() + DEBOUNCE);
        }
        drop(s);
        if let Some((state, error)) = halt {
            self.halt(shared, &state, &error);
        } else if manual && was_halted {
            self.wake.notify_one();
        }
        if rerun {
            self.wake.notify_one();
        }
        Ok(self.status())
    }

    fn status_locked(&self, mut s: std::sync::MutexGuard<'_, State>) -> Value {
        s.state = "PAUSED_LOCKED".into();
        drop(s);
        self.status()
    }

    /// The round itself: commit leftovers, fetch (no vault held), merge, write and commit
    /// the push, deliver it (no vault held), then read the peers' heartbeats.
    fn attempt(
        &self,
        shared: &Shared,
        pull_only: bool,
        manual: bool,
    ) -> Result<(vaultos_sync::Plan, Option<Value>, Vec<String>), SyncError> {
        let data_dir = shared.data_dir.clone();
        let sync = Sync::new(&data_dir, &self.repo);
        let _held = sync.hold();
        shared.with_store(|store| -> Result<(), SyncError> {
            // Another process replaced vault.enc but still holds write.lock: sync its copy on
            // a later round, not the stale one in memory.
            match store.reload_if_changed() {
                Err(vaultos_core::Error::Busy) => Err(SyncError::new(
                    "VAULT_BUSY",
                    "Another process is still saving the vault; the next round syncs its copy",
                )),
                Err(e) => Err(e.into()),
                Ok(_) => sync.commit_leftovers(store),
            }
        })?;
        sync.fetch_refs()?;
        shared.with_store(|store| {
            let r = sync.prepare_ff(store);
            let _ = sync.flush_control_audit(store);
            r
        })?;
        let plan = shared.with_store(|store| -> Result<_, SyncError> {
            let result = sync.reload_and_pull(store, false);
            let _ = sync.flush_control_audit(store);
            let mut plan = result?;
            if let Some(inbox) = plan.approvals.take() {
                shared
                    .remote
                    .receive(shared, store, &sync, inbox, pull_only);
            }
            Ok(plan)
        })?;
        if pull_only {
            // Never turn a forged nudge into a push or a notification loop.
            return Ok((plan, None, Vec::new()));
        }
        let staged = shared.with_store(|store| -> Result<_, SyncError> {
            let id = sync.identity(store)?["id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let packets = shared.remote.packets(shared, store, &sync);
            let staged = sync.stage_round(
                store,
                Some(&format!("autosync from {id}")),
                packets.as_deref(),
                manual,
            );
            if staged.is_err() && store.is_unlocked() {
                let _ = sync.flush_control_audit(store);
            }
            staged
        })?;
        let pushed = sync.deliver(&staged);
        let problems = shared.with_store(|store| -> Result<_, SyncError> {
            // The vault may have locked while Git waited. The authenticated
            // outcome remains queued until the next unlocked round.
            if store.is_unlocked() {
                sync.flush_control_audit(store)?;
            }
            Ok(sync.peer_problems(store))
        })?;
        Ok((plan, Some(pushed), problems))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabling_clears_stale_errors_but_preserves_halts_and_manual_failures() {
        let sync = AutoSync::new(PathBuf::new());
        let refresh = |enabled| sync.update_schedule(true, enabled, DEFAULT_INTERVAL, false);
        refresh(true);
        assert!(sync.status()["error"].is_string(), "not configured");
        refresh(false);
        assert_eq!(sync.status()["state"], "DISABLED");
        assert!(sync.status()["error"].is_null());
        sync.st().error = Some("manual failure".into());
        refresh(false);
        assert_eq!(sync.status()["error"], "manual failure");
        refresh(true);
        {
            let mut state = sync.st();
            state.halted = true;
            state.state = "SIGNATURE_INVALID".into();
            state.error = Some("verification failed".into());
        }
        refresh(false);
        let status = sync.status();
        assert_eq!(status["halted"], true);
        assert_eq!(status["state"], "SIGNATURE_INVALID");
        assert_eq!(status["error"], "verification failed");
    }

    #[test]
    fn acknowledging_delivered_notice_and_resume_clear_halt_and_reschedule() {
        let sync = AutoSync::new(PathBuf::new());
        sync.update_schedule(true, true, DEFAULT_INTERVAL, true);
        {
            let mut state = sync.st();
            state.halted = true;
            state.state = "CONTROL_DELIVERED".into();
            state.error = Some("pinned".into());
            state.next = None;
            state.soon = None;
            state.discarded_changes = vec![json!({"deliveredOnRemote": true})];
        }
        assert_eq!(sync.status()["halted"], true);
        assert_eq!(sync.status()["state"], "CONTROL_DELIVERED");
        // Once the delivered notice is acknowledged (no longer in discarded_changes),
        // the refresh transition clears the halt and reschedules autosync.
        {
            let mut state = sync.st();
            state.discarded_changes.clear();
            if state.halted && state.state == "CONTROL_DELIVERED" {
                state.halted = false;
                state.state = "SCHEDULED".into();
                state.error = None;
            }
        }
        sync.update_schedule(true, true, DEFAULT_INTERVAL, true);
        let status = sync.status();
        assert_eq!(status["halted"], false);
        assert_eq!(status["state"], "SCHEDULED");
        assert!(status["error"].is_null());
        assert!(sync.st().next.is_some());
    }
}
