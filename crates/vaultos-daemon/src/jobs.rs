//! Jobs belong to one unlocked owner. The store serializes authorization, startup,
//! revocation and audit. Worker threads only touch their own stop flag and masked log,
//! so locking can stop and join all of them before the audit key is forgotten.

use crate::access::Access;
use crate::api::{self, Reply, Request, RunGrant, RunPlan};
use crate::server::Shared;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use vaultos_client::run::{End, RunMode, Running};
use vaultos_core::admin::JobQuery;
use vaultos_core::crypto::{hex, random_array};
use vaultos_core::model::{agent_ref, now_iso, HUMAN};
use vaultos_core::store::BeforeLock;
use vaultos_core::Store;

const MAX_JOBS: usize = 4;
const DEFAULT_JOBS_PER_AGENT: usize = 2;
const MAX_RECORDS: usize = 32;
const SYSTEM: &str = "system";
const RETENTION: Duration = Duration::from_secs(60 * 60);
const LOG_BYTES: usize = 256 * 1024;
const PAGE_BYTES: usize = 32 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Absolute byte offsets in the *masked* stream. Eviction never renumbers a cursor.
#[derive(Default)]
struct Log {
    bytes: VecDeque<u8>,
    end: u64,
}

impl Log {
    fn append(&mut self, masked: &[u8]) {
        self.end += masked.len() as u64;
        let tail = &masked[masked.len().saturating_sub(LOG_BYTES)..];
        let drop = (self.bytes.len() + tail.len()).saturating_sub(LOG_BYTES);
        self.bytes.drain(..drop);
        self.bytes.extend(tail);
    }

    fn page(&self, requested: u64, finished: bool, out: &mut Value) -> Result<(), Reply> {
        if requested > self.end {
            return Err(Reply::error(
                400,
                "offset is past the end of this job's output",
            ));
        }
        let first = self.end - self.bytes.len() as u64;
        let offset = requested.max(first);
        let skip = (offset - first) as usize;
        let mut bytes: Vec<u8> = self
            .bytes
            .iter()
            .skip(skip)
            .take(PAGE_BYTES)
            .copied()
            .collect();
        let more = skip + bytes.len() < self.bytes.len();
        // Leave a partial UTF-8 character for the next read, even at a page boundary.
        if more || !finished {
            if let Some(i) = bytes.iter().rposition(|b| b & 0xc0 != 0x80) {
                if std::str::from_utf8(&bytes[i..]).is_err_and(|e| e.error_len().is_none()) {
                    bytes.truncate(i);
                }
            }
        }
        out["offset"] = json!(offset);
        out["nextOffset"] = json!(offset + bytes.len() as u64);
        out["truncated"] = json!(requested < first);
        out["hasMore"] = json!(more);
        out["output"] = json!(String::from_utf8_lossy(&bytes));
        Ok(())
    }
}

#[derive(Default)]
struct Signals {
    stop: AtomicBool,
    done: AtomicBool,
}

/// Wake the owner even if a worker unwinds. Mark completion first, since the
/// owner may wake before JoinHandle::is_finished sees the thread return.
struct NotifyExit {
    signals: Arc<Signals>,
    changed: Arc<Notify>,
}

impl Drop for NotifyExit {
    fn drop(&mut self) {
        self.signals.done.store(true, Ordering::Release);
        self.changed.notify_one();
    }
}

struct Job {
    id: String,
    project: String,
    program: String,
    grant: RunGrant,
    started_at: String,
    timeout: Duration,
    log: Arc<Mutex<Log>>,
    signals: Arc<Signals>,
    worker: Option<JoinHandle<std::io::Result<End>>>,
    stop_reason: Option<&'static str>,
    revoked: bool,
    finished: Option<Instant>,
    end: Option<End>,
}

impl Job {
    fn done(&self) -> bool {
        self.signals.done.load(Ordering::Acquire)
    }

    fn state(&self) -> &'static str {
        match self.end {
            Some(End::Exited(_)) => "exited",
            Some(End::TimedOut) => "timed_out",
            Some(End::Stopped) => "stopped",
            None if self.finished.is_some() => "failed",
            None if self.stop_reason.is_some() => "stopping",
            None => "running",
        }
    }

    fn status(&self) -> Value {
        let code = match self.end {
            Some(End::Exited(code)) => Some(code),
            _ => None,
        };
        json!({
            "jobId": self.id,
            "agent": self.grant.agent_name,
            "project": self.project,
            "program": self.program,
            "startedAt": self.started_at,
            "timeoutSeconds": self.timeout.as_secs(),
            "state": self.state(),
            "exitCode": code,
            "stopReason": self.stop_reason,
        })
    }

    fn signal_stop(&mut self, reason: &'static str) -> Option<String> {
        if self.finished.is_some() || self.stop_reason.is_some() {
            return None;
        }
        self.stop_reason = Some(reason);
        self.signals.stop.store(true, Ordering::Release);
        Some(format!("{}: {reason}", self.id))
    }

    fn request_stop(&mut self, store: &mut Store, reason: &'static str, actor: &str) {
        if let Some(detail) = self.signal_stop(reason) {
            audit(store, "job-stop", &detail, actor);
        }
    }

    /// Called only when the worker has finished or the whole owner is locking.
    fn finish(&mut self, store: &mut Store) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        self.end = worker.join().ok().and_then(Result::ok);
        let actor = agent_ref(&self.grant.agent_id);
        if self.end == Some(End::TimedOut) {
            self.request_stop(store, "timeout", SYSTEM);
        } else if self.end == Some(End::Stopped) && self.stop_reason.is_none() {
            // The worker can also stop on its own if it loses its watchdog.
            self.request_stop(store, "watchdog", SYSTEM);
        }
        self.finished = Some(Instant::now());
        let result = match self.end {
            Some(End::Exited(code)) => format!("exit {code}"),
            _ => self.state().to_owned(),
        };
        audit(store, "job-exit", &format!("{}: {result}", self.id), &actor);
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.signals.stop.store(true, Ordering::Release);
    }
}

/// A failed audit can veto startup but must never prevent termination.
fn audit(store: &mut Store, action: &str, detail: &str, actor: &str) {
    if store.audit(action, detail, actor).is_err() {
        eprintln!("VaultOS: could not record {action} in the audit log");
    }
}

/// Share the bounded registry between agents with records, including a new arrival.
/// An agent at its share recycles its own oldest finished job first. Below its share
/// it can reclaim space lent to the largest history. Live jobs are never candidates.
fn eviction(entries: &VecDeque<Job>, agent: &str) -> Option<usize> {
    if entries.len() < MAX_RECORDS {
        return None;
    }
    let mut counts = HashMap::from([(agent, 0usize)]);
    for job in entries {
        *counts.entry(&job.grant.agent_id).or_default() += 1;
    }
    if counts[agent] >= MAX_RECORDS / counts.len() {
        if let Some(i) = entries
            .iter()
            .position(|j| j.grant.agent_id == agent && j.done())
        {
            return Some(i);
        }
    }
    // max_by_key returns the last tie, so scan newest to oldest. With only
    // MAX_JOBS live workers a full registry always has finished records.
    entries
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, j)| j.done())
        .max_by_key(|(_, j)| counts[j.grant.agent_id.as_str()])
        .map(|(i, _)| i)
}

pub(crate) struct Jobs {
    entries: Mutex<VecDeque<Job>>,
    per_agent: usize,
    closed: AtomicBool,
    changed: Arc<Notify>,
}

impl std::fmt::Debug for Jobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Jobs")
    }
}

pub(crate) enum Viewer<'a> {
    Agent(&'a str),
    Human,
}

impl Jobs {
    pub(crate) fn new() -> Self {
        let per_agent = std::env::var("VAULTOS_MAX_JOBS_PER_AGENT")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| (1..=MAX_JOBS).contains(n))
            .unwrap_or(DEFAULT_JOBS_PER_AGENT);
        Self {
            entries: Mutex::default(),
            per_agent,
            closed: AtomicBool::new(false),
            changed: Arc::new(Notify::new()),
        }
    }

    /// All starts hold the store lock through insertion. Workers can finish in
    /// the meantime but no other start can take the same place.
    fn admit(&self, agent: &str) -> Result<(), Reply> {
        let entries = lock(&self.entries);
        let active: Vec<_> = entries.iter().filter(|j| !j.done()).collect();
        let own: Vec<_> = active
            .iter()
            .filter(|j| j.grant.agent_id == agent)
            .map(|j| j.id.as_str())
            .collect();
        let message = if own.len() >= self.per_agent {
            format!(
                "Per-agent job limit ({}) reached. Job slots are held by {}.",
                self.per_agent,
                own.join(", ")
            )
        } else if active.len() >= MAX_JOBS {
            let others = active.len() - own.len();
            let mut message = format!(
                "Owner-wide job limit ({MAX_JOBS}) reached. Other agents hold {others} of {MAX_JOBS} slots."
            );
            if !own.is_empty() {
                message.push_str(&format!(" Your active jobs: {}.", own.join(", ")));
            }
            message
        } else {
            return Ok(());
        };
        Err(Reply::error(429, message))
    }

    /// Acquire the grant and launch under the same store lock. No worker needs that
    /// lock, even to finish. Dropping the request after launch does not cancel the job.
    pub(crate) fn start(&self, store: &mut Store, request: &Request) -> Result<Value, Reply> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Reply::error(503, "VaultOS is stopping"));
        }
        let RunPlan {
            program,
            timeout,
            project,
            purpose,
            held_for_approval,
            origins,
            too_short,
            grant,
        } = api::run_plan_with_admission(store, request, RunMode::Job, |agent| self.admit(agent))?;
        let mut entries = lock(&self.entries);
        let id = hex(&random_array::<16>());
        let actor = agent_ref(&grant.agent_id);
        let name = std::path::Path::new(&program.argv[0])
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let detail = format!(
            "{id}: {purpose}, {project}, {} keys, {} seconds",
            program.env.len(),
            timeout.as_secs()
        );
        store
            .audit("job-start", &detail, &actor)
            .map_err(|e| Reply::from_error(&e))?;
        let log = Arc::new(Mutex::new(Log::default()));
        let signals = Arc::new(Signals::default());
        let sink = log.clone();
        let on_exit = NotifyExit {
            signals: signals.clone(),
            changed: self.changed.clone(),
        };
        let worker = Running::spawn(&program, RunMode::Job)
            .and_then(|running| {
                std::thread::Builder::new()
                    .name("vaultos-job".into())
                    .spawn(move || {
                        let completion = on_exit;
                        running.wait(
                            timeout,
                            || completion.signals.stop.load(Ordering::Acquire),
                            |_, b| lock(&sink).append(b),
                        )
                    })
            })
            .map_err(|_| {
                audit(store, "job-exit", &format!("{id}: start failed"), &actor);
                Reply::error(400, "The job could not be started")
            })?;
        let job = Job {
            id,
            project,
            program: name,
            grant,
            started_at: now_iso(),
            timeout,
            log,
            signals,
            worker: Some(worker),
            stop_reason: None,
            revoked: false,
            finished: None,
            end: None,
        };
        let mut reply = job.status();
        reply["heldForApproval"] = json!(held_for_approval);
        reply["tooShortToMask"] = json!(too_short);
        if !origins.is_empty() {
            reply["origins"] = json!(origins);
        }
        // A failed launch must preserve all previous logs.
        if let Some(mut old) =
            eviction(&entries, &job.grant.agent_id).and_then(|i| entries.remove(i))
        {
            old.finish(store);
        }
        entries.push_back(job);
        self.changed.notify_one();
        Ok(reply)
    }

    pub(crate) fn query(
        &self,
        store: &mut Store,
        access: &Access,
        viewer: Viewer<'_>,
        query: JobQuery,
    ) -> Result<Value, Reply> {
        self.check(store, access);
        let mut entries = lock(&self.entries);
        let visible = |j: &Job| match viewer {
            Viewer::Human => true,
            Viewer::Agent(id) => !j.revoked && j.grant.agent_id == id,
        };
        let id = match &query {
            JobQuery::List => {
                return Ok(Value::Array(
                    entries
                        .iter()
                        .filter(|j| visible(j))
                        .map(Job::status)
                        .collect(),
                ))
            }
            JobQuery::Status { job_id }
            | JobQuery::Output { job_id, .. }
            | JobQuery::Stop { job_id } => job_id,
        };
        let job = entries
            .iter_mut()
            .find(|j| j.id == *id && visible(j))
            .ok_or_else(|| Reply::error(404, "Job not found"))?;
        if let JobQuery::Stop { .. } = query {
            match viewer {
                Viewer::Agent(id) => job.request_stop(store, "agent", &agent_ref(id)),
                Viewer::Human => job.request_stop(store, "owner", HUMAN),
            }
        }
        let mut reply = job.status();
        if let JobQuery::Output { offset, .. } = query {
            lock(&job.log).page(offset, job.finished.is_some(), &mut reply)?;
        }
        Ok(reply)
    }

    /// Run after changes by any owner (including desktop handlers). A change can
    /// also leave an active job relying on a temporary grant, so reset the timer.
    pub(crate) fn permissions_changed(&self, store: &mut Store, access: &Access) {
        if self.check(store, access).is_some() {
            self.changed.notify_one();
        }
    }

    /// Once access lapses, regranting it never restores the old job's output.
    fn check(&self, store: &mut Store, access: &Access) -> Option<Duration> {
        let mut entries = lock(&self.entries);
        entries.retain(|j| j.finished.is_none_or(|at| at.elapsed() < RETENTION));
        if entries.is_empty() {
            return None;
        }
        let agents = store.agent_records().unwrap_or_default();
        let grants = access.live(store.lock_count());
        let mut next = grants
            .iter()
            .map(|g| g.expires_in())
            .chain(agents.iter().filter_map(|a| a.next_expiry()))
            .min()
            .unwrap_or(RETENTION);
        for job in &mut *entries {
            if let Some(until) = job.grant.deadline {
                if let Some(remaining) = until.checked_duration_since(Instant::now()) {
                    next = next.min(remaining);
                }
            }
            if job.done() {
                job.finish(store);
            }
            if !job.revoked && !agents.iter().any(|a| job.grant.valid(store, a, &grants)) {
                job.revoked = true;
                job.request_stop(store, "revoked", SYSTEM);
            }
            if let Some(at) = job.finished {
                next = next.min(RETENTION.saturating_sub(at.elapsed()));
            }
        }
        Some(next)
    }

    /// Starts, exits and permissions changes wake this task. Otherwise sleep until
    /// the next grant or record expires. The owner's regular guard handles disk
    /// reloads. No activity here resets the vault's idle-lock timer.
    pub(crate) async fn watch(shared: Arc<Shared>) {
        let mut next = None;
        loop {
            if let Some(delay) = next {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {},
                    _ = shared.jobs.changed.notified() => {},
                }
            } else {
                shared.jobs.changed.notified().await;
            }
            let s = shared.clone();
            next = tokio::task::spawn_blocking(move || {
                s.with_store(|store| s.jobs.check(store, &s.access))
            })
            .await
            .ok()
            .flatten();
        }
    }

    pub(crate) fn shutdown(&self, store: &mut Store) {
        self.closed.store(true, Ordering::Release);
        self.clear(store, "shutdown");
    }

    fn clear(&self, store: &mut Store, reason: &'static str) {
        let mut entries = lock(&self.entries);
        // Signal the whole set before waiting for any disk writes or worker joins.
        let stops: Vec<_> = entries
            .iter_mut()
            .filter(|j| !j.done())
            .filter_map(|j| j.signal_stop(reason))
            .collect();
        for detail in stops {
            audit(store, "job-stop", &detail, SYSTEM);
        }
        for mut job in entries.drain(..) {
            job.finish(store);
        }
    }
}

impl BeforeLock for Jobs {
    fn before_lock(&self, store: &mut Store) {
        self.clear(store, "lock");
    }
}

pub(crate) fn agent_query(
    shared: &Shared,
    store: &mut Store,
    req: &Request,
) -> Result<Value, Reply> {
    api::ready(store)?;
    let agent = api::agent_of(store, req)?;
    let query = serde_json::from_value(Value::Object(api::parse_body(req)?))
        .map_err(|_| Reply::error(400, "Invalid job request"))?;
    shared
        .jobs
        .query(store, &shared.access, Viewer::Agent(&agent.id), query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_keeps_a_bounded_tail_and_reports_gaps_in_masked_bytes() {
        let mut log = Log::default();
        log.append(&vec![b'a'; LOG_BYTES + 20]);
        log.append(b"last");
        assert_eq!(log.bytes.len(), LOG_BYTES);
        let mut out = json!({});
        log.page(0, true, &mut out).expect("first page");
        assert_eq!(out["offset"], 24);
        assert_eq!(out["truncated"], true);
        assert_eq!(out["nextOffset"], PAGE_BYTES + 24);
        assert_eq!(out["hasMore"], true);
        log.page(log.end - 4, true, &mut out).expect("last page");
        assert_eq!(out["output"], "last");
        assert_eq!(out["truncated"], false);
        assert_eq!(out["hasMore"], false);
        assert!(log.page(log.end + 1, true, &mut out).is_err());
    }

    #[test]
    fn a_byte_cursor_does_not_split_utf8_across_writes_or_pages() {
        let mut log = Log::default();
        let mut out = json!({});
        log.append(&vec![b'a'; PAGE_BYTES - 1]);
        let mark = "✓".as_bytes();
        log.append(&mark[..1]);
        log.page(0, false, &mut out).expect("partial character");
        assert_eq!(out["nextOffset"], PAGE_BYTES - 1);
        log.append(&mark[1..]);
        log.page(0, true, &mut out).expect("first page");
        assert_eq!(out["nextOffset"], PAGE_BYTES - 1);
        assert_eq!(out["hasMore"], true);
        log.page((PAGE_BYTES - 1) as u64, true, &mut out)
            .expect("second page");
        assert_eq!(out["output"], "✓");
        assert_eq!(out["nextOffset"], PAGE_BYTES + 2);
    }
}
