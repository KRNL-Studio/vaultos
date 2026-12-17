//! One human-facing, paged view for the desktop and CLI. Device clocks
//! decide only which device goes next, never the order within a device.
use super::*;
use archive::Receipt;
use std::collections::VecDeque;
use vaultos_core::activity::{Event, Filter, Outcome, Query};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub id: String,
    pub label: String,
    pub local: bool,
    pub removed: bool,
    pub sharing: Option<bool>,
    #[serde(default)]
    pub awaiting: bool,
    pub through: u64,
    pub last_at: Option<String>,
    pub excluded: u64,
    pub skew: bool,
    #[serde(default)]
    pub problems: Vec<Problem>,
    #[serde(default)]
    pub gaps: Vec<Gap>,
    // First failure for earlier clients.
    pub problem: Option<Problem>,
    pub problem_at: Option<String>,
    pub problem_after: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub device_id: String,
    pub device: String,
    pub removed: bool,
    pub skew: bool,
    pub seq: u64,
    /// Exact v4 sequence when a signed restart changed the device counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_seq: Option<u64>,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub agent: Option<String>,
    pub project: Option<String>,
    pub keys: Vec<String>,
    pub outcome: Outcome,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub verified: bool,
    #[serde(default)]
    pub complete: bool,
    pub sharing: bool,
    pub devices: Vec<Source>,
    pub entries: Vec<Row>,
    pub next: Option<BTreeMap<String, u64>>,
}

struct Stream {
    source: Source,
    rows: VecDeque<Row>,
}

impl Stream {
    fn new(id: &str, label: &str, local: bool, removed: bool) -> Self {
        Self {
            source: Source {
                id: id.into(),
                label: label.into(),
                local,
                removed,
                sharing: None,
                awaiting: false,
                through: 0,
                last_at: None,
                excluded: 0,
                skew: false,
                problems: Vec::new(),
                gaps: Vec::new(),
                problem: None,
                problem_at: None,
                problem_after: None,
            },
            rows: VecDeque::new(),
        }
    }

    fn add(&mut self, event: Event, local_seq: u64, filter: &Filter<'_>, limit: usize) {
        let s = &mut self.source;
        if let Some(t) = ms(&event.at) {
            if t > now_ms() + SKEW_MS
                || s.last_at
                    .as_deref()
                    .and_then(ms)
                    .is_some_and(|last| last - t > SKEW_MS)
            {
                s.skew = true;
            }
        }
        // Only authenticated timestamps, never text from damaged rows.
        for p in &mut s.problems {
            if p.at.is_none() {
                if p.from == event.seq {
                    p.at = Some(event.at.clone());
                    p.after = None;
                } else if event.seq < p.from {
                    p.after = Some(event.at.clone());
                }
            }
        }
        s.last_at = Some(event.at.clone());
        s.through = event.seq;
        if !filter.matches(&s.id, &s.label, s.local, &event) {
            return;
        }
        // Check the whole chain but keep only one page per source in memory.
        if self.rows.len() > limit {
            self.rows.pop_front();
        }
        self.rows.push_back(Row {
            description: event.description(),
            device_id: s.id.clone(),
            device: s.label.clone(),
            removed: s.removed,
            skew: s.skew,
            seq: event.seq,
            local_seq: (event.seq != local_seq).then_some(local_seq),
            at: event.at,
            actor: event.actor,
            action: event.action,
            agent: event.fields.agent,
            project: event.fields.project,
            keys: event.fields.keys,
            outcome: event.fields.outcome,
        });
    }

    fn problem(&mut self, mut p: Problem) {
        if self
            .source
            .problems
            .iter()
            .any(|old| old.from == p.from && old.message == p.message)
        {
            return;
        }
        if p.at.is_none() && self.source.through < p.from {
            p.after.clone_from(&self.source.last_at);
        }
        self.source.problems.push(p);
    }

    fn finish(mut self) -> Source {
        let s = &mut self.source;
        s.problems.sort_by_key(|p| p.from);
        if let Some(p) = s.problems.first() {
            s.problem_at.clone_from(&p.at);
            s.problem_after.clone_from(&p.after);
            s.problem = Some(p.clone());
        }
        self.source
    }

    fn load(
        &mut self,
        sync: &Sync,
        keys: &Keys,
        receipt: &Receipt,
        filter: &Filter<'_>,
        limit: usize,
    ) {
        self.source.skew = receipt.skew;
        self.source.sharing = Some(receipt.signed.head.sharing);
        self.source.excluded = receipt.excluded;
        self.source.gaps = receipt.coverage();
        let h = &receipt.signed.head;
        if !receipt.parts.is_empty() && !real_dir(&sync.data_dir.join(CACHE_DIR)).unwrap_or(false) {
            self.problem(Problem::new(h.origin.seq + 1, "Missing activity archive"));
            return;
        }
        let mut after = Some(h.origin.clone());
        for part in &receipt.parts {
            let opened = part
                .read(&sync.cached_part(part))
                .and_then(|bytes| h.open(keys, part, &bytes, &receipt.restarts))
                .and_then(|batch| {
                    batch.ok_or_else(|| Problem::new(part.first, "Unreadable archived activity"))
                });
            let batch = match opened {
                Ok(b) => b,
                Err(p) => {
                    self.problem(p);
                    after = None;
                    continue;
                }
            };
            let restart = restart_at(&receipt.restarts, part.first);
            let previous = restart
                .filter(|r| r.previous.seq + 1 == part.first)
                .map_or(&batch.previous, |r| &r.previous);
            if after
                .as_ref()
                .is_some_and(|p| p.seq == part.first - 1 && p != previous)
            {
                self.problem(Problem::new(part.first, "Broken archived activity chain"));
                after = None;
                continue;
            }
            after = Some(batch.last);
            for row in batch.events {
                let local_seq = restart.and_then(|r| r.local(row.seq)).unwrap_or(row.seq);
                self.add(row, local_seq, filter, limit);
            }
        }
    }
}

/// The owner reads local evidence, never fetches, approves, or writes as a
/// side effect of inspecting it. A missing checkout leaves local activity usable.
pub fn read(store: &Store, query: &Query) -> vaultos_core::Result<Page> {
    let repo =
        default_repo(store.data_dir()).map_err(|e| vaultos_core::Error::Invalid(e.message))?;
    Sync::new(store.data_dir(), &repo).activity(store, query)
}

impl Sync {
    pub fn activity(&self, store: &Store, query: &Query) -> vaultos_core::Result<Page> {
        let filter = query.filter()?;
        let limit = query.limit.unwrap_or(50);
        let sharing = store.shares_activity()?;
        let identity = self.keys(store);
        let keys = identity.as_ref().ok();
        let (id, label) = keys
            .as_ref()
            .map_or(("local", "This device"), |k| (&k.machine_id, &k.label));
        let mut local = Stream::new(id, label, true, false);
        local.source.sharing = Some(sharing);
        if identity.as_ref().is_err_and(|e| e.code != "NOT_CONFIGURED") {
            local.problem(Problem::new(1, "Cannot verify the local sync identity"));
        }
        let mut streams = vec![local];
        let checkpoint = if let Some(k) = keys.filter(|k| k.anchor.is_some()) {
            // Autosync can replace several checkout files while the
            // store is unlocked for readers. Never verify a mixed snapshot
            // or wait here while holding the store needed by that pull.
            match self.try_hold() {
                Err(_) => {
                    streams[0].source.awaiting = true;
                    None
                }
                Ok(_guard) => match self.remote_activity(k, &filter, limit, &mut streams) {
                    Ok(published) => published,
                    Err(_) => {
                        streams[0].problem(Problem::new(
                            1,
                            "Cannot verify the paired devices or read the private activity archive",
                        ));
                        None
                    }
                },
            }
        } else {
            None
        };
        let local = &mut streams[0];
        if let Some(h) = &checkpoint {
            if h.vault != store.vault_id()? || h.audit_key != store.activity_key()? {
                local.problem(Problem::new(
                    h.origin.seq + 1,
                    "The shared audit identity does not match this vault",
                ));
            }
        }
        let local_anchor = checkpoint.as_ref().map(Head::local_through);
        let restart = checkpoint.as_ref().and_then(|h| h.restarts.last());
        let mut last_raw = 0;
        if let Some(p) = store.visit_activity(|mut event, head| {
            last_raw = head.seq;
            if let Some(r) = restart.filter(|r| event.seq > r.start.seq) {
                event.seq = r.project(event.seq).unwrap_or(event.seq);
            }
            if local_anchor
                .as_ref()
                .is_some_and(|h| h.seq == head.seq && *h != *head)
            {
                local.problem(Problem::new(
                    event.seq,
                    "The local log differs from the shared checkpoint",
                ));
            }
            local.add(event, head.seq, &filter, limit);
        })? {
            local.problem(p);
        }
        if local_anchor.is_some_and(|h| h.seq > last_raw) {
            local.problem(Problem::new(
                local.source.through + 1,
                "The local log is shorter than the shared checkpoint",
            ));
        }
        let mut entries = Vec::new();
        let mut cursor = query.before.clone();
        for s in &streams {
            cursor
                .entry(s.source.id.clone())
                .or_insert(s.source.through + 1);
        }
        while entries.len() < limit {
            let Some(stream) = streams
                .iter_mut()
                .filter(|s| !s.rows.is_empty())
                .max_by_key(|s| s.rows.back().and_then(|r| ms(&r.at)))
            else {
                break;
            };
            if let Some(mut row) = stream.rows.pop_back() {
                row.skew |= stream.source.skew;
                cursor.insert(row.device_id.clone(), row.seq);
                entries.push(row);
            }
        }
        let next = streams.iter().any(|s| !s.rows.is_empty()).then_some(cursor);
        let devices: Vec<_> = streams.into_iter().map(Stream::finish).collect();
        let verified = devices
            .iter()
            .all(|s| s.problem.is_none() && s.sharing.is_some() && !s.awaiting);
        let complete = verified
            && devices
                .iter()
                .all(|s| s.gaps.is_empty() && (s.removed || s.sharing != Some(false)));
        Ok(Page {
            verified,
            complete,
            sharing,
            devices,
            entries,
            next,
        })
    }

    fn remote_activity(
        &self,
        keys: &Keys,
        filter: &Filter<'_>,
        limit: usize,
        streams: &mut Vec<Stream>,
    ) -> Result<Option<Head>> {
        let auth = self.read_history()?;
        let index = self.read_index(keys)?;
        auth.verify_pin(keys, &index)?;
        auth.require_member(keys)?;
        let archive = self.activity_archive(keys, false)?;
        let local = &mut streams[0];
        if archive.lost {
            local.problem(archive::missing_archive());
        }
        let current = self.activity_head(
            &auth,
            &auth.devices[&keys.machine_id],
            archive.published.as_ref().map(|s| &s.head),
            None,
        );
        let checkpoint = match current {
            Err(problem) => {
                local.problem(problem);
                archive.published.as_ref().map(|s| s.head.clone())
            }
            Ok(Some(s)) if self.git.is_repo() && !self.git.committed_files(&s.head.paths()) => {
                local.problem(Problem::new(
                    s.head.through.seq.max(1),
                    "Activity checkpoint is not committed",
                ));
                archive.published.as_ref().map(|s| s.head.clone())
            }
            Ok(Some(s)) => Some(s.head),
            Ok(None) => None,
        };
        let owner = auth.require_owner(&keys.machine_id).is_ok();
        if let Some(h) = &checkpoint {
            for mut p in archive.restart_problems(&keys.machine_id, &h.restarts) {
                p.restart = owner;
                local.problem(p);
            }
            for p in self.check_parts(h) {
                local.problem(p);
            }
            let status = self.progress(
                &auth.devices[&keys.machine_id],
                Some(h),
                index.seen_manifests.get(&keys.machine_id),
                &archive,
            );
            if let Some(p) = status.problem {
                local.problem(p);
            }
        }
        if !owner {
            return Ok(checkpoint);
        }
        for device in auth
            .audit_devices()
            .values()
            .filter(|d| d.id != keys.machine_id)
        {
            let receipt = archive.received.get(&device.id);
            let removed = auth.removed.contains_key(&device.id);
            if removed && receipt.is_none() {
                continue;
            }
            let mut stream = Stream::new(&device.id, &device.label, false, removed);
            let previous = receipt.map(|r| &r.signed.head);
            let reported = archive.problems.get(&device.id);
            if !removed {
                let current = self.activity_head(
                    &auth,
                    device,
                    previous,
                    receipt.and_then(|r| r.observed_authority.as_deref()),
                );
                let live = match &current {
                    Err(p) => {
                        stream.problem(p.clone());
                        previous
                    }
                    Ok(s) => s.as_ref().map(|s| &s.head),
                };
                if let Some(h) = live {
                    for p in self.check_parts(h) {
                        stream.problem(p);
                    }
                    if Some(h) != previous {
                        for p in reported.into_iter().flatten() {
                            stream.problem(p.clone());
                        }
                        stream.source.awaiting = stream.source.problems.is_empty();
                    }
                } else {
                    stream.source.awaiting = true;
                }
                if stream.source.problems.is_empty() {
                    let status =
                        self.progress(device, live, index.seen_manifests.get(&device.id), &archive);
                    if let Some(p) = status.problem {
                        stream.problem(p);
                    }
                    stream.source.awaiting |= status.pending;
                }
            } else {
                for p in reported.into_iter().flatten() {
                    stream.problem(p.clone());
                }
            }
            if let Some(r) = receipt {
                if !r.signed.verify(device, auth.root()) {
                    stream.problem(Problem::new(1, "Invalid archived device signature"));
                } else {
                    for p in archive.restart_problems(&device.id, &r.restarts) {
                        stream.problem(p);
                    }
                    stream.load(self, keys, r, filter, limit);
                }
            }
            streams.push(stream);
        }
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_going_backwards_does_not_reverse_device_order() {
        let query = Query::default();
        let filter = query.filter().expect("filters");
        let mut stream = Stream::new("id", "Laptop", true, false);
        for (seq, at) in [(1, "2025-01-01T02:00:00Z"), (2, "2025-01-01T01:30:00Z")] {
            stream.add(
                Event {
                    seq,
                    at: at.into(),
                    action: "reveal".into(),
                    actor: "human".into(),
                    fields: Default::default(),
                },
                seq,
                &filter,
                2,
            );
        }
        assert!(stream.source.skew);
        let latest = stream.rows.pop_back().expect("newest by sequence");
        assert_eq!(latest.seq, 2);
        assert_eq!(latest.at, "2025-01-01T01:30:00Z");
        assert!(latest.skew);
        assert_eq!(stream.rows.pop_back().expect("older").seq, 1);
    }
}
