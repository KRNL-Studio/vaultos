//! One human-facing, paged view for the desktop and CLI. Device clocks
//! decide only which device goes next, never the order within a device.
use super::*;
use archive::{Archive, Receipt};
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
    pub through: u64,
    pub last_at: Option<String>,
    pub excluded: u64,
    pub skew: bool,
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
                through: 0,
                last_at: None,
                excluded: 0,
                skew: false,
                problem: None,
                problem_at: None,
                problem_after: None,
            },
            rows: VecDeque::new(),
        }
    }

    fn add(&mut self, event: Event, filter: &Filter<'_>, limit: usize) {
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
        if s.problem.as_ref().is_some_and(|p| p.from == event.seq) {
            // This timestamp comes from an authenticated local receipt,
            // never from the damaged or missing data in the checkout.
            s.problem_at = Some(event.at.clone());
        } else if s.problem.as_ref().is_some_and(|p| event.seq < p.from) {
            s.problem_after = Some(event.at.clone());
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
            at: event.at,
            actor: event.actor,
            action: event.action,
            agent: event.fields.agent,
            project: event.fields.project,
            keys: event.fields.keys,
            outcome: event.fields.outcome,
        });
    }

    fn problem(&mut self, p: Problem) {
        if self
            .source
            .problem
            .as_ref()
            .is_none_or(|old| p.from < old.from)
        {
            self.source.problem_after = if self.source.through < p.from {
                self.source.last_at.clone()
            } else {
                None
            };
            self.source.problem = Some(p);
            self.source.problem_at = None;
        }
    }

    fn load(
        &mut self,
        sync: &Sync,
        keys: &Keys,
        receipt: &Receipt,
        filter: &Filter<'_>,
        limit: usize,
    ) -> std::result::Result<(), Problem> {
        self.source.skew = receipt.skew;
        self.source.sharing = Some(receipt.signed.head.sharing);
        self.source.excluded = receipt.excluded;
        if let Some(gap) = &receipt.gap {
            self.problem(gap.clone());
        }
        let h = &receipt.signed.head;
        if !receipt.parts.is_empty() && !real_dir(&sync.data_dir.join(CACHE_DIR)).unwrap_or(false) {
            return Err(Problem::new(h.origin.seq + 1, "Missing activity archive"));
        }
        let mut after = Some(h.origin.clone());
        for part in &receipt.parts {
            let bytes = part.read(&sync.cached_part(part))?;
            let signed = h
                .open(keys, part, &bytes)?
                .ok_or_else(|| Problem::new(part.first, "Unreadable archived activity"))?;
            if let Some(prev) = &after {
                if prev.seq == part.first - 1 && prev != &signed.batch.previous {
                    return Err(Problem::new(part.first, "Broken archived activity chain"));
                }
            }
            after = Some(signed.batch.last);
            for row in signed.batch.events {
                self.add(row, filter, limit);
            }
        }
        Ok(())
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
            match self.remote_activity(k, &filter, limit, &mut streams) {
                Ok(published) => published,
                Err(_) => {
                    streams[0].problem(Problem::new(
                        1,
                        "Cannot verify the paired devices or read the private activity archive",
                    ));
                    None
                }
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
        if let Some(p) = store.visit_activity(|event, head| {
            if checkpoint
                .as_ref()
                .is_some_and(|h| h.through.seq == head.seq && h.through != *head)
            {
                local.problem(Problem::new(
                    head.seq,
                    "The local log differs from the shared checkpoint",
                ));
            }
            local.add(event, &filter, limit);
        })? {
            local.problem(p);
        }
        if checkpoint.is_some_and(|h| h.through.seq > local.source.through) {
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
        let devices: Vec<_> = streams.into_iter().map(|s| s.source).collect();
        let verified = devices
            .iter()
            .all(|s| s.problem.is_none() && s.sharing.is_some());
        Ok(Page {
            verified,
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
        auth.verify_pin(keys, &self.read_index(keys)?)?;
        auth.require_member(keys)?;
        let archive = Archive::load(&self.data_dir, keys)?;
        let local = &mut streams[0];
        let current = self.activity_head(
            &auth,
            &auth.devices[&keys.machine_id],
            archive.published.as_ref().map(|s| &s.head),
        );
        let checkpoint = match current {
            Err(problem) => {
                local.problem(problem);
                archive.published.map(|s| s.head)
            }
            Ok(Some(s)) => {
                if let Err(problem) = self.check_parts(&s.head) {
                    local.problem(problem);
                }
                Some(s.head)
            }
            Ok(None) => None,
        };
        if auth.require_owner(&keys.machine_id).is_err() {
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
            if !removed {
                let previous = receipt.map(|r| &r.signed.head);
                match self.activity_head(&auth, device, previous) {
                    Err(p) => stream.problem(p),
                    Ok(Some(signed)) => {
                        if let Err(p) = self.check_parts(&signed.head) {
                            stream.problem(p);
                        } else if Some(&signed.head) != previous {
                            stream.problem(
                                archive
                                    .problems
                                    .get(&device.id)
                                    .cloned()
                                    .unwrap_or_else(|| {
                                        Problem::new(
                                            previous
                                                .map_or(signed.head.origin.seq, |h| h.through.seq)
                                                + 1,
                                            "Activity is waiting for a verified pull",
                                        )
                                    }),
                            );
                        }
                    }
                    Ok(None) => {}
                }
            } else if let Some(p) = archive.problems.get(&device.id) {
                stream.problem(p.clone());
            }
            if let Some(r) = receipt {
                if !r.signed.verify(device, auth.root()) {
                    stream.problem(Problem::new(1, "Invalid archived device signature"));
                } else if let Err(problem) = stream.load(self, keys, r, filter, limit) {
                    stream.problem(problem);
                }
            }
            streams.push(stream);
        }
        Ok(checkpoint)
    }

    fn check_parts(&self, h: &Head) -> std::result::Result<(), Problem> {
        for p in &h.parts {
            p.read(&self.rel(&p.path(&h.device)))?;
        }
        Ok(())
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
