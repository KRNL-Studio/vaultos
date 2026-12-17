//! Local human activity and the only place that signs shared audit data.
use super::*;
use crate::activity::{
    Batch, Event, Fields as AuditFields, Outcome, Problem, SignedBatch, MAX_BATCH_BYTES,
    MAX_BATCH_ROWS,
};
use std::collections::BTreeMap;

fn genesis() -> AuditHead {
    AuditHead {
        seq: 0,
        hash: audit::GENESIS.into(),
    }
}

impl Store {
    /// A value-free extension point for producers. The v4 log schema and
    /// signature input stay unchanged, including for older readers.
    pub fn audit_event(&mut self, action: &str, actor: &str, fields: &AuditFields) -> Result<()> {
        self.audit(action, &fields.encode(action)?, actor)
    }

    pub fn audit_keys<'a>(
        &mut self,
        action: &str,
        actor: &str,
        project: &str,
        keys: impl Iterator<Item = &'a str>,
        outcome: Outcome,
    ) -> Result<()> {
        if action == "import" {
            // Keep the original total, even when the names span many rows.
            let keys: Vec<_> = keys.collect();
            let evidence = format!("{project}: {} keys", keys.len());
            return self.audit_keys_with_evidence(
                action,
                actor,
                project,
                keys.into_iter(),
                outcome,
                &evidence,
            );
        }
        AuditFields::for_keys(project, keys, outcome, |fields| {
            self.audit_event(action, actor, fields)
        })
    }

    /// Preserve the original v4 evidence locally, including its full length
    /// allowance. Only the typed names before the separator leave this file.
    pub(super) fn audit_keys_with_evidence<'a>(
        &mut self,
        action: &str,
        actor: &str,
        project: &str,
        keys: impl Iterator<Item = &'a str>,
        outcome: Outcome,
        evidence: &str,
    ) -> Result<()> {
        AuditFields::for_keys(project, keys, outcome, |fields| {
            let detail = format!(
                "{}{}{evidence}",
                fields.encode(action)?,
                audit::LOCAL_EVIDENCE
            );
            self.audit(action, &detail, actor)
        })
    }

    pub fn shares_activity(&self) -> Result<bool> {
        Ok(self
            .settings()?
            .get("shareActivity")
            .is_none_or(|v| v == true))
    }

    /// Do not retroactively send events recorded with sharing turned off.
    pub fn set_activity_sharing(&mut self, enabled: bool) -> Result<()> {
        if self.shares_activity()? == enabled {
            return Ok(());
        }
        let mut patch = Map::new();
        patch.insert("shareActivity".into(), json!(enabled));
        if enabled {
            patch.insert("activityAfter".into(), json!(self.activity_head()?.seq));
        }
        self.batch(|store| {
            store.audit_event(
                if enabled {
                    "share_activity"
                } else {
                    "pause_activity"
                },
                HUMAN,
                &AuditFields::default(),
            )?;
            store.update_settings(patch, HUMAN)
        })
    }

    pub fn activity_key(&self) -> Result<&str> {
        Ok(&self.open()?.keys.audit_public)
    }

    pub fn activity_head(&self) -> Result<AuditHead> {
        let open = self.open()?;
        if open.audit_problem.is_some() {
            return Err(Error::Audit(
                "check the local audit log before sharing".into(),
            ));
        }
        Ok(open.audit_head.clone().unwrap_or_else(genesis))
    }

    /// A heartbeat may be sent long after unlock. Recheck the file
    /// against the last authenticated in-memory head even on idle rounds.
    pub fn checked_activity_head(&self) -> Result<AuditHead> {
        let open = self.open()?;
        let current = self.activity_head()?;
        let _lock = audit::lock(&self.data_dir)?;
        let report = audit::scan(
            &self.data_dir,
            &open.keys.vault_id,
            &open.keys.audit_public,
            (current.seq > 0).then_some(&current),
            Signatures::AfterAnchor,
            |_, _| {},
        )?;
        Ok(report.head.unwrap_or_else(genesis))
    }

    /// Check all signatures, links and the current anchor. A damaged suffix
    /// is reported separately from the authenticated events preceding it.
    pub fn visit_activity(&self, visit: impl FnMut(Event, &AuditHead)) -> Result<Option<Problem>> {
        self.scan_activity(None, visit)
    }

    fn scan_activity(
        &self,
        published: Option<&AuditHead>,
        mut visit: impl FnMut(Event, &AuditHead),
    ) -> Result<Option<Problem>> {
        let open = self.open()?;
        // For publication the previous signed checkpoint already authenticates
        // its prefix. Still hash every link, and check every *new* signature.
        // A human read always checks all signatures from the beginning.
        let (anchor, signatures) = match published {
            Some(p) if p.seq > 0 => (Some(p), Signatures::AfterAnchor),
            _ => (
                open.audit_head.as_ref().or(open.saved_anchor.as_ref()),
                Signatures::All,
            ),
        };
        let agents: BTreeMap<_, _> = self
            .list_agents()?
            .into_iter()
            .map(|a| (a.reference, a.name))
            .collect();
        let mut seq = 0;
        let scan = audit::lock(&self.data_dir).and_then(|_lock| {
            audit::scan(
                &self.data_dir,
                &open.keys.vault_id,
                &open.keys.audit_public,
                anchor,
                signatures,
                |entry, head| {
                    seq = head.seq;
                    if published.is_none_or(|p| head.seq > p.seq) {
                        visit(Event::project(entry, &agents), head);
                    }
                },
            )
        });
        Ok(scan.err().map(|e| {
            Problem::new(
                seq + 1,
                match e {
                    Error::Audit(message) => message,
                    _ => "The local audit log could not be read safely".into(),
                },
            )
        }))
    }

    // A pause may begin and end between pushes. Replay the signed
    // boundaries, preserving queued events *before* each pause. No event
    // from the private interval, including the pause itself, is projected.
    fn private_intervals(&self, after: u64) -> Result<Vec<std::ops::Range<u64>>> {
        let sharing = self.shares_activity()?;
        let floor = self
            .settings()?
            .get("activityAfter")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if sharing && floor <= after {
            return Ok(Vec::new());
        }
        let mut paused = None;
        let mut intervals = Vec::new();
        let mut reset = false;
        let problem = self.visit_activity(|event, _| {
            if event.seq == 1 {
                reset = event.action == audit::RESET;
            }
            match event.action.as_str() {
                "pause_activity" => {
                    paused.get_or_insert(event.seq);
                }
                "share_activity" => {
                    // The log may have been reset while sharing was off.
                    intervals.push(paused.take().unwrap_or(1)..event.seq);
                }
                _ => {}
            }
        })?;
        if problem.is_some() || (sharing && paused.is_some()) {
            return Err(Error::Audit(
                "Cannot verify the activity sharing boundary".into(),
            ));
        }
        if !sharing {
            intervals.push(paused.unwrap_or(1)..u64::MAX);
        } else if !reset && intervals.last().is_none_or(|r| r.end <= floor) {
            // Earlier clients stored a floor even if the marker is absent.
            intervals.clear();
            intervals.push(1..floor.saturating_add(1));
        }
        Ok(intervals)
    }

    /// Sign only projections of verified entries. No caller-supplied event,
    /// hash, command or diagnostic is ever signed here.
    pub fn activity_batches(
        &self,
        group: &str,
        device: &str,
        after: &AuditHead,
        limit: usize,
    ) -> Result<Vec<SignedBatch>> {
        let open = self.open()?;
        let private = self.private_intervals(after.seq)?;
        let mut intervals = private.iter().peekable();
        let current = self.activity_head()?;
        let mut found = current == *after;
        let mut previous = after.clone();
        let mut batches: Vec<Batch> = Vec::new();
        let mut bytes = 0;
        let mut full = false;
        let problem = self.scan_activity(Some(after), |event, head| {
            if head == &current {
                found = true;
            }
            if full {
                return;
            }
            while intervals.peek().is_some_and(|r| r.end <= head.seq) {
                intervals.next();
            }
            if !intervals.peek().is_some_and(|r| r.contains(&head.seq)) {
                let size = serde_json::to_vec(&event).map_or(MAX_BATCH_BYTES, |v| v.len() + 1);
                if batches.last().is_none_or(|b| {
                    b.last.seq + 1 != head.seq
                        || b.events.len() >= MAX_BATCH_ROWS
                        || bytes + size > MAX_BATCH_BYTES - 1024
                }) {
                    if batches.len() >= limit {
                        full = true;
                        return;
                    }
                    bytes = 0;
                    batches.push(Batch {
                        group: group.into(),
                        device: device.into(),
                        vault: open.keys.vault_id.clone(),
                        previous: previous.clone(),
                        last: head.clone(),
                        events: Vec::new(),
                    });
                }
                if let Some(batch) = batches.last_mut() {
                    bytes += size;
                    batch.events.push(event);
                    batch.last = head.clone();
                }
            }
            previous = head.clone();
        })?;
        if !found || problem.is_some() || (after.seq == 0 && *after != genesis()) {
            return Err(Error::Audit(
                "the local log does not continue the shared chain".into(),
            ));
        }
        batches
            .into_iter()
            .map(|b| b.sign(&open.keys.audit_seed))
            .collect()
    }
}
