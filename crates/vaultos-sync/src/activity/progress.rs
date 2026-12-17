//! A heartbeat is independent of encrypted publication. Even a device
//! which never writes secrets can report a failed or incomplete upload.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refresh {
    Idle,
    Changed,
    Due,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Progress {
    pub revision: u64,
    pub latest: u64,
    pub failed: bool,
}

pub(super) struct Status {
    pub report: Option<Progress>,
    pub pending: bool,
    pub problem: Option<Problem>,
}

impl Sync {
    pub(super) fn sign_progress(&self, keys: &Keys, progress: &Progress) -> Result<()> {
        let path = self.dir("peers").join(format!("{}.json", keys.machine_id));
        let mut signed = read_json(&path, MAX_SMALL)?;
        let beat = &signed["beat"];
        if str_of(beat, "machineId") != keys.machine_id
            || !verify_signed(
                &keys.signing_public(),
                HEARTBEAT_CONTEXT,
                beat,
                str_of(&signed, "signature"),
            )
        {
            return Err(publish::unavailable());
        }
        if beat["activity"] == json!(progress) {
            return Ok(());
        }
        signed["beat"]["activity"] = json!(progress);
        signed["beat"]["at"] = json!(now_iso());
        signed["signature"] = json!(keys.sign(HEARTBEAT_CONTEXT, &signed["beat"]));
        write_json(&path, &signed)
    }

    pub(super) fn read_progress(&self, device: &Device) -> Option<(Progress, String, u64)> {
        let path = self.dir("peers").join(format!("{}.json", device.id));
        let signed = read_json(&path, MAX_SMALL).ok()?;
        let beat = &signed["beat"];
        let at = str_of(beat, "at");
        if str_of(beat, "machineId") != device.id
            || ms(at).is_none()
            || !verify_signed(
                &device.signing_public_key,
                HEARTBEAT_CONTEXT,
                beat,
                str_of(&signed, "signature"),
            )
        {
            return None;
        }
        let progress: Progress = serde_json::from_value(beat.get("activity")?.clone()).ok()?;
        Some((progress, at.into(), beat["manifestCounter"].as_u64()?))
    }

    pub(super) fn progress(
        &self,
        device: &Device,
        head: Option<&Head>,
        seen: Option<&Seen>,
        archive: &archive::Archive,
    ) -> Status {
        let prior = archive.reports.get(&device.id);
        let mut status = Status {
            report: None,
            pending: false,
            problem: head.and_then(|h| h.stalled(seen)),
        };
        let from = head.map_or(1, |h| h.through.seq + 1);
        if let Some((report, at, counter)) = self.read_progress(device) {
            let revision = head.map_or(0, |h| h.revision);
            let delivered = head.map_or(0, |h| h.local_through().seq);
            let issue = if prior.is_some_and(|p| {
                p.revision > report.revision
                    || (p.revision == report.revision && p.latest > report.latest && !report.failed)
            }) {
                Some("The signed activity report rolled back")
            } else if report.revision > revision {
                Some("The activity checkpoint is behind the signed report")
            } else if report.failed {
                if head.is_none() {
                    Some("The device reported a failure without an activity checkpoint")
                } else {
                    Some("The device reported an activity sharing failure")
                }
            } else if report.revision < revision || report.latest < delivered {
                Some("The signed activity report is behind the checkpoint")
            } else {
                if head.is_some_and(|h| h.sharing && !h.unavailable) {
                    // Only a current, signed heartbeat can explain a
                    // manifest that has outpaced the encrypted window.
                    status.pending = report.latest > delivered;
                    if seen.is_none_or(|s| counter >= s.counter) {
                        status.problem = None;
                    }
                }
                None
            };
            if let Some(message) = issue {
                if status.problem.is_none() {
                    let mut p = Problem::new(from, message);
                    p.at = Some(at);
                    status.problem = Some(p);
                }
            }
            if prior.is_none_or(|p| {
                report.revision > p.revision
                    || (report.revision == p.revision && report.latest >= p.latest)
            }) {
                status.report = Some(report);
            }
        } else if prior.is_some() && status.problem.is_none() {
            status.problem = Some(Problem::new(
                from,
                "Missing or invalid signed activity report",
            ));
        }
        // Keep the first observed time until the publisher recovers.
        if let Some(problem) = &mut status.problem {
            if let Some(first) = archive
                .problems
                .get(&device.id)
                .into_iter()
                .flatten()
                .find(|p| p.from == problem.from && p.message == problem.message && p.at.is_some())
            {
                problem.at.clone_from(&first.at);
            }
        }
        status
    }
}
