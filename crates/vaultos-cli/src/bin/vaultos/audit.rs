//! The human CLI owns only the filter, credentials and output stream.
//! Re-enter the normal owner path for changes, releasing the offline lock
//! between reads so a follower cannot prevent a writer from starting.
use super::*;
use vaultos_core::activity::{Outcome, Query};
use vaultos_sync::activity::{Page, Row, Source};

#[derive(Debug, clap::Args)]
pub(super) struct Args {
    /// Earliest recorded time (inclusive, YYYY-MM-DD UTC or RFC 3339)
    #[arg(long)]
    since: Option<String>,
    /// Latest recorded time (inclusive, YYYY-MM-DD UTC or RFC 3339)
    #[arg(long)]
    until: Option<String>,
    /// Agent name, id or actor
    #[arg(long)]
    agent: Option<String>,
    /// Exact project name
    #[arg(long)]
    project: Option<String>,
    /// Exact key name, including a key used alongside others
    #[arg(long)]
    key: Option<String>,
    /// Action code, for example reveal, inject or job-exit
    #[arg(long)]
    action: Option<String>,
    /// Filter by success, denied, failed, pending or recorded
    #[arg(long, value_parser = outcome)]
    outcome: Option<Outcome>,
    /// Paired device label, id or "local"
    #[arg(long)]
    device: Option<String>,
    /// Number of recent matches to show initially (0 with --follow for new entries only)
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Machine-readable result. With --follow, one JSON event per line
    #[arg(long)]
    json: bool,
    /// Keep reading new entries until interrupted
    #[arg(long, conflicts_with = "stop_backend")]
    pub(super) follow: bool,
    /// Check every signature, link and receipt. Exit 2 for integrity failures, 3 for incomplete coverage
    #[arg(long)]
    verify: bool,
    /// Acknowledge a signed log restart at this entry on --device ID
    #[arg(long, value_name = "ENTRY", requires = "device", conflicts_with_all = ["sharing", "verify", "follow", "since", "until", "agent", "project", "key", "action", "outcome", "limit"])]
    acknowledge_restart: Option<u64>,
    /// Turn sharing from this device on or off. Paused entries stay local
    #[arg(long, value_parser = ["on", "off"], conflicts_with_all = ["follow", "verify", "since", "until", "agent", "project", "key", "action", "outcome", "device", "limit"])]
    sharing: Option<String>,
}

fn outcome(s: &str) -> std::result::Result<Outcome, String> {
    serde_json::from_value(json!(s))
        .map_err(|_| "Use success, denied, failed, pending or recorded".into())
}

fn summary(source: &Source) -> String {
    let mut status = Vec::new();
    for p in &source.problems {
        let when = match (&p.at, &p.after) {
            (Some(at), _) => format!(" at {at}"),
            (None, Some(at)) => format!(" after {at}"),
            _ => String::new(),
        };
        status.push(format!(
            "verification problem from entry {}{when}. {}",
            p.from, p.message
        ));
        if p.restart {
            status.push(format!("After checking this restart, run vaultos audit --device {} --acknowledge-restart {}", source.id, p.from));
        }
    }
    if status.is_empty() {
        status.push(if source.awaiting && source.sharing.is_some() {
            "waiting for the rest of this device’s activity".into()
        } else if source.sharing.is_none() {
            "no activity checkpoint received yet".into()
        } else if !source.gaps.is_empty() || (source.sharing == Some(false) && !source.removed) {
            "available entries verified, history incomplete".into()
        } else {
            format!("verified through entry {}", source.through)
        });
    }
    for gap in &source.gaps {
        status.push(format!("entries {}–{} · {}", gap.from, gap.to, gap.message));
    }
    let mut line = format!("{} ({}) — {}", source.label, source.id, status.join("\n  "));
    if source.removed {
        line.push_str(" · removed");
    } else if source.sharing == Some(false) {
        line.push_str(" · sharing paused");
    }
    if source.skew {
        line.push_str(" · check clock");
    }
    if source.excluded > 0 {
        line.push_str(&format!(
            " · {} entries outside this device’s time as an owner",
            source.excluded
        ));
    }
    line
}

fn line(row: &Row, devices: &[Source], json: bool) -> Result<()> {
    if json {
        return say(&serde_json::to_string(row).map_err(|_| Fail::new("Cannot encode activity"))?);
    }
    let duplicate = devices
        .iter()
        .any(|d| d.id != row.device_id && d.label == row.device);
    let id = if duplicate {
        format!(" ({})", row.device_id)
    } else {
        String::new()
    };
    let local = row
        .local_seq
        .map_or_else(String::new, |n| format!(" (local log #{n})"));
    let removed = if row.removed { ", removed" } else { "" };
    let skew = if row.skew { ", check clock" } else { "" };
    say(&format!(
        "{}  {}{id}{removed}{skew}  #{}{local}  {}  [{} · {}]",
        row.at,
        row.device,
        row.seq,
        row.description,
        row.action,
        row.outcome.as_str()
    ))
}

fn fetch(ctx: &Ctx, password: &SecretString, query: &Query, limit: usize) -> Result<Page> {
    let owner = ctx.admin_owner()?;
    let mut q = query.clone();
    let mut out: Option<Page> = None;
    ctx.with_admin(owner, Some(password.clone()), |send| {
        loop {
            let have = out.as_ref().map_or(0, |p| p.entries.len());
            q.limit = Some(limit.saturating_sub(have).clamp(1, 200));
            let mut page: Page =
                serde_json::from_value(send(Admin::Activity(Box::new(q.clone())))?)
                    .map_err(|_| Fail::new("Invalid activity reply from the owner"))?;
            if limit == 0 {
                page.entries.clear();
            }
            if let Some(current) = &mut out {
                current.entries.append(&mut page.entries);
                current.next = page.next;
                if !page.verified || (current.verified && !page.complete) {
                    current.verified &= page.verified;
                    current.complete &= page.complete;
                    current.devices = page.devices;
                }
            } else {
                out = Some(page);
            }
            let Some(current) = &out else { break };
            let Some(next) = &current.next else { break };
            if current.entries.len() >= limit || next == &q.before {
                break;
            }
            q.before.clone_from(next);
        }
        Ok(Value::Null)
    })?;
    out.ok_or_else(|| Fail::new("No activity reply from the owner"))
}

fn stamp(ctx: &Ctx) -> Vec<Option<(u64, std::time::SystemTime)>> {
    [
        vaultos_core::audit::FILE,
        vaultos_sync::activity::STATE_FILE,
        VAULT_FILE,
    ]
    .iter()
    .map(|file| {
        let meta = std::fs::symlink_metadata(ctx.data_dir.join(file)).ok()?;
        Some((meta.len(), meta.modified().ok()?))
    })
    .collect()
}

pub(super) fn run(ctx: &Ctx, args: Args) -> Result<()> {
    if let Some(entry) = args.acknowledge_restart {
        let device = args.device.ok_or_else(|| Fail::usage("Use --device ID"))?;
        let result = ctx
            .authorize(ctx.admin_owner()?, None)?
            .send(Admin::AcknowledgeRestart { device, entry })?;
        return if args.json {
            emit(&result)
        } else {
            say(&format!("Acknowledged the restart at entry {entry}."))
        };
    }
    if let Some(mode) = args.sharing {
        let result = ctx
            .authorize(ctx.admin_owner()?, None)?
            .send(Admin::ShareActivity {
                enabled: mode == "on",
            })?;
        return if args.json {
            emit(&result)
        } else {
            say(&format!("Activity sharing is {mode} on this device."))
        };
    }
    if args.limit == 0 && !args.follow && !args.verify {
        return Err(Fail::usage("Use a positive limit or --follow"));
    }
    let mut query = Query {
        since: args.since,
        until: args.until,
        agent: args.agent,
        project: args.project,
        key: args.key,
        action: args.action,
        outcome: args.outcome,
        device: args.device,
        ..Query::default()
    };
    query.filter().map_err(|e| Fail::usage(e.to_string()))?;
    let password = ctx.passwords(1, false)?.remove(0);
    let mut initial = true;
    loop {
        let before = stamp(ctx);
        let page = fetch(
            ctx,
            &password,
            &query,
            if initial { args.limit } else { usize::MAX },
        )?;
        if args.json && !args.follow {
            emit(&page)?;
        } else {
            let mut sources: Vec<_> = page.devices.iter().collect();
            sources.sort_by_key(|s| s.problems.is_empty());
            for device in sources {
                if args.verify
                    || !device.problems.is_empty()
                    || !device.gaps.is_empty()
                    || device.awaiting
                    || device.sharing.is_none()
                {
                    let status = summary(device);
                    if args.json || !args.verify {
                        eprintln!("{status}");
                    } else {
                        say(&status)?;
                    }
                }
            }
            if args.follow {
                // A live stream runs forward in each device's sequence.
                for row in page.entries.iter().rev() {
                    line(row, &page.devices, args.json)?;
                }
            } else if !args.verify {
                for row in &page.entries {
                    line(row, &page.devices, false)?;
                }
                if page.entries.is_empty() {
                    say("No matching activity.")?;
                }
            }
        }
        if args.verify && !page.complete {
            let failed = page.devices.iter().any(|d| d.problem.is_some());
            return Err(Fail::quiet(if failed { 2 } else { 3 }));
        }
        if !args.follow {
            return Ok(());
        }
        for device in page.devices {
            if query
                .after
                .get(&device.id)
                .is_some_and(|seq| *seq > device.through)
            {
                return Err(Fail::new(
                    "Activity was truncated or reset. Run vaultos audit --verify",
                ));
            }
            query.after.insert(device.id, device.through);
        }
        initial = false;
        while stamp(ctx) == before {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}
