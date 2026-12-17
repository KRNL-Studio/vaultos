//! Stable owner-only status, separate from the verbose interactive report.
use super::{emit, Ctx, Fail, Process, Result, Stdio};
use serde::Serialize;
use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use vaultos_core::fs_safe;
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status<'a> {
    running: bool,
    unlocked: bool,
    auto_sync_enabled: bool,
    last_sync_at: Option<&'a str>,
    last_sync_error: Option<&'a str>,
    version: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Healthy = 0,
    Stopped = 3,
    Locked = 4,
    SyncOff = 5,
    SyncFailed = 6,
}

impl Health {
    fn message(self) -> &'static str {
        match self {
            Self::Healthy => "VaultOS is healthy",
            Self::Stopped => "VaultOS is not running",
            Self::Locked => "VaultOS is locked",
            Self::SyncOff => "VaultOS sync is off",
            Self::SyncFailed => "VaultOS sync is failing",
        }
    }
}

fn summarize(owner: &Value) -> (Status<'_>, Health) {
    let sync = &owner["sync"];
    let status = Status {
        running: owner["locked"].is_boolean(),
        unlocked: owner["locked"] == false,
        auto_sync_enabled: sync["enabled"] == true,
        last_sync_at: sync["lastSyncAt"].as_str(),
        last_sync_error: sync["error"].as_str(),
        version: owner["deployment"]["version"]
            .as_str()
            .unwrap_or(env!("CARGO_PKG_VERSION")),
    };
    let health = if !status.running {
        Health::Stopped
    } else if !status.unlocked {
        Health::Locked
    } else if sync["halted"] == true || status.last_sync_error.is_some() {
        Health::SyncFailed
    } else if !status.auto_sync_enabled {
        Health::SyncOff
    } else {
        Health::Healthy
    };
    (status, health)
}

#[cfg(target_os = "linux")]
pub(super) fn server(owner: &Value) -> Result<()> {
    let (_, health) = summarize(owner);
    match health {
        Health::Healthy => {
            super::say("Health check passed. VaultOS is running and unlocked with auto-sync on.")
        }
        Health::SyncOff => {
            super::say("Health check passed. VaultOS is running and unlocked. Auto-sync is off.")
        }
        _ => Err(Fail {
            code: health as u8,
            message: format!("{}. Inspect vaultos status --json.", health.message()),
        }),
    }
}

pub(super) fn run(ctx: &Ctx, json: bool, check: bool, alert: bool) -> Result<()> {
    let client = ctx.owner_client().with_busy_wait(Duration::from_secs(3));
    let owner = client.owner("GET", "/status", None).unwrap_or(Value::Null);
    let (status, health) = summarize(&owner);
    if json {
        emit(&status)?;
    }
    if alert {
        alert_change(&ctx.data_dir, health)?;
    } else if check && !json && health == Health::SyncOff {
        eprintln!("{}", health.message());
    }
    if check && health != Health::Healthy {
        return Err(Fail::quiet(health as u8));
    }
    Ok(())
}

fn alert_change(dir: &Path, health: Health) -> Result<()> {
    let Ok(url) = std::env::var("VAULTOS_ALERT_URL").map(Zeroizing::new) else {
        return Ok(());
    };
    if url.is_empty() {
        return Ok(());
    }
    record_change(dir, health, |message| post(&url, message))
}

fn record_change(
    dir: &Path,
    health: Health,
    notify: impl FnOnce(&'static str) -> Result<()>,
) -> Result<()> {
    fs_safe::private_dir(dir)?;
    let _lock = fs_safe::claim(dir, "health.lock")?;
    let path = dir.join("health-state");
    let message = health.message();
    if fs_safe::regular_file(&path, true, 64)?.is_some() {
        if fs_safe::read_regular(&path, 64)? == message.as_bytes() {
            return Ok(());
        }
        notify(message)?;
    }
    // First observation is a silent baseline. Failed posts are retried next time.
    fs_safe::atomic_write(&path, message.as_bytes())?;
    Ok(())
}

// Keep the URL (possibly a private topic) out of argv and diagnostics. Only the
// fixed health messages can reach the network, never the owner's sync error.
fn post(url: &str, message: &str) -> Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url.contains(['"', '\\'])
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Fail::new("Invalid VAULTOS_ALERT_URL"));
    }
    let failed = || Fail::new("Health alert failed. Check curl and VAULTOS_ALERT_URL");
    let mut child = Process::new("curl")
        .env_remove("VAULTOS_ALERT_URL")
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--proto",
            "=http,https",
            "--max-time",
            "15",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--header",
            "Content-Type: text/plain",
            "--data-binary",
            message,
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed())?;
    let written = writeln!(child.stdin.take().ok_or_else(failed)?, "url = \"{url}\"");
    let result = child.wait_with_output().map_err(|_| failed())?;
    if written.is_err() || !result.status.success() || !result.stdout.starts_with(b"2") {
        return Err(failed());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn alerts_are_silent_at_first_and_only_advance_after_success() {
        let home = tempfile::tempdir().expect("isolated alert state");
        let observe = |health, notify| record_change(home.path(), health, notify);
        let silent: fn(&str) -> Result<()> = |_| panic!("unexpected alert");
        observe(Health::Healthy, silent).expect("baseline");
        observe(Health::Healthy, silent).expect("repeat");
        assert!(observe(Health::Locked, |_| Err(Fail::new("offline"))).is_err());
        observe(Health::Locked, |message| {
            assert_eq!(message, "VaultOS is locked");
            Ok(())
        })
        .expect("retry");
        observe(Health::Locked, silent).expect("repeat");
        observe(Health::SyncOff, |message| {
            assert_eq!(message, "VaultOS sync is off");
            Ok(())
        })
        .expect("unlocked with sync off");
        observe(Health::SyncOff, silent).expect("repeat");
        observe(Health::Healthy, |message| {
            assert_eq!(message, "VaultOS is healthy");
            Ok(())
        })
        .expect("recovery");
    }

    #[test]
    fn sync_errors_and_halts_trip_the_check_but_never_reach_alerts() {
        let mut owner = json!({
            "locked": false, "deployment": {"version":"test"},
            "sync": {"enabled": true, "lastSyncAt": "time", "error": "private detail"}
        });
        let (status, health) = summarize(&owner);
        assert_eq!(health as u8, 6);
        assert!(!health.message().contains("private detail"));
        assert_eq!(
            json!(status),
            json!({
                "running":true, "unlocked":true, "autoSyncEnabled":true,
                "lastSyncAt":"time", "lastSyncError":"private detail", "version":"test"
            })
        );
        owner["sync"]["error"] = Value::Null;
        assert_eq!(summarize(&owner).1 as u8, 0);
        owner["sync"]["halted"] = json!(true);
        assert_eq!(summarize(&owner).1 as u8, 6);
        owner["sync"]["enabled"] = json!(false);
        assert_eq!(summarize(&owner).1 as u8, 6);
        owner["locked"] = json!(true);
        assert_eq!(summarize(&owner).1 as u8, 4);
    }

    #[test]
    fn a_manual_sync_halt_or_error_alerts_even_with_auto_sync_off() {
        let home = tempfile::tempdir().expect("isolated alert state");
        let mut owner = json!({"locked":false, "sync":{"enabled":false}});
        let off = summarize(&owner).1;
        assert_eq!(off as u8, 5);
        record_change(home.path(), off, |_| panic!("first observation")).expect("baseline");
        owner["sync"]["halted"] = json!(true);
        let halted = summarize(&owner).1;
        assert_eq!(halted as u8, 6);
        let mut sent = None;
        record_change(home.path(), halted, |message| {
            sent = Some(message);
            Ok(())
        })
        .expect("new alert");
        assert_eq!(sent, Some("VaultOS sync is failing"));
        owner["sync"]["halted"] = json!(false);
        owner["sync"]["error"] = json!("private detail");
        assert_eq!(summarize(&owner).1 as u8, 6);
        owner["sync"]["error"] = Value::Null;
        assert_eq!(summarize(&owner).1 as u8, 5);
    }
}
