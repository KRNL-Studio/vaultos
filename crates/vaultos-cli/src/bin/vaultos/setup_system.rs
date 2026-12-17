//! Read-only probes are separate from the small set of approved changes.
//! Children have no access to password stdin. Only systemd-creds encrypt
//! receives a password, via its own private pipe in server::encrypt.
use super::{Config, Fail, Result};
use crate::{connect::Tool, server::service_command};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use vaultos_core::session;

const UNIT: &str = "vaultosd.service";

fn run(program: &str, args: &[&str]) -> Option<String> {
    let timeout = match args {
        ["--user", "start" | "stop", ..] | ["enable-linger", ..] => 120,
        _ => 15,
    };
    let out = service_command::output(program, args, None, Duration::from_secs(timeout))?;
    Some(String::from_utf8_lossy(&out).trim().to_owned())
}

fn version(text: &str) -> Option<u32> {
    let text = text.strip_prefix("systemd ").unwrap_or(text);
    text.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn installed(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|p| {
            p.join(name)
                .metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

pub(super) struct Checks {
    pub(super) encryption: bool,
    pub(super) linger: Option<bool>,
    pub(super) git: bool,
    pub(super) tools: Vec<Tool>,
}

impl Checks {
    pub(super) fn probe() -> Result<Self> {
        let manager = run(
            "systemctl",
            &["--user", "show", "--property=Version", "--value"],
        );
        let creds = run("systemd-creds", &["--version"]);
        let encryption = [manager.as_deref(), creds.as_deref()]
            .into_iter()
            .all(|v| v.and_then(version).is_some_and(|n| n >= 256));
        if manager.is_none() {
            eprintln!("Cannot reach the systemd user manager. Log in directly as the service user and check systemctl --user status.");
        } else if encryption {
            eprintln!(
                "The systemd user manager and systemd-creds support encrypted user credentials."
            );
        } else {
            eprintln!("Encrypted unattended unlock needs systemd and systemd-creds 256 or later. Manual unlock is available.");
        }
        let linger = match run(
            "loginctl",
            &[
                "show-user",
                &session::euid().to_string(),
                "--property=Linger",
                "--value",
            ],
        )
        .as_deref()
        {
            Some("yes") => Some(true),
            Some("no") => Some(false),
            _ => None,
        };
        match linger {
            Some(true) => eprintln!("Linger is enabled. User services can run after logout."),
            Some(false) => eprintln!("Linger is off. Services may stop after logout."),
            None => eprintln!("Cannot check linger. Check loginctl show-user for this account."),
        }
        let git = run("git", &["--version"]).is_some();
        if git {
            eprintln!("Git is installed. Use an existing private sync repository for pairing.");
        } else {
            eprintln!("Install Git to pair this server, or use --no-sync for a local vault.");
        }
        match vaultos_sync::nudge::local_address() {
            Some(addr) => eprintln!(
                "Sync notifications can use the Tailscale address {}.",
                addr.ip()
            ),
            None => eprintln!(
                "No Tailscale address for sync notifications. Auto-sync can still poll Git."
            ),
        }
        let tools = [Tool::Codex, Tool::Claude]
            .into_iter()
            .filter(|t| installed(t.name()))
            .collect();
        if manager.is_none() {
            return Err(Fail::new(
                "A working systemd user manager is required for server setup",
            ));
        }
        Ok(Self {
            encryption,
            linger,
            git,
            tools,
        })
    }
}

pub(super) struct Service {
    pub(super) active: bool,
    pub(super) enabled: bool,
    pub(super) reload: bool,
    pub(super) pid: Option<u32>,
}

impl Service {
    pub(super) fn read(config: &Config) -> Result<Self> {
        let text = run("systemctl", &["--user", "show", UNIT, "--property=LoadState,ActiveState,UnitFileState,MainPID,FragmentPath,NeedDaemonReload"])
            .ok_or_else(|| Fail::new("Cannot inspect vaultosd.service. Check the headless installation and systemctl --user status."))?;
        let prop = |name: &str| {
            text.lines()
                .filter_map(|s| s.split_once('='))
                .find(|(key, _)| *key == name)
                .map_or("", |(_, value)| value)
        };
        let fragment = prop("FragmentPath");
        if !fragment.is_empty() && Path::new(fragment) != config.unit {
            return Err(Fail::new("The user manager has a different vaultosd.service. Check XDG_CONFIG_HOME and the headless installation."));
        }
        if !matches!(prop("LoadState"), "loaded" | "not-found")
            || !matches!(
                prop("UnitFileState"),
                "" | "disabled" | "enabled" | "enabled-runtime"
            )
        {
            return Err(Fail::new("Cannot use this vaultosd.service. Check that the installed unit is valid and unmasked."));
        }
        let active = match prop("ActiveState") {
            "active" => true,
            "inactive" | "failed" => false,
            _ => {
                return Err(Fail::new(
                    "vaultosd.service is changing state. Wait for it to settle and try again.",
                ))
            }
        };
        let pid = prop("MainPID").parse::<u32>().ok().filter(|n| *n != 0);
        if active && (pid.is_none() || fragment.is_empty()) {
            return Err(Fail::new("Cannot verify the running VaultOS user service"));
        }
        Ok(Self {
            active,
            enabled: prop("UnitFileState") == "enabled",
            reload: prop("NeedDaemonReload") == "yes" || prop("LoadState") == "not-found",
            pid,
        })
    }
}

pub(super) fn systemctl(action: &str) -> Result<()> {
    let mut args = vec!["--user", action];
    if action != "daemon-reload" {
        args.push(UNIT);
    }
    run("systemctl", &args).map(|_| ()).ok_or_else(|| Fail::new(format!(
        "Could not {action} the VaultOS user service. Check systemctl --user status vaultosd.service and rerun setup."
    )))
}

pub(super) fn enable_linger(interactive: bool) -> Result<()> {
    let user = session::euid().to_string();
    let mut args = vec!["enable-linger", &user];
    if !interactive {
        args.push("--no-ask-password");
    }
    run("loginctl", &args).map(|_| ()).ok_or_else(|| {
        Fail::new("Could not enable linger. This host may require an administrator to run loginctl enable-linger for your account.")
    })
}
