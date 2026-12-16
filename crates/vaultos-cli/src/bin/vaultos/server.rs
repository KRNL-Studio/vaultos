//! Linux user-unit configuration. Never start or stop a service implicitly.
use super::{prompt, say, Ctx, Fail, Process, Result, Stdio};
use clap::Subcommand;
use std::fs;
use std::io::{ErrorKind, IsTerminal, Write};
use std::path::{Path, PathBuf};
use vaultos_core::{fs_safe, SecretString};

const DROP_IN: &str = "50-vaultos-auto-unlock.conf";
const ENCRYPTED: &str = "vaultos-password.cred";
const PLAINTEXT: &str = "vaultos-password";

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Configure one startup unlock. Reload systemd and restart vaultosd to apply
    #[command(subcommand)]
    AutoUnlock(AutoUnlock),
}

#[derive(Debug, Subcommand)]
pub(super) enum AutoUnlock {
    /// Verify the password and store a systemd user credential
    Enable {
        /// Store the password in a plaintext 0600 file instead of encrypting it
        #[arg(long)]
        plaintext_file: bool,
    },
    /// Remove the managed drop-in and both possible password files
    Disable,
    /// Show the configured method on disk
    Status,
}

fn config_home() -> Result<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        })
        .ok_or_else(|| Fail::new("Set HOME or XDG_CONFIG_HOME"))
}

fn encrypt(password: &SecretString) -> Result<Vec<u8>> {
    let failed = || {
        Fail::new("Cannot encrypt a systemd user credential. Check systemd-creds --user support and the host credential service")
    };
    let mut child = Process::new("systemd-creds")
        .args(["encrypt", "--user", "--name=vaultos-password", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed())?;
    let written = child
        .stdin
        .take()
        .ok_or_else(failed)?
        .write_all(password.expose().as_bytes());
    let out = child.wait_with_output().map_err(|_| failed())?;
    if written.is_err() || !out.status.success() || out.stdout.is_empty() {
        return Err(failed());
    }
    Ok(out.stdout)
}

fn verified_password(ctx: &Ctx) -> Result<SecretString> {
    let mut store = ctx.store()?;
    let _owner = ctx.own()?;
    if store.secret_key_id()?.is_some() {
        return Err(Fail::new(
            "Unattended unlock requires a password-only vault",
        ));
    }
    let password = if std::io::stdin().is_terminal() {
        prompt("Master password: ")?
    } else {
        let input = vaultos_cli::read_stdin(8192, "Password input too long")?;
        let line = input.strip_suffix('\n').unwrap_or(&input);
        SecretString::new(line.strip_suffix('\r').unwrap_or(line))
    };
    if password.is_empty()
        || password.len() > 8192
        || password.expose().contains(['\n', '\r', '\0'])
    {
        return Err(Fail::new(
            "Expected one nonempty password line (8192 bytes maximum)",
        ));
    }
    store.unlock(&password, None)?;
    store.lock();
    Ok(password)
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => fs_safe::sync_dir(
            path.parent()
                .ok_or_else(|| Fail::new("Invalid configuration path"))?,
        )
        .map_err(Into::into),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Fail::new("Cannot remove the auto-unlock configuration")),
    }
}

pub(super) fn run(ctx: &Ctx, Command::AutoUnlock(command): Command) -> Result<()> {
    let config = config_home()?;
    let user = config.join("systemd/user");
    let overrides = user.join("vaultosd.service.d");
    let drop_in = overrides.join(DROP_IN);
    let secrets = config.join("vaultos-headless");
    let plaintext = secrets.join(PLAINTEXT);
    let encrypted = secrets.join(ENCRYPTED);

    if overrides.is_symlink() || secrets.is_symlink() {
        return Err(Fail::new("Refusing a symlinked auto-unlock directory"));
    }
    if matches!(command, AutoUnlock::Status) {
        if fs_safe::regular_file(&drop_in, true, 16384)?.is_none() {
            return say("disabled");
        }
        let unit = fs::read_to_string(drop_in)
            .map_err(|_| Fail::new("Cannot read the auto-unlock drop-in"))?;
        return if unit.contains("--unlock-credential ") && encrypted.is_file() {
            say("enabled (systemd user credential)")
        } else if unit.contains("--unlock-password-file ") && plaintext.is_file() {
            say("enabled (plaintext file)")
        } else {
            Err(Fail::new("Incomplete auto-unlock configuration"))
        };
    }

    fs_safe::private_dir(&secrets)?;
    let _lock = fs_safe::claim(&secrets, "configure.lock")?;
    if let AutoUnlock::Enable { plaintext_file } = command {
        // Reuse the installed executable path, including a custom --prefix.
        let unit = fs::read_to_string(user.join("vaultosd.service"))
            .map_err(|_| Fail::new("Install the headless vaultosd.service first"))?;
        let start = unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .filter(|_| unit.starts_with("# VaultOS headless: "))
            .ok_or_else(|| Fail::new("Expected the VaultOS headless user unit"))?;
        let data = format!(
            "Environment=\"VAULTOS_DATA_DIR={}\"",
            ctx.data_dir.display()
        );
        if !unit.lines().any(|line| line == data) {
            return Err(Fail::new(
                "The installed unit uses a different vault directory",
            ));
        }
        fs_safe::private_dir(&overrides)?;
        let password = verified_password(ctx)?;
        let (file, obsolete, options) = if plaintext_file {
            fs_safe::atomic_write(&plaintext, password.expose().as_bytes())?;
            (
                &plaintext,
                &encrypted,
                format!("{start} --unlock-password-file \"%E/vaultos-headless/{PLAINTEXT}\""),
            )
        } else {
            fs_safe::atomic_write(&encrypted, &encrypt(&password)?)?;
            let load =
                format!("LoadCredentialEncrypted=vaultos-password:%E/vaultos-headless/{ENCRYPTED}");
            (
                &encrypted,
                &plaintext,
                format!("{load}\n{start} --unlock-credential vaultos-password"),
            )
        };
        drop(password);
        let contents = format!("[Service]\nExecStart=\n{options}\n");
        if let Err(e) = fs_safe::atomic_write(&drop_in, contents.as_bytes()) {
            remove(file)?;
            return Err(e.into());
        }
        remove(obsolete)?;
    } else {
        remove(&drop_in)?;
        remove(&plaintext)?;
        remove(&encrypted)?;
    }
    say("Apply with systemctl --user daemon-reload and systemctl --user restart vaultosd.service")
}
