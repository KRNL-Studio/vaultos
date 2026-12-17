//! Linux user-unit configuration and guided setup.
#[path = "service_command.rs"]
mod service_command;
#[path = "setup.rs"]
mod setup;
use super::{prompt, say, Ctx, Fail, Result};
use clap::Subcommand;
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use std::fs;
use std::io::{ErrorKind, IsTerminal};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use vaultos_core::{fs_safe, session, SecretString};

const DROP_IN: &str = "50-vaultos-auto-unlock.conf";
const ENCRYPTED: &str = "vaultos-password.cred";
const PLAINTEXT: &str = "vaultos-password";

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Check this server, create or reuse its vault, start the service and pair
    Setup(setup::Options),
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
    service_command::output(
        "systemd-creds",
        &["encrypt", "--user", "--name=vaultos-password", "-", "-"],
        Some(password),
        std::time::Duration::from_secs(30),
    )
    .filter(|out| !out.is_empty())
    .ok_or_else(|| Fail::new("Cannot encrypt a systemd user credential. Check systemd-creds --user support and the host credential service"))
}

fn verified_password(ctx: &Ctx) -> Result<SecretString> {
    let mut store = ctx.store()?;
    if store.secret_key_id()?.is_some() {
        return Err(Fail::new(
            "Unattended unlock requires a password-only vault",
        ));
    }
    let password = if std::io::stdin().is_terminal() {
        prompt("Master password: ")?
    } else {
        stdin_password()?
    };
    check_line(&password)?;
    store.unlock(&password, None)?;
    store.lock();
    Ok(password)
}

fn stdin_password() -> Result<SecretString> {
    let input = vaultos_cli::read_stdin(8192, "Password input too long")?;
    let line = input.strip_suffix('\n').unwrap_or(&input);
    let password = SecretString::new(line.strip_suffix('\r').unwrap_or(line));
    check_line(&password)?;
    Ok(password)
}

fn check_line(password: &SecretString) -> Result<()> {
    if password.is_empty()
        || password.len() > 8192
        || password.expose().contains(['\n', '\r', '\0'])
    {
        return Err(Fail::new(
            "Expected one nonempty password line (8192 bytes maximum)",
        ));
    }
    Ok(())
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

/// The human CLI is single-threaded. Defer termination during the file
/// replacements, then deliver pending signals with the caller's original mask.
#[derive(Default)]
pub(super) struct DeferredSignals(Option<SigSet>);

impl DeferredSignals {
    fn signals() -> SigSet {
        SigSet::from_iter([Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP])
    }

    /// During a service restart, stop doing optional work as soon as the
    /// current step returns. The caller restores the service before exiting.
    fn check_interrupted() -> Result<()> {
        use nix::sys::signalfd::{SfdFlags, SignalFd};
        let pending = SignalFd::with_flags(
            &Self::signals(),
            SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC,
        )
        .and_then(|fd| fd.read_signal())
        .map_err(|_| Fail::new("Cannot check for a setup interruption."))?;
        if let Some(info) = pending {
            return Err(Fail {
                code: 128 + info.ssi_signo as u8,
                message: "Setup interrupted.".into(),
            });
        }
        Ok(())
    }

    fn block(&mut self) -> Result<()> {
        if self.0.is_some() {
            return Ok(());
        }
        let signals = Self::signals();
        let previous = signals
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .map_err(|_| Fail::new("Cannot defer signals while updating auto-unlock"))?;
        self.0 = Some(previous);
        Ok(())
    }
}

impl Drop for DeferredSignals {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            let _ = previous.thread_set_mask();
        }
    }
}

#[derive(Clone, Copy)]
enum Method {
    Systemd,
    Plaintext,
}

impl Method {
    fn file(self) -> &'static str {
        match self {
            Self::Systemd => ENCRYPTED,
            Self::Plaintext => PLAINTEXT,
        }
    }

    fn enable(self) -> &'static str {
        match self {
            Self::Systemd => "vaultos server auto-unlock enable",
            Self::Plaintext => "vaultos server auto-unlock enable --plaintext-file",
        }
    }

    fn drop_in(self, start: &str) -> String {
        let options = match self {
            Self::Plaintext => format!("{start} --unlock-password-file \"%E/vaultos-headless/{PLAINTEXT}\""),
            Self::Systemd => format!(
                "LoadCredentialEncrypted=vaultos-password:%E/vaultos-headless/{ENCRYPTED}\n{start} --unlock-credential vaultos-password"
            ),
        };
        format!("[Service]\nExecStart=\n{options}\n")
    }

    fn stage(
        self,
        file: &Path,
        password: &SecretString,
        signals: &mut DeferredSignals,
    ) -> Result<fs_safe::StagedWrite> {
        check_line(password)?;
        let encrypted;
        let bytes = match self {
            Self::Plaintext => password.expose().as_bytes(),
            Self::Systemd => {
                encrypted = encrypt(password)?;
                &encrypted
            }
        };
        // Do not pass a blocked signal mask to systemd-creds. No temporary
        // file exists until the helper has exited successfully.
        signals.block()?;
        Ok(fs_safe::StagedWrite::new(file, bytes)?)
    }
}

struct Config {
    unit: PathBuf,
    overrides: PathBuf,
    secrets: PathBuf,
}

impl Config {
    fn new() -> Result<Self> {
        let config = config_home()?;
        let user = config.join("systemd/user");
        let overrides = user.join("vaultosd.service.d");
        let secrets = config.join("vaultos-headless");
        if overrides.is_symlink() || secrets.is_symlink() {
            return Err(Fail::new("Refusing a symlinked auto-unlock directory"));
        }
        Ok(Self {
            unit: user.join("vaultosd.service"),
            overrides,
            secrets,
        })
    }

    /// Use only the managed unit for this vault, including custom prefixes.
    fn start(&self, ctx: &Ctx) -> Result<Option<String>> {
        let bytes = fs_safe::read_regular(&self.unit, 16384)
            .map_err(|_| Fail::new("Install the headless vaultosd.service first"))?;
        let unit = std::str::from_utf8(&bytes).map_err(|_| Fail::new("Invalid headless unit"))?;
        let start = unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .filter(|_| unit.starts_with("# VaultOS headless: "))
            .ok_or_else(|| Fail::new("Expected the VaultOS headless user unit"))?;
        let mut paths = unit.lines().filter_map(|line| {
            line.strip_prefix("Environment=\"VAULTOS_DATA_DIR=")?
                .strip_suffix('"')
        });
        let data = paths
            .next()
            .map(Path::new)
            .filter(|p| p.is_absolute() && paths.next().is_none())
            .ok_or_else(|| Fail::new("Expected one absolute vault path in the headless unit"))?;
        let same = data == ctx.data_dir
            || fs::canonicalize(data)
                .is_ok_and(|p| fs::canonicalize(&ctx.data_dir).is_ok_and(|current| current == p));
        Ok(same.then(|| start.to_owned()))
    }

    fn method(&self, start: &str) -> Result<Method> {
        let unit = fs_safe::read_regular(&self.overrides.join(DROP_IN), 16384)?;
        [Method::Systemd, Method::Plaintext]
            .into_iter()
            .find(|m| m.drop_in(start).as_bytes() == unit)
            .ok_or_else(|| Fail::new("Unrecognized auto-unlock drop-in"))
    }

    fn installed(&self, start: &str) -> Result<Method> {
        let method = self.method(start)?;
        fs_safe::open_unlock_file(&self.secrets.join(method.file()), false)?;
        Ok(method)
    }

    /// Caller holds configure.lock and owner.lock. Publish the credential
    /// before the drop-in, so a half-installed service can still start locked.
    fn install(
        &self,
        method: Method,
        start: &str,
        password: &SecretString,
        signals: &mut DeferredSignals,
    ) -> Result<()> {
        fs_safe::private_dir(&self.overrides)?;
        let file = self.secrets.join(method.file());
        let drop_in = self.overrides.join(DROP_IN);
        let snapshot = || -> Result<_> {
            Ok((
                fs_safe::file_id(&self.unit)?,
                fs_safe::file_id(&file)?,
                fs_safe::file_id(&drop_in)?,
            ))
        };
        let before = snapshot()?;
        let credential = method.stage(&file, password, signals)?;
        let config = fs_safe::StagedWrite::new(&drop_in, method.drop_in(start).as_bytes())?;
        // Encryption may take time. An editor outside configure.lock can
        // create or change either target while the helper is running.
        if snapshot()? != before {
            return Err(Fail::new("The user unit or credential configuration changed during encryption. Review it and retry."));
        }
        credential.commit()?;
        if let Err(e) = config.commit() {
            // A failed directory flush leaves the new drop-in in place.
            // Never remove a credential it might now reference.
            if before.1.is_none() && !matches!(e, vaultos_core::Error::Unconfirmed(_)) {
                remove(&file)?;
            }
            return Err(e.into());
        }
        Ok(())
    }

    /// All managed credential writers hold this lock, so any staged file we
    /// find here was abandoned by a previous process (e.g. after SIGKILL).
    fn claim(&self) -> Result<fs_safe::LockFile> {
        if !session::private_to_us(&self.secrets) {
            return Err(Fail::new(
                "Expected a private, user-owned auto-unlock directory",
            ));
        }
        let lock = fs_safe::claim(&self.secrets, "configure.lock")?;
        let failed = |_| Fail::new("Cannot inspect the auto-unlock directory");
        for entry in fs::read_dir(&self.secrets).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            if ![PLAINTEXT, ENCRYPTED]
                .iter()
                .any(|target| fs_safe::StagedWrite::is_temporary_for(&name, target))
            {
                continue;
            }
            // DirEntry::metadata does not follow symbolic links.
            let meta = entry.metadata().map_err(failed)?;
            if meta.is_file() && meta.uid() == session::euid() && meta.nlink() == 1 {
                remove(&entry.path())?;
            }
        }
        Ok(lock)
    }
}

/// The owner lock excludes a restart, and configure.lock excludes a concurrent
/// enable or disable. Prepare and flush the credential before changing the vault.
pub(super) struct Rotation {
    method: Method,
    file: PathBuf,
    staged: fs_safe::StagedWrite,
    // On a failed vault save, discard the staged file before releasing the lock.
    _lock: fs_safe::LockFile,
}

pub(super) fn prepare_rotation(
    ctx: &Ctx,
    next: &SecretString,
    has_key: bool,
    signals: &mut DeferredSignals,
) -> Result<Option<Rotation>> {
    let configured = || -> Result<_> {
        let config = Config::new()?;
        if fs_safe::regular_file(&config.overrides.join(DROP_IN), true, 16384)?.is_none() {
            // An interrupted enable or disable may have left only a staged file.
            if session::private_to_us(&config.secrets) {
                config.claim()?;
            }
            return Ok(None);
        }
        let Some(start) = config.start(ctx)? else {
            return Ok(None); // A service for a different vault.
        };
        let lock = config.claim()?;
        if has_key {
            return Err(Fail::new("Unattended unlock requires a password-only vault. Run `vaultos server auto-unlock disable` before rotating"));
        }
        let method = config.method(&start)?;
        Ok(Some((lock, method, config.secrets.join(method.file()))))
    };
    let Some((lock, method, file)) = configured().map_err(|e| Fail::new(format!(
        "Password unchanged. {}. Check the configuration with `vaultos server auto-unlock status`, correct it and retry `vaultos rotate-password`.",
        e.message
    )))? else {
        return Ok(None);
    };
    let mut stage = || {
        fs_safe::open_unlock_file(&file, false)?;
        method.stage(&file, next, signals)
    };
    let staged = stage().map_err(|e| Fail::new(format!(
        "Password unchanged. {}. Fix the credential, then run `{}` with the current password and retry `vaultos rotate-password`.",
        e.message, method.enable()
    )))?;
    Ok(Some(Rotation {
        method,
        file,
        staged,
        _lock: lock,
    }))
}

impl Rotation {
    pub(super) fn commit(self) -> Result<()> {
        // Recheck the live file after saving the vault.
        fs_safe::open_unlock_file(&self.file, false).and_then(|_| self.staged.commit())
            .map_err(|e| Fail::new(format!(
                "The vault now uses the new password. Auto-unlock could not be confirmed ({e}). Run `{}` with the new password, then `systemctl --user daemon-reload` and `systemctl --user restart vaultosd.service`.",
                self.method.enable()
            )))
    }
}

pub(super) fn run(ctx: &Ctx, command: Command) -> Result<()> {
    let command = match command {
        Command::Setup(options) => return setup::run(ctx, options),
        Command::AutoUnlock(command) => command,
    };
    let config = Config::new()?;
    let drop_in = config.overrides.join(DROP_IN);
    let start = || {
        config
            .start(ctx)?
            .ok_or_else(|| Fail::new("The installed unit uses a different vault directory"))
    };
    if matches!(command, AutoUnlock::Status) {
        if fs_safe::regular_file(&drop_in, true, 16384)?.is_none() {
            return say("disabled");
        }
        let method = config.installed(&start()?)?;
        return say(match method {
            Method::Systemd => "enabled (systemd user credential)",
            Method::Plaintext => "enabled (plaintext file)",
        });
    }

    let mut signals = DeferredSignals::default();
    fs_safe::private_dir(&config.secrets)?;
    let _lock = config.claim()?;
    if let AutoUnlock::Enable { plaintext_file } = command {
        let start = start()?;
        let _owner = ctx.own()?;
        let password = verified_password(ctx)?;
        let (method, obsolete) = if plaintext_file {
            (Method::Plaintext, ENCRYPTED)
        } else {
            (Method::Systemd, PLAINTEXT)
        };
        if std::io::stdin().is_terminal() {
            crate::confirmation::Confirm::Password(&password).change(&serde_json::json!({
                "enableUnattendedUnlock": method.file(),
                "risk": "The service account and host administrators can recover this password."
            }))?;
        }
        config.install(method, &start, &password, &mut signals)?;
        drop(password);
        remove(&config.secrets.join(obsolete))?;
    } else {
        signals.block()?;
        remove(&drop_in)?;
        remove(&config.secrets.join(PLAINTEXT))?;
        remove(&config.secrets.join(ENCRYPTED))?;
    }
    say("Apply with systemctl --user daemon-reload and systemctl --user restart vaultosd.service")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn staging_defers_termination_and_restores_the_callers_mask() {
        let original = SigSet::thread_get_mask().expect("original mask");
        let dir = tempfile::tempdir().expect("isolated config");
        let file = dir.path().join(PLAINTEXT);
        let mut signals = DeferredSignals::default();
        let staged = Method::Plaintext
            .stage(&file, &SecretString::new("synthetic"), &mut signals)
            .expect("staged");
        let blocked = SigSet::thread_get_mask().expect("blocked mask");
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            assert!(blocked.contains(signal));
        }
        drop(staged);
        drop(signals);
        assert_eq!(SigSet::thread_get_mask().expect("restored mask"), original);
    }

    #[test]
    fn a_late_credential_failure_explains_which_password_and_method_to_use() -> std::io::Result<()>
    {
        let dir = tempfile::tempdir()?;
        for method in [Method::Systemd, Method::Plaintext] {
            let file = dir.path().join(method.file());
            fs_safe::atomic_write(&file, b"before").expect("original");
            let update = Rotation {
                _lock: fs_safe::claim(dir.path(), "configure.lock").expect("config lock"),
                method,
                staged: fs_safe::StagedWrite::new(&file, b"after").expect("staged"),
                file: file.clone(),
            };
            fs::set_permissions(&file, fs::Permissions::from_mode(0o640))?;
            let error = update.commit().expect_err("refuse changed permissions");
            assert!(error.message.contains("vault now uses the new password"));
            assert!(error.message.contains(&format!("`{}`", method.enable())));
            assert!(error
                .message
                .contains("systemctl --user restart vaultosd.service"));
            assert!(fs::read(&file)? == b"before");
        }
        Ok(())
    }
}
