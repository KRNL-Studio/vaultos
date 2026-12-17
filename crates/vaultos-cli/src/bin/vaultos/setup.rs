//! Resumable setup uses the managed unit, vault, authenticated sync index and
//! tool configs as its record of progress. No setup state or login is saved.
#[path = "setup_pairing.rs"]
mod pairing;
#[path = "setup_system.rs"]
mod system;

use super::{check_line, Config, DeferredSignals, Method, DROP_IN, ENCRYPTED, PLAINTEXT};
use crate::{
    authorization::{Authorized, Live},
    connect::{Plan, Tool},
    health, pair, say, Admin, Ctx, Fail, Result, VAULT_FILE,
};
use pairing::Pairing;
use std::io::IsTerminal;
use std::time::{Duration, Instant};
use system::{systemctl, Checks, Service};
use vaultos_core::{fs_safe, session::Session, KdfParams, SecretKey, SecretString, Store};
use vaultos_sync::Sync;

#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Show prerequisites and planned steps without reading a password or changing files
    #[arg(long)]
    dry_run: bool,
    /// Use --password-stdin and the explicit choices below. Do not prompt
    #[arg(long)]
    non_interactive: bool,
    /// Store an encrypted systemd user credential for password-only startup
    #[arg(long)]
    auto_unlock: bool,
    /// Replace an orphan encrypted credential after an interrupted enable
    #[arg(long, requires = "auto_unlock")]
    replace_credential: bool,
    /// Keep this user's services running after logout and start them at boot
    #[arg(long, alias = "linger")]
    enable_linger: bool,
    #[command(flatten)]
    pairing: Pairing,
    /// Connect this installed coding tool, without granting projects (repeatable)
    #[arg(long, value_enum)]
    connect: Vec<Tool>,
    /// Allow the reviewed edits and backups of existing tool configs
    #[arg(long, requires = "connect")]
    update_config: bool,
}

fn confirm(question: &str, default: bool) -> Result<bool> {
    let choices = if default { "[Y/n]" } else { "[y/N]" };
    match pair::ask(&format!("{question} {choices}"))?
        .to_ascii_lowercase()
        .as_str()
    {
        "" => Ok(default),
        "yes" | "y" => Ok(true),
        "no" | "n" => Ok(false),
        _ => Err(Fail::usage(
            "Please answer yes or no. You can resume with vaultos server setup.",
        )),
    }
}

impl Options {
    fn interactive(&self) -> bool {
        !self.non_interactive && !self.dry_run
    }

    fn connections(&self, ctx: &Ctx, checks: &Checks) -> Result<Vec<(Tool, Plan)>> {
        let mut plans = Vec::new();
        for tool in &self.connect {
            if !checks.tools.contains(tool) {
                return Err(Fail::usage(format!(
                    "Cannot find {} on PATH. Install it before connecting.",
                    tool.name()
                )));
            }
        }
        for &tool in &checks.tools {
            let name = tool.name();
            let selected = self.connect.contains(&tool);
            if !selected && !self.interactive() {
                if self.dry_run {
                    eprintln!("Found {name}. Use --connect {name} to configure it.");
                }
                continue;
            }
            if !selected
                && !confirm(
                    &format!("Review connecting {name} for this user? No projects are granted."),
                    false,
                )?
            {
                continue;
            }
            let plan = Plan::for_server(ctx, tool)?;
            let edits = plan.edits();
            let mut update = false;
            let mut change = false;
            for edit in edits.as_array().into_iter().flatten() {
                let action = edit["action"].as_str().unwrap_or_default();
                eprintln!("{name} config {} ({action})", edit["file"]);
                if let Some(keys) = edit["set"].as_object().filter(|keys| !keys.is_empty()) {
                    eprintln!(
                        "Set {}",
                        keys.keys().cloned().collect::<Vec<_>>().join(", ")
                    );
                }
                if edit["action"] == "update" {
                    eprintln!("Backup will be saved at {}", edit["backup"]);
                    update = true;
                }
                change |= edit["action"] != "unchanged";
            }
            if update && !self.update_config && !self.interactive() && !self.dry_run {
                return Err(Fail::usage("Review --dry-run and supply --update-config to change existing coding tool configs."));
            }
            if change
                && self.interactive()
                && (!selected || update && !self.update_config)
                && !confirm(&format!("Apply these changes and connect {name}?"), false)?
            {
                continue;
            }
            plans.push((tool, plan));
        }
        Ok(plans)
    }
}

struct Credentials {
    password: SecretString,
    key: Option<SecretKey>,
}

impl Credentials {
    fn read(ctx: &Ctx, new: bool) -> Result<Self> {
        let password = if ctx.password_stdin {
            super::stdin_password()?
        } else {
            ctx.passwords(1, new)?.remove(0)
        };
        let key = if new {
            None
        } else {
            ctx.secret_key(&ctx.store()?)?
        };
        Ok(Self { password, key })
    }

    /// Check both the unit's main PID and the owner's current session before
    /// handing it an unlock or admin request. Never follow a replacement.
    fn authorize(&self, ctx: &Ctx, service: &Service) -> Result<(Session, Authorized)> {
        let client = ctx.owner_client();
        let deadline = Instant::now() + Duration::from_secs(15);
        let (session, status) = loop {
            if let Some(up) = client.live(Duration::from_secs(1)) {
                break up;
            }
            if Instant::now() >= deadline {
                return Err(Fail::new("vaultosd did not become ready. Check journalctl --user -u vaultosd.service and retry setup."));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        if Some(session.pid) != service.pid {
            return Err(Fail::new(
                "A different owner is serving this vault. Setup left it running.",
            ));
        }
        if status["locked"] == true {
            Ctx::unlock_client(&client, Some(&session), &self.password, self.key.as_ref())?;
        }
        let live = Live::current(client, session.clone())?;
        let auth = live.authorize(&self.password, self.key.as_ref());
        Ok((session, auth))
    }
}

struct Setup {
    config: Config,
    start: String,
    service: Service,
    new: bool,
    install_credential: bool,
    linger: bool,
    options: Options,
    sync: Sync,
}

impl Setup {
    fn plan(ctx: &Ctx, mut options: Options, checks: &Checks) -> Result<Self> {
        let config = Config::new()?;
        let start = config.start(ctx)?.ok_or_else(|| Fail::new(
            "The installed service uses a different vault. Check VAULTOS_DATA_DIR before running setup."
        ))?;
        let service = Service::read(&config)?;
        let new = fs_safe::regular_file(
            &ctx.data_dir.join(VAULT_FILE),
            true,
            fs_safe::MAX_VAULT_BYTES,
        )?
        .is_none();
        if new && ctx.secret_key_file.is_some() {
            return Err(Fail::usage("To create a vault with a Secret Key, run vaultos init --new-secret-key-file PATH first."));
        }
        if !checks.git
            && options.interactive()
            && !options.pairing.no_sync
            && confirm(
                "Continue with a local vault and leave sync unchanged?",
                false,
            )?
        {
            options.pairing.no_sync = true;
        }
        options
            .pairing
            .check(new, options.interactive(), options.dry_run, checks.git)?;
        let sync = options.pairing.engine(ctx)?;
        eprintln!(
            "Setup will {} the vault and {} vaultosd.service.",
            if new { "create" } else { "reuse" },
            match (service.enabled, service.active) {
                (true, true) => "check",
                (true, false) => "start",
                (false, true) => "enable",
                (false, false) => "enable and start",
            }
        );
        let keyed = !new
            && (options.interactive() || options.auto_unlock)
            && vaultos_core::format::VaultFile::parse(&fs_safe::read_regular(
                &ctx.data_dir.join(VAULT_FILE),
                fs_safe::MAX_VAULT_BYTES,
            )?)?
            .secret_key
            .is_some();
        let mut install_credential = false;
        if fs_safe::regular_file(&config.overrides.join(DROP_IN), true, 16384)?.is_some() {
            let method = config.installed(&start)?;
            if new {
                return Err(Fail::new("An unattended credential exists without its vault. Restore the vault or explicitly disable auto-unlock first."));
            }
            match method {
                Method::Systemd => eprintln!("Keeping the existing encrypted systemd credential."),
                Method::Plaintext if options.auto_unlock => {
                    return Err(Fail::new("This service uses a plaintext password file. Setup will not replace it. Review vaultos server auto-unlock status."));
                }
                Method::Plaintext => eprintln!("Keeping the existing plaintext password file. Review vaultos server auto-unlock status."),
            }
        } else if keyed {
            if options.auto_unlock {
                return Err(Fail::new("Unattended unlock requires a password-only vault. Omit --auto-unlock and keep manual unlock."));
            }
            eprintln!(
                "This vault needs a Secret Key. Use vaultos unlock after each service start."
            );
        } else if checks.encryption && (options.interactive() || options.auto_unlock) {
            eprintln!("Unattended unlock lets the service user and host administrators recover the password and unlock this vault.");
            install_credential =
                options.auto_unlock || confirm("Enable encrypted unattended unlock?", false)?;
        } else if options.auto_unlock {
            return Err(Fail::new(
                "Encrypted user credentials are unavailable. Update systemd or omit --auto-unlock.",
            ));
        } else {
            eprintln!("Use vaultos unlock after each service start for manual unlock.");
        }
        if install_credential {
            if fs_safe::regular_file(&config.secrets.join(PLAINTEXT), true, 8192)?.is_some() {
                return Err(Fail::new("A plaintext credential already exists. Review vaultos server auto-unlock status before changing it."));
            }
            if fs_safe::regular_file(
                &config.secrets.join(ENCRYPTED),
                true,
                fs_safe::MAX_VAULT_BYTES,
            )?
            .is_some()
                && !options.replace_credential
            {
                if !options.interactive()
                    || !confirm(
                        "Replace the existing encrypted credential that has no managed drop-in?",
                        false,
                    )?
                {
                    return Err(Fail::new("Credential kept. To replace it explicitly, use --auto-unlock --replace-credential."));
                }
                options.replace_credential = true;
            }
        }
        let linger = if checks.linger == Some(true) {
            false
        } else if options.enable_linger || checks.linger == Some(false) && options.interactive() {
            eprintln!("Linger starts all enabled user services at boot and keeps them running after logout.");
            options.enable_linger || confirm("Enable linger for this account?", false)?
        } else {
            false
        };
        if !options.pairing.no_sync {
            eprintln!("Setup will check or join the private Git group as an agent server. Only the owner can approve access.");
        }
        Ok(Self {
            config,
            start,
            service,
            new,
            install_credential,
            linger,
            options,
            sync,
        })
    }

    fn verify_unit(&self, ctx: &Ctx) -> Result<()> {
        if self.config.start(ctx)?.as_ref() != Some(&self.start) {
            return Err(Fail::new(
                "The installed service changed during setup. Review its vault directory and retry.",
            ));
        }
        Ok(())
    }

    fn install(&self, credentials: &Credentials) -> Result<()> {
        fs_safe::private_dir(&self.config.secrets)?;
        let _configuration = self.config.claim()?;
        let exists = |file: &std::path::Path| -> Result<bool> {
            Ok(fs_safe::regular_file(file, true, fs_safe::MAX_VAULT_BYTES)?.is_some())
        };
        if exists(&self.config.overrides.join(DROP_IN))?
            || exists(&self.config.secrets.join(PLAINTEXT))?
            || !self.options.replace_credential && exists(&self.config.secrets.join(ENCRYPTED))?
        {
            return Err(Fail::new(
                "Credential configuration changed during setup. Review it and retry.",
            ));
        }
        self.config.install(
            Method::Systemd,
            &self.start,
            &credentials.password,
            &mut DeferredSignals::default(),
        )?;
        say("Installed the encrypted systemd user credential.")
    }

    fn offline(
        &mut self,
        ctx: &Ctx,
        credentials: &Credentials,
        reviewed: Option<bool>,
    ) -> Result<bool> {
        fs_safe::private_dir(&ctx.data_dir)?;
        let _owner = fs_safe::claim(&ctx.data_dir, "owner.lock")
            .map_err(|_| Fail::new("Cannot take exclusive ownership. Close any other VaultOS owner or admin session first."))?;
        let mut store = Store::new(&ctx.data_dir)?;
        if self.new {
            store.create(&credentials.password, None, KdfParams::DEFAULT)?;
            say("Created the new server vault.")?;
        } else {
            store.unlock(&credentials.password, credentials.key.as_ref())?;
        }
        let result = self
            .verify_unit(ctx)
            .and_then(|()| self.configure(&mut store, credentials, reviewed));
        store.lock();
        result
    }

    fn configure(
        &mut self,
        store: &mut Store,
        credentials: &Credentials,
        reviewed: Option<bool>,
    ) -> Result<bool> {
        let interactive = self.options.interactive();
        let needed = match reviewed {
            _ if self.options.pairing.no_sync => false,
            Some(needed) => needed,
            None => self.options.pairing.needed(
                &self.sync,
                &self.sync.server_info(store)?,
                interactive,
            )?,
        };
        if self.install_credential {
            self.install(credentials)?;
        }
        if needed {
            return self.options.pairing.finish(&self.sync, store, interactive);
        }
        Ok(false)
    }

    fn start(&mut self, ctx: &Ctx) -> Result<()> {
        self.verify_unit(ctx)?;
        if self.service.reload || self.install_credential {
            systemctl("daemon-reload")?;
        }
        if !self.service.enabled {
            systemctl("enable")?;
        }
        if !self.service.active {
            systemctl("start")?;
        }
        self.service = Service::read(&self.config)?;
        if !self.service.active || !self.service.enabled {
            return Err(Fail::new("vaultosd.service is not enabled and running. Check systemctl --user status vaultosd.service."));
        }
        Ok(())
    }

    fn activate(
        &mut self,
        ctx: &Ctx,
        credentials: &Credentials,
    ) -> Result<(Session, Authorized, bool)> {
        let interactive = self.options.interactive();
        let mut reviewed = None;
        let restart = self.service.active;
        if restart {
            let mut original = None;
            if !self.new {
                let (session, mut auth) = credentials.authorize(ctx, &self.service)?;
                let needed = if self.options.pairing.no_sync {
                    auth.begin_session()?;
                    false
                } else {
                    self.options.pairing.needed(
                        &self.sync,
                        &auth.send(Admin::ServerInfo)?,
                        interactive,
                    )?
                };
                if !needed && !self.install_credential {
                    self.start(ctx)?;
                    return Ok((session, auth, false));
                }
                reviewed = Some(needed);
                original = Some(auth);
            }
            eprintln!(
                "Finishing setup needs exclusive access. Stopping vaultosd ends supervised jobs."
            );
            if !ctx.stop_backend
                && (!interactive || !confirm("Stop and restart the user service now?", false)?)
            {
                return Err(Fail::usage(
                    "Service left running. Rerun with --stop-backend when ready.",
                ));
            }
            self.verify_unit(ctx)?;
            let current = Service::read(&self.config)?;
            if current.pid != self.service.pid {
                return Err(Fail::new("The running service changed. Retry setup."));
            }
            if let Some(auth) = original {
                auth.check(Duration::from_secs(3))?;
            }
            systemctl("stop")?;
            self.service.active = false;
        }
        let pending = match self.offline(ctx, credentials, reviewed) {
            Ok(pending) => pending,
            Err(error) => {
                if restart
                    && self
                        .verify_unit(ctx)
                        .and_then(|()| systemctl("start"))
                        .is_err()
                {
                    eprintln!("The service could not restart. Check systemctl --user status vaultosd.service.");
                }
                return Err(error);
            }
        };
        self.start(ctx)?;
        let (session, auth) = credentials.authorize(ctx, &self.service)?;
        Ok((session, auth, pending))
    }
}

pub(super) fn run(ctx: &Ctx, options: Options) -> Result<()> {
    if !options.dry_run
        && (options.non_interactive != ctx.password_stdin
            || options.non_interactive == std::io::stdin().is_terminal())
    {
        return Err(Fail::usage("Use a terminal for guided setup, or pipe one password with --non-interactive --password-stdin."));
    }
    let checks = Checks::probe()?;
    let mut setup = Setup::plan(ctx, options, &checks)?;
    let connections = setup.options.connections(ctx, &checks)?;
    if setup.options.dry_run {
        return say("Dry run complete. No password read or changes made. Setup finishes with a service health check.");
    }
    let credentials = Credentials::read(ctx, setup.new)?;
    if setup.install_credential {
        if credentials.key.is_some() {
            return Err(Fail::new("Unattended unlock requires a password-only vault. Omit --auto-unlock and keep manual unlock."));
        }
        check_line(&credentials.password)?;
    }
    let (session, mut auth, pending) = setup.activate(ctx, &credentials)?;
    drop(credentials);
    if setup.linger {
        system::enable_linger(setup.options.interactive())?;
    }
    for (tool, plan) in connections {
        plan.run(ctx, &mut auth)?;
        say(&format!(
            "Connected {}. Restart it and verify with whoami.",
            tool.name()
        ))?;
    }
    auth.check(Duration::from_secs(3))?;
    drop(auth);
    let owner = ctx.owner_client().owner_if_current(
        &session,
        "GET",
        "/status",
        None,
        Duration::from_secs(5),
    )?;
    health::server(&owner)?;
    if pending {
        say("Waiting for owner approval. After delivery, rerun vaultos server setup with the same choices. Non-interactive pairing needs --stop-backend to finish.")?;
        return Err(Fail::quiet(2));
    }
    say("Next, use vaultos admin to review requests and grant only the projects each agent needs. Check vaultos status --json at any time.")
}
