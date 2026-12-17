//! Resolve the owner once. The CLI alone keeps the human's credentials for
//! repeated use. There is no login endpoint or reusable grant in the daemon.

use super::*;
use vaultos_core::secret::SecretValue;
use vaultos_core::session::Session;

const ROUTE: &str = "/human/admin";

pub(super) enum Owner {
    Direct(LockFile),
    Running(Live),
}

pub(super) struct Live {
    client: Client,
    session: Session,
    generation: Option<String>,
    revision: Option<u64>,
    secret_key: bool,
    desktop_enrollment: bool,
}

/// The only authorization boundary for an admin operation. Direct ownership
/// needs just the unlocked store. A live owner still verifies every POST.
pub(super) enum Authorized {
    Direct {
        open: Box<Open>,
        first: bool,
    },
    Running {
        live: Box<Live>,
        credentials: SecretValue,
    },
}

impl Ctx {
    pub(super) fn admin_owner(&self) -> Result<Owner> {
        fs_safe::private_dir(&self.data_dir)?;
        if self.stop_backend {
            return Ok(Owner::Direct(self.own()?));
        }
        match fs_safe::claim(&self.data_dir, "owner.lock") {
            Ok(lock) => Ok(Owner::Direct(lock)),
            Err(Error::Busy) => {
                let client = self.owner_client();
                let session = Session::read(&self.data_dir).ok_or_else(|| {
                    Fail::new("Another process owns the vault. Finish that session first.")
                })?;
                Ok(Owner::Running(Live::current(client, session)?))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn authorize(
        &self,
        owner: Owner,
        password: Option<SecretString>,
    ) -> Result<Authorized> {
        match owner {
            Owner::Direct(lock) => {
                let mut open = self.unlock_owned(self.store()?, lock, password)?;
                // Admin operations never need to rewrap the vault key.
                open.password = SecretString::default();
                // A multiplexer requires the password again for an access
                // change. A keyed vault needs its second factor to check it.
                if self.password_stdin || !confirmation::multiplexed() {
                    open.secret_key = None;
                }
                Ok(Authorized::Direct {
                    open: Box::new(open),
                    first: true,
                })
            }
            Owner::Running(live) => {
                let password = match password {
                    Some(p) => p,
                    None => self.passwords(1, false)?.remove(0),
                };
                let key = self.read_secret_key(live.secret_key)?;
                Ok(live.authorize(&password, key.as_ref()))
            }
        }
    }
}

impl Live {
    pub(super) fn current(client: Client, session: Session) -> Result<Self> {
        let info =
            client.owner_if_current(&session, "GET", ROUTE, None, Duration::from_secs(15))?;
        Ok(Self {
            client,
            session,
            revision: None,
            generation: info["unlockGeneration"].as_str().map(str::to_owned),
            secret_key: info["secretKeyRequired"] == true,
            desktop_enrollment: info["desktopEnrollment"] == true,
        })
    }

    pub(super) fn authorize(self, password: &SecretString, key: Option<&SecretKey>) -> Authorized {
        // One locked (where supported), zero-on-drop buffer. Unpack only
        // while building a single request, scrubbing every transient copy.
        let credentials = SecretValue::new(json!({
            "password": password.expose(),
            "secretKey": key.map(SecretKey::display).unwrap_or_default().expose()
        }));
        Authorized::Running {
            live: Box::new(self),
            credentials,
        }
    }
}

impl Authorized {
    pub(super) fn running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    pub(super) fn password_matches(&self, answer: &SecretString) -> bool {
        match self {
            Self::Direct { open, .. } => open
                .store
                .verify_password(answer, open.secret_key.as_ref())
                .is_ok(),
            Self::Running { credentials, .. } => {
                let opened = credentials.open();
                opened["password"].as_str().is_some_and(|password| {
                    vaultos_core::crypto::ct_eq(password.as_bytes(), answer.expose().as_bytes())
                })
            }
        }
    }

    /// Authenticate before displaying the first prompt, even for an empty
    /// session. Older owners still support one-shot commands.
    pub(super) fn begin_session(&mut self) -> Result<Value> {
        if let Self::Running { live, .. } = self {
            if live.generation.is_none() {
                return Err(Fail::new(
                    "Update the running VaultOS owner before starting an admin session",
                ));
            }
        }
        self.preview(Admin::Projects)
    }

    pub(super) fn begin_review(&mut self) -> Result<()> {
        if matches!(self, Self::Running { live, .. } if live.generation.is_none()) {
            return Err(Fail::new(
                "Update the running VaultOS owner before reviewing a plan",
            ));
        }
        let state = self.preview(Admin::ReviewStart)?;
        self.pin_review(&state)
    }

    pub(super) fn pin_review(&mut self, review: &Value) -> Result<()> {
        // Don't run incidental trash cleanup between review and execution.
        if let Self::Direct { first, .. } = self {
            *first = false;
        }
        if let Self::Running { live, .. } = self {
            let revision = review["revision"]
                .as_u64()
                .ok_or_else(|| Fail::new("The owner did not return a review revision"))?;
            live.revision = Some(revision);
        }
        Ok(())
    }

    pub(super) fn end_review(&mut self) {
        if let Self::Running { live, .. } = self {
            live.revision = None;
        }
    }

    /// This GET neither submits credentials nor resets the owner's idle lock.
    pub(super) fn check(&self, timeout: Duration) -> Result<()> {
        if let Self::Running { live, .. } = self {
            let info = live
                .client
                .owner_if_current(&live.session, "GET", ROUTE, None, timeout)?;
            if info["unlockGeneration"].as_str() != live.generation.as_deref() {
                return Err(Fail {
                    code: 4,
                    message: "Vault locked during this session".into(),
                });
            }
        }
        Ok(())
    }

    pub(super) fn desktop(&self) -> Option<&Client> {
        match self {
            Self::Running { live, .. } if live.desktop_enrollment => Some(&live.client),
            _ => None,
        }
    }

    /// Reviewing later commands must never trigger a write, even routine
    /// trash cleanup, before all the batch's reviews have passed.
    pub(super) fn preview(&mut self, command: Admin) -> Result<Value> {
        if command.changes_store() {
            return Err(Fail::new("Expected a read-only admin review"));
        }
        if let Self::Direct { open, .. } = self {
            return Ok(command.execute(&mut open.store)?);
        }
        self.send(command)
    }

    pub(super) fn send(&mut self, command: Admin) -> Result<Value> {
        match self {
            Self::Direct { open, first } => {
                // Reading evidence cannot trigger a save or reset a damaged log.
                if let Admin::Activity(query) = command {
                    return Ok(json!(vaultos_sync::activity::read(&open.store, &query)?));
                }
                if let Admin::AcknowledgeRestart { device, entry } = command {
                    let repo = vaultos_sync::default_repo(open.store.data_dir())?;
                    return Ok(vaultos_sync::Sync::new(open.store.data_dir(), &repo)
                        .acknowledge_restart(&open.store, &device, entry)?);
                }
                if command.decides_review() {
                    vaultos_sync::approvals::require_review_owner(&open.store)?;
                }
                if *first && command.changes_store() {
                    let _ = open.store.purge_expired_trash(HUMAN);
                    *first = false;
                }
                Ok(command.execute(&mut open.store)?)
            }
            Self::Running { live, credentials } => {
                let opened = credentials.open();
                let request = AdminRequest {
                    password: SecretString::new(opened["password"].as_str().unwrap_or_default()),
                    secret_key: SecretString::new(opened["secretKey"].as_str().unwrap_or_default()),
                    if_unlocked: live.generation.clone(),
                    if_revision: live.revision,
                    command,
                };
                let mut body = json!(request);
                let reply = live.client.owner_if_current(
                    &live.session,
                    "POST",
                    ROUTE,
                    Some(&body),
                    Duration::from_secs(130),
                );
                vaultos_core::secret::scrub_json(&mut body);
                let mut reply = reply?;
                if live.revision.is_some() {
                    live.revision = Some(
                        reply["revision"]
                            .as_u64()
                            .ok_or_else(|| Fail::new("Missing owner revision"))?,
                    );
                    Ok(reply["result"].take())
                } else {
                    Ok(reply)
                }
            }
        }
    }
}

impl Owner {
    pub(super) fn remote<'a>(&'a self, ctx: &Ctx) -> Result<Option<remote::Wait<'a>>> {
        if ctx.password_stdin || ctx.stop_backend {
            return Ok(None);
        }
        let client = match self {
            Self::Running(live) if live.desktop_enrollment && !ctx.remote.remote => {
                return Ok(None)
            }
            Self::Running(live) => Some(&live.client),
            Self::Direct(_) => None,
        };
        ctx.remote.prepare(client)
    }

    pub(super) fn desktop(&self) -> Option<&Client> {
        match self {
            Self::Running(live) if live.desktop_enrollment => Some(&live.client),
            _ => None,
        }
    }
}
