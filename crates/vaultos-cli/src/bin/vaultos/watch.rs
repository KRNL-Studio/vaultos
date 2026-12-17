//! Foreground render watch. Freeze the template at confirmation time. Poll only
//! for changes, then fetch once after a quiet period and check again before rename.
#[path = "watch/output.rs"]
mod output;

use super::{Admin, AdminOwner, Ctx, Path, PathBuf};
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultos_cli::{emit, project_values, Fail, Result};
use vaultos_client::run::{End, Running};
use vaultos_core::admin::WatchQuery;
use vaultos_core::refs::{self, Placeholder};
use vaultos_core::secret::scrub_json;
use vaultos_core::session::Session;
use vaultos_core::SecretString;
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(150);

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// Show watch IDs, process IDs and time remaining
    List,
    /// Revoke a watch immediately
    Stop { id: String },
}

pub(super) fn admin(ctx: &Ctx, command: Command) -> Result<()> {
    if ctx.stop_backend {
        return Err(Fail::usage(
            "Watches require the running owner. Omit --stop-backend",
        ));
    }
    let owner = ctx.admin_owner()?;
    if matches!(owner, AdminOwner::Direct(_)) {
        return Err(Fail::new("Watches require a running VaultOS owner"));
    }
    let query = match command {
        Command::List => WatchQuery::List,
        Command::Stop { id } => WatchQuery::Stop { id },
    };
    emit(&ctx.authorize(owner, None)?.send(Admin::Watch(query))?)
}

#[derive(Debug, clap::Args)]
pub(super) struct Options {
    /// Follow changes from the unlocked owner until lock, revocation or expiry
    #[arg(long, requires = "output")]
    pub watch: bool,
    /// Seconds to authorize this watch, up to 86400 (default 3600)
    #[arg(long, requires = "watch", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    ttl_seconds: Option<u64>,
    /// Wait for this many milliseconds without changes before rendering (default 250)
    #[arg(long, requires = "watch", value_parser = clap::value_parser!(u64).range(50..=5000))]
    debounce_ms: Option<u64>,
    /// After each changed write, including the first, run -- COMMAND [ARGS...]
    #[arg(last = true, requires = "watch", value_name = "COMMAND")]
    reload: Vec<OsString>,
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}

fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

struct Watch {
    session: Session,
    token: SecretString,
    id: String,
    expires: Instant,
}

impl Drop for Watch {
    fn drop(&mut self) {
        // Cancellation is best effort and never retried. The registry also
        // removes a watch when its process is gone or its authority expires.
        let _ = vaultos_client::watch_request_with_timeout(
            &self.session,
            &self.id,
            &self.token,
            "cancel",
            Duration::from_millis(250),
        );
    }
}

impl Watch {
    fn remaining(&self) -> Result<Duration> {
        self.expires
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| Fail::new("Watch expired"))
    }

    // Poll and fetch are read-only. Retry only a socket timeout on this exact
    // authorization. A refused request, lock or disconnected owner ends it.
    fn request(&self, action: &str) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(16);
        let mut backoff = Duration::from_millis(100);
        let mut announced = false;
        loop {
            let ttl = self.remaining()?;
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() {
                return Err(Fail::new(
                    "Owner timed out. Watch stopped with the last good file unchanged.",
                ));
            }
            let timeout = ttl.min(budget).min(Duration::from_secs(3));
            match vaultos_client::watch_request_with_timeout(
                &self.session,
                &self.id,
                &self.token,
                action,
                timeout,
            ) {
                Err(e) if e.code == vaultos_client::Code::WatchTimeout => {
                    if stopping() {
                        return Err(Fail::new("Watch stopped"));
                    }
                    let remaining = self.remaining()?;
                    if !announced {
                        eprintln!(
                            "vaultos: owner timed out, retrying with the last good file unchanged"
                        );
                        announced = true;
                    }
                    std::thread::sleep(
                        backoff
                            .min(remaining)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                    backoff = (backoff * 2).min(Duration::from_millis(800));
                }
                Err(e) => return Err(e.into()),
                Ok(mut reply) => {
                    if let Err(e) = self.remaining() {
                        scrub_json(&mut reply);
                        return Err(e);
                    }
                    return Ok(reply);
                }
            }
        }
    }

    fn poll(&self) -> Result<u64> {
        revision(&self.request("poll")?)
    }

    fn reload(&self, argv: &[OsString], values: &[Zeroizing<String>]) -> Result<()> {
        if argv.is_empty() || stopping() {
            return Ok(());
        }
        self.poll()?;
        if values
            .iter()
            .any(|v| !v.is_empty() && !vaultos_core::mask::maskable(v))
        {
            eprintln!("vaultos: short whitespace-only values cannot be masked in reload output");
        }
        let next = Cell::new(Instant::now() + POLL);
        let failure = RefCell::new(None);
        let stop = || {
            if stopping() {
                return true;
            }
            if Instant::now() >= next.get() || Instant::now() >= self.expires {
                if let Err(e) = self.poll() {
                    failure.replace(Some(e));
                    return true;
                }
                next.set(Instant::now() + POLL);
            }
            false
        };
        let result = Running::reload(argv, values).and_then(|command| {
            command.wait(Duration::from_secs(60), stop, |_, bytes| {
                let _ = std::io::stderr().lock().write_all(bytes);
            })
        });
        if let Some(e) = failure.into_inner() {
            return Err(e);
        }
        match result {
            Ok(End::Exited(0) | End::Stopped) => {}
            Ok(End::Exited(code)) => eprintln!("vaultos: reload exited with code {code}"),
            Ok(End::TimedOut) => eprintln!("vaultos: reload timed out"),
            Err(e) => eprintln!("vaultos: could not run reload ({e})"),
        }
        Ok(())
    }
}

fn revision(body: &Value) -> Result<u64> {
    body["revision"]
        .as_u64()
        .ok_or_else(|| Fail::new("Invalid watch response"))
}

struct Template<'a> {
    text: &'a str,
    found: &'a [Placeholder],
    target: output::Output,
    reload: &'a [OsString],
}

impl Template<'_> {
    /// Returns true only for a file error worth retrying even without a new revision.
    fn update(&self, watch: &Watch, mut body: Value, rev: u64) -> Result<bool> {
        if let Some(reason) = body["failed"].as_str() {
            eprintln!("vaultos: keeping the last good file ({reason})");
            return Ok(false);
        }
        project_values::report_reply(&body)?;
        let values = body["values"]
            .as_array_mut()
            .filter(|v| v.len() == self.found.len())
            .ok_or_else(|| Fail::new("Unexpected watch response"))?
            .iter_mut()
            .map(|v| match v.take() {
                Value::String(s) => Ok(Zeroizing::new(s)),
                _ => Err(Fail::new("Invalid watch value")),
            })
            .collect::<Result<Vec<_>>>()?;
        scrub_json(&mut body);
        let rendered = Zeroizing::new(refs::render(self.text, self.found, &values));
        let error = |e| {
            eprintln!("vaultos: keeping the last good file ({e}). Retrying in 5 seconds.");
            Ok(true)
        };
        let stage = match self.target.stage(rendered.as_bytes()) {
            Ok(None) => return Ok(false),
            Ok(Some(stage)) => stage,
            Err(e) => return error(e),
        };
        if stopping() || watch.poll()? != rev || stopping() {
            return Ok(false);
        }
        watch.remaining()?;
        if let Err(e) = stage.commit() {
            return error(e);
        }
        eprintln!("vaultos: rendered {} references", self.found.len());
        watch.reload(self.reload, &values)?;
        Ok(false)
    }
}

impl Options {
    pub(super) fn run(
        &self,
        ctx: &Ctx,
        template: &Path,
        text: &str,
        found: &[Placeholder],
        path: PathBuf,
    ) -> Result<()> {
        if found.is_empty() || ctx.stop_backend {
            return Err(Fail::usage(
                "A watch needs at least one reference and a running owner. Omit --stop-backend.",
            ));
        }
        let target = output::Output::open(&path, template)
            .map_err(|e| Fail::new(format!("Cannot watch this output file ({e})")))?;
        let refs = found
            .iter()
            .map(|p| {
                let mut r = p.reference.clone();
                r.apply_lookup(&ctx.lookup)?;
                Ok(r.to_uri())
            })
            .collect::<Result<Vec<_>>>()?;
        let client = ctx.owner_client();
        let (session, _) = client.live(Duration::from_millis(1500)).ok_or_else(|| {
            Fail::new("Start and unlock VaultOS or vaultosd before using --watch")
        })?;
        let seconds = self.ttl_seconds.unwrap_or(3600);
        let delay = Duration::from_millis(self.debounce_ms.unwrap_or(250));
        let mut first = ctx.ask_owner(
            &client,
            json!({
                "refs":refs, "watchSeconds":seconds, "purpose":"render --watch"
            }),
        )?;
        let Value::String(token) = first["watchToken"].take() else {
            scrub_json(&mut first);
            return Err(Fail::new("The running owner does not support watches"));
        };
        let ttl = Duration::from_secs(seconds);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let remaining = first["watchExpiresAtMs"]
            .as_u64()
            .map(|ms| Duration::from_millis(ms).saturating_sub(now))
            .unwrap_or(ttl);
        let watch = Watch {
            token: SecretString::new(token),
            expires: Instant::now() + remaining.min(ttl),
            session,
            id: first["watchId"]
                .as_str()
                .ok_or_else(|| Fail::new("Missing watch ID"))?
                .to_owned(),
        };
        let action = SigAction::new(
            SigHandler::Handler(stop),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        for signal in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
            // SAFETY: the foreground command owns these handlers until exit. They only
            // set a lock-free atomic flag. The normal return path cleans up and revokes.
            unsafe { sigaction(signal, &action) }
                .map_err(|_| Fail::new("Cannot handle watch termination"))?;
        }
        eprintln!(
            "vaultos: watch {} authorized for {seconds} seconds",
            watch.id
        );
        let config = Template {
            text,
            found,
            target,
            reload: &self.reload,
        };
        let mut seen = revision(&first)?;
        let mut due = config
            .update(&watch, first, seen)?
            .then(|| Instant::now() + Duration::from_secs(5));
        while !stopping() {
            std::thread::sleep(POLL.min(watch.remaining()?));
            if stopping() {
                break;
            }
            let revision_now = watch.poll()?;
            if revision_now != seen {
                seen = revision_now;
                due = Some(Instant::now() + delay);
            }
            if !stopping() && due.is_some_and(|when| Instant::now() >= when) {
                let mut reply = watch.request("fetch")?;
                let latest = revision(&reply)?;
                if latest != seen {
                    scrub_json(&mut reply);
                    seen = latest;
                    due = Some(Instant::now() + delay);
                    continue;
                }
                due = config
                    .update(&watch, reply, seen)?
                    .then(|| Instant::now() + Duration::from_secs(5));
            }
        }
        Ok(())
    }
}
