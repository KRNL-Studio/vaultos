//! Running programs with secrets in their environment and masking their output.

use serde_json::Value;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use vaultos_core::mask::{maskable, Masker};
use zeroize::Zeroizing;

/// Both the default and the ceiling for a synchronous agent command.
pub const RUN_SECONDS: u64 = 10 * 60;
pub const JOB_DEFAULT_SECONDS: u64 = 60 * 60;
pub const JOB_MAX_SECONDS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Once,
    Job,
}

impl RunMode {
    pub fn default_seconds(self) -> u64 {
        match self {
            Self::Once => RUN_SECONDS,
            Self::Job => JOB_DEFAULT_SECONDS,
        }
    }

    pub fn max_seconds(self) -> u64 {
        match self {
            Self::Once => RUN_SECONDS,
            Self::Job => JOB_MAX_SECONDS,
        }
    }

    /// The owner repeats this check even for requests from a different client.
    pub fn timeout(self, seconds: Option<&Value>) -> Result<u64, String> {
        let max = self.max_seconds();
        match seconds {
            None | Some(Value::Null) => Ok(self.default_seconds()),
            Some(v) => v
                .as_u64()
                .filter(|t| (1..=max).contains(t))
                .ok_or_else(|| format!("timeout_seconds must be 1 to {max}")),
        }
    }
}

/// Variables never passed on: a program run with secrets should not act as the agent.
const WITHHELD: [&str; 1] = ["VAULTOS_AGENT_TOKEN"];

/// The only variables a captured (agent's) command gets from this process's environment.
const KEPT: [&str; 10] = [
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TMPDIR",
    "TZ",
];

/// How long output may keep arriving after the program's group is killed (from children that
/// left it).
const DRAIN: Duration = Duration::from_secs(2);

/// How long a stopped program has between SIGTERM and SIGKILL.
const GRACE: Duration = Duration::from_secs(2);

pub struct Program {
    pub argv: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    /// Secrets added to (or replacing) this process's environment; they are masked.
    pub env: Vec<(String, Zeroizing<String>)>,
    /// Other variables to set (an env file's plain values), applied first and not masked.
    pub plain: Vec<(String, String)>,
}

impl std::fmt::Debug for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Program")
            .field("program", &self.argv.first())
            .field("env", &self.env.len())
            .finish_non_exhaustive()
    }
}

impl Program {
    /// The command to spawn. A `clean` one gets only [`KEPT`] from this process's
    /// environment; otherwise it inherits it, less [`WITHHELD`].
    fn command(&self, clean: bool) -> std::io::Result<Command> {
        let Some((first, rest)) = self.argv.split_first() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no command was given",
            ));
        };
        let mut cmd = Command::new(first);
        cmd.args(rest);
        if let Some(dir) = &self.cwd {
            cmd.current_dir(dir);
        }
        if clean {
            cmd.env_clear();
            for name in KEPT {
                if let Some(v) = std::env::var_os(name) {
                    cmd.env(name, v);
                }
            }
        } else {
            for name in WITHHELD {
                cmd.env_remove(name);
            }
        }
        for (k, v) in &self.plain {
            cmd.env(k, v);
        }
        for (k, v) in &self.env {
            cmd.env(k, v.as_str());
        }
        Ok(cmd)
    }

    /// The values to mask: every one this program was given.
    fn masker(&self) -> Masker {
        Masker::new(self.env.iter().map(|(_, v)| v.as_str()))
    }
}

/// The exit code a shell would report: the program's, or 128 plus the signal that ended it.
pub fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Copies `from` to `sink` through a masker, in reads as they arrive.
fn pump(mut from: impl Read, mut masker: Option<Masker>, mut sink: impl FnMut(&[u8])) {
    let mut buf = Zeroizing::new(vec![0u8; 8192]);
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => match masker.as_mut() {
                Some(m) => sink(&m.push(&buf[..n])),
                None => sink(&buf[..n]),
            },
        }
    }
    if let Some(m) = masker.as_mut() {
        sink(&m.finish());
    }
}

/// Runs the program attached to this terminal: it reads this process's stdin, and its
/// output reaches this process's stdout and stderr, masked unless `mask` is false. ^C goes
/// to the program, and this process waits for it. Returns its exit code.
pub fn stream(program: &Program, mask: bool) -> std::io::Result<i32> {
    stream_with_files(program, mask, &[])
}

/// File contents need the same masking as environment variables, without putting
/// those contents back in the command's environment.
pub fn stream_with_files(
    program: &Program,
    mask: bool,
    files: &[(String, Zeroizing<String>)],
) -> std::io::Result<i32> {
    let mut cmd = program.command(false)?;
    if !mask {
        let status = cmd.status()?;
        return Ok(exit_code(status));
    }
    let secrets = program.env.iter().chain(files);
    let skipped: Vec<_> = secrets
        .clone()
        .filter(|(_, v)| !v.is_empty() && !maskable(v))
        .map(|(k, _)| k.as_str())
        .collect();
    if !skipped.is_empty() {
        eprintln!(
            "VaultOS warning: cannot mask short whitespace-only values for {}",
            skipped.join(", ")
        );
    }
    let masker = Masker::new(secrets.map(|(_, v)| v.as_str()));
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    ignore_interrupts();
    let (done_tx, done_rx) = mpsc::channel();
    let out = child.stdout.take().map(|s| {
        let m = masker.clone();
        let tx = done_tx.clone();
        std::thread::spawn(move || {
            pump(s, Some(m), |b| {
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(b).and_then(|()| o.flush());
            });
            let _ = tx.send(());
        })
    });
    let err = child.stderr.take().map(|s| {
        let m = masker;
        let tx = done_tx.clone();
        std::thread::spawn(move || {
            pump(s, Some(m), |b| {
                let mut e = std::io::stderr().lock();
                let _ = e.write_all(b).and_then(|()| e.flush());
            });
            let _ = tx.send(());
        })
    });
    drop(done_tx);
    let status = child.wait()?;
    let deadline = Instant::now() + DRAIN;
    for _ in out.iter().chain(err.iter()) {
        let left = deadline.saturating_duration_since(Instant::now());
        if done_rx.recv_timeout(left).is_err() {
            break;
        }
    }
    Ok(exit_code(status))
}

/// ^C and ^\ from the terminal reach the program, which shares this process's group; this
/// process outlives it to print the rest of its output and report its exit code.
fn ignore_interrupts() {
    // SAFETY: setting a signal's disposition to SIG_IGN installs no handler code.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
}

#[derive(Debug, Default)]
pub struct Captured {
    pub stdout: String,
    pub stderr: String,
    /// The exit code, as a shell reports it; absent when the program was stopped.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// The caller requested a stop or the watchdog exited unexpectedly.
    pub stopped: bool,
    /// Output past the limit was dropped.
    pub truncated: bool,
}

/// Runs the program detached from any terminal, with only [`KEPT`] from this process's
/// environment plus the program's own variables: stdin is empty and it runs in its own process
/// group. Keeps at most `max_output` bytes of each stream, masked. After `timeout` the whole
/// group is stopped (SIGTERM, then SIGKILL two seconds later); when the program exits, whatever
/// it left running in its group is killed.
pub fn capture(
    program: &Program,
    timeout: Duration,
    max_output: usize,
) -> std::io::Result<Captured> {
    capture_until(program, timeout, max_output, &|| false)
}

/// One of the program's output pipes, read without blocking. Only the masker sees raw bytes.
#[derive(Debug)]
struct Stream {
    file: Option<std::fs::File>,
    masker: Masker,
}

impl Stream {
    fn new(fd: std::os::fd::OwnedFd, masker: Masker) -> std::io::Result<Stream> {
        use std::os::fd::AsRawFd;
        let raw = fd.as_raw_fd();
        // SAFETY: fcntl on a descriptor this process owns; it changes only its flags.
        let ok = unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            flags >= 0 && libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
        };
        if !ok {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Stream {
            file: Some(fd.into()),
            masker,
        })
    }

    /// At most one read per pass: a continuously writable pipe must never starve the
    /// other stream, the deadline or the cancellation check.
    fn read(&mut self, buf: &mut [u8], mut write: impl FnMut(&[u8])) {
        if let Some(f) = self.file.as_mut() {
            match f.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Ok(0) | Err(_) => self.close(write),
                Ok(n) => write(&self.masker.push(&buf[..n])),
            }
        }
    }

    fn close(&mut self, mut write: impl FnMut(&[u8])) {
        if self.file.take().is_some() {
            write(&self.masker.finish());
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Running,
    /// SIGTERM was sent; SIGKILL follows at this time.
    Stopping(Instant),
    /// The group was killed; output is read until this time.
    Draining(Instant),
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Exited(i32),
    TimedOut,
    Stopped,
}

/// The group leader watches a pipe held only by the owner. Even a crash or SIGKILL
/// closes the pipe and the leader kills its own group. No command, arguments or values
/// pass through this shell. The constant script uses only shell builtins.
fn watchdog() -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "read -r line || kill -KILL 0"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // Block every catchable group signal before exec, without a race between
    // installing shell traps and starting the command. Only the watchdog inherits
    // this mask. SIGKILL still tears down the whole group.
    // SAFETY: after fork this uses only async-signal-safe functions on local data.
    unsafe {
        cmd.pre_exec(|| {
            let mut all = std::mem::zeroed();
            if libc::sigfillset(&mut all) != 0
                || libc::sigprocmask(libc::SIG_SETMASK, &all, std::ptr::null_mut()) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

/// A detached command. Dropping it, including on a setup or wait error, cleans up its group.
#[derive(Debug)]
pub struct Running {
    child: std::process::Child,
    /// The group leader, taken once when the group is killed.
    watchdog: Option<std::process::Child>,
    streams: Vec<Stream>,
    started: Instant,
}

impl Running {
    pub fn spawn(program: &Program, mode: RunMode) -> std::io::Result<Self> {
        Self::start(program.command(true)?, mode, program.masker())
    }

    /// A human's post-render command inherits the same environment as vaultos run.
    /// Do not inject file contents. Merge both streams before masking, as for jobs.
    pub fn reload(argv: &[OsString], values: &[Zeroizing<String>]) -> std::io::Result<Self> {
        let program = Program {
            argv: argv.to_vec(),
            cwd: None,
            env: Vec::new(),
            plain: Vec::new(),
        };
        let mask = Masker::new(values.iter().map(|v| v.as_str()));
        Self::start(program.command(false)?, RunMode::Job, mask)
    }

    fn start(mut cmd: Command, mode: RunMode, masker: Masker) -> std::io::Result<Self> {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        cmd.stdin(Stdio::null());
        let mut streams = Vec::new();
        match mode {
            RunMode::Once => {
                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            }
            RunMode::Job => {
                // Merge at the source so a single cursor preserves write order and even
                // a value written partly to stderr and partly to stdout is masked once.
                let (read, write) = UnixStream::pair()?;
                streams.push(Stream::new(read.into(), masker.clone())?);
                cmd.stdout(OwnedFd::from(write.try_clone()?))
                    .stderr(OwnedFd::from(write));
            }
        }
        let mut guard = watchdog()?;
        let child = match cmd.process_group(guard.id() as libc::pid_t).spawn() {
            Ok(child) => child,
            Err(e) => {
                let _ = guard.kill();
                let _ = guard.wait();
                return Err(e);
            }
        };
        let mut running = Self {
            child,
            watchdog: Some(guard),
            streams,
            started: Instant::now(),
        };
        for fd in [
            running.child.stdout.take().map(OwnedFd::from),
            running.child.stderr.take().map(OwnedFd::from),
        ]
        .into_iter()
        .flatten()
        {
            running.streams.push(Stream::new(fd, masker.clone())?);
        }
        Ok(running)
    }

    fn signal(&self, signal: libc::c_int) {
        if let Some(guard) = &self.watchdog {
            // SAFETY: signal only the private group created by process_group(0).
            unsafe { libc::kill(-(guard.id() as libc::pid_t), signal) };
        }
    }

    fn kill_group(&mut self) {
        self.signal(libc::SIGKILL);
        if let Some(mut guard) = self.watchdog.take() {
            // Even if the direct child changed groups, never wait indefinitely for it.
            let _ = self.child.kill();
            let _ = guard.wait();
        }
    }

    /// Delivers only masked data to the sink (stream 0 for stdout or combined output,
    /// stream 1 for stderr). All pipes and the process group are gone on return.
    pub fn wait(
        mut self,
        timeout: Duration,
        stop: impl Fn() -> bool,
        mut output: impl FnMut(usize, &[u8]),
    ) -> std::io::Result<End> {
        use std::os::fd::AsRawFd;
        let deadline = self.started + timeout;
        let mut buf = Zeroizing::new(vec![0u8; 8192]);
        let mut phase = Phase::Running;
        let mut end = End::Stopped;
        loop {
            for (i, s) in self.streams.iter_mut().enumerate() {
                s.read(&mut buf, |b| output(i, b));
            }
            let now = Instant::now();
            // Never let a command run unsupervised, even during the TERM grace
            // period. A try_wait error also tears down the group via Drop.
            if let Some(guard) = &mut self.watchdog {
                if guard.try_wait()?.is_some() {
                    phase = Phase::Stopping(now);
                }
            }
            let mut open: Vec<libc::pollfd> = self
                .streams
                .iter()
                .filter_map(|s| s.file.as_ref())
                .map(|f| libc::pollfd {
                    fd: f.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();
            match phase {
                Phase::Running => {
                    if let Some(status) = self.child.try_wait()? {
                        end = End::Exited(exit_code(status));
                        self.kill_group();
                        phase = Phase::Draining(now + DRAIN);
                        continue;
                    }
                    if now >= deadline || stop() {
                        end = if now >= deadline {
                            End::TimedOut
                        } else {
                            End::Stopped
                        };
                        self.signal(libc::SIGTERM);
                        phase = Phase::Stopping(now + GRACE);
                    }
                }
                Phase::Stopping(until) if now >= until || self.child.try_wait()?.is_some() => {
                    self.kill_group();
                    self.child.wait()?;
                    phase = Phase::Draining(now + DRAIN);
                    continue;
                }
                Phase::Draining(until) if open.is_empty() || now >= until => break,
                _ => {}
            }
            if open.is_empty() {
                std::thread::sleep(Duration::from_millis(20));
            } else {
                // SAFETY: poll reads and writes only the `open.len()` entries of `open`.
                unsafe { libc::poll(open.as_mut_ptr(), open.len() as libc::nfds_t, 20) };
            }
        }
        for (i, s) in self.streams.iter_mut().enumerate() {
            s.close(|b| output(i, b));
        }
        Ok(end)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.kill_group();
        let _ = self.child.wait();
    }
}

/// As [`capture`], also stopping the program as at the timeout once `stop` returns true.
/// Everything happens on the calling thread, and the pipes are closed when it returns.
pub fn capture_until(
    program: &Program,
    timeout: Duration,
    max_output: usize,
    stop: &dyn Fn() -> bool,
) -> std::io::Result<Captured> {
    let mut kept = [Vec::new(), Vec::new()];
    let mut out = Captured::default();
    let end = Running::spawn(program, RunMode::Once)?.wait(timeout, stop, |i, b| {
        let room = max_output.saturating_sub(kept[i].len());
        out.truncated |= b.len() > room;
        kept[i].extend_from_slice(&b[..b.len().min(room)]);
    })?;
    out.stdout = String::from_utf8_lossy(&kept[0]).into_owned();
    out.stderr = String::from_utf8_lossy(&kept[1]).into_owned();
    match end {
        End::Exited(code) => out.exit_code = Some(code),
        End::TimedOut => out.timed_out = true,
        End::Stopped => out.stopped = true,
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;

    #[test]
    fn agent_deadlines_are_bounded_even_when_the_timeout_is_omitted() {
        for (mode, default, ceiling) in [(RunMode::Once, 600, 600), (RunMode::Job, 3600, 86400)] {
            assert_eq!(mode.timeout(None), Ok(default));
            assert_eq!(mode.timeout(Some(&Value::Null)), Ok(default));
            assert_eq!(mode.timeout(Some(&Value::from(1))), Ok(1));
            assert_eq!(mode.timeout(Some(&Value::from(ceiling))), Ok(ceiling));
            assert!(mode.timeout(Some(&Value::from(ceiling + 1))).is_err());
            assert!(mode.timeout(Some(&Value::from(0))).is_err());
        }
    }

    fn sh(script: &str, value: &str) -> Program {
        Program {
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            cwd: None,
            env: vec![("SYNTH_VALUE".into(), Zeroizing::new(value.into()))],
            plain: vec![("SYNTH_PLAIN".into(), "development".into())],
        }
    }

    #[test]
    fn captures_masked_output_and_exit_codes() {
        let p = sh(
            r#"printf 'value=%s %s\n' "$SYNTH_VALUE" "$SYNTH_PLAIN"; printf '%s' "$SYNTH_VALUE" >&2; exit 3"#,
            "synthetic-run-value",
        );
        let c = capture(&p, Duration::from_secs(20), 4096).unwrap();
        assert_eq!(c.stdout, "value=<concealed by VaultOS> development\n");
        assert_eq!(c.stderr, "<concealed by VaultOS>");
        assert_eq!(
            (c.exit_code, c.timed_out, c.truncated),
            (Some(3), false, false)
        );
    }

    #[test]
    fn catchable_group_signals_leave_the_watchdog_running() -> std::io::Result<()> {
        let p = sh(
            "trap '' USR1 QUIT USR2; kill -USR1 0 && kill -QUIT 0 && kill -USR2 0 || exit 1; sleep 0.1; exit 7",
            "synthetic-unused",
        );
        for mode in [RunMode::Once, RunMode::Job] {
            let end =
                Running::spawn(&p, mode)?.wait(Duration::from_secs(5), || false, |_, _| {})?;
            assert_eq!(end, End::Exited(7));
        }
        Ok(())
    }

    #[test]
    fn losing_the_watchdog_stops_a_running_command() -> std::io::Result<()> {
        for mode in [RunMode::Once, RunMode::Job] {
            let running = Running::spawn(&sh("exec sleep 30", "synthetic-unused"), mode)?;
            let pid = running.watchdog.as_ref().expect("watchdog").id() as libc::pid_t;
            let sent = std::cell::Cell::new(false);
            let end = running.wait(
                Duration::from_secs(5),
                || {
                    // Kill only this run's watchdog after the first liveness check.
                    // The caller never requests a stop.
                    if !sent.replace(true) {
                        // SAFETY: the child is still owned and unreaped on this thread.
                        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                    }
                    false
                },
                |_, _| {},
            )?;
            assert!(sent.get());
            assert_eq!(end, End::Stopped);
        }
        Ok(())
    }

    #[test]
    fn gives_captured_programs_a_clean_environment() {
        // Cargo runs tests with this set; it stands for anything in the owner's environment.
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
        let p = sh("/usr/bin/env", "synthetic-env-value");
        let c = capture(&p, Duration::from_secs(20), 65536).unwrap();
        assert!(!c.stdout.contains("CARGO_PKG_NAME"), "{}", c.stdout);
        assert!(c.stdout.contains("SYNTH_PLAIN=development"));
        assert!(c.stdout.contains("SYNTH_VALUE=<concealed by VaultOS>"));
    }

    #[test]
    fn kills_what_the_program_leaves_running() {
        let marker = std::env::temp_dir().join(format!("vaultos-run-left-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let script = format!("(sleep 1; touch '{}') & echo started", marker.display());
        let start = Instant::now();
        let c = capture(
            &sh(&script, "synthetic-unused"),
            Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert_eq!((c.stdout.as_str(), c.exit_code), ("started\n", Some(0)));
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!marker.exists(), "the background job outlived the run");
    }

    #[test]
    fn stops_when_asked() {
        let asked = Instant::now() + Duration::from_millis(200);
        let c = capture_until(
            &sh("echo begun; sleep 30", "synthetic-unused"),
            Duration::from_secs(60),
            4096,
            &|| Instant::now() >= asked,
        )
        .unwrap();
        assert!(c.stopped && !c.timed_out && c.exit_code.is_none());
        assert_eq!(c.stdout, "begun\n");
    }

    #[test]
    fn stops_programs_at_the_timeout_and_caps_output() {
        let p = sh(
            "yes synthetic-line | head -c 100000; sleep 30",
            "synthetic-unused",
        );
        let start = Instant::now();
        let c = capture(&p, Duration::from_millis(300), 1000).unwrap();
        assert!(c.timed_out && c.truncated && c.exit_code.is_none());
        assert_eq!(c.stdout.len(), 1000);
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
