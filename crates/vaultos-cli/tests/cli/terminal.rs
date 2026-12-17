//! Disposable controlling terminal. Drain output throughout the bounded exit
//! wait too: on Darwin a session leader may otherwise never finish exiting.
use super::{Env, Out};
use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::poll::{poll, PollFd, PollFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub(super) fn command(env: &Env) -> Command {
    command_for(env, env!("CARGO_BIN_EXE_vaultos"))
}

pub(super) fn command_for(env: &Env, bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .current_dir(&env.work)
        .env("HOME", &env.root)
        .env("XDG_CONFIG_HOME", env.root.join(".config"))
        .env("XDG_DATA_HOME", env.root.join("data-home"))
        .env("XDG_STATE_HOME", env.root.join("state"))
        .env("XDG_CACHE_HOME", env.root.join("cache"))
        .env("XDG_RUNTIME_DIR", env.root.join("runtime"))
        .env("VAULTOS_SYNC_NUDGE", "off")
        .env("VAULTOS_DATA_DIR", &env.data);
    cmd
}

pub(super) struct Pty {
    child: Child,
    master: File,
    // With redirected streams the child only opens /dev/tty at each
    // prompt. Keep the slave open across exec and between prompts.
    slave: File,
    // When hosted, a /bin/sh session leader outlives the tested process so
    // macOS does not revoke the controlling terminal before tcgetattr runs.
    hosted_code: Option<(tempfile::TempDir, std::path::PathBuf)>,
    seen: String,
    cursor: usize,
}

const LIMIT: Duration = Duration::from_secs(30);

impl Pty {
    pub(super) fn start(command: Command) -> Self {
        Self::spawn(command, false, false, false)
    }

    pub(super) fn start_hosted(command: Command) -> Self {
        Self::spawn(command, false, false, true)
    }

    pub(super) fn redirected(command: Command, input: &[u8]) -> Self {
        let mut tty = Self::spawn(command, true, false, false);
        tty.child.stdin.take().unwrap().write_all(input).unwrap();
        tty
    }

    pub(super) fn closed_stderr(command: Command) -> Self {
        Self::spawn(command, false, true, true)
    }

    pub(super) fn termios(&self) -> nix::sys::termios::Termios {
        nix::sys::termios::tcgetattr(&self.slave).unwrap()
    }

    pub(super) fn assert_restored(mut self, code: i32) {
        let actual = self.wait_code();
        assert_eq!(actual, Some(code));
        assert!(self.seen.rfind("\x1b[?2004l") > self.seen.rfind("\x1b[?2004h"));
        let flags = self.termios().local_flags;
        use nix::sys::termios::LocalFlags;
        assert!(flags.contains(LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::ISIG));
    }

    fn wrap_hosted(command: &Command, code_path: &std::path::Path) -> Command {
        let mut wrapped = Command::new("/bin/sh");
        wrapped.env_clear();
        if let Some(dir) = command.get_current_dir() {
            wrapped.current_dir(dir);
        }
        for (k, v) in command.get_envs() {
            if let Some(v) = v {
                wrapped.env(k, v);
            }
        }
        wrapped.env("VAULTOS_PTY_CODE", code_path);
        // Caught signals reset to SIG_DFL across exec of the child while the
        // session leader stays alive to keep the controlling terminal open.
        wrapped.args([
            "-c",
            "trap ':' HUP TERM INT; \"$@\"; c=$?; printf '%s\\n' \"$c\" > \"$VAULTOS_PTY_CODE.tmp\" && /bin/mv \"$VAULTOS_PTY_CODE.tmp\" \"$VAULTOS_PTY_CODE\"; exec /bin/sleep 60",
            "sh",
        ]);
        wrapped.arg(command.get_program());
        wrapped.args(command.get_args());
        wrapped
    }

    fn spawn(mut command: Command, redirect: bool, closed_stderr: bool, hosted: bool) -> Self {
        let hosted_code = if hosted {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("code");
            command = Self::wrap_hosted(&command, &path);
            Some((dir, path))
        } else {
            None
        };
        let tty = nix::pty::openpty(None, None).unwrap();
        for fd in [&tty.master, &tty.slave] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        }
        fcntl(&tty.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        let slave = File::from(tty.slave);
        let controlling = if redirect {
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            slave.as_raw_fd()
        } else {
            command
                .stdin(slave.try_clone().unwrap())
                .stdout(slave.try_clone().unwrap())
                .stderr(slave.try_clone().unwrap());
            0
        };
        if closed_stderr {
            command.stderr(Stdio::piped());
        }
        // SAFETY: the child uses only system calls before exec, on its own terminal.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 || libc::ioctl(controlling, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        if closed_stderr {
            drop(child.stderr.take().unwrap());
        }
        Self {
            child,
            master: File::from(tty.master),
            slave,
            hosted_code,
            seen: String::new(),
            cursor: 0,
        }
    }

    fn drain(&mut self) -> bool {
        let mut fd = [PollFd::new(self.master.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fd, 50u16) {
            Ok(0) | Err(nix::errno::Errno::EINTR) => return false,
            Err(e) => panic!("PTY poll failed ({e})"),
            _ => {}
        }
        let events = fd[0].revents().unwrap();
        assert!(!events.contains(PollFlags::POLLNVAL), "Invalid PTY master");
        if !events.contains(PollFlags::POLLIN) {
            return false;
        }
        let mut buf = [0; 4096];
        match self.master.read(&mut buf) {
            Ok(0) => false,
            Ok(n) => {
                self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                true
            }
            Err(e)
                if e.raw_os_error() == Some(libc::EIO)
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                false
            }
            Err(e) => panic!("PTY read failed ({e})"),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn try_drain(&mut self) -> bool {
        self.drain()
    }

    pub(super) fn until(&mut self, prompt: &str) {
        self.until_within(prompt, LIMIT);
    }

    pub(super) fn until_within(&mut self, prompt: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(i) = self.seen[self.cursor..].find(prompt) {
                self.cursor += i + prompt.len();
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {prompt}");
            if !self.drain() && self.child.try_wait().unwrap().is_some() {
                assert!(self.drain(), "session ended before {prompt}");
            }
        }
    }

    pub(super) fn confirm_change(&mut self) {
        self.until(" to confirm: ");
        let code = confirmation_code(&self.seen[..self.cursor]).to_owned();
        self.line(&code);
    }

    pub(super) fn signal(&self, signal: nix::sys::signal::Signal) {
        let pid = nix::unistd::Pid::from_raw(self.child.id() as i32);
        if self.hosted_code.is_some() {
            nix::sys::signal::killpg(pid, signal).unwrap();
        } else {
            nix::sys::signal::kill(pid, signal).unwrap();
        }
    }

    pub(super) fn output(&self) -> &str {
        &self.seen
    }

    pub(super) fn send(&mut self, input: &str) {
        let deadline = Instant::now() + LIMIT;
        let mut bytes = input.as_bytes();
        while !bytes.is_empty() {
            assert!(Instant::now() < deadline, "PTY write timed out");
            match self.master.write(bytes) {
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.drain();
                }
                Err(e) => panic!("PTY write failed ({e})"),
            }
        }
    }

    pub(super) fn line(&mut self, input: &str) {
        self.send(&format!("{input}\n"));
    }

    pub(super) fn finish(mut self, code: i32) -> String {
        let status = self.wait();
        assert_eq!(
            status.code().or_else(|| status.signal().map(|s| 128 + s)),
            Some(code)
        );
        std::mem::take(&mut self.seen)
    }

    pub(super) fn finish_redirected(mut self) -> Out {
        let stdout = drain_pipe(self.child.stdout.take().unwrap());
        let stderr = drain_pipe(self.child.stderr.take().unwrap());
        let status = self.wait();
        Out {
            code: status.code().unwrap_or(-1),
            stdout: stdout.recv_timeout(LIMIT).unwrap(),
            stderr: stderr.recv_timeout(LIMIT).unwrap(),
        }
    }

    fn wait_code(&mut self) -> Option<i32> {
        if let Some((_, path)) = &self.hosted_code {
            let path = path.clone();
            let deadline = Instant::now() + LIMIT;
            loop {
                assert!(Instant::now() < deadline, "hosted session did not end");
                self.drain();
                if let Ok(text) = std::fs::read_to_string(&path) {
                    while self.drain() {
                        assert!(Instant::now() < deadline);
                    }
                    return text.trim().parse().ok();
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    while self.drain() {
                        assert!(Instant::now() < deadline);
                    }
                    return status.code().or_else(|| status.signal().map(|s| 128 + s));
                }
            }
        }
        let status = self.wait();
        status.code().or_else(|| status.signal().map(|s| 128 + s))
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + LIMIT;
        loop {
            assert!(Instant::now() < deadline, "session did not end");
            self.drain();
            if let Some(status) = self.child.try_wait().unwrap() {
                while self.drain() {
                    assert!(Instant::now() < deadline);
                }
                return status;
            }
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(self.child.id() as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
            let _ = self.child.kill();
            let end = Instant::now() + Duration::from_secs(2);
            while Instant::now() < end && self.child.try_wait().ok().flatten().is_none() {
                self.drain();
            }
        }
    }
}

pub(super) fn confirmation_code(prompt: &str) -> &str {
    let code = prompt
        .rsplit_once("Type ")
        .unwrap()
        .1
        .strip_suffix(" to confirm: ")
        .unwrap();
    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_hexdigit()));
    code
}

fn drain_pipe(mut stream: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        let _ = tx.send(out);
    });
    rx
}

/// Drain both outputs and write stdin independently. Even a stalled child
/// that never reads a large input cannot block the deadline check.
pub(super) fn piped(command: &mut Command, input: &str) -> Out {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = drain_pipe(child.stdout.take().unwrap());
    let stderr = drain_pipe(child.stderr.take().unwrap());
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_owned();
    let (sent, written) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(stdin.write_all(input.as_bytes()));
    });
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            // A command that did not read stdin may already have exited.
            if let Err(e) = written.recv_timeout(LIMIT).unwrap() {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
            }
            return Out {
                code: status.code().unwrap_or(-1),
                stdout: stdout.recv_timeout(LIMIT).unwrap(),
                stderr: stderr.recv_timeout(LIMIT).unwrap(),
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("CLI exceeded its deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
