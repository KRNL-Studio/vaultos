//! Disposable controlling terminal. Drain output throughout the bounded exit
//! wait too: on Darwin a session leader may otherwise never finish exiting.
use super::{Env, Out};
use nix::poll::{poll, PollFd, PollFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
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
    seen: String,
    cursor: usize,
}

const LIMIT: Duration = Duration::from_secs(30);

impl Pty {
    pub(super) fn start(mut command: Command) -> Self {
        let tty = nix::pty::openpty(None, None).unwrap();
        for fd in [tty.master.as_raw_fd(), tty.slave.as_raw_fd()] {
            // SAFETY: both descriptors are owned and open.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        let slave = File::from(tty.slave);
        command
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
        // SAFETY: the child uses only system calls before exec, on its own terminal.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Self {
            child: command.spawn().unwrap(),
            master: File::from(tty.master),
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
        let mut buf = [0; 4096];
        match self.master.read(&mut buf) {
            Ok(0) => false,
            Ok(n) => {
                self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                true
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => false,
            Err(e) => panic!("PTY read failed ({e})"),
        }
    }

    pub(super) fn until(&mut self, prompt: &str) {
        let deadline = Instant::now() + LIMIT;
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

    #[cfg(target_os = "linux")]
    pub(super) fn output(&self) -> &str {
        &self.seen
    }

    pub(super) fn send(&mut self, input: &str) {
        self.master.write_all(input.as_bytes()).unwrap();
    }

    pub(super) fn line(&mut self, input: &str) {
        writeln!(self.master, "{input}").unwrap();
    }

    pub(super) fn finish(mut self, code: i32) -> String {
        let deadline = Instant::now() + LIMIT;
        loop {
            assert!(Instant::now() < deadline, "session did not end");
            self.drain();
            if let Some(status) = self.child.try_wait().unwrap() {
                while self.drain() {
                    assert!(Instant::now() < deadline);
                }
                assert_eq!(status.code(), Some(code));
                return std::mem::take(&mut self.seen);
            }
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let end = Instant::now() + Duration::from_secs(2);
            while Instant::now() < end && self.child.try_wait().ok().flatten().is_none() {
                self.drain();
            }
        }
    }
}

/// Drain both pipes independently so a large report cannot strand a test.
pub(super) fn piped(command: &mut Command, input: &str) -> Out {
    fn drain(mut stream: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = String::new();
            stream.read_to_string(&mut out).unwrap();
            let _ = tx.send(out);
        });
        rx
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = drain(child.stdout.take().unwrap());
    let stderr = drain(child.stderr.take().unwrap());
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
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
