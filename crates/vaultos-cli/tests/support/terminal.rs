//! The real CLI reads /dev/tty even when all three streams are redirected.
//! Drain the master during exit too. A macOS session leader can block without it.
use nix::sys::termios::{tcgetattr, LocalFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub struct Terminal(File);

fn echo_enabled(terminal: &File) -> bool {
    tcgetattr(terminal)
        .expect("read terminal settings")
        .local_flags
        .contains(LocalFlags::ECHO)
}

fn drain_pipe(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("read CLI output");
        bytes
    })
}

impl Terminal {
    pub fn until(&mut self, prompt: &str) -> String {
        let mut bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !bytes.ends_with(prompt.as_bytes()) {
            let mut fd = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let left = deadline.saturating_duration_since(Instant::now());
            // SAFETY: fd points to one initialized poll descriptor.
            assert!(
                !left.is_zero() && unsafe { libc::poll(&mut fd, 1, left.as_millis() as i32) } == 1,
                "waiting for {prompt}"
            );
            let mut buf = [0; 1024];
            let n = self.0.read(&mut buf).expect("read review");
            assert!(n > 0, "terminal closed before {prompt}");
            bytes.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(bytes).expect("terminal text")
    }

    pub fn reply(&mut self, text: &str) {
        writeln!(self.0, "{text}").expect("answer terminal");
    }
}

pub fn interact(
    command: &mut Command,
    password: &str,
    review: impl FnOnce(&mut Terminal),
) -> Output {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two fresh descriptors. No name or settings requested.
    let (mut tty, terminal) = unsafe {
        use std::ptr::null_mut;
        assert_eq!(
            libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()),
            0
        );
        for fd in [master, slave] {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        }
        (
            Terminal(File::from_raw_fd(master)),
            File::from_raw_fd(slave),
        )
    };
    let code_dir = tempfile::tempdir().expect("code dir");
    let code_path = code_dir.path().join("code");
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
    wrapped
        .env("VAULTOS_PTY_CODE", &code_path)
        .args([
            "-c",
            "trap ':' HUP TERM INT; \"$@\"; c=$?; exec >/dev/null 2>&1; printf '%s\\n' \"$c\" > \"$VAULTOS_PTY_CODE.tmp\" && /bin/mv \"$VAULTOS_PTY_CODE.tmp\" \"$VAULTOS_PTY_CODE\"; exec /bin/sleep 60",
            "sh",
        ])
        .arg(command.get_program())
        .args(command.get_args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the child only performs system calls on its own descriptors
    // before exec. The parent keeps its terminal and session unchanged.
    unsafe {
        wrapped.pre_exec(move || {
            // Darwin's TIOCSCTTY is u32, but ioctl takes c_ulong there and c_int on musl.
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let original_echo = echo_enabled(&terminal);
    let mut child = wrapped.spawn().expect("start CLI");
    let stdout = drain_pipe(child.stdout.take().expect("stdout"));
    let stderr = drain_pipe(child.stderr.take().expect("stderr"));
    child
        .stdin
        .take()
        .expect("pipe")
        .write_all(b"y\n")
        .expect("send unrelated input");
    tty.until("Master password: ");
    let deadline = Instant::now() + Duration::from_secs(5);
    while echo_enabled(&terminal) {
        assert!(Instant::now() < deadline, "terminal echo stayed enabled");
        std::thread::yield_now();
    }
    tty.reply(password);
    review(&mut tty);
    let drain = std::thread::spawn(move || {
        let mut buf = [0; 1024];
        while matches!(tty.0.read(&mut buf), Ok(n) if n > 0) {}
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let exit_code: i32 = loop {
        if let Ok(text) = std::fs::read_to_string(&code_path) {
            break text.trim().parse().expect("CLI exit code");
        }
        if child.try_wait().expect("CLI status").is_some() {
            panic!("PTY leader exited before reporting CLI status");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI did not exit after review");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        echo_enabled(&terminal),
        original_echo,
        "restore terminal echo"
    );
    drop(terminal);
    let _ = child.kill();
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !drain.is_finished() || !stdout.is_finished() || !stderr.is_finished() {
        assert!(Instant::now() < deadline, "CLI output stayed open");
        std::thread::yield_now();
    }
    drain.join().expect("drain terminal");
    use std::os::unix::process::ExitStatusExt;
    Output {
        status: std::process::ExitStatus::from_raw(exit_code << 8),
        stdout: stdout.join().expect("collect stdout"),
        stderr: stderr.join().expect("collect stderr"),
    }
}
