//! The real CLI reads /dev/tty even when all three streams are redirected.
//! Drain the master during exit too. A macOS session leader can block without it.
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub struct Terminal(File);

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
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the child only performs system calls on its own descriptors
    // before exec. The parent keeps its terminal and session unchanged.
    unsafe {
        command.pre_exec(move || {
            // Darwin's TIOCSCTTY is u32, but ioctl takes c_ulong there and c_int on musl.
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("start CLI");
    child
        .stdin
        .take()
        .expect("pipe")
        .write_all(b"y\n")
        .expect("send unrelated input");
    tty.until("Master password: ");
    tty.reply(password);
    review(&mut tty);
    let drain = std::thread::spawn(move || {
        let mut buf = [0; 1024];
        while matches!(tty.0.read(&mut buf), Ok(n) if n > 0) {}
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().expect("CLI status").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI did not exit after review");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(terminal);
    drain.join().expect("drain terminal");
    child.wait_with_output().expect("collect CLI output")
}
