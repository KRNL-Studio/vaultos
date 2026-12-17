//! Bound both pipes and process lifetime. Setup defers termination while the
//! user service is stopped, so a hung helper must not strand it there.
use nix::fcntl::{fcntl, FcntlArg, OFlag};
use std::io::{ErrorKind, Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use vaultos_core::SecretString;

const LIMIT: u64 = 64 * 1024;
const INTERVAL: Duration = Duration::from_millis(10);

pub(super) fn output(
    program: &str,
    args: &[&str],
    password: Option<&SecretString>,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if password.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let result = communicate(&mut child, password, Instant::now() + timeout);
    if result.is_none() && child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(INTERVAL);
        }
    }
    result
}

fn communicate(
    child: &mut Child,
    password: Option<&SecretString>,
    end: Instant,
) -> Option<Vec<u8>> {
    let mut input = password.map_or(&[][..], |p| p.expose().as_bytes());
    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take()?;
    let nonblocking = || FcntlArg::F_SETFL(OFlag::O_NONBLOCK);
    if let Some(pipe) = &stdin {
        fcntl(pipe, nonblocking()).ok()?;
    }
    fcntl(&stdout, nonblocking()).ok()?;
    let mut stdout = stdout.take(LIMIT + 1);
    let mut out = Vec::new();
    while Instant::now() < end {
        if let Some(pipe) = &mut stdin {
            match pipe.write(input) {
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return None,
            }
            if input.is_empty() {
                stdin = None;
            }
        }
        let closed = match stdout.read_to_end(&mut out) {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => false,
            Err(_) => return None,
        };
        if stdout.limit() == 0 {
            return None;
        }
        if let Some(status) = child.try_wait().ok()? {
            if !status.success() || !input.is_empty() {
                return None;
            }
            // The child can exit between the last read and try_wait. Drain
            // remaining bytes, without waiting for inherited descriptors.
            if !closed {
                stdout.read_to_end(&mut out).ok()?;
            }
            return (stdout.limit() != 0).then_some(out);
        }
        std::thread::sleep(INTERVAL);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stalled_service_helper_cannot_hold_up_recovery() {
        let started = Instant::now();
        assert!(output("/bin/sleep", &["10"], None, Duration::from_millis(50)).is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
