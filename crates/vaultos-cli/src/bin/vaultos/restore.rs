//! The release binary aborts on panic. Restore the controlling terminal even
//! when unwinding is unavailable. Only the outer guard owns the signal actions.
use super::{failed, Result, Termios};
use nix::libc;
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::OnceLock;

struct Original {
    file: File,
    mode: libc::termios,
}

// The CLI uses a single controlling terminal. Keep its original settings
// immutable and its nonblocking, close-on-exec descriptor valid through exit.
// A signal or panic on another thread must never race a close or free.
static ORIGINAL: OnceLock<Original> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static EDITING: AtomicBool = AtomicBool::new(false);
static COMMAND: AtomicBool = AtomicBool::new(false);
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn restore() {
    if !ACTIVE.load(SeqCst) {
        return;
    }
    if let Some(original) = ORIGINAL.get() {
        let fd = original.file.as_raw_fd();
        let end = b"\x1b[?2004l\r\n";
        // SAFETY: the descriptor, saved termios and byte slice remain live.
        // These POSIX async-signal-safe calls require no Rust locks or I/O.
        unsafe {
            // Never leave an interrupted hidden paste queued for the shell.
            libc::tcflush(fd, libc::TCIFLUSH);
            libc::tcsetattr(fd, libc::TCSANOW, &original.mode);
            libc::write(fd, end.as_ptr().cast(), end.len());
        }
    }
}

extern "C" fn terminate(signal: libc::c_int) {
    if signal == libc::SIGINT && COMMAND.load(SeqCst) && !EDITING.load(SeqCst) {
        INTERRUPTED.store(true, SeqCst);
        return;
    }
    restore();
    // SAFETY: _exit is async-signal-safe and never returns.
    unsafe { libc::_exit(128 + signal) }
}

#[derive(Default)]
pub(super) struct Guard {
    previous: Vec<(Signal, SigAction)>,
}

impl Guard {
    pub(super) fn install(saved: &Termios) -> Result<Self> {
        let mut guard = Self::default();
        if ACTIVE.load(SeqCst) {
            return Ok(guard);
        }
        if ORIGINAL.get().is_none() {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open("/dev/tty")
                .map_err(failed)?;
            let _ = ORIGINAL.set(Original {
                file,
                mode: saved.clone().into(),
            });
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if ACTIVE.load(SeqCst) {
                    restore();
                } else {
                    previous(info);
                }
            }));
        }
        let action = SigAction::new(
            SigHandler::Handler(terminate),
            SaFlags::empty(),
            SigSet::all(),
        );
        for signal in [Signal::SIGHUP, Signal::SIGTERM, Signal::SIGINT] {
            // SAFETY: terminate uses only atomic state and signal-safe calls.
            let old = unsafe { sigaction(signal, &action) }.map_err(failed)?;
            guard.previous.push((signal, old));
        }
        ACTIVE.store(true, SeqCst);
        Ok(guard)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.previous.is_empty() {
            ACTIVE.store(false, SeqCst);
            for (signal, action) in &self.previous {
                // SAFETY: restore exactly the action saved for this signal.
                unsafe {
                    let _ = sigaction(*signal, action);
                }
            }
        }
    }
}

pub(super) fn editing(active: bool) {
    EDITING.store(active, SeqCst);
}

pub(crate) fn command<T>(run: impl FnOnce() -> Result<T>) -> Result<T> {
    INTERRUPTED.store(false, SeqCst);
    COMMAND.store(true, SeqCst);
    let result = vaultos_client::http::interruptible(&INTERRUPTED, run);
    COMMAND.store(false, SeqCst);
    if INTERRUPTED.swap(false, SeqCst) {
        return Err(super::Fail::new(
            "Interrupted. The owner may still complete this command. Check the result before retrying.",
        ));
    }
    result
}
