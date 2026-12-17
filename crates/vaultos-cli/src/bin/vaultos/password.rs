//! rpassword writes the prompt before configuring the terminal. Protect
//! input first, including a reply sent as soon as the prompt is visible.
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::sys::termios::{tcgetattr, tcsetattr, LocalFlags, SetArg, Termios};
use std::fs::File;
use std::io;

pub(super) struct HiddenInput {
    tty: File,
    original: Termios,
    signals: SigSet,
}

pub(super) fn hide_input() -> io::Result<HiddenInput> {
    let tty = File::open("/dev/tty")?;
    let original = tcgetattr(&tty)?;
    let mut hidden = original.clone();
    hidden
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ECHONL | LocalFlags::ISIG);
    // rpassword raises SIGINT on Ctrl-C. Deliver it only after both
    // rpassword and this guard have restored the terminal.
    let signals = SigSet::from_iter([Signal::SIGINT]).thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
    let guard = HiddenInput {
        tty,
        original,
        signals,
    };
    tcsetattr(&guard.tty, SetArg::TCSANOW, &hidden)?;
    if tcgetattr(&guard.tty)?
        .local_flags
        .contains(LocalFlags::ECHO)
    {
        return Err(io::Error::other("cannot disable terminal echo"));
    }
    Ok(guard)
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.tty, SetArg::TCSANOW, &self.original);
        let _ = self.signals.thread_set_mask();
    }
}
