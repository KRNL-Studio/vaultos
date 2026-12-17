//! A small history-free editor on the controlling terminal. Input never
//! blocks past an idle deadline, even during a paste or confirmation.
#[path = "restore.rs"]
mod restore;
pub(super) use restore::command;

use super::{visible, Authorized, Duration, Fail, Result, SecretString, Zeroizing, MAX_VALUE};
use nix::sys::select::{select, FdSet, FD_SETSIZE};
use nix::sys::termios::{self, InputFlags, LocalFlags, SetArg, SpecialCharacterIndices, Termios};
use nix::sys::time::{TimeVal, TimeValLike};
use nix::time::{clock_gettime, ClockId};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;

const PROBE: Duration = Duration::from_millis(750);
const QUIET: Duration = Duration::from_millis(300);
const PASTE_BEGIN: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

fn failed(_: impl std::fmt::Display) -> Fail {
    Fail::new("Cannot use the controlling terminal for this admin session")
}

/// These clocks advance through suspend, independently of wall-clock changes.
/// Darwin's uptime clock (used by Instant) specifically excludes time asleep.
fn now() -> Result<Duration> {
    #[cfg(target_os = "linux")]
    let clock = ClockId::CLOCK_BOOTTIME;
    #[cfg(target_os = "macos")]
    let clock = ClockId::from_raw(nix::libc::CLOCK_MONOTONIC_RAW);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let clock = ClockId::CLOCK_REALTIME;
    clock_gettime(clock).map(Into::into).map_err(failed)
}

pub(super) struct Tty {
    file: File,
    saved: Termios,
    editing: bool,
    _restore: restore::Guard,
}

impl Tty {
    // Hold this guard for the entire session, including while a command runs.
    // The per-prompt guard restores that no-echo mode between prompts.
    pub(super) fn hold() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(failed)?;
        let saved = termios::tcgetattr(&file).map_err(failed)?;
        let restore = restore::Guard::install(&saved)?;
        let mut mode = saved.clone();
        mode.input_flags
            .remove(InputFlags::IXON | InputFlags::ICRNL | InputFlags::INLCR | InputFlags::IGNCR);
        mode.local_flags.remove(
            LocalFlags::ICANON
                | LocalFlags::ECHO
                | LocalFlags::ECHONL
                | LocalFlags::ISIG
                | LocalFlags::IEXTEN,
        );
        mode.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
        mode.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
        termios::tcsetattr(&file, SetArg::TCSANOW, &mode).map_err(failed)?;
        Ok(Self {
            file,
            saved,
            editing: false,
            _restore: restore,
        })
    }

    pub(super) fn enable_interrupts(&self) -> Result<()> {
        // Between prompts the terminal driver can deliver Ctrl-C while the
        // CLI waits for an owner. Editing still handles it as a literal byte.
        let mut mode = termios::tcgetattr(&self.file).map_err(failed)?;
        mode.local_flags.insert(LocalFlags::ISIG);
        mode.control_chars[SpecialCharacterIndices::VINTR as usize] = 3;
        mode.control_chars[SpecialCharacterIndices::VQUIT as usize] = nix::libc::_POSIX_VDISABLE;
        mode.control_chars[SpecialCharacterIndices::VSUSP as usize] = nix::libc::_POSIX_VDISABLE;
        #[cfg(target_os = "macos")]
        {
            mode.control_chars[SpecialCharacterIndices::VDSUSP as usize] =
                nix::libc::_POSIX_VDISABLE;
        }
        termios::tcsetattr(&self.file, SetArg::TCSANOW, &mode).map_err(failed)
    }

    fn prompt(label: &str, flush: bool) -> Result<Self> {
        let mut tty = Self::hold()?;
        if flush {
            termios::tcflush(&tty.file, termios::FlushArg::TCIFLUSH).map_err(failed)?;
        }
        tty.editing = true;
        restore::editing(true);
        write!(tty.file, "\x1b[?2004h{label}").map_err(failed)?;
        Ok(tty)
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        if self.editing {
            let _ = writeln!(self.file, "\x1b[?2004l");
            restore::editing(false);
        }
        let _ = termios::tcsetattr(&self.file, SetArg::TCSANOW, &self.saved);
    }
}

type Session<'a> = Option<(&'a Authorized, Duration)>;

struct Input<'a> {
    file: File,
    session: Session<'a>,
    last_input: Duration,
    probe: Duration,
}

impl<'a> Input<'a> {
    fn open(session: Session<'a>) -> Result<Self> {
        // Another reader could consume a ready byte. Never block in read(2).
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open("/dev/tty")
            .map_err(failed)?;
        if file.as_raw_fd() as usize >= FD_SETSIZE {
            return Err(failed("terminal descriptor out of range"));
        }
        let last_input = now()?;
        Ok(Self {
            file,
            session,
            last_input,
            probe: last_input + PROBE,
        })
    }

    // poll(2) on Darwin's /dev/tty reports POLLNVAL. Use select on both
    // systems. An invalid fd, exceptional condition, hangup or read error
    // ends the session. Only a readable descriptor reaches read(2).
    fn ready(&self, wait: Duration) -> Result<bool> {
        let fd = self.file.as_fd();
        let mut readable = FdSet::new();
        readable.insert(fd);
        let mut errors = readable;
        let mut timeout = TimeVal::microseconds(wait.as_micros().max(1) as i64);
        match select(None, &mut readable, None, &mut errors, &mut timeout) {
            Ok(0) | Err(nix::errno::Errno::EINTR) => Ok(false),
            Ok(_) if readable.contains(fd) && !errors.contains(fd) => Ok(true),
            _ => Err(failed("terminal error")),
        }
    }

    fn check(&mut self) -> Result<Duration> {
        let Some((auth, idle)) = self.session else {
            return Ok(Duration::from_secs(30));
        };
        loop {
            let t = now()?;
            let deadline = self.last_input + idle;
            if t < self.last_input || t >= deadline {
                return Err(Fail {
                    code: 124,
                    message: "Admin session ended after idle timeout".into(),
                });
            }
            if t < self.probe {
                return Ok(deadline.min(self.probe) - t);
            }
            auth.check((deadline - t).min(Duration::from_secs(5)))?;
            self.probe = now()? + PROBE;
        }
    }

    fn byte(&mut self) -> Result<u8> {
        loop {
            let wait = self.check()?;
            if !self.ready(wait)? {
                continue;
            }
            // A key can already be queued when a machine wakes up.
            self.check()?;
            let mut byte = Zeroizing::new([0u8]);
            match self.file.read(&mut *byte) {
                Ok(1) => {
                    self.last_input = now()?;
                    return Ok(byte[0]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                _ => return Err(failed("terminal closed")),
            }
        }
    }

    // Without bracketed paste a line ending looks exactly like Enter.
    // Drain trailing input with echo off until it settles. A stray key after
    // Enter is harmless. Another line is evidence of a multiline paste.
    fn settle(&mut self, enter: u8) -> Result<()> {
        let deadline = now()? + Duration::from_secs(15);
        let mut quiet_until = now()? + QUIET;
        let mut another_line = false;
        let mut extra_characters = 0;
        let mut after_cr = enter == b'\r';
        let mut bytes = Zeroizing::new([0u8; 4096]);
        loop {
            let wait = self.check()?;
            let t = now()?;
            if t >= deadline {
                return Err(Fail {
                    code: 130,
                    message: "Continuous terminal input. Paste discarded, ending session.".into(),
                });
            }
            // A lock probe may have taken longer than the quiet interval.
            // Always check for queued fragments before returning to echoing.
            if !self.ready(wait.min(quiet_until.saturating_sub(t)))? {
                if now()? < quiet_until {
                    continue;
                }
                return if another_line {
                    Err(multiline_error())
                } else {
                    Ok(())
                };
            }
            match self.file.read(&mut *bytes) {
                Ok(0) => return Err(failed("terminal closed")),
                Ok(n) => {
                    for &b in &bytes[..n] {
                        if b == 3 {
                            return Err(Fail::quiet(130));
                        }
                        if b == b'\r' || (b == b'\n' && !after_cr) {
                            another_line = true;
                        } else if !b.is_ascii_control() && b & 0xc0 != 0x80 {
                            // A pasted second line need not end in Enter.
                            // Count UTF-8 lead bytes so one key stays harmless.
                            extra_characters += 1;
                            another_line |= extra_characters > 1;
                        }
                        after_cr = b == b'\r';
                    }
                    self.last_input = now()?;
                    quiet_until = self.last_input + QUIET;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(_) => return Err(failed("terminal closed")),
            }
        }
    }

    // Consume through the end marker even on malformed/overlong input.
    // A pasted newline is data, never a synthetic Enter or another command.
    fn paste(&mut self, hidden: bool, multiline: bool) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_VALUE + 1));
        let mut marker = 0;
        let mut invalid = false;
        let mut cr = false;
        loop {
            let b = self.byte()?;
            if b == 3 {
                // A broken paste may never send its closing marker. Drain
                // queued data with echo off before returning the terminal.
                let _ = self.settle(b);
                return Err(Fail::quiet(130));
            }
            if b == PASTE_END[marker] {
                marker += 1;
                if marker == PASTE_END.len() {
                    break;
                }
                continue;
            }
            if marker != 0 {
                invalid = true;
                marker = usize::from(b == PASTE_END[0]);
                continue;
            }
            if b == b'\n' && cr {
                cr = false;
                continue;
            }
            cr = b == b'\r';
            let b = if cr { b'\n' } else { b };
            if (b.is_ascii_control() && !matches!(b, b'\n' | b'\t')) || bytes.len() > MAX_VALUE {
                invalid = true;
            } else {
                bytes.push(b);
            }
        }
        // Match add_input: strip exactly one trailing line ending. CRLF
        // and bare CR have already been normalized to a single LF.
        if hidden && bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        if invalid || bytes.len() > MAX_VALUE {
            return Err(Fail::usage(
                "Paste discarded. Invalid control or input over 65536 bytes.",
            ));
        }
        if !multiline && bytes.contains(&b'\n') {
            return Err(multiline_error());
        }
        Ok(bytes)
    }
}

fn multiline_error() -> Fail {
    Fail::usage("Multiple input lines discarded. For multiline values use bracketed paste at Value, or pipe a private file to vaultos add/edit outside this session.")
}

pub(crate) fn secret(label: &str) -> Result<SecretString> {
    edit(None, label, true, false).map_err(|e| {
        if matches!(e.code, 130 | 2) {
            e
        } else {
            Fail::new("cannot read the password from the terminal")
        }
    })
}

pub(crate) fn choice(label: &str) -> Result<String> {
    edit(None, label, false, false)
        .map(|answer| answer.expose().trim().to_owned())
        .map_err(|e| {
            if e.code == 0 {
                Fail::new("Input ended")
            } else {
                e
            }
        })
}

pub(crate) fn input(
    auth: &Authorized,
    idle: Duration,
    label: &str,
    hidden: bool,
) -> Result<SecretString> {
    edit(Some((auth, idle)), label, hidden, false)
}

pub(crate) fn value(session: Session<'_>) -> Result<SecretString> {
    edit(session, "Value: ", true, true)
}

pub(super) fn batch_value(line: usize, project: &str, key: &str) -> Result<SecretString> {
    let target = serde_json::json!({"project": project, "key": key});
    let label = format!(
        "Line {line} {}\nValue: ",
        visible::json(&target.to_string())
    );
    edit(None, &label, true, true)
}

pub(super) fn command_line(auth: &Authorized, idle: Duration) -> Result<SecretString> {
    edit(Some((auth, idle)), "vaultos> ", false, false)
}

fn edit(session: Session<'_>, label: &str, hidden: bool, multiline: bool) -> Result<SecretString> {
    let mut input = Input::open(session)?;
    let mut tty = Tty::prompt(label, hidden)?;
    let file = &mut tty.file;
    let mut line = Zeroizing::new(String::with_capacity(MAX_VALUE));
    let mut cursor = 0;
    let mut escape = Zeroizing::new(Vec::with_capacity(PASTE_BEGIN.len()));
    let mut utf8 = Zeroizing::new(Vec::with_capacity(4));
    loop {
        let b = input.byte()?;
        if b == 3 {
            return Err(Fail::quiet(130));
        }
        if b == 4 && line.is_empty() {
            return Err(Fail::quiet(0));
        }
        if b == b'\r' || b == b'\n' {
            if hidden {
                input.settle(b)?;
            }
            if !utf8.is_empty() || !escape.is_empty() {
                return Err(Fail::usage("Incomplete terminal input"));
            }
            return Ok(SecretString::new(std::mem::take(&mut *line)));
        }
        let b = if b == 27 || !escape.is_empty() {
            escape.push(b);
            match escape.as_slice() {
                PASTE_BEGIN => {
                    escape.clear();
                    let bytes = input.paste(hidden, multiline)?;
                    if line.len() + bytes.len() > MAX_VALUE {
                        return Err(Fail::usage("Input too long"));
                    }
                    let text = std::str::from_utf8(&bytes)
                        .map_err(|_| Fail::usage("Expected UTF-8 input"))?;
                    line.insert_str(cursor, text);
                    cursor += text.len();
                    if !hidden {
                        redraw(file, label, &line, cursor)?;
                    }
                    continue;
                }
                part if PASTE_BEGIN.starts_with(part) => continue,
                b"\x1bO" | b"\x1b[3" => continue,
                b"\x1b[D" => 2,
                b"\x1b[C" => 6,
                b"\x1b[H" | b"\x1bOH" => 1,
                b"\x1b[F" | b"\x1bOF" => 5,
                b"\x1b[3~" => 4,
                _ => {
                    escape.clear();
                    continue;
                }
            }
        } else {
            b
        };
        escape.clear();
        let previous = |pos| line[..pos].char_indices().next_back().map_or(0, |(i, _)| i);
        match b {
            1 => cursor = 0,
            5 => cursor = line.len(),
            2 => cursor = previous(cursor),
            6 => cursor += line[cursor..].chars().next().map_or(0, char::len_utf8),
            4 if cursor < line.len() => {
                line.remove(cursor);
            }
            8 | 127 if cursor > 0 => {
                cursor = previous(cursor);
                line.remove(cursor);
            }
            11 => line.truncate(cursor),
            21 => {
                line.drain(..cursor);
                cursor = 0;
            }
            23 => {
                let start = line[..cursor]
                    .trim_end()
                    .trim_end_matches(|c: char| !c.is_whitespace())
                    .len();
                line.drain(start..cursor);
                cursor = start;
            }
            9 | 32..=126 | 128..=255 if b != 9 || hidden => {
                utf8.push(b);
                let text = match std::str::from_utf8(&utf8) {
                    Ok(s) => s,
                    Err(e) if e.error_len().is_none() => continue,
                    Err(_) => return Err(Fail::usage("Expected UTF-8 input")),
                };
                if line.len() + text.len() > MAX_VALUE {
                    return Err(Fail::usage("Input too long"));
                }
                let append = cursor == line.len();
                line.insert_str(cursor, text);
                cursor += text.len();
                if append && !hidden {
                    file.write_all(visible::text(text).as_bytes())
                        .map_err(failed)?;
                }
                utf8.clear();
                if append {
                    continue;
                }
            }
            _ => continue,
        }
        if !hidden {
            redraw(file, label, &line, cursor)?;
        }
    }
}

fn redraw(file: &mut File, label: &str, line: &str, cursor: usize) -> Result<()> {
    let prompt = label.rsplit('\n').next().unwrap_or_default();
    write!(file, "\r\x1b[2K{prompt}{}", visible::text(line)).map_err(failed)?;
    let back = visible::text(&line[cursor..]).chars().count();
    if back > 0 {
        write!(file, "\x1b[{back}D").map_err(failed)?;
    }
    Ok(())
}
