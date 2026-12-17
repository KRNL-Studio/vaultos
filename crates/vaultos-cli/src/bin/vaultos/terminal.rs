//! A small, history-free line editor on the controlling terminal. A blocking
//! readline (also at a value or confirmation) could outlive the authorization.
use super::{Authorized, Duration, Fail, Instant, Result, SecretString, Zeroizing, MAX_VALUE};
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::termios::{self, InputFlags, LocalFlags, SetArg, SpecialCharacterIndices, Termios};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsFd;

struct Tty {
    file: File,
    saved: Termios,
}

fn failed(_: impl std::fmt::Display) -> Fail {
    Fail::new("Cannot use the controlling terminal for this admin session")
}

impl Tty {
    fn open() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(failed)?;
        let saved = termios::tcgetattr(&file).map_err(failed)?;
        let mut mode = saved.clone();
        mode.input_flags.remove(InputFlags::IXON);
        mode.local_flags.remove(
            LocalFlags::ICANON
                | LocalFlags::ECHO
                | LocalFlags::ECHONL
                | LocalFlags::ISIG
                | LocalFlags::IEXTEN,
        );
        mode.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
        mode.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
        // Discard typeahead across command, secret and review boundaries.
        termios::tcsetattr(&file, SetArg::TCSAFLUSH, &mode).map_err(failed)?;
        Ok(Self { file, saved })
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        let _ = writeln!(self.file);
        let _ = termios::tcsetattr(&self.file, SetArg::TCSAFLUSH, &self.saved);
    }
}

const PROBE: Duration = Duration::from_millis(750);

/// Turn off echo before displaying the prompt. There is no authorization or
/// idle deadline yet. EOF here cannot count as a successful command.
pub(crate) fn secret(label: &str) -> Result<SecretString> {
    edit(None, label, true).map_err(|e| {
        if e.code == 130 {
            e
        } else {
            Fail::new("cannot read the password from the terminal")
        }
    })
}

pub(crate) fn input(
    auth: &Authorized,
    idle: Duration,
    label: &str,
    hidden: bool,
) -> Result<SecretString> {
    edit(Some((auth, idle)), label, hidden)
}

fn edit(
    session: Option<(&Authorized, Duration)>,
    label: &str,
    hidden: bool,
) -> Result<SecretString> {
    let mut tty = Tty::open()?;
    let file = &mut tty.file;
    file.write_all(label.as_bytes()).map_err(failed)?;
    let mut last_input = Instant::now();
    let mut probe = Instant::now() + PROBE;
    let mut line = Zeroizing::new(String::with_capacity(MAX_VALUE));
    let mut cursor = 0;
    let mut escape = Zeroizing::new(Vec::with_capacity(4));
    let mut utf8 = Zeroizing::new(Vec::with_capacity(4));
    loop {
        let now = Instant::now();
        let wait = if let Some((auth, idle)) = session {
            let deadline = last_input + idle;
            if now >= deadline {
                return Err(Fail {
                    code: 124,
                    message: "Admin session ended after idle timeout".into(),
                });
            }
            if now >= probe {
                auth.check((deadline - now).min(Duration::from_secs(5)))?;
                probe = Instant::now() + PROBE;
                continue;
            }
            (deadline.min(probe) - now).as_millis().max(1) as u16
        } else {
            30_000
        };
        let mut fds = [PollFd::new(file.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, wait) {
            Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(failed(e)),
            Ok(_) => {}
        }
        // Recheck elapsed time after suspension, even if input is ready.
        if session.is_some_and(|(_, idle)| last_input.elapsed() >= idle) {
            continue;
        }
        let mut byte = Zeroizing::new([0u8]);
        if file.read(&mut *byte).map_err(failed)? == 0 {
            return Err(Fail::quiet(0));
        }
        last_input = Instant::now();
        let b = byte[0];
        if b == 3 {
            return Err(Fail::quiet(130));
        }
        if b == 4 && line.is_empty() {
            return Err(Fail::quiet(0));
        }
        if b == b'\r' || b == b'\n' {
            if !utf8.is_empty() {
                return Err(Fail::usage("Incomplete UTF-8 input"));
            }
            return Ok(SecretString::new(std::mem::take(&mut *line)));
        }
        let b = if b == 27 || !escape.is_empty() {
            escape.push(b);
            match escape.as_slice() {
                b"\x1b" | b"\x1b[" | b"\x1bO" | b"\x1b[3" => continue,
                b"\x1b[D" => 2, // left
                b"\x1b[C" => 6, // right
                b"\x1b[H" | b"\x1bOH" => 1,
                b"\x1b[F" | b"\x1bOF" => 5,
                b"\x1b[3~" => 4, // delete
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
                    file.write_all(&utf8).map_err(failed)?;
                }
                utf8.clear();
                if append {
                    continue;
                }
            }
            _ => continue,
        }
        if !hidden {
            let prompt = label.rsplit('\n').next().unwrap_or_default();
            write!(file, "\r\x1b[2K{prompt}{}", line.as_str()).map_err(failed)?;
            let back = line[cursor..].chars().count();
            if back > 0 {
                write!(file, "\x1b[{back}D").map_err(failed)?;
            }
        }
    }
}
