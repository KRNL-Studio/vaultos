//! Masks secret values in a stream of output, as `vaultos run` and `run_with_secrets` print
//! a program's output. A value split across two reads is still masked: the end of a read
//! that could begin a value is held until the next one shows it is not. A value already
//! complete is masked at once, except when a short value needs a closing token boundary.

use zeroize::Zeroizing;

pub const MASK: &[u8] = b"<concealed by VaultOS>";

/// Below this many bytes, mask whole tokens only. The owner's restricted run scope
/// still withholds these values since it cannot rely on token boundaries.
pub const MIN_LEN: usize = 4;

/// Masking a single space or line break would make terminal output unreadable.
pub fn maskable(value: &str) -> bool {
    value.len() >= MIN_LEN || !value.trim().is_empty()
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Decode just the next character for boundary checks. Hold an incomplete
/// character across reads. Invalid bytes delimit words and pass through verbatim.
fn next_char(bytes: &[u8], last: bool) -> Option<(char, usize)> {
    let width = match *bytes.first()? {
        b @ 0..=0x7f => return Some((char::from(b), 1)),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Some((char::REPLACEMENT_CHARACTER, 1)),
    };
    match std::str::from_utf8(&bytes[..width.min(bytes.len())]) {
        Ok(s) => Some((s.chars().next()?, width)),
        Err(e) if !last && e.error_len().is_none() => None,
        Err(_) => Some((char::REPLACEMENT_CHARACTER, 1)),
    }
}

#[derive(Clone, Copy, Default)]
enum Escape {
    #[default]
    Text,
    Esc,
    Csi,
}

/// Track ANSI control sequences even when split across reads. A CSI final
/// byte (e.g. the 'm' in ESC [ 1 m) separates tokens like punctuation.
#[derive(Clone, Default)]
struct Boundary {
    after_word: bool,
    escape: Escape,
}

impl Boundary {
    fn consume(&mut self, c: char) {
        self.after_word = word(c);
        self.escape = match (self.escape, c) {
            (_, '\x1b') => Escape::Esc,
            (Escape::Esc, '[') | (Escape::Csi, ' '..='?') => Escape::Csi,
            (Escape::Csi, '@'..='~') => {
                self.after_word = false;
                Escape::Text
            }
            _ => Escape::Text,
        };
    }
}

#[derive(Clone)]
pub struct Masker {
    /// Longest first, so a value that contains another is masked whole.
    needles: Vec<Zeroizing<String>>,
    pending: Zeroizing<Vec<u8>>,
    /// The mask for a value at the start of `pending` is already out; held because a longer
    /// value could still begin there, which would be masked the same way.
    masked: bool,
    before: Boundary,
}

impl std::fmt::Debug for Masker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masker")
            .field("values", &self.needles.len())
            .finish_non_exhaustive()
    }
}

impl Masker {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Masker {
        let mut needles: Vec<Zeroizing<String>> = values
            .into_iter()
            .filter(|v| maskable(v))
            .map(|v| Zeroizing::new(v.to_owned()))
            .collect();
        needles.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_str().cmp(b.as_str()))
        });
        needles.dedup_by(|a, b| a.as_str() == b.as_str());
        Masker {
            needles,
            pending: Zeroizing::new(Vec::new()),
            masked: false,
            before: Boundary::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Takes the next read and returns what can be shown so far.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// Returns everything still held, at the end of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    fn drain(&mut self, last: bool) -> Vec<u8> {
        let buf = &self.pending;
        let tokens = self.needles.last().is_some_and(|n| n.len() < MIN_LEN);
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        let mut masked = false;
        while i < buf.len() {
            let rest = &buf[i..];
            // A match can be complete even if an earlier (longer) candidate needs
            // more input. Only a word character at a short value's edge needs
            // a boundary there. Punctuation in the value is itself a delimiter.
            let mut hold = false;
            let mut found = None;
            for n in &self.needles {
                if n.as_bytes()[0] != rest[0] {
                    continue;
                }
                let short = n.len() < MIN_LEN;
                if short && self.before.after_word && n.chars().next().is_some_and(word) {
                    continue;
                }
                if rest.len() < n.len() {
                    hold |= !last && n.as_bytes().starts_with(rest);
                } else if rest.starts_with(n.as_bytes()) {
                    if short && n.chars().next_back().is_some_and(word) {
                        match next_char(&rest[n.len()..], last) {
                            None if !last => {
                                hold = true;
                                continue;
                            }
                            Some((c, _)) if word(c) => continue,
                            _ => {}
                        }
                    }
                    found = Some(n);
                    break;
                }
            }
            if found.is_some() && !(i == 0 && self.masked) {
                out.extend_from_slice(MASK);
            }
            // Hold while a longer value could still begin here, so the longest one is masked
            // however the output was cut into reads.
            if hold {
                masked = found.is_some();
                break;
            }
            if let Some(n) = found {
                if tokens {
                    for c in n.chars() {
                        self.before.consume(c);
                    }
                }
                i += n.len();
            } else if tokens {
                let Some((c, width)) = next_char(rest, last) else {
                    break;
                };
                self.before.consume(c);
                out.extend_from_slice(&rest[..width]);
                i += width;
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        let held = Zeroizing::new(self.pending[i..].to_vec());
        self.pending = held;
        self.masked = masked;
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;

    fn run(values: &[&str], chunks: &[&str]) -> String {
        let mut m = Masker::new(values.iter().copied());
        let mut out = Vec::new();
        for c in chunks {
            out.extend(m.push(c.as_bytes()));
        }
        out.extend(m.finish());
        String::from_utf8(out).unwrap()
    }

    fn check_chunks(values: &[&str], text: &[u8], expected: &[u8]) {
        for step in 1..=text.len() {
            let mut masker = Masker::new(values.iter().copied());
            let mut out = Vec::new();
            for chunk in text.chunks(step) {
                out.extend(masker.push(chunk));
            }
            out.extend(masker.finish());
            assert_eq!(out, expected, "chunk size {step}");
        }
    }

    #[test]
    fn masks_values_across_reads() {
        let m = "<concealed by VaultOS>";
        assert_eq!(
            run(&["synthetic-secret"], &["key=synthetic-secret\n"]),
            format!("key={m}\n")
        );
        assert_eq!(
            run(&["synthetic-secret"], &["key=synth", "etic-sec", "ret!"]),
            format!("key={m}!")
        );
        assert_eq!(run(&["synthetic-secret"], &["synth", "esis"]), "synthesis");
        assert_eq!(
            run(&["synthetic-secret"], &["ends with synth"]),
            "ends with synth"
        );
        assert_eq!(run(&["abc"], &["abc"]), m);
        assert_eq!(
            run(&["secret", "secret-longer"], &["a secret-longer b secret"]),
            format!("a {m} b {m}")
        );
    }

    #[test]
    fn short_tokens_need_both_boundaries_even_across_reads() {
        let m = "<concealed by VaultOS>";
        let values = ["x", "42", "abc", "é", "abc-long", "abcde"];
        let text = "x: 42,'abc' é\nextra x2 _x 421 prefix42 abc_ élan abc-long abcde! abc";
        let expected =
            format!("{m}: {m},'{m}' {m}\nextra x2 _x 421 prefix42 abc_ élan {m} {m}! {m}");
        check_chunks(&values, text.as_bytes(), expected.as_bytes());
        assert_eq!(run(&["", " ", "\n"], &["a b\n"]), "a b\n");
        assert_eq!(run(&["ab", "ab!"], &["ab!", "c"]), format!("{m}c"));
        assert_eq!(run(&["ab", "ab!"], &["ab!", " "]), format!("{m} "));
    }

    #[test]
    fn punctuation_in_the_value_only_needs_a_boundary_at_its_word_edge() {
        let m = "<concealed by VaultOS>";
        check_chunks(
            &["ab", "ab!", "!xy", "é!"],
            "ab!c ab! c!xy !xy abcd grab! !xyz é!z été!".as_bytes(),
            format!("{m}c {m} c{m} {m} abcd grab! !xyz {m}z été!").as_bytes(),
        );
    }

    #[test]
    fn unicode_punctuation_and_ansi_sequences_delimit_short_values() {
        let m = "<concealed by VaultOS>";
        let text = "\x1b[1m42\x1b[0m \x1b[38;5;17m42 “42” PIN：42 42💡42 (42) \
                    a42b _42 42_ é42 42猫 𝟙42 42𝟙 [1m42";
        let expected = format!(
            "\x1b[1m{m}\x1b[0m \x1b[38;5;17m{m} “{m}” PIN：{m} {m}💡{m} ({m}) \
                    a42b _42 42_ é42 42猫 𝟙42 42𝟙 [1m42"
        );
        check_chunks(&["42"], text.as_bytes(), expected.as_bytes());
    }

    #[test]
    fn invalid_or_incomplete_utf8_is_preserved_around_matches() {
        check_chunks(
            &["42"],
            b"\xff42\xf0\x9f!42\xe2\x80",
            b"\xff<concealed by VaultOS>\xf0\x9f!<concealed by VaultOS>\xe2\x80",
        );
    }

    #[test]
    fn masks_the_longest_value_however_the_output_is_read() {
        let m = "<concealed by VaultOS>";
        let values = ["0000", "00000"];
        let whole = run(&values, &["00000000!"]);
        assert_eq!(whole, format!("{m}000!"));
        let bytes: Vec<String> = "00000000!".chars().map(String::from).collect();
        let bytes: Vec<&str> = bytes.iter().map(String::as_str).collect();
        assert_eq!(run(&values, &bytes), whole);
    }

    #[test]
    fn shows_a_complete_value_without_waiting_for_more() {
        let m = "<concealed by VaultOS>";
        let mut masker = Masker::new(["abcd", "abcde"]);
        assert_eq!(
            masker.push(b"abcd"),
            m.as_bytes(),
            "not held for a longer value"
        );
        assert_eq!(masker.push(b"e!"), b"!", "the longer value is masked once");
        assert_eq!(masker.finish(), b"");
        let mut masker = Masker::new(["abcd", "abcde"]);
        assert_eq!(masker.push(b"abcd"), m.as_bytes());
        assert_eq!(masker.push(b"x"), b"x");
        let mut masker = Masker::new(["abcd", "abcde"]);
        assert_eq!(masker.push(b"abcd"), m.as_bytes());
        assert_eq!(masker.finish(), b"");
        assert_eq!(
            masker.push(b"\xe2\x80"),
            b"\xe2\x80",
            "no short values to check"
        );
    }
}
