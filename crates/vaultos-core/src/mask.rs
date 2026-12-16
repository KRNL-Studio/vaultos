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

// Keep identifiers (including UTF-8 text) intact when looking for short values.
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii()
}

#[derive(Clone)]
pub struct Masker {
    /// Longest first, so a value that contains another is masked whole.
    needles: Vec<Zeroizing<Vec<u8>>>,
    pending: Zeroizing<Vec<u8>>,
    /// The mask for a value at the start of `pending` is already out; held because a longer
    /// value could still begin there, which would be masked the same way.
    masked: bool,
    /// Whether the byte immediately before `pending` belongs to a word.
    after_word: bool,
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
        let mut needles: Vec<Zeroizing<Vec<u8>>> = values
            .into_iter()
            .filter(|v| maskable(v))
            .map(|v| Zeroizing::new(v.as_bytes().to_vec()))
            .collect();
        needles.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_slice().cmp(b.as_slice()))
        });
        needles.dedup_by(|a, b| a.as_slice() == b.as_slice());
        Masker {
            needles,
            pending: Zeroizing::new(Vec::new()),
            masked: false,
            after_word: false,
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
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        let mut masked = false;
        while i < buf.len() {
            let rest = &buf[i..];
            // A match can be complete even if an earlier (longer) candidate needs
            // more input. Short matches also need to see the byte on their right.
            let mut hold = false;
            let mut found = None;
            for n in &self.needles {
                let short = n.len() < MIN_LEN;
                if short && self.after_word {
                    continue;
                }
                if rest.len() < n.len() {
                    hold |= !last && n.starts_with(rest);
                } else if rest.starts_with(n.as_slice()) {
                    if short {
                        match rest.get(n.len()) {
                            None if !last => {
                                hold = true;
                                continue;
                            }
                            Some(&b) if word(b) => continue,
                            _ => {}
                        }
                    }
                    found = Some(n.len());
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
            match found {
                Some(len) => i += len,
                None => {
                    out.push(buf[i]);
                    i += 1;
                }
            }
            self.after_word = word(buf[i - 1]);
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
        for step in 1..=text.len() {
            let mut masker = Masker::new(values);
            let mut out = Vec::new();
            for chunk in text.as_bytes().chunks(step) {
                out.extend(masker.push(chunk));
            }
            out.extend(masker.finish());
            assert!(out == expected.as_bytes(), "chunk size {step}");
        }
        assert_eq!(run(&["", " ", "\n"], &["a b\n"]), "a b\n");
        assert_eq!(run(&["ab", "ab!"], &["ab!", "c"]), format!("{m}!c"));
        assert_eq!(run(&["ab", "ab!"], &["ab!", " "]), format!("{m} "));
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
    }
}
