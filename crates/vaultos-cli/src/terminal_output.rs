//! Keep terminal controls and invisible formatting out of reviews, diagnostics
//! and JSON. JSON escapes preserve the original strings for machine readers.
use std::borrow::Cow;
use std::fmt::Write;

fn dangerous(c: char) -> bool {
    c.is_control()
        || (!c.is_ascii()
            && (c.is_whitespace()
                || c.escape_debug().next() == Some('\\')
                // Invisible spacing letters that Unicode categorizes as printable.
                || matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{2800}')))
}

fn escape(text: &str, formatted: bool) -> Cow<'_, str> {
    let mut out = String::new();
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if (formatted && c == '\n') || !dangerous(c) {
            continue;
        }
        out.push_str(&text[start..i]);
        for unit in c.encode_utf16(&mut [0; 2]) {
            let _ = write!(out, "\\u{unit:04x}");
        }
        start = i + c.len_utf8();
    }
    if start == 0 {
        Cow::Borrowed(text)
    } else {
        out.push_str(&text[start..]);
        Cow::Owned(out)
    }
}

/// Untrusted text, including paths, errors and the editor's visible input.
pub fn text(s: &str) -> Cow<'_, str> {
    escape(s, false)
}

/// Only use on serialized JSON. Literal line breaks are from the pretty
/// printer. Newlines in the data are already escaped by serde_json.
pub fn json(s: &str) -> Cow<'_, str> {
    escape(s, true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn unicode_controls_are_visible_and_json_is_lossless() {
        let s = "正常 \u{9b}2J\u{7f}\u{ad}\u{61c}\u{2028}\u{202e}\u{200d}\u{2066}\u{feff}\u{e0001}\u{3164}\u{34f}";
        let encoded = serde_json::to_string_pretty(&[s]).expect("JSON");
        let visible = super::json(&encoded);
        assert!(visible.contains("正常 "));
        assert!(visible
            .split_once("正常 ")
            .expect("visible label")
            .1
            .is_ascii());
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&visible).expect("round-trip"),
            [s]
        );
        assert_eq!(
            super::text("a\nb\r\t\u{1b}"),
            "a\\u000ab\\u000d\\u0009\\u001b"
        );
    }
}
