//! Text renderings the gateway's messages and wire formats share.
//!
//! - [`quote`] / [`quote_list`]: values inside human-readable messages,
//!   `'admin'` and `['a', 'b']`.
//! - [`json_spaced`] and friends: JSON with `", "` / `": "` separators and
//!   `\uXXXX` escapes. These byte formats are contracts of their own: the
//!   routing snapshot's `config_hash` is the sha256 of [`json_sorted`], the
//!   compliance export's digest covers [`json_spaced_utf8`] rows, and the
//!   token estimator sizes tool schemas by [`json_spaced_len`]. Changing a byte
//!   changes those values.
//! - [`utc_timestamp`]: every instant the API returns.
//! - [`float_text`]: a float in messages and in the canonical JSON.

/// A value quoted for a message: `'admin'`. Backslashes, quotes and control
/// characters are escaped so the quoted text cannot be misread or break a
/// log line.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Remove `\0`, which Postgres refuses in a text value.
pub fn strip_nul(text: &mut String) {
    if text.contains('\0') {
        text.retain(|c| c != '\0');
    }
}

/// A list of values quoted for a message: `['a', 'b']`.
pub fn quote_list<S: AsRef<str>>(items: &[S]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| quote(item.as_ref())).collect();
    format!("[{}]", quoted.join(", "))
}

/// JSON with `", "` / `": "` separators and every character outside
/// printable ASCII as `\uXXXX` (astral planes as surrogate pairs). Object
/// keys keep the document's order (serde_json's `preserve_order`).
pub fn json_spaced(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json(value, &mut out, true);
    out
}

/// The length of [`json_spaced`]'s text without building it. The token
/// estimator sizes every tool schema of a request with this, on the request
/// path, where rendering the text only to measure it is all allocation.
pub fn json_spaced_len(value: &serde_json::Value) -> usize {
    // `", "` between entries, inside one pair of brackets.
    let framing = |entries: usize| 2 + 2 * entries.saturating_sub(1);
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(true) => 4,
        serde_json::Value::Bool(false) => 5,
        serde_json::Value::Number(n) => display_len(n),
        serde_json::Value::String(s) => json_str_len(s),
        serde_json::Value::Array(items) => {
            framing(items.len()) + items.iter().map(json_spaced_len).sum::<usize>()
        }
        serde_json::Value::Object(map) => {
            framing(map.len())
                + map
                    .iter()
                    .map(|(key, val)| json_str_len(key) + 2 + json_spaced_len(val))
                    .sum::<usize>()
        }
    }
}

/// The character count of `serde_json::Value::to_string()` (compact JSON,
/// raw UTF-8 for non-ASCII) without building the string.
pub fn json_compact_utf8_char_len(value: &serde_json::Value) -> usize {
    let framing = |entries: usize| 2 + entries.saturating_sub(1);
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(true) => 4,
        serde_json::Value::Bool(false) => 5,
        serde_json::Value::Number(n) => display_len(n),
        serde_json::Value::String(s) => json_compact_str_char_len(s),
        serde_json::Value::Array(items) => {
            framing(items.len()) + items.iter().map(json_compact_utf8_char_len).sum::<usize>()
        }
        serde_json::Value::Object(map) => {
            framing(map.len())
                + map
                    .iter()
                    .map(|(key, val)| {
                        json_compact_str_char_len(key) + 1 + json_compact_utf8_char_len(val)
                    })
                    .sum::<usize>()
        }
    }
}

/// The formatted byte length of a `Display` value without allocating.
fn display_len(value: impl std::fmt::Display) -> usize {
    struct Counter(usize);
    impl std::fmt::Write for Counter {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 += s.len();
            Ok(())
        }
    }
    let mut counter = Counter(0);
    let _ = std::fmt::write(&mut counter, format_args!("{value}"));
    counter.0
}

/// The length [`write_json_str`] writes for `s` with `ascii` on.
fn json_str_len(s: &str) -> usize {
    2 + s
        .chars()
        .map(|ch| match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            ' '..='~' => 1,
            _ if ch as u32 > 0xffff => 12,
            _ => 6,
        })
        .sum::<usize>()
}

/// The character count `serde_json` writes for a JSON string literal.
fn json_compact_str_char_len(s: &str) -> usize {
    2 + s
        .chars()
        .map(|ch| match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            '\u{0}'..='\u{1f}' => 6,
            _ => 1,
        })
        .sum::<usize>()
}

/// [`json_spaced`], but non-ASCII written as UTF-8 (C0 controls are still
/// escaped). The compliance export's rows use this; its trailer uses
/// [`json_spaced`].
pub fn json_spaced_utf8(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json(value, &mut out, false);
    out
}

/// [`json_spaced`] with object keys in code-point order at every level and
/// floats as [`float_text`]: the canonical rendering `config_hash` is the
/// sha256 of.
pub fn json_sorted(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json_sorted(value, &mut out);
    out
}

fn write_json_sorted(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Number(n) if n.is_f64() => {
            out.push_str(&float_text(n.as_f64().expect("f64")));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_sorted(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_str(key, out, true);
                out.push_str(": ");
                write_json_sorted(&map[key], out);
            }
            out.push('}');
        }
        other => write_json(other, out, true),
    }
}

/// Two-space indented JSON, the admin CLI's output: `,` + newline between
/// items, `: ` after keys, `\uXXXX` escapes, an empty container on one line
/// (`{}`, `[]`).
pub fn json_indent(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json_indent(value, &mut out, 0);
    out
}

fn write_json_indent(value: &serde_json::Value, out: &mut String, depth: usize) {
    let pad = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    match value {
        serde_json::Value::Array(items) if !items.is_empty() => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(out, depth + 1);
                write_json_indent(item, out, depth + 1);
            }
            pad(out, depth);
            out.push(']');
        }
        serde_json::Value::Object(map) if !map.is_empty() => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(out, depth + 1);
                write_json_str(key, out, true);
                out.push_str(": ");
                write_json_indent(val, out, depth + 1);
            }
            pad(out, depth);
            out.push('}');
        }
        other => write_json(other, out, true),
    }
}

fn write_json(value: &serde_json::Value, out: &mut String, ascii: bool) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => write_json_str(s, out, ascii),
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json(item, out, ascii);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_str(key, out, ascii);
                out.push_str(": ");
                write_json(val, out, ascii);
            }
            out.push('}');
        }
    }
}

/// One JSON string: the short escapes (`\n`, `\t`, …), then `\uXXXX` for
/// every character outside printable ASCII (`0x20..=0x7e`) — or, with
/// `ascii` off, only for the C0 controls — astral planes as a surrogate pair.
fn write_json_str(s: &str, out: &mut String, ascii: bool) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ if !ascii && ch >= '\u{7f}' => out.push(ch),
            _ => {
                let cp = ch as u32;
                if cp > 0xffff {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                } else {
                    out.push_str(&format!("\\u{cp:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// An instant as the API returns it: RFC 3339 in UTC with `Z`, the
/// microseconds only when nonzero (`2026-09-02T10:00:00Z`,
/// `2026-09-02T10:00:00.123456Z`).
pub fn utc_timestamp(ts: chrono::DateTime<chrono::Utc>) -> String {
    if ts.timestamp_subsec_micros() == 0 {
        ts.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

/// A float as text: the shortest digits that read back exactly, integral
/// values with `.0`, and outside `[1e-4, 1e16)` the exponent form with an
/// explicit sign and at least two digits (`1e-05`, `1.5e+16`); `inf`, `nan`.
/// [`json_sorted`] writes floats this way, so `config_hash` depends on it.
pub fn float_text(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let abs = f.abs();
    if !(1e-4..1e16).contains(&abs) {
        let sci = format!("{f:e}"); // Rust: "1.5e2", "1e-5"
        let (mantissa, e) = sci.split_once('e').expect("scientific form");
        let exponent: i32 = e.parse().expect("exponent");
        format!("{mantissa}e{exponent:+03}")
    } else {
        let plain = format!("{f}");
        if plain.contains('.') || plain.contains('e') || plain.contains("inf") {
            plain
        } else {
            format!("{plain}.0")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_spaced_escapes_non_ascii() {
        let schema = serde_json::json!({
            "name": "get_weather",
            "description": "Wetter für München",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}
        });
        let rendered = json_spaced(&schema);
        assert_eq!(
            rendered,
            "{\"name\": \"get_weather\", \"description\": \"Wetter f\\u00fcr M\\u00fcnchen\", \
             \"parameters\": {\"type\": \"object\", \"properties\": {\"city\": {\"type\": \"string\"}}}}"
        );
        // The length is what the token estimator actually consumes.
        assert_eq!(rendered.chars().count(), 148);
    }

    #[test]
    fn json_spaced_len_is_the_rendered_length() {
        for value in [
            serde_json::json!(null),
            serde_json::json!([true, false, null]),
            serde_json::json!([0, -17, 1.5, 1e300, u64::MAX]),
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!([[], {}, [1], {"a": []}]),
            serde_json::json!("quote \" slash \\ \n\r\t\u{8}\u{c} \u{1} \u{7f} é 日本 😀"),
            serde_json::json!({"ключ \"k\"": {"b": [1, "x", {"c": null}]}, "z": "ü"}),
        ] {
            assert_eq!(
                json_spaced_len(&value),
                json_spaced(&value).len(),
                "{value}"
            );
            assert_eq!(
                json_compact_utf8_char_len(&value),
                value.to_string().chars().count(),
                "{value}"
            );
        }
    }

    #[test]
    fn json_indent_uses_two_spaces() {
        let value = serde_json::json!({
            "dir": "/app/config", "writable": true, "files": [{"name": "a.yaml", "lines": 3}],
            "empty": {}, "none": [], "n": null, "ü": "ü"
        });
        assert_eq!(
            json_indent(&value),
            "{\n  \"dir\": \"/app/config\",\n  \"writable\": true,\n  \"files\": [\n    {\n      \
             \"name\": \"a.yaml\",\n      \"lines\": 3\n    }\n  ],\n  \"empty\": {},\n  \"none\": [],\n  \
             \"n\": null,\n  \"\\u00fc\": \"\\u00fc\"\n}"
        );
        assert_eq!(json_indent(&serde_json::json!(true)), "true");
    }

    #[test]
    fn json_spaced_escapes_controls_and_astral_pairs() {
        let value = serde_json::json!({
            "a": "tab\ttext",
            "b": [1, 2.5, true, null],
            "c": "emoji 😀",
        });
        let rendered = json_spaced(&value);
        assert_eq!(
            rendered,
            "{\"a\": \"tab\\ttext\", \"b\": [1, 2.5, true, null], \"c\": \"emoji \\ud83d\\ude00\"}"
        );
        assert_eq!(rendered.chars().count(), 72);
    }

    #[test]
    fn json_spaced_utf8_escapes_controls_but_leaves_del_literal() {
        // C0 controls are still `\uXXXX`; DEL (0x7f), astral and other
        // non-ASCII characters stay raw.
        let value = serde_json::json!({"a": "\u{1}\u{1f}\u{7f}", "b": "emoji 😀"});
        assert_eq!(
            json_spaced_utf8(&value),
            "{\"a\": \"\\u0001\\u001f\u{7f}\", \"b\": \"emoji 😀\"}"
        );
    }

    #[test]
    fn quote_escapes_what_could_be_misread() {
        assert_eq!(quote("admin"), "'admin'");
        assert_eq!(quote(""), "''");
        assert_eq!(quote("it's"), "'it\\'s'");
        assert_eq!(quote("a\\b"), "'a\\\\b'");
        assert_eq!(quote("line\nbreak"), "'line\\nbreak'");
        assert_eq!(quote("Grüße"), "'Grüße'");
    }

    #[test]
    fn lists_quote_each_item() {
        assert_eq!(quote_list::<String>(&[]), "[]");
        assert_eq!(quote_list(&["a".to_owned(), "b".to_owned()]), "['a', 'b']");
        assert_eq!(quote_list(&["x"]), "['x']");
    }

    #[test]
    fn timestamps_are_utc_with_z() {
        use chrono::TimeZone;
        let ts = chrono::Utc.with_ymd_and_hms(2026, 9, 2, 10, 0, 0).unwrap();
        assert_eq!(utc_timestamp(ts), "2026-09-02T10:00:00Z");
        let micros = ts + chrono::Duration::microseconds(123_456);
        assert_eq!(utc_timestamp(micros), "2026-09-02T10:00:00.123456Z");
    }

    #[test]
    fn floats() {
        assert_eq!(float_text(1.0), "1.0");
        assert_eq!(float_text(0.0025), "0.0025");
        assert_eq!(float_text(1e-5), "1e-05");
        assert_eq!(float_text(1e16), "1e+16");
        assert_eq!(float_text(11.0), "11.0");
        assert_eq!(float_text(f64::INFINITY), "inf");
    }
}
