//! Text renderings the gateway's messages and wire formats share.
//!
//! - [`quote`] / [`quote_list`]: values inside human-readable messages,
//!   `'admin'` and `['a', 'b']`.
//! - [`json_spaced`] and friends: JSON with `", "` / `": "` separators and
//!   `\uXXXX` escapes. These byte formats are contracts of their own: the
//!   routing snapshot's `config_hash` is the sha256 of [`json_sorted`], the
//!   compliance export's digest covers [`json_spaced_utf8`] rows, and the
//!   token estimator sizes tool schemas by [`json_spaced`]. Changing a byte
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
pub fn utc_timestamp(ts: jiff::Timestamp) -> String {
    if ts.subsec_microsecond() == 0 {
        ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        ts.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

/// An instant as RFC 3339 with a `+00:00` offset and the fraction in groups
/// of three digits only when nonzero (`2026-09-02T10:00:00+00:00`,
/// `2026-09-02T10:00:00.120+00:00`): the text earlier releases wrote with
/// chrono's `to_rfc3339`, kept byte for byte because it is stored and
/// compared as text.
pub fn rfc3339(ts: jiff::Timestamp) -> String {
    let nanos = ts.subsec_nanosecond();
    let format = if nanos == 0 {
        "%Y-%m-%dT%H:%M:%S+00:00"
    } else if nanos % 1_000_000 == 0 {
        "%Y-%m-%dT%H:%M:%S%.3f+00:00"
    } else if nanos % 1_000 == 0 {
        "%Y-%m-%dT%H:%M:%S%.6f+00:00"
    } else {
        "%Y-%m-%dT%H:%M:%S%.9f+00:00"
    };
    ts.strftime(format).to_string()
}

/// An instant as RFC 3339 in UTC with exactly three fraction digits and `Z`
/// (`2026-09-02T10:00:00.120Z`).
pub fn rfc3339_millis_z(ts: jiff::Timestamp) -> String {
    ts.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Parse an RFC 3339 instant: `YYYY-MM-DD`, `T` (either case) or a space,
/// `HH:MM:SS`, an optional fraction, then `Z` (either case) or `±HH:MM`.
/// Stricter than jiff's own parser, which also takes ISO 8601 forms (no
/// seconds, `±HH` offsets, basic format, `[zone]` annotations) that this
/// gateway has never accepted.
pub fn parse_rfc3339(text: &str) -> Option<jiff::Timestamp> {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        b.get(range)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let shape = b.len() >= 20
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && matches!(b[10], b'T' | b't' | b' ')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !shape {
        return None;
    }
    let mut i = 19;
    if b[i] == b'.' {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let offset = &b[i..];
    let offset_ok = matches!(offset, [b'Z' | b'z'])
        || (offset.len() == 6
            && matches!(offset[0], b'+' | b'-')
            && offset[1..3].iter().all(u8::is_ascii_digit)
            && offset[3] == b':'
            && offset[4..6].iter().all(u8::is_ascii_digit));
    if !offset_ok {
        return None;
    }
    text.parse().ok()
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
        let ts: jiff::Timestamp = "2026-09-02T10:00:00Z".parse().unwrap();
        assert_eq!(utc_timestamp(ts), "2026-09-02T10:00:00Z");
        let micros = ts + jiff::SignedDuration::from_micros(123_456);
        assert_eq!(utc_timestamp(micros), "2026-09-02T10:00:00.123456Z");
        // Sub-microsecond digits are truncated, never rounded up.
        let nanos = micros + jiff::SignedDuration::from_nanos(999);
        assert_eq!(utc_timestamp(nanos), "2026-09-02T10:00:00.123456Z");
        let only_nanos = ts + jiff::SignedDuration::from_nanos(999);
        assert_eq!(utc_timestamp(only_nanos), "2026-09-02T10:00:00Z");
    }

    #[test]
    fn rfc3339_matches_the_text_earlier_releases_wrote() {
        let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
        // Expected values are chrono's `to_rfc3339` output.
        assert_eq!(
            rfc3339(at("2026-09-02T10:00:00Z")),
            "2026-09-02T10:00:00+00:00"
        );
        assert_eq!(
            rfc3339(at("2026-09-02T10:00:00.12Z")),
            "2026-09-02T10:00:00.120+00:00"
        );
        assert_eq!(
            rfc3339(at("2026-09-02T10:00:00.1234Z")),
            "2026-09-02T10:00:00.123400+00:00"
        );
        assert_eq!(
            rfc3339(at("2026-09-02T10:00:00.123456789Z")),
            "2026-09-02T10:00:00.123456789+00:00"
        );
        assert_eq!(
            rfc3339(at("1969-12-31T23:59:59.5Z")),
            "1969-12-31T23:59:59.500+00:00"
        );
        assert_eq!(
            rfc3339_millis_z(at("2026-09-02T10:00:00.123456789Z")),
            "2026-09-02T10:00:00.123Z"
        );
        assert_eq!(
            rfc3339_millis_z(at("2026-09-02T10:00:00Z")),
            "2026-09-02T10:00:00.000Z"
        );
    }

    #[test]
    fn rfc3339_parsing_is_strict() {
        let ok = |s: &str| parse_rfc3339(s).map(|t| t.to_string());
        assert_eq!(ok("2026-09-02T10:00:00Z").unwrap(), "2026-09-02T10:00:00Z");
        assert_eq!(
            ok("2026-09-02t10:00:00.5+02:00").unwrap(),
            "2026-09-02T08:00:00.5Z"
        );
        assert_eq!(ok("2026-09-02 10:00:00z").unwrap(), "2026-09-02T10:00:00Z");
        assert_eq!(
            ok("2026-09-02T10:00:00-00:00").unwrap(),
            "2026-09-02T10:00:00Z"
        );
        // ISO 8601 forms jiff would take on its own.
        for text in [
            "2026-09-02T10:00Z",
            "2026-09-02T10:00:00+02",
            "20260902T100000Z",
            "2026-09-02T10:00:00+02:00[Europe/Berlin]",
            "2026-09-02T10:00:00",
            "2026-09-02T10:00:00.Z",
            "2026-09-02T10:00:00+0200",
            "2026-09-02T10:00:00 Z",
            "2026-13-02T10:00:00Z",
            "",
        ] {
            assert_eq!(parse_rfc3339(text), None, "{text}");
        }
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
