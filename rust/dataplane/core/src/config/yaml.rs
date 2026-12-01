//! YAML parsing with YAML 1.1 semantics.
//!
//! The config is YAML 1.1, and the parsed *values* — not the text — are what
//! the schema validates. A YAML 1.2 parser disagrees with 1.1 on exactly the
//! things operators write: ``yes``/``no``/``on``/``off`` are booleans,
//! ``0777`` is octal, ``1_000`` is 1000, ``1:30`` is 90, an unsigned exponent
//! (``1e5``) is a *string*, and a bare ISO date is a date. So this module
//! parses through `yaml-rust2`'s event stream (which preserves each scalar's
//! quoting style) and resolves plain scalars with the YAML 1.1 resolver
//! table, quoted scalars always as strings.
//!
//! Parse-*error* texts come from the parser; a document that does not parse
//! is rejected, which is what the fail-closed rule needs.

use std::collections::HashMap;

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::TScalarStyle;

/// A parsed YAML value. Mapping keys stay general values (a non-string key is
/// a config error, and the message names it).
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// A plain scalar YAML 1.1 resolves to a date (`2024-01-30`), as written.
    Date(String),
    /// A plain scalar YAML 1.1 resolves to a timestamp, as written (what the
    /// emitter writes back).
    DateTime {
        text: String,
    },
    Str(String),
    /// ``!!binary``: raw bytes.
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Vec<(Value, Value)>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&Vec<(Value, Value)>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut Vec<(Value, Value)>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&Vec<Value>> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }

    /// This mapping's entry for a string key, in document order.
    pub fn get<'a>(dict: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
        dict.iter()
            .find(|(k, _)| matches!(k, Value::Str(s) if s == key))
            .map(|(_, v)| v)
    }

    pub fn get_mut<'a>(dict: &'a mut [(Value, Value)], key: &str) -> Option<&'a mut Value> {
        dict.iter_mut()
            .find(|(k, _)| matches!(k, Value::Str(s) if s == key))
            .map(|(_, v)| v)
    }

    /// Equality of parsed documents: mapping order is irrelevant, and numbers
    /// compare by value.
    pub fn loose_eq(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Dict(x), Value::Dict(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                x.iter().all(|(k, v)| {
                    Value::get(y, k.as_str().unwrap_or_default())
                        .is_some_and(|other| Value::loose_eq(v, other))
                        || y.iter().any(|(k2, v2)| k2 == k && Value::loose_eq(v, v2))
                })
            }
            (Value::List(x), Value::List(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(a, b)| Value::loose_eq(a, b))
            }
            // By value: `30 == 30.0` and `true == 1` hold, NaN differs from
            // itself.
            (x, y) if Self::numeric(x) && Self::numeric(y) => Self::num(x) == Self::num(y),
            _ => a == b,
        }
    }

    /// Whether the value compares as a number (a boolean counts as 0 / 1).
    fn numeric(v: &Value) -> bool {
        matches!(v, Value::Int(_) | Value::Float(_) | Value::Bool(_))
    }

    fn num(v: &Value) -> Option<f64> {
        match v {
            Value::Int(i) => Some(*i as f64),
            Value::Float(f) => Some(*f),
            Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            _ => None,
        }
    }
}

/// Parse one YAML document. Errors are failures of the load itself (syntax,
/// multiple documents, a non-scalar alias target), not schema violations; the
/// message comes from the parser.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut loader = Loader::default();
    let mut parser = Parser::new_from_str(text);
    parser.load(&mut loader, true).map_err(|e| e.to_string())?;
    if let Some(err) = loader.error.take() {
        return Err(err);
    }
    if loader.documents > 1 {
        return Err("expected a single document in the stream".to_string());
    }
    // An empty stream is an empty mapping.
    Ok(loader.root.take().unwrap_or(Value::Dict(Vec::new())))
}

#[derive(Default)]
struct Loader {
    root: Option<Value>,
    documents: usize,
    error: Option<String>,
    stack: Vec<Frame>,
    anchors: HashMap<usize, Value>,
}

enum Frame {
    Seq(usize, Vec<Value>),
    /// A mapping under construction: anchor id, explicit entries, a pending
    /// key (with whether it is a plain `<<` merge key), and the merge
    /// sources collected so far.
    Map(
        usize,
        Vec<(Value, Value)>,
        Option<(Value, bool)>,
        Vec<Value>,
    ),
}

/// A repeated key keeps its position and takes the new value — the loader builds
/// a plain dict by assignment.
fn upsert(entries: &mut Vec<(Value, Value)>, key: Value, value: Value) {
    match entries.iter_mut().position(|(k, _)| *k == key) {
        Some(index) => entries[index].1 = value,
        None => entries.push((key, value)),
    }
}

impl MarkedEventReceiver for Loader {
    fn on_event(&mut self, event: Event, _marker: yaml_rust2::scanner::Marker) {
        if self.error.is_some() {
            return;
        }
        match event {
            Event::DocumentStart => {}
            Event::DocumentEnd => {
                self.documents += 1;
                if self.documents > 1 {
                    self.error = Some("expected a single document in the stream".to_string());
                }
            }
            Event::Alias(aid) => {
                let resolved = self.anchors.get(&aid).cloned().unwrap_or(Value::Null);
                self.push_value(resolved, 0, false);
            }
            Event::Scalar(value, style, aid, tag) => {
                // Only a *plain* `<<` merges: YAML 1.1 resolves that spelling to
                // the merge tag, while a quoted `"<<"` or `!!str <<` stays an
                // ordinary key.
                let is_merge_key = tag.is_none() && style == TScalarStyle::Plain && value == "<<";
                let resolved = match tag {
                    None => resolve_scalar(&value, style),
                    Some(tag) => match resolve_tagged_scalar(&tag.handle, &tag.suffix, &value) {
                        Ok(resolved) => resolved,
                        Err(message) => {
                            self.error = Some(message);
                            return;
                        }
                    },
                };
                self.push_value(resolved, aid, is_merge_key);
            }
            Event::SequenceStart(aid, tag) => {
                if let Some(message) = check_collection_tag(tag.as_ref(), "seq") {
                    self.error = Some(message);
                    return;
                }
                self.stack.push(Frame::Seq(aid, Vec::new()));
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq(aid, items)) = self.stack.pop() {
                    self.push_value(Value::List(items), aid, false);
                }
            }
            Event::MappingStart(aid, tag) => {
                if let Some(message) = check_collection_tag(tag.as_ref(), "map") {
                    self.error = Some(message);
                    return;
                }
                self.stack
                    .push(Frame::Map(aid, Vec::new(), None, Vec::new()));
            }
            Event::MappingEnd => {
                if let Some(Frame::Map(aid, entries, pending, merges)) = self.stack.pop() {
                    let mut merges = merges;
                    let mut entries = entries;
                    if let Some((key, is_merge)) = pending {
                        if is_merge {
                            // A merge key with no value merges null: an error,
                            // like YAML 1.1 merging a null node.
                            merges.push(Value::Null);
                        } else {
                            // A key with no value: YAML makes it null.
                            upsert(&mut entries, key, Value::Null);
                        }
                    }
                    if !merges.is_empty() {
                        let Some(merged) = self.expand_merge(merges) else {
                            return;
                        };
                        let mut final_entries = Vec::new();
                        for (key, value) in merged {
                            upsert(&mut final_entries, key, value);
                        }
                        for (key, value) in entries {
                            upsert(&mut final_entries, key, value);
                        }
                        self.push_value(Value::Dict(final_entries), aid, false);
                    } else {
                        self.push_value(Value::Dict(entries), aid, false);
                    }
                }
            }
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
        }
    }
}

/// The tag YAML 1.1's resolver would report. yaml-rust2 hands the shorthand's
/// expansion as the handle: `!!` arrives as `tag:yaml.org,2002:`, a local
/// `!tag` as `!`.
fn full_tag(handle: &str, suffix: &str) -> String {
    match handle {
        "!!" | "tag:yaml.org,2002:" => format!("tag:yaml.org,2002:{suffix}"),
        "!" => format!("!{suffix}"),
        other => format!("{other}{suffix}"),
    }
}

fn unknown_tag(handle: &str, suffix: &str) -> String {
    format!(
        "could not determine a constructor for the tag {}",
        crate::textfmt::quote(&full_tag(handle, suffix))
    )
}

/// A collection node may carry `!!seq` / `!!map`; every other tag is the
/// safe loader's ConstructorError.
fn check_collection_tag(tag: Option<&yaml_rust2::parser::Tag>, wanted: &str) -> Option<String> {
    match tag {
        None => None,
        Some(tag) => {
            if matches!(tag.handle.as_str(), "!!" | "tag:yaml.org,2002:") && tag.suffix == wanted {
                None
            } else {
                Some(unknown_tag(&tag.handle, &tag.suffix))
            }
        }
    }
}

/// The safe constructor set for tagged scalars: real types, YAML 1.1's
/// failures on unconvertible text.
fn resolve_tagged_scalar(handle: &str, suffix: &str, text: &str) -> Result<Value, String> {
    if !matches!(handle, "!!" | "tag:yaml.org,2002:") {
        return Err(unknown_tag(handle, suffix));
    }
    match suffix {
        "str" => Ok(Value::Str(text.to_string())),
        "bool" => match text {
            "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => {
                Ok(Value::Bool(true))
            }
            "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => {
                Ok(Value::Bool(false))
            }
            _ => Err(
                "could not determine a constructor for the tag 'tag:yaml.org,2002:bool'"
                    .to_string(),
            ),
        },
        "null" | "" => Ok(Value::Null),
        "int" => resolve_int(text).ok_or_else(|| {
            format!(
                "invalid literal for int() with base 10: {}",
                crate::textfmt::quote(text)
            )
        }),
        "float" => resolve_float(text).ok_or_else(|| {
            "could not determine a constructor for the tag 'tag:yaml.org,2002:float'".to_string()
        }),
        "timestamp" => resolve_timestamp(text).ok_or_else(|| {
            "could not determine a constructor for the tag 'tag:yaml.org,2002:timestamp'"
                .to_string()
        }),
        "binary" => {
            let decoded =
                base64_decode(text).ok_or_else(|| "the base64 value is invalid".to_string())?;
            Ok(Value::Bytes(decoded))
        }
        _ => Err(unknown_tag(handle, suffix)),
    }
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value_of(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for b in text.bytes() {
        if b == b'=' || b == b'\n' {
            continue;
        }
        buffer = (buffer << 6) | value_of(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

impl Loader {
    /// A completed value: the document root, or an item/entry of the frame
    /// above. `aid != 0` registers the value for later aliases.
    /// `is_merge_key` marks a plain `<<` in key position: its value joins
    /// the frame's merge sources instead of the entries.
    fn push_value(&mut self, value: Value, aid: usize, is_merge_key: bool) {
        if aid != 0 {
            self.anchors.insert(aid, value.clone());
        }
        match self.stack.last_mut() {
            None => self.root = Some(value),
            Some(Frame::Seq(_, items)) => items.push(value),
            Some(Frame::Map(_, entries, pending, merges)) => {
                if let Some((key, is_merge)) = pending.take() {
                    if is_merge {
                        merges.push(value);
                    } else {
                        upsert(entries, key, value);
                    }
                } else {
                    *pending = Some((value, is_merge_key));
                }
            }
        }
    }

    /// YAML 1.1's merge expansion: one mapping, or a list of mappings with the
    /// first winning, spliced under the explicit keys (which always win).
    /// Anything else is the safe loader's ConstructorError.
    fn expand_merge(&mut self, merges: Vec<Value>) -> Option<Vec<(Value, Value)>> {
        fn node_id(v: &Value) -> &'static str {
            match v {
                Value::Dict(_) => "mapping",
                Value::List(_) => "sequence",
                _ => "scalar",
            }
        }
        let mut out = Vec::new();
        for source in merges {
            match source {
                Value::Dict(source_entries) => {
                    for (key, value) in source_entries {
                        upsert(&mut out, key, value);
                    }
                }
                Value::List(items) => {
                    let mut maps = Vec::new();
                    for item in items {
                        match item {
                            Value::Dict(item_entries) => maps.push(item_entries),
                            other => {
                                self.error = Some(format!(
                                    "expected a mapping or list of mappings for merging, \
                                     but found {}",
                                    node_id(&other)
                                ));
                                return None;
                            }
                        }
                    }
                    // The first map in the list wins: it is applied last.
                    for item_entries in maps.into_iter().rev() {
                        for (key, value) in item_entries {
                            upsert(&mut out, key, value);
                        }
                    }
                }
                other => {
                    self.error = Some(format!(
                        "expected a mapping or list of mappings for merging, \
                         but found {}",
                        node_id(&other)
                    ));
                    return None;
                }
            }
        }
        Some(out)
    }
}

/// YAML 1.1's resolver for one scalar: plain scalars go through the YAML 1.1
/// tables, quoted/literal ones are strings.
fn resolve_scalar(text: &str, style: TScalarStyle) -> Value {
    if style != TScalarStyle::Plain {
        return Value::Str(text.to_string());
    }
    resolve_plain(text)
}

/// The type a plain scalar resolves to ("str", "bool", "int", "float",
/// "date", "null") — the emitter quotes anything that would not read back
/// as a string. `None` means str.
pub fn plain_resolution_kind(text: &str) -> Option<&'static str> {
    match resolve_plain(text) {
        Value::Str(_) => None,
        Value::Null => Some("null"),
        Value::Bool(_) => Some("bool"),
        Value::Int(_) => Some("int"),
        Value::Float(_) => Some("float"),
        Value::Date(_) => Some("date"),
        Value::DateTime { .. } => Some("datetime"),
        _ => None,
    }
}

fn resolve_plain(s: &str) -> Value {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => {
            return Value::Bool(true)
        }
        "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => {
            return Value::Bool(false)
        }
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Value::Float(f64::INFINITY)
        }
        "-.inf" | "-.Inf" | "-.INF" => return Value::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Value::Float(f64::NAN),
        _ => {}
    }
    if let Some(v) = resolve_int(s) {
        return v;
    }
    if let Some(v) = resolve_float(s) {
        return v;
    }
    if let Some(v) = resolve_timestamp(s) {
        return v;
    }
    Value::Str(s.to_string())
}

/// YAML 1.1's int resolver: binary/octal-by-leading-zero/decimal-with-
/// underscores/hex/sexagesimal. ``0o17`` (YAML 1.2 octal) is *not* an int.
fn resolve_int(s: &str) -> Option<Value> {
    let (sign, body) = strip_sign(s);
    if body.is_empty() {
        return None;
    }
    let magnitude = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        parse_digits(hex, 16)?
    } else if let Some(bin) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        parse_digits(bin, 2)?
    } else if body.len() > 1 && body.starts_with('0') && all_in(body, is_octal_digit) {
        // Leading-zero octal (YAML 1.1); "00" is 0, "0" alone is decimal 0.
        parse_digits(&body[1..], 8)?
    } else if body.contains(':') {
        // Sexagesimal: 1:30 -> 90, each group ≤ 59, no underscores per group.
        if !body.bytes().all(|b| b.is_ascii_digit() || b == b':') {
            return None;
        }
        let mut total: i64 = 0;
        for part in body.split(':') {
            if part.is_empty() || part.len() > 2 || part.parse::<i64>().ok()? > 59 {
                return None;
            }
            total = total.checked_mul(60)?.checked_add(part.parse().ok()?)?;
        }
        total
    } else {
        if !all_in(body, |b| b.is_ascii_digit() || b == b'_') {
            return None;
        }
        if body.starts_with('_') || body.ends_with('_') || body.contains("__") {
            return None;
        }
        parse_digits(body, 10)?
    };
    let signed = apply_sign(sign, magnitude)?;
    Some(Value::Int(signed))
}

fn resolve_float(s: &str) -> Option<Value> {
    let (sign, body) = strip_sign(s);
    if body.is_empty() {
        return None;
    }
    // YAML 1.1 floats: digits with underscores, a dot, and — if present —
    // a *signed* exponent (`1e5` and `2.5e3` stay strings, `2.5e+3` floats).
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((m, e)) => {
            if !(e.starts_with('+') || e.starts_with('-')) {
                return None;
            }
            let exp: i32 = e.parse().ok()?;
            (m, format!("e{exp}"))
        }
        None => (body, String::new()),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => return None, // a bare integer is not a float; ".5" below
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    for part in [int_part, frac_part] {
        if !all_in(part, |b| b.is_ascii_digit() || b == b'_') {
            return None;
        }
        if part.contains("__") {
            return None;
        }
    }
    if !int_part.is_empty() && int_part.starts_with('_') {
        return None;
    }
    if !frac_part.is_empty() && frac_part.starts_with('_') {
        return None;
    }
    let cleaned: String = format!("{int_part}.{frac_part}{exponent}").replace('_', "");
    let value: f64 = cleaned.parse().ok()?;
    let signed = if sign < 0 { -value } else { value };
    Some(Value::Float(signed))
}

/// YAML 1.1's timestamp resolver + constructor. A date-only form (strict
/// two-digit month/day) is a `datetime.date`; a date+time form is a
/// `datetime.datetime` whose repr is computed here, because that is all the
/// value is used for. The constructor's validation (month 1–12, day 1–31,
/// hour 0–23, minute/second 0–59) is applied like the date-only branch's:
/// out-of-range values stay strings, where the gateway's `safe_load` would
/// raise — a verdict divergence this side already accepts for dates.
fn resolve_timestamp(s: &str) -> Option<Value> {
    let bytes = s.as_bytes();
    let is_date = |b: &[u8]| {
        b.len() == 10
            && b[0..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[7] == b'-'
            && b[8..10].iter().all(u8::is_ascii_digit)
    };
    if is_date(bytes) {
        let y = &s[0..4];
        let month: u32 = s[5..7].parse().ok()?;
        let day: u32 = s[8..10].parse().ok()?;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        let _ = y;
        return Some(Value::Date(format!("{y}-{month:02}-{day:02}")));
    }

    // The time branch: 1–2 digit month/day, a `T`/`t`/space/tab separator,
    // H:M:S with a 1–2 digit hour and two-digit minute/second, optional
    // fraction, optional zone. Minutes need the colon, so `-0330` stays a
    // string; `+05:30` does not.
    if bytes.len() < 5 || !bytes[0..4].iter().all(u8::is_ascii_digit) || bytes[4] != b'-' {
        return None;
    }
    let (month, after_month) = short_digits(s, 5)?;
    if bytes.get(after_month) != Some(&b'-') {
        return None;
    }
    let (day, after_day) = short_digits(s, after_month + 1)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut p = match bytes.get(after_day) {
        Some(b'T' | b't') => after_day + 1,
        Some(b' ' | b'\t') => {
            let mut q = after_day;
            while matches!(bytes.get(q), Some(b' ' | b'\t')) {
                q += 1;
            }
            q
        }
        _ => return None,
    };
    let (hour, after_hour) = short_digits(s, p)?;
    p = after_hour;
    if !(0..=23).contains(&hour) || bytes.get(p) != Some(&b':') {
        return None;
    }
    let minute = two_digits_at(s, p + 1)?;
    if !(0..=59).contains(&minute) || bytes.get(p + 3) != Some(&b':') {
        return None;
    }
    let second = two_digits_at(s, p + 4)?;
    if !(0..=59).contains(&second) {
        return None;
    }
    let mut q = p + 6;
    // An optional fraction: any number of digits.
    if bytes.get(q) == Some(&b'.') {
        q += 1;
        while bytes.get(q).is_some_and(u8::is_ascii_digit) {
            q += 1;
        }
    }
    // The zone: optional spaces, then Z or ±H, ±HH, ±H:MM, ±HH:MM. Anything
    // else (or trailing text) leaves the whole scalar a string.
    if bytes.get(q).is_some() {
        let mut r = q;
        while matches!(bytes.get(r), Some(b' ' | b'\t')) {
            r += 1;
        }
        match bytes.get(r) {
            Some(b'Z') if r + 1 == bytes.len() => {}
            Some(b'+') | Some(b'-') => {
                let (tz_hour, r) = short_digits(s, r + 1)?;
                let mut tz_minutes = 0;
                let r = if bytes.get(r) == Some(&b':') {
                    tz_minutes = two_digits_at(s, r + 1)?;
                    r + 3
                } else {
                    r
                };
                if r != bytes.len() || tz_hour > 23 || tz_minutes > 59 {
                    return None;
                }
            }
            _ => return None,
        }
    }

    Some(Value::DateTime {
        text: s.to_string(),
    })
}

/// One or two ASCII digits at `i`, as a number (`[0-9][0-9]?`).
fn short_digits(s: &str, i: usize) -> Option<(u32, usize)> {
    let bytes = s.as_bytes();
    let mut end = i;
    while end < i + 2 && bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    if end == i {
        return None;
    }
    Some((s[i..end].parse().ok()?, end))
}

/// Exactly two ASCII digits at `i`, as a number.
fn two_digits_at(s: &str, i: usize) -> Option<u32> {
    let bytes = s.as_bytes();
    if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
        return None;
    }
    s[i..i + 2].parse().ok()
}

fn strip_sign(s: &str) -> (i32, &str) {
    if let Some(rest) = s.strip_prefix('+') {
        (1, rest)
    } else if let Some(rest) = s.strip_prefix('-') {
        (-1, rest)
    } else {
        (1, s)
    }
}

fn apply_sign(sign: i32, magnitude: i64) -> Option<i64> {
    if sign < 0 {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

fn all_in(s: &str, f: impl Fn(u8) -> bool) -> bool {
    s.bytes().all(f)
}

fn is_octal_digit(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

/// Digits with single underscores between them, in `radix`.
fn parse_digits(s: &str, radix: u32) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    if s.starts_with('_') || s.ends_with('_') || s.contains("__") {
        return None;
    }
    let cleaned: String = s.replace('_', "");
    let mut value: i64 = 0;
    for b in cleaned.bytes() {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        if digit >= radix {
            return None;
        }
        value = value.checked_mul(radix as i64)?.checked_add(digit as i64)?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Value {
        parse(text).expect("parse")
    }

    #[test]
    fn yaml11_bool_words() {
        assert_eq!(v("yes"), Value::Bool(true));
        assert_eq!(v("NO"), Value::Bool(false));
        assert_eq!(v("off"), Value::Bool(false));
        // Single letters stay strings in YAML 1.1.
        assert_eq!(v("y"), Value::Str("y".into()));
    }

    #[test]
    fn yaml11_numbers() {
        assert_eq!(v("0777"), Value::Int(511));
        assert_eq!(v("0x1F"), Value::Int(31));
        assert_eq!(v("0b101"), Value::Int(5));
        assert_eq!(v("1_000"), Value::Int(1000));
        assert_eq!(v("1:30"), Value::Int(90));
        assert_eq!(v("1:30:00"), Value::Int(5400));
        assert_eq!(v("+42"), Value::Int(42));
        assert_eq!(v("1e5"), Value::Str("1e5".into())); // unsigned exponent: string
        assert_eq!(v("2.5e-3"), Value::Float(0.0025));
        assert_eq!(v("1_0.5"), Value::Float(10.5));
        assert_eq!(v("5."), Value::Float(5.0));
        assert_eq!(v("0o17"), Value::Str("0o17".into()));
    }

    #[test]
    fn quoted_scalars_stay_strings() {
        assert_eq!(v("\"yes\""), Value::Str("yes".into()));
        assert_eq!(v("'0777'"), Value::Str("0777".into()));
    }

    #[test]
    fn dates_and_nulls() {
        assert_eq!(v("2024-01-30"), Value::Date("2024-01-30".into()));
        assert_eq!(v("~"), Value::Null);
        assert_eq!(v(""), Value::Dict(Vec::new())); // empty stream -> {} by the caller's `or {}`
    }

    #[test]
    fn timestamps_resolve_as_written() {
        for text in [
            "2024-01-30T10:00:00",
            "2024-01-30 10:00:00.5",
            "2024-01-30T10:00:00Z",
            "2024-01-30T10:00:00+05:30",
            "2024-01-30T10:00:00 -03",
            "2024-1-3t01:02:03",
        ] {
            assert_eq!(v(text), Value::DateTime { text: text.into() }, "{text:?}");
        }

        // Stays a string: minutes without the colon, single-digit minute or
        // second, a date-only form with 1-digit fields, trailing junk.
        for text in [
            "2024-01-30T10:00:00 -0330",
            "2024-1-3t1:2:3",
            "2024-1-3",
            "2024-01-30 10:00",
            "2024-01-30T10:00:00x",
            "2024-13-01T00:00:00",
        ] {
            assert_eq!(v(text), Value::Str(text.into()), "{text:?}");
        }
    }

    #[test]
    fn floats_need_signed_exponents() {
        // YAML 1.1's float regex requires the sign: `2.5e3` and `1e5` stay
        // strings, `2.5e+3` is the float.
        assert_eq!(v("2.5e3"), Value::Str("2.5e3".into()));
        assert_eq!(v("1e5"), Value::Str("1e5".into()));
        assert_eq!(v("2.5e+3"), Value::Float(2500.0));
        assert_eq!(v("2.5e-3"), Value::Float(0.0025));
    }

    #[test]
    fn structure_and_aliases() {
        let doc = v("a: &x 1\nb: *x\nc:\n  - 1\n  - \"two\"\n");
        let entries = doc.as_dict().expect("dict");
        assert_eq!(entries[0], (Value::Str("a".into()), Value::Int(1)));
        assert_eq!(entries[1], (Value::Str("b".into()), Value::Int(1)));
        assert_eq!(
            entries[2].1.as_list().expect("list")[1],
            Value::Str("two".into())
        );
    }

    #[test]
    fn multiple_documents_rejected() {
        assert!(parse("a: 1\n---\nb: 2\n").is_err());
    }

    #[test]
    fn duplicate_keys_keep_the_last_value() {
        // A repeated key: last assignment wins, position kept.
        let doc = v("enabled: false\nenabled: true\n");
        assert_eq!(
            Value::get(doc.as_dict().expect("dict"), "enabled"),
            Some(&Value::Bool(true))
        );
        let doc = v("a: 1\nb: 2\na: 3\n");
        let entries = doc.as_dict().expect("dict");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, Value::Str("a".into()));
        assert_eq!(entries[0].1, Value::Int(3));
    }

    #[test]
    fn merge_keys_expand() {
        // Explicit keys win over merged ones; the anchor still sees its own
        // plain entries.
        let doc =
            v("defaults: &d\n  host: example.com\n  port: 8080\nsvc:\n  <<: *d\n  port: 9090\n");
        let entries = doc.as_dict().expect("dict");
        assert_eq!(entries[0].1.as_dict().expect("dict").len(), 2);
        let svc = entries[1].1.as_dict().expect("dict");
        assert_eq!(
            Value::get(svc, "host"),
            Some(&Value::Str("example.com".into()))
        );
        assert_eq!(Value::get(svc, "port"), Some(&Value::Int(9090)));
        assert!(Value::get(svc, "<<").is_none());
        // A list of maps merges with the first winning.
        let doc = v("a: &x\n  k: 1\n  j: 1\nb: &y\n  k: 2\nm:\n  <<: [*x, *y]\n");
        let m = Value::get(doc.as_dict().expect("dict"), "m")
            .expect("m")
            .as_dict()
            .expect("dict");
        assert_eq!(Value::get(m, "k"), Some(&Value::Int(1)));
        assert_eq!(Value::get(m, "j"), Some(&Value::Int(1)));
        // A quoted "<<" stays an ordinary key — YAML 1.1 never merges it.
        let doc = v("a: &x\n  h: 1\nb:\n  \"<<\": *x\n");
        let b = Value::get(doc.as_dict().expect("dict"), "b")
            .expect("b")
            .as_dict()
            .expect("dict");
        assert!(Value::get(b, "<<").is_some());
        // Merging a scalar is the safe loader's ConstructorError.
        let err = parse("a: &x 1\nb:\n  <<: *x\n").unwrap_err();
        assert!(err.contains("expected a mapping or list of mappings for merging"));
    }

    #[test]
    fn standard_tags_construct_real_types() {
        let doc = v("s: !!str 5\ni: !!int 5\nb: !!bool yes\nf: !!float 1.5\nn: !!null ~\nd: !!timestamp 2024-01-30\nx: !!binary aGk=\n");
        let entries = doc.as_dict().expect("dict");
        assert_eq!(entries[0].1, Value::Str("5".into()));
        assert_eq!(entries[1].1, Value::Int(5));
        assert_eq!(entries[2].1, Value::Bool(true));
        assert_eq!(entries[3].1, Value::Float(1.5));
        assert_eq!(entries[4].1, Value::Null);
        assert!(matches!(entries[5].1, Value::Date(_)));
        assert_eq!(entries[6].1, Value::Bytes(b"hi".to_vec()));
    }

    #[test]
    fn unknown_and_unconvertible_tags_rejected() {
        let err = parse("a: !secret v\n").unwrap_err();
        assert_eq!(
            err,
            "could not determine a constructor for the tag '!secret'"
        );
        let err = parse("a: !!secret v\n").unwrap_err();
        assert_eq!(
            err,
            "could not determine a constructor for the tag 'tag:yaml.org,2002:secret'"
        );
        let err = parse("a: !!int abc\n").unwrap_err();
        assert_eq!(err, "invalid literal for int() with base 10: 'abc'");
        let err = parse("a: !!seq [1]\n").is_ok();
        assert!(err);
        let err = parse("a:\n  - 1\n  - !!magic 2\n").unwrap_err();
        assert_eq!(
            err,
            "could not determine a constructor for the tag 'tag:yaml.org,2002:magic'"
        );
    }
}
