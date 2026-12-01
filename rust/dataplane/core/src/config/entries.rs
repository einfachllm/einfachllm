//! Comment-preserving edits of one list entry or one scalar in a config
//! file.
//!
//! A form's add / edit / delete is line surgery on the text: the one edited
//! entry is re-rendered, everything around it stays byte for byte. The
//! rendering is YAML 1.1 block style with indentless sequences, fixed by the
//! fixtures.
//!
//! Every splice states the parsed document it meant to produce and re-parses
//! its own output to confirm it, so a splice bug is a refusal rather than a
//! mangled config.

use std::fmt::Write as _;

use super::yaml::{self, Value};
use crate::textfmt::float_text;

/// The section or entry is not where the caller said, or the splice went wrong.
#[derive(Debug, Clone)]
pub struct EntryError(pub String);

impl From<String> for EntryError {
    fn from(message: String) -> Self {
        EntryError(message)
    }
}

impl std::fmt::Display for EntryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const BEST_WIDTH: usize = 80;

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn is_skippable(line: &str) -> bool {
    let stripped = line.trim();
    stripped.is_empty() || stripped.starts_with('#')
}

/// Index of the ``name:`` header line within ``[start, end)``, else `None`.
/// A header carrying its value on the same line (flow style) does not match.
fn find_header(lines: &[&str], name: &str, start: usize, end: usize) -> Option<usize> {
    // `^(\s*)name:\s*(#.*)?$`
    for (offset, line) in lines[start..end].iter().enumerate() {
        let index = start + offset;
        let indented = line.trim_start_matches(' ');
        let rest = match indented.strip_prefix(name) {
            Some(rest) => rest,
            None => continue,
        };
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Some(index);
        }
    }
    None
}

/// Whether `name` exists in range but holds an inline (flow) value.
fn flow_style(lines: &[&str], name: &str, start: usize, end: usize) -> bool {
    for line in &lines[start..end] {
        let indented = line.trim_start_matches(' ');
        let Some(rest) = indented.strip_prefix(name) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let after = rest.trim_start_matches([' ', '\t']);
        if !after.is_empty() {
            return true;
        }
    }
    false
}

/// Where the block owned by the header stops: the first line that is neither
/// blank nor a comment and is indented no deeper than the header.
fn block_end(lines: &[&str], header: usize, limit: usize) -> usize {
    let indent = indent_of(lines[header]);
    for (offset, line) in lines[header + 1..limit].iter().enumerate() {
        let index = header + 1 + offset;
        if is_skippable(line) {
            continue;
        }
        if indent_of(line) <= indent {
            return index;
        }
    }
    limit
}

fn locate(lines: &[&str], path: &[&str]) -> Result<(usize, usize), EntryError> {
    let (mut start, mut end) = (0, lines.len());
    let mut located = 0;
    for name in path {
        let found = find_header(lines, name, start, end);
        let Some(header) = found else {
            let dotted = path.join(".");
            if flow_style(lines, name, start, end) {
                return Err(EntryError(format!(
                    "{dotted} is written in flow style ([...] on one line) — edit it on the \
                     Config page instead"
                )));
            }
            return Err(EntryError(format!(
                "no {dotted} section in this config file"
            )));
        };
        located = header;
        start = header + 1;
        end = block_end(lines, header, end);
    }
    Ok((located, end))
}

/// Indices of the `- ` lines of the section's own list items — only items at
/// the outermost list indent; a nested list inside an entry is part of it.
fn item_starts(lines: &[&str], header: usize, end: usize) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut indent: Option<usize> = None;
    for (offset, line) in lines[header + 1..end].iter().enumerate() {
        let index = header + 1 + offset;
        let stripped = line.trim_start_matches(' ');
        if is_skippable(line) || !stripped.starts_with("- ") {
            continue;
        }
        let here = indent_of(line);
        let known = *indent.get_or_insert(here);
        if here == known {
            starts.push(index);
        }
    }
    starts
}

/// Exclusive end of the item beginning at `start`, trailing blanks trimmed.
fn item_end(lines: &[&str], start: usize, end: usize) -> usize {
    let indent = indent_of(lines[start]);
    let mut stop = start + 1;
    for (offset, line) in lines[start + 1..end].iter().enumerate() {
        let index = start + 1 + offset;
        if !line.trim().is_empty() && indent_of(line) <= indent {
            break;
        }
        stop = index + 1;
    }
    while stop > start + 1 && lines[stop - 1].trim().is_empty() {
        stop -= 1;
    }
    stop
}

/// The parsed mapping of one list item, for reading its key field.
fn item_value(lines: &[&str], start: usize, stop: usize) -> Option<Value> {
    let indent = indent_of(lines[start]);
    let mut block = String::new();
    for line in &lines[start..stop] {
        let tail = if line.len() > indent {
            &line[indent..]
        } else {
            ""
        };
        block.push_str(tail);
        block.push('\n');
    }
    let Ok(parsed) = yaml::parse(&block) else {
        return None;
    };
    match parsed {
        Value::List(items) if !items.is_empty() => items.into_iter().next(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// the block-style emitter
// ---------------------------------------------------------------------------

/// Whether a plain (unquoted) scalar would read back as this string: anything
/// the YAML 1.1 resolver reads as another type is quoted.
fn resolves_to_string(text: &str) -> bool {
    match yaml::plain_resolution_kind(text) {
        Some(kind) => kind == "str",
        None => true,
    }
}

/// Whether a scalar may be written plain in block context.
fn plain_allowed(text: &str) -> bool {
    if text.is_empty() || !resolves_to_string(text) {
        return false;
    }
    let bytes = text.as_bytes();
    if text.starts_with(' ') || text.starts_with('\t') || text.ends_with(' ') {
        return false;
    }
    if text.contains('\n') || text.contains('\r') {
        return false;
    }
    for (index, ch) in text.char_indices() {
        let next_space = bytes
            .get(index + ch.len_utf8())
            .is_none_or(|b| *b == b' ' || *b == b'\t');
        match ch {
            '-' | '?' | ':' if index == 0 && next_space => return false,
            '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"' | '%'
            | '@' | '`'
                if index == 0 =>
            {
                return false
            }
            ':' if next_space => return false,
            '#' if bytes.get(index.wrapping_sub(1)) == Some(&b' ') => return false,
            _ => {}
        }
    }
    true
}

/// A scalar in block style: plain when safe, single-quoted when not
/// (double-quoted only for non-printables, which config values never carry).
fn scalar(text: &str, fold_at_indent: Option<usize>) -> String {
    if plain_allowed(text) {
        return fold_plain(text, fold_at_indent, false);
    }
    // Single-quoted: '' escapes a quote.
    if !text
        .chars()
        .any(|c| c.is_control() || c == '\u{85}' || c == '\u{feff}')
    {
        let quoted = text.replace('\'', "''");
        let inner = fold_plain(&quoted, fold_at_indent, true);
        let mut out = String::with_capacity(inner.len() + 2);
        out.push('\'');
        out.push_str(&inner);
        out.push('\'');
        return out;
    }
    // Double-quoted fallback for non-printables.
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Column-based folding: a *single* space at column > 80 becomes a
/// line break + indent (the space is dropped); longer space runs stay.
fn fold_plain(text: &str, fold_at_indent: Option<usize>, quoted: bool) -> String {
    let Some(indent) = fold_at_indent else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut column = 0usize;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' {
            // Measure the space run.
            let run = chars[i..].iter().take_while(|c| **c == ' ').count();
            let next_char = chars.get(i + run).copied();
            if run == 1
                && next_char.is_some()
                && column > BEST_WIDTH
                && (quoted || next_char != Some('\''))
            {
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
                column = indent;
            } else {
                out.push(' ');
                column += 1;
            }
            i += run;
            continue;
        }
        out.push(ch);
        column += 1;
        i += 1;
    }
    out
}

/// A float in YAML: [`float_text`] lowercased, with a `.0` inserted before
/// the exponent when the mantissa has no dot (`1e-05` → `1.0e-05`), and
/// `.inf` / `.nan`.
fn yaml_float(f: f64) -> String {
    if f.is_nan() {
        return ".nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { ".inf" } else { "-.inf" }.to_string();
    }
    let repr = float_text(f).to_lowercase();
    if !repr.contains('.') && repr.contains('e') {
        repr.replace('e', ".0e")
    } else {
        repr
    }
}

/// One scalar node, no folding context (keys, short scalars in collections).
fn node_scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => yaml_float(*f),
        Value::Date(iso) => scalar(iso, None),
        Value::DateTime { text, .. } => scalar(text, None),
        Value::Str(s) => scalar(s, None),
        Value::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Value::List(_) | Value::Dict(_) => unreachable!("collections handled by emit"),
    }
}

/// Emit a block-style node whose lines start at `indent`. Returns the lines.
fn emit(node: &Value, indent: usize) -> Vec<String> {
    match node {
        Value::Dict(entries) => {
            let mut out = Vec::new();
            for (key, value) in entries {
                let key_text = node_scalar(key);
                match value {
                    Value::Dict(inner) if inner.is_empty() => {
                        out.push(format!("{}{}: {{}}", " ".repeat(indent), key_text));
                    }
                    Value::List(items) if items.is_empty() => {
                        out.push(format!("{}{}: []", " ".repeat(indent), key_text));
                    }
                    Value::Dict(_) | Value::List(_) => {
                        out.push(format!("{}{}:", " ".repeat(indent), key_text));
                        out.extend(emit(value, indent + 2));
                    }
                    scalar => {
                        // The value starts after "key: "; folding continues at
                        // the mapping's indent + 2 (the emitter's own indent).
                        let value_column = indent + key_text.chars().count() + 2;
                        let mut body = fold_scalar_at_column(scalar, value_column, indent + 2);
                        let mut line = format!("{}{}: ", " ".repeat(indent), key_text);
                        line.push_str(&body.remove(0));
                        out.push(line);
                        out.extend(body);
                    }
                }
            }
            out
        }
        Value::List(items) => {
            let mut out = Vec::new();
            for item in items {
                let pad = " ".repeat(indent);
                match item {
                    Value::Dict(entries) if entries.is_empty() => {
                        out.push(format!("{pad}- {{}}"));
                    }
                    Value::List(inner) if inner.is_empty() => {
                        out.push(format!("{pad}- []"));
                    }
                    Value::Dict(_) | Value::List(_) => {
                        let mut nested = emit(item, indent + 2);
                        let first = nested.remove(0);
                        out.push(format!("{pad}- {}", first.trim_start_matches(' ')));
                        for line in nested {
                            out.push(format!("{pad}  {}", line.trim_start_matches(' ')));
                        }
                    }
                    scalar => {
                        let value_column = indent + 2;
                        let mut body = fold_scalar_at_column(scalar, value_column, indent + 2);
                        let mut line = format!("{pad}- ");
                        line.push_str(&body.remove(0));
                        out.push(line);
                        out.extend(body);
                    }
                }
            }
            out
        }
        scalar => vec![node_scalar(scalar)],
    }
}

/// A scalar written at `column` in the current line, folding at width 80 with
/// continuations at `fold_indent`. Returns the physical lines.
fn fold_scalar_at_column(node: &Value, column: usize, fold_indent: usize) -> Vec<String> {
    let (text, quoted) = match node {
        Value::Str(s) if !plain_allowed(s) && !s.chars().any(|c| c.is_control()) => {
            (s.replace('\'', "''"), true)
        }
        Value::Str(s) if !plain_allowed(s) => (s.clone(), true),
        other => (node_scalar(other), false),
    };
    let body = fold_plain_from(&text, column, fold_indent, quoted);
    if quoted {
        // Re-attach the quotes around the folded whole.
        let mut lines = body.into_iter().peekable();
        let mut first = String::from("'");
        first.push_str(&lines.next().unwrap_or_default());
        first.push('\'');
        let mut out = vec![first];
        for line in lines {
            out.push(format!("'{line}'"));
        }
        out
    } else {
        body
    }
}

/// `fold_plain` with an explicit starting column (after the `key: ` prefix).
/// Continuation lines carry the fold indent, like the emitter's write_indent.
fn fold_plain_from(text: &str, start_column: usize, indent: usize, quoted: bool) -> Vec<String> {
    let _ = quoted;
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut column = start_column;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' {
            let run = chars[i..].iter().take_while(|c| **c == ' ').count();
            let next_char = chars.get(i + run).copied();
            if run == 1 && next_char.is_some() && column > BEST_WIDTH {
                lines.push(std::mem::take(&mut current));
                for _ in 0..indent {
                    current.push(' ');
                }
                column = indent;
            } else {
                current.push(' ');
                column += 1;
            }
            i += run;
            continue;
        }
        current.push(ch);
        column += 1;
        i += 1;
    }
    lines.push(current);
    lines
}

/// One list item, rendered at `indent` spaces, key order as given.
fn render(entry: &Value, indent: usize) -> Vec<String> {
    let body = emit(entry, 0);
    let pad = " ".repeat(indent);
    let mut out = Vec::with_capacity(body.len());
    for (i, line) in body.iter().enumerate() {
        if i == 0 {
            out.push(format!("{pad}- {line}"));
        } else {
            out.push(format!("{pad}  {line}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// the edit primitives
// ---------------------------------------------------------------------------

/// The document this edit means to produce, computed on the parsed config.
fn expected(
    text: &str,
    path: &[&str],
    mutate: impl FnOnce(&mut Vec<Value>),
) -> Result<Value, EntryError> {
    let mut document = match yaml::parse(text)? {
        Value::Null => Value::Dict(Vec::new()),
        doc => doc,
    };
    let entries = document
        .as_dict_mut()
        .ok_or_else(|| EntryError("config must be a mapping at the top level".to_string()))?;
    let mut node = entries as *mut Vec<(Value, Value)>;
    for name in &path[..path.len() - 1] {
        // setdefault(name, {}): create when missing, refuse a non-mapping.
        // (Pointer walking keeps the borrow checker happy over the Vec.)
        let child = unsafe {
            let dict = &mut *node;
            let position = dict
                .iter()
                .position(|(k, _)| matches!(k, Value::Str(s) if s == name));
            let index = match position {
                Some(index) => index,
                None => {
                    dict.push((Value::Str(name.to_string()), Value::Dict(Vec::new())));
                    dict.len() - 1
                }
            };
            let (_, value) = &mut dict[index];
            if value.as_dict().is_none() {
                return Err(EntryError(format!("{name} is not a mapping")));
            }
            value.as_dict_mut().expect("checked")
        };
        node = child as *mut Vec<(Value, Value)>;
    }
    let leaf = path[path.len() - 1];
    let last = unsafe { &mut *node };
    let position = last
        .iter()
        .position(|(k, _)| matches!(k, Value::Str(s) if s == leaf));
    let items = match position {
        Some(index) => match &mut last[index].1 {
            Value::List(items) => std::mem::take(items),
            Value::Null => Vec::new(),
            _ => Vec::new(),
        },
        None => Vec::new(),
    };
    let mut items = items;
    mutate(&mut items);
    match position {
        Some(index) => last[index].1 = Value::List(items),
        None => last.push((Value::Str(leaf.to_string()), Value::List(items))),
    }
    Ok(document)
}

/// Read a block emptied of its last child as `empty` rather than `Null`.
fn empty_as(document: &mut Value, path: &[&str], empty: Value) {
    let Some((leaf, parents)) = path.split_last() else {
        return;
    };
    let mut node = document;
    for name in parents {
        let Some(dict) = node.as_dict_mut() else {
            return;
        };
        let Some((_, value)) = dict
            .iter_mut()
            .find(|(k, _)| matches!(k, Value::Str(s) if s == name))
        else {
            return;
        };
        node = value;
    }
    if let Some(dict) = node.as_dict_mut() {
        if let Some((_, value)) = dict
            .iter_mut()
            .find(|(k, _)| matches!(k, Value::Str(s) if s.as_str() == *leaf))
        {
            if matches!(value, Value::Null) {
                *value = empty;
            }
        }
    }
}

/// Return `result` only if it parses to exactly what the edit intended.
fn verified(result: String, expected_doc: &Value, path: &[&str]) -> Result<String, EntryError> {
    let mut parsed = yaml::parse(&result).map_err(|exc| {
        EntryError(format!(
            "editing {} produced invalid YAML: {exc}",
            path.join(".")
        ))
    })?;
    let mut normalized = parsed.clone();
    empty_as(&mut normalized, path, Value::List(Vec::new()));
    // Mapping order is ignored in the comparison — the splice may
    // legitimately reorder nothing, but an inserted line can surface earlier
    // in the document than the parsed-map append order suggests.
    if !Value::loose_eq(&normalized, expected_doc) {
        return Err(EntryError(format!(
            "editing {} would have changed more than the entry — refusing; edit this file on \
             the Config page instead",
            path.join(".")
        )));
    }
    let _ = &mut parsed;
    Ok(result)
}

/// Every entry of the section, parsed. Empty when the section is absent;
/// `Err` when the file does not parse — the gateway's handler lets the YAML
/// error escape (a 500), it does not answer an empty list.
pub fn list_entries(text: &str, path: &[&str]) -> Result<Vec<Value>, String> {
    let mut node = match yaml::parse(text) {
        Ok(Value::Null) => Value::Dict(Vec::new()),
        Ok(node) => node,
        Err(err) => return Err(err),
    };
    for name in path {
        let Some(dict) = node.as_dict() else {
            return Ok(Vec::new());
        };
        match Value::get(dict, name) {
            Some(child) => node = child.clone(),
            None => return Ok(Vec::new()),
        }
    }
    match node {
        Value::List(items) => Ok(items
            .into_iter()
            .filter(|item| item.as_dict().is_some())
            .collect()),
        _ => Ok(Vec::new()),
    }
}

/// The parsed entry whose `key_field` equals `key`, or `None`.
pub fn find_entry(text: &str, path: &[&str], key_field: &str, key: &str) -> Option<Value> {
    let lines: Vec<&str> = text.split('\n').collect();
    let (header, end) = locate(&lines, path).ok()?;
    for start in item_starts(&lines, header, end) {
        let stop = item_end(&lines, start, end);
        let value = item_value(&lines, start, stop);
        if let Some(dict) = value.as_ref().and_then(Value::as_dict) {
            if Value::get(dict, key_field).and_then(Value::as_str) == Some(key) {
                return value;
            }
        }
    }
    None
}

/// Replace the entry with the same key, or append a new one.
pub fn upsert_entry(
    text: &str,
    path: &[&str],
    key_field: &str,
    entry: &Value,
) -> Result<String, EntryError> {
    let key = Value::get(
        entry
            .as_dict()
            .ok_or_else(|| EntryError("entry must be a mapping".to_string()))?,
        key_field,
    )
    .and_then(Value::as_str)
    .ok_or_else(|| EntryError("entry must carry its key field".to_string()))?
    .to_string();
    let key_value = Value::Str(key.clone());

    let expected_doc = expected(text, path, |items| {
        for item in items.iter_mut() {
            let is_match = item
                .as_dict()
                .and_then(|dict| Value::get(dict, key_field))
                .map(|v| v == &key_value)
                .unwrap_or(false);
            if is_match {
                *item = entry.clone();
                return;
            }
        }
        items.push(entry.clone());
    })?;

    let lines: Vec<&str> = text.split('\n').collect();
    let located = locate(&lines, path);
    let (header, end) = match located {
        Ok(found) => found,
        Err(err) => {
            if err.0.contains("flow style") {
                return Err(err);
            }
            return verified(append_section(text, path, entry)?, &expected_doc, path);
        }
    };

    let starts = item_starts(&lines, header, end);
    for start in &starts {
        let stop = item_end(&lines, *start, end);
        let value = item_value(&lines, *start, stop);
        let is_match = value
            .as_ref()
            .and_then(Value::as_dict)
            .and_then(|dict| Value::get(dict, key_field))
            .map(|v| v == &key_value)
            .unwrap_or(false);
        if is_match {
            // Comments between the entry's fields would be deleted.
            if lines[*start..stop].iter().any(|line| {
                let stripped = line.trim();
                stripped.starts_with('#')
            }) {
                return Err(EntryError(format!(
                    "the {} entry has comments between its fields, which editing it here \
                     would delete — edit it on the Config page instead",
                    crate::textfmt::quote(&key)
                )));
            }
            let indent = indent_of(lines[*start]);
            let rendered = render(entry, indent);
            // Splice owned lines in place of the borrowed ones.
            let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            owned.splice(*start..stop, rendered);
            return verified(owned.join("\n"), &expected_doc, path);
        }
    }

    let (indent, at) = if let Some(last_start) = starts.last() {
        (
            indent_of(lines[*last_start]),
            item_end(&lines, *last_start, end),
        )
    } else {
        (indent_of(lines[header]) + 2, header + 1)
    };
    let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    let rendered = render(entry, indent);
    owned.splice(at..at, rendered);
    verified(owned.join("\n"), &expected_doc, path)
}

/// Create the missing section (and parent) and put `entry` in it.
fn append_section(text: &str, path: &[&str], entry: &Value) -> Result<String, EntryError> {
    let lines: Vec<&str> = text.split('\n').collect();
    if path.len() > 1 {
        let parent = &path[..path.len() - 1];
        let name = path[path.len() - 1];
        if let Ok((header, end)) = locate(&lines, parent) {
            let indent = indent_of(lines[header]) + 2;
            let mut block = vec![format!("{}{}:", " ".repeat(indent), name)];
            block.extend(render(entry, indent + 2));
            let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            owned.splice(end..end, block);
            return Ok(owned.join("\n"));
        }
    }
    let body: Vec<String> = path
        .iter()
        .enumerate()
        .map(|(i, name)| format!("{}{}:", "  ".repeat(i), name))
        .collect();
    let block = render(entry, 2 * path.len());
    let separator = if text.is_empty() || text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    Ok(format!(
        "{text}{separator}{}\n{}\n",
        body.join("\n"),
        block.join("\n")
    ))
}

/// Drop the entry with this key. Only its own lines go.
pub fn remove_entry(
    text: &str,
    path: &[&str],
    key_field: &str,
    key: &str,
) -> Result<String, EntryError> {
    use std::cell::Cell;
    let found = Cell::new(false);
    let key_value = Value::Str(key.to_string());
    let expected_doc = expected(text, path, |items| {
        let kept: Vec<Value> = items
            .iter()
            .filter(|item| {
                let matches = item
                    .as_dict()
                    .and_then(|dict| Value::get(dict, key_field))
                    .map(|v| v == &key_value)
                    .unwrap_or(false);
                if matches {
                    found.set(true);
                }
                !matches
            })
            .cloned()
            .collect();
        *items = kept;
    })?;
    if !found.get() {
        return Err(EntryError(format!(
            "no entry with {} {} in {}",
            key_field,
            crate::textfmt::quote(key),
            path.join(".")
        )));
    }

    let lines: Vec<&str> = text.split('\n').collect();
    let (header, end) = locate(&lines, path)?;
    for start in item_starts(&lines, header, end) {
        let stop = item_end(&lines, start, end);
        let value = item_value(&lines, start, stop);
        let is_match = value
            .as_ref()
            .and_then(Value::as_dict)
            .and_then(|dict| Value::get(dict, key_field))
            .map(|v| v == &key_value)
            .unwrap_or(false);
        if is_match {
            let mut stop = stop;
            while stop < end && lines[stop].trim().is_empty() {
                stop += 1;
            }
            let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            owned.drain(start..stop);
            return verified(owned.join("\n"), &expected_doc, path);
        }
    }
    Err(EntryError(format!(
        "no entry with {} {} in {}",
        key_field,
        crate::textfmt::quote(key),
        path.join(".")
    )))
}

// ---------------------------------------------------------------------------
// single values
// ---------------------------------------------------------------------------

/// A YAML scalar for one setting value. JSON strings are valid YAML.
fn setting_scalar(value: &serde_json::Value) -> Result<String, EntryError> {
    match value {
        serde_json::Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        serde_json::Value::Null => Ok("null".to_string()),
        // [`float_text`]: `1e-05`'s two-digit exponent, not serde_json's
        // `1e-5`.
        serde_json::Value::Number(n) if n.is_f64() => Ok(float_text(n.as_f64().expect("f64"))),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::String(s) => Ok(serde_json::to_string(s)
            .map_err(|_| EntryError("string is not valid JSON".to_string()))?),
        other => Err(EntryError(format!(
            "unsupported setting value of type {}",
            json_type_name(other)
        ))),
    }
}

fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "list",
        serde_json::Value::Object(_) => "object",
    }
}

/// `"3 # keep it low"` → `("3", " # keep it low")`. Only when the value
/// carries no quotes.
fn split_comment(rest: &str) -> (String, String) {
    if rest.contains('"') || rest.contains('\'') {
        return (rest.to_string(), String::new());
    }
    match rest.split_once('#') {
        None => (rest.trim_end().to_string(), String::new()),
        Some((head, tail)) => (head.trim_end().to_string(), format!(" #{tail}")),
    }
}

/// The current value at a dotted path, or `None` when it is not set; `Err`
/// when the file does not parse (the gateway's read path 500s on that).
pub fn read_value(text: &str, path: &[&str]) -> Result<Option<Value>, String> {
    let mut node = match yaml::parse(text) {
        Ok(Value::Null) => Value::Dict(Vec::new()),
        Ok(node) => node,
        Err(err) => return Err(err),
    };
    for name in path {
        // A missing key along the path is "not set"; only an unparseable
        // file is the error case.
        let Some(dict) = node.as_dict() else {
            return Ok(None);
        };
        let Some(child) = Value::get(dict, name) else {
            return Ok(None);
        };
        node = child.clone();
    }
    if matches!(node, Value::Null) {
        Ok(None)
    } else {
        Ok(Some(node))
    }
}

/// Set one scalar, leaving the rest of the file — comments included — alone.
pub fn set_value(
    text: &str,
    path: &[&str],
    value: &serde_json::Value,
) -> Result<String, EntryError> {
    let document = match yaml::parse(text)? {
        Value::Null => Value::Dict(Vec::new()),
        doc => doc,
    };
    let mut expected_doc = document;
    {
        let entries = expected_doc
            .as_dict_mut()
            .ok_or_else(|| EntryError("config must be a mapping at the top level".to_string()))?;
        let mut node = entries as *mut Vec<(Value, Value)>;
        for name in &path[..path.len() - 1] {
            let child = unsafe {
                let dict = &mut *node;
                let position = dict
                    .iter()
                    .position(|(k, _)| matches!(k, Value::Str(s) if s == name));
                let index = match position {
                    Some(index) => index,
                    None => {
                        dict.push((Value::Str(name.to_string()), Value::Dict(Vec::new())));
                        dict.len() - 1
                    }
                };
                let (_, value) = &mut dict[index];
                if value.as_dict().is_none() {
                    return Err(EntryError(format!("{name} is not a mapping")));
                }
                value.as_dict_mut().expect("checked")
            };
            node = child as *mut Vec<(Value, Value)>;
        }
        let leaf = Value::Str(path[path.len() - 1].to_string());
        let yaml_value = json_to_yaml(value);
        let last = unsafe { &mut *node };
        match last.iter_mut().position(|(k, _)| *k == leaf) {
            Some(index) => last[index].1 = yaml_value,
            None => last.push((leaf, yaml_value)),
        }
    }

    let lines: Vec<&str> = text.split('\n').collect();
    let rendered = setting_scalar(value)?;

    // Narrow to the innermost section that exists, remembering how deep.
    let (mut start, mut end, mut indent, mut depth) = (0usize, lines.len(), -2i64, 0usize);
    for name in &path[..path.len() - 1] {
        let Some(header) = find_header(&lines, name, start, end) else {
            break;
        };
        indent = indent_of(lines[header]) as i64;
        start = header + 1;
        end = block_end(&lines, header, end);
        depth += 1;
    }

    let leaf = path[path.len() - 1];
    let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    if depth == path.len() - 1 {
        for index in start..end {
            let line = &lines[index];
            let line_indent = indent_of(line) as i64;
            let indented = line.trim_start_matches(' ');
            let Some(rest) = indented.strip_prefix(leaf) else {
                continue;
            };
            let Some(rest) = rest.strip_prefix(':') else {
                continue;
            };
            if line_indent != indent + 2 {
                continue;
            }
            let after_colon = rest.strip_prefix(' ').unwrap_or(rest);
            let (_, comment) = split_comment(after_colon);
            owned[index] = format!(
                "{}{}: {rendered}{comment}",
                " ".repeat(line_indent as usize),
                leaf
            );
            return verified(owned.join("\n"), &expected_doc, path);
        }
        owned.insert(
            start,
            format!("{}{}: {rendered}", " ".repeat((indent + 2) as usize), leaf),
        );
        return verified(owned.join("\n"), &expected_doc, path);
    }

    // Missing sections: write the rest of the chain under what did exist.
    let mut block = Vec::new();
    for (i, name) in path[depth..path.len() - 1].iter().enumerate() {
        block.push(format!(
            "{}{}:",
            " ".repeat((indent + 2 + 2 * i as i64) as usize),
            name
        ));
    }
    let last_i = path[depth..path.len() - 1].len() as i64;
    block.push(format!(
        "{}{leaf}: {rendered}",
        " ".repeat((indent + 2 + 2 * last_i) as usize)
    ));
    let at = if depth > 0 {
        end
    } else if !lines.is_empty() && lines[lines.len() - 1].is_empty() {
        lines.len() - 1
    } else {
        lines.len()
    };
    owned.splice(at..at, block);
    verified(owned.join("\n"), &expected_doc, path)
}

fn json_to_yaml(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::Str(s.clone()),
        serde_json::Value::Array(items) => Value::List(items.iter().map(json_to_yaml).collect()),
        serde_json::Value::Object(map) => Value::Dict(
            map.iter()
                .map(|(k, v)| (Value::Str(k.clone()), json_to_yaml(v)))
                .collect(),
        ),
    }
}

/// Delete the headers of groups left holding nothing by a removal.
fn drop_empty_groups(lines: &mut Vec<String>, path: &[&str]) {
    for depth in (1..path.len()).rev() {
        let mut start = 0usize;
        let mut end = lines.len();
        let mut header = None;
        for name in &path[..depth] {
            let found = find_header(
                &lines.iter().map(String::as_str).collect::<Vec<_>>(),
                name,
                start,
                end,
            );
            let Some(found) = found else {
                return;
            };
            header = Some(found);
            start = found + 1;
            end = block_end(
                &lines.iter().map(String::as_str).collect::<Vec<_>>(),
                found,
                end,
            );
        }
        let Some(header) = header else { return };
        if lines[start..end].iter().any(|line| !line.trim().is_empty()) {
            return;
        }
        lines.drain(header..end);
    }
}

/// Delete one setting so its schema default applies again.
pub fn remove_value(text: &str, path: &[&str]) -> Result<String, EntryError> {
    let document = match yaml::parse(text)? {
        Value::Null => Value::Dict(Vec::new()),
        doc => doc,
    };
    let mut expected_doc = document;
    {
        // The parsed form after the removal, with emptied groups dropped.
        let entries = expected_doc
            .as_dict_mut()
            .ok_or_else(|| EntryError("config must be a mapping at the top level".to_string()))?;
        let mut chain: Vec<*mut Vec<(Value, Value)>> = vec![entries as *mut _];
        for name in &path[..path.len() - 1] {
            let top = chain[chain.len() - 1];
            let last = unsafe { &mut *top };

            let child = last
                .iter_mut()
                .find(|(k, _)| matches!(k, Value::Str(s) if s == name))
                .map(|(_, v)| v);
            let Some(child) = child else {
                break;
            };
            if child.as_dict().is_none() {
                break;
            }
            chain.push(child.as_dict_mut().expect("checked") as *mut _);
        }
        let leaf = Value::Str(path[path.len() - 1].to_string());
        let top = chain[chain.len() - 1];
        let last = unsafe { &mut *top };
        if let Some(index) = last.iter().position(|(k, _)| *k == leaf) {
            last.remove(index);
        }
        for depth in (1..chain.len()).rev() {
            let node = chain[depth];
            if !unsafe { &*node }.is_empty() {
                break;
            }
            let parent = unsafe { &mut *chain[depth - 1] };
            let name = Value::Str(path[depth - 1].to_string());
            if let Some(index) = parent.iter().position(|(k, _)| *k == name) {
                parent.remove(index);
            }
        }
    }

    let lines: Vec<&str> = text.split('\n').collect();
    let (mut start, mut end, mut indent) = (0usize, lines.len(), -2i64);
    for name in &path[..path.len() - 1] {
        let Some(header) = find_header(&lines, name, start, end) else {
            return Ok(text.to_string()); // nothing to remove
        };
        indent = indent_of(lines[header]) as i64;
        start = header + 1;
        end = block_end(&lines, header, end);
    }

    let leaf = path[path.len() - 1];
    for index in start..end {
        let line = lines[index];
        let line_indent = indent_of(line) as i64;
        let indented = line.trim_start_matches(' ');
        let Some(rest) = indented.strip_prefix(leaf) else {
            continue;
        };
        if rest.starts_with(':') && line_indent == indent + 2 {
            let mut owned: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            owned.remove(index);
            drop_empty_groups(&mut owned, path);
            let result = owned.join("\n");
            let mut parsed = yaml::parse(&result).map_err(|exc| {
                EntryError(format!(
                    "removing {} produced invalid YAML: {exc}",
                    path.join(".")
                ))
            })?;
            let (_, parents) = path.split_last().expect("non-empty path");
            empty_as(&mut parsed, parents, Value::Dict(Vec::new()));
            if !Value::loose_eq(&parsed, &expected_doc) {
                return Err(EntryError(format!(
                    "removing {} would have changed more than that key — refusing; edit this \
                     file on the Config page instead",
                    path.join(".")
                )));
            }
            return Ok(result);
        }
    }
    Ok(text.to_string())
}

/// A parsed entry value as JSON text, for error messages.
pub fn value_repr(value: &Value) -> String {
    super::checks::value_text(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_cases() -> Vec<(serde_json::Value, usize, Vec<String>)> {
        let text = include_str!("entries_fixtures.json");
        let parsed: serde_json::Value = serde_json::from_str(text).expect("fixtures json");
        parsed
            .as_array()
            .expect("array")
            .iter()
            .map(|case| {
                let entry = case["entry"].clone();
                let indent = case["indent"].as_u64().expect("indent") as usize;
                let expected: Vec<String> = case["expected"]
                    .as_array()
                    .expect("lines")
                    .iter()
                    .map(|l| l.as_str().expect("string").to_string())
                    .collect();
                (entry, indent, expected)
            })
            .collect()
    }

    #[test]
    fn renders_the_fixture_corpus() {
        for (entry, indent, expected) in fixture_cases() {
            let yaml_entry = json_to_yaml(&entry);
            let rendered = render(&yaml_entry, indent);
            assert_eq!(
                rendered, expected,
                "render mismatch for {entry} at indent {indent}"
            );
        }
    }

    const BASE: &str = "routing:\n  providers:\n    # the local one\n    - id: ollama\n      type: local\n      region: local\n      base_url: http://127.0.0.1:11434\n    - id: mistral\n      type: cloud\n      region: eu\n      base_url: https://api.mistral.ai/v1\n";

    #[test]
    fn upsert_replaces_only_the_entry() {
        let entry = json_to_yaml(&serde_json::json!({
            "id": "mistral", "type": "cloud", "region": "eu",
            "base_url": "https://api.mistral.ai/v2"
        }));
        let result = upsert_entry(BASE, &["routing", "providers"], "id", &entry).expect("upsert");
        // The comment above ollama and both entries survive; only mistral's
        // base_url line changed.
        assert!(result.contains("    # the local one\n"));
        assert_eq!(result.matches("- id:").count(), 2);
        assert!(result.contains("https://api.mistral.ai/v2"));
        assert!(!result.contains("https://api.mistral.ai/v1\n"));
    }

    #[test]
    fn upsert_appends_after_the_last_entry() {
        let entry = json_to_yaml(&serde_json::json!({
            "id": "openai", "type": "cloud", "region": "other", "base_url": "https://x"
        }));
        let result = upsert_entry(BASE, &["routing", "providers"], "id", &entry).expect("upsert");
        assert!(result.ends_with(
            "    - id: openai\n      type: cloud\n      region: other\n      base_url: https://x\n"
        ));
    }

    #[test]
    fn remove_entry_keeps_the_rest() {
        let result = remove_entry(BASE, &["routing", "providers"], "id", "ollama").expect("remove");
        assert!(!result.contains("ollama"));
        assert!(result.contains("    # the local one\n"));
        assert!(result.contains("mistral"));
    }

    #[test]
    fn remove_missing_entry_errors() {
        let err = remove_entry(BASE, &["routing", "providers"], "id", "nope").unwrap_err();
        assert_eq!(err.0, "no entry with id 'nope' in routing.providers");
    }

    #[test]
    fn refuses_flow_style() {
        let text = "routing:\n  providers: [{id: a}]\n";
        let entry = json_to_yaml(&serde_json::json!({"id": "b"}));
        let err = upsert_entry(text, &["routing", "providers"], "id", &entry).unwrap_err();
        assert!(err.0.contains("flow style"), "{err}");
    }

    #[test]
    fn set_value_replaces_in_line_and_keeps_the_comment() {
        // The new value is a JSON scalar, so the string
        // stays JSON-quoted; the trailing comment survives.
        let text = "runtime:\n  # what to bill in\n  currency: EUR # keep it low\n";
        let result =
            set_value(text, &["runtime", "currency"], &serde_json::json!("USD")).expect("set");
        assert_eq!(
            result,
            "runtime:\n  # what to bill in\n  currency: \"USD\" # keep it low\n"
        );
    }

    #[test]
    fn set_value_adds_inside_the_deepest_section() {
        // The block lands after the existing
        // block (including the empty line a trailing newline leaves), and the
        // result ends without a newline.
        let text = "routing:\n  cache_ratio: 1.0\n";
        let result = set_value(
            text,
            &["routing", "resilience", "retries", "per_target"],
            &serde_json::json!(3),
        )
        .expect("set");
        assert_eq!(
            result,
            "routing:\n  cache_ratio: 1.0\n\n  resilience:\n    retries:\n      per_target: 3"
        );
    }

    #[test]
    fn remove_value_drops_the_key_and_empty_groups() {
        let text =
            "routing:\n  resilience:\n    retries:\n      per_target: 3\n  cache_ratio: 1.0\n";
        let result = remove_value(text, &["routing", "resilience", "retries", "per_target"])
            .expect("remove");
        assert_eq!(result, "routing:\n  cache_ratio: 1.0\n");
    }

    #[test]
    fn read_value_finds_nested() {
        let text = "runtime:\n  currency: EUR\n";
        assert_eq!(
            read_value(text, &["runtime", "currency"]).expect("parses"),
            Some(Value::Str("EUR".into()))
        );
        assert_eq!(read_value(text, &["runtime", "other"]), Ok(None));
    }
}

#[cfg(test)]
mod merge_order_regression {
    use super::*;

    fn yaml_to_json(value: &Value) -> serde_json::Value {
        match value {
            Value::Null => serde_json::Value::Null,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Int(i) => serde_json::json!(i),
            Value::Float(f) => serde_json::json!(f),
            Value::Date(iso) => serde_json::json!(iso),
            Value::DateTime { text, .. } => serde_json::json!(text),
            Value::Str(s) => serde_json::Value::String(s.clone()),
            Value::Bytes(_) => serde_json::Value::Null,
            Value::List(items) => {
                serde_json::Value::Array(items.iter().map(yaml_to_json).collect())
            }
            Value::Dict(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    map.insert(k.as_str().unwrap().to_string(), yaml_to_json(v));
                }
                serde_json::Value::Object(map)
            }
        }
    }

    fn json_to_yaml2(value: &serde_json::Value) -> Value {
        match value {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else {
                    Value::Float(n.as_f64().unwrap())
                }
            }
            serde_json::Value::String(s) => Value::Str(s.clone()),
            serde_json::Value::Array(items) => {
                Value::List(items.iter().map(json_to_yaml2).collect())
            }
            serde_json::Value::Object(map) => Value::Dict(
                map.iter()
                    .map(|(k, v)| (Value::Str(k.clone()), json_to_yaml2(v)))
                    .collect(),
            ),
        }
    }

    #[test]
    fn merge_preserves_field_order() {
        let body = r#"{"entry": {"output_price": 15.0, "parameter_drop": ["logit_bias"]}, "remove": ["access_groups"]}"#;
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
        let fields = parsed.get("entry").unwrap().as_object().unwrap();
        println!("body field order: {:?}", fields.keys().collect::<Vec<_>>());
        let current_text = "name: claude-eu\nprovider: fake\nupstream_model: x\ninput_price: 3.0\naccess_groups:\n  - eu\n";
        let current = yaml::parse(current_text).unwrap();
        let mut merged = match &current {
            Value::Dict(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    map.insert(k.as_str().unwrap().to_string(), yaml_to_json(v));
                }
                map
            }
            _ => unreachable!(),
        };
        for (field, value) in fields {
            merged.insert(field.clone(), yaml_to_json(&json_to_yaml2(value)));
        }
        // `shift_remove` keeps the order of the remaining fields.
        merged.shift_remove("access_groups");
        let order: Vec<&String> = merged.keys().collect();
        assert_eq!(
            order,
            [
                "name",
                "provider",
                "upstream_model",
                "input_price",
                "output_price",
                "parameter_drop"
            ],
            "the merge keeps field order"
        );
        let spliced = upsert_entry(
            "models:\n  - name: bench-model\n    provider: fake\n    upstream_model: b\n",
            &["models"],
            "name",
            &json_to_yaml2(&serde_json::Value::Object(merged)),
        )
        .unwrap();
        assert!(
            spliced
                .find("    output_price: 15.0\n    parameter_drop:")
                .is_some(),
            "output_price renders before parameter_drop: {spliced}"
        );
    }
}

#[test]
fn setting_scalar_renders_floats_with_a_fraction() {
    assert_eq!(setting_scalar(&serde_json::json!(1e-5)).unwrap(), "1e-05");
    assert_eq!(setting_scalar(&serde_json::json!(1e20)).unwrap(), "1e+20");
    assert_eq!(setting_scalar(&serde_json::json!(0.1)).unwrap(), "0.1");
    assert_eq!(setting_scalar(&serde_json::json!(3)).unwrap(), "3");
}
