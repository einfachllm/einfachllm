//! Responses tools a Chat model has no form for, carried as functions.
//!
//! Coding agents (Codex) declare `custom` tools, whose input is free text,
//! and `namespace` groups. A model behind Chat Completions knows functions
//! only, so a custom tool becomes a function with one string argument and a
//! group's members become functions named `{namespace}__{tool}`. [`ToolMap`]
//! remembers what each function stood for, and the answer is told back in the
//! client's own terms. What has no equivalent (hosted search, computer use)
//! is listed in [`ToolMap::dropped`], which the response reports.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Names the declared tools that did not reach the model.
pub(crate) const DROPPED_TOOLS_HEADER: &str = "x-einfachllm-dropped-tools";

/// The longest function name Chat Completions accepts.
const MAX_FUNCTION_NAME: usize = 64;

/// The one argument of a function standing in for a custom tool.
const INPUT: &str = "input";

/// The tool a Chat function stands for.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Origin {
    pub name: String,
    pub namespace: Option<String>,
    pub custom: bool,
}

/// The tools of one request: what the model is given, and what each function
/// name means to the client.
#[derive(Debug, Default)]
pub(crate) struct ToolMap {
    /// The declarations to send, in the client's order.
    pub functions: Vec<Value>,
    /// The tools without a Chat form, by name or type.
    pub dropped: Vec<String>,
    /// Function name → tool, for those the client knows differently.
    origins: HashMap<String, Origin>,
}

fn text<'a>(obj: &'a Map<String, Value>, field: &str) -> Option<&'a str> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// `{namespace}__{name}` where Chat accepts that name, otherwise a shortened
/// form ending in a digest of the full one, so two tools never share it.
/// Depends on the two names only: a call in the history gets the name its
/// declaration has.
fn function_name(namespace: Option<&str>, name: &str) -> String {
    let Some(namespace) = namespace else {
        return name.to_owned();
    };
    let joined = format!("{namespace}__{name}");
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if joined.len() <= MAX_FUNCTION_NAME && joined.chars().all(valid) {
        return joined;
    }
    shortened(namespace, name)
}

fn shortened(namespace: &str, name: &str) -> String {
    // The separator cannot occur in either part's JSON-decoded name by
    // accident of concatenation: ("a", "b__c") and ("a__b", "c") differ.
    let digest = Sha256::digest(format!("{namespace}\0{name}"));
    let suffix: String = digest.iter().take(5).map(|b| format!("{b:02x}")).collect();
    let mut head: String = format!("{namespace}__{name}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    head.truncate(MAX_FUNCTION_NAME - suffix.len() - 1);
    format!("{head}_{suffix}")
}

/// The description a custom tool's function carries. The grammar cannot be
/// enforced through Chat, so the model is told about it.
fn custom_description(obj: &Map<String, Value>) -> String {
    let mut out = text(obj, "description").unwrap_or("").to_owned();
    let format = obj.get("format").and_then(Value::as_object);
    if let Some(format) = format.filter(|f| text(f, "type") == Some("grammar")) {
        if let Some(definition) = text(format, "definition") {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            let syntax = text(format, "syntax").unwrap_or("following");
            out.push_str(&format!(
                "`{INPUT}` must match this {syntax} grammar:\n{definition}"
            ));
        }
    }
    out
}

impl ToolMap {
    /// The tools of a Responses request: `tools[]`, then those its input
    /// items add mid-conversation.
    pub fn of(body: &Value) -> Self {
        let mut map = Self::default();
        let mut taken = HashSet::new();
        let added = body
            .get("input")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                matches!(
                    item.get("type").and_then(Value::as_str),
                    Some("additional_tools" | "tool_search_output")
                )
            });
        for holder in std::iter::once(body).chain(added) {
            for tool in holder
                .get("tools")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                map.declare(tool, None, &mut taken);
            }
        }
        map
    }

    fn declare(&mut self, tool: &Value, namespace: Option<&str>, taken: &mut HashSet<String>) {
        let Some(obj) = tool.as_object() else {
            return;
        };
        let kind = text(obj, "type").unwrap_or("");
        let name = text(obj, "name");
        let (custom, name) = match (kind, name) {
            ("function", Some(name)) => (false, name),
            ("custom", Some(name)) => (true, name),
            // Groups do not nest on the wire.
            ("namespace", Some(group)) if namespace.is_none() => {
                for member in obj
                    .get("tools")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    self.declare(member, Some(group), taken);
                }
                return;
            }
            _ => {
                let label = if kind.is_empty() { "unknown" } else { kind };
                if !self.dropped.iter().any(|d| d == label) {
                    self.dropped.push(label.to_owned());
                }
                return;
            }
        };
        let origin = Origin {
            name: name.to_owned(),
            namespace: namespace.map(str::to_owned),
            custom,
        };
        let mut wire = function_name(namespace, name);
        if taken.contains(&wire) {
            // The same tool twice (declared, then found by a search), or
            // another one under its name: the first keeps the plain form.
            let known = self.origin(&wire);
            if known == origin {
                return;
            }
            wire = shortened(
                namespace.unwrap_or(if custom { "custom" } else { "" }),
                name,
            );
            if taken.contains(&wire) {
                return;
            }
        }
        taken.insert(wire.clone());

        let mut function = Map::new();
        function.insert("name".into(), json!(wire));
        if custom {
            function.insert("description".into(), json!(custom_description(obj)));
            function.insert(
                "parameters".into(),
                json!({
                    "type": "object",
                    "properties": {INPUT: {"type": "string", "description": "The tool's input, as plain text."}},
                    "required": [INPUT],
                    "additionalProperties": false,
                }),
            );
        } else {
            for field in ["description", "parameters", "strict"] {
                if let Some(value) = obj.get(field).filter(|v| !v.is_null()) {
                    function.insert(field.into(), value.clone());
                }
            }
        }
        self.functions
            .push(json!({"type": "function", "function": function}));
        if custom || origin.namespace.is_some() || wire != origin.name {
            self.origins.insert(wire, origin);
        }
    }

    /// The tool a function name in the model's answer stands for.
    pub fn origin(&self, function: &str) -> Origin {
        self.origins
            .get(function)
            .cloned()
            .unwrap_or_else(|| Origin {
                name: function.to_owned(),
                ..Origin::default()
            })
    }

    /// The function name for a tool the client names, declared or not (a
    /// call in the history may be to a tool that is gone).
    pub fn wire_name(&self, origin: &Origin) -> String {
        self.origins
            .iter()
            .find(|(_, known)| *known == origin)
            .map(|(wire, _)| wire.clone())
            .unwrap_or_else(|| function_name(origin.namespace.as_deref(), &origin.name))
    }
}

/// The tool an input item or a `tool_choice` names.
pub(crate) fn origin_of(obj: &Map<String, Value>, custom: bool) -> Origin {
    Origin {
        name: text(obj, "name").unwrap_or("").to_owned(),
        namespace: text(obj, "namespace").map(str::to_owned),
        custom,
    }
}

/// A custom tool's input as the arguments of its function.
pub(crate) fn input_to_arguments(input: Option<&Value>) -> String {
    let input = match input {
        Some(Value::String(s)) => json!(s),
        None | Some(Value::Null) => json!(""),
        Some(other) => json!(other.to_string()),
    };
    json!({ INPUT: input }).to_string()
}

/// Reads a custom tool's input out of its function's arguments while they
/// stream in. The text handed out is final: what the closing item reports is
/// exactly what was streamed, whatever follows in the arguments.
#[derive(Debug, Default)]
pub(crate) struct InputReader {
    /// Where in the arguments the next unread character is; `None` until the
    /// opening `{"input": "` has arrived.
    at: Option<usize>,
    closed: bool,
    input: String,
}

impl InputReader {
    /// The input that became readable with the arguments received so far.
    pub fn read(&mut self, arguments: &str) -> String {
        if self.closed {
            return String::new();
        }
        let Some(mut at) = self.at.or_else(|| value_start(arguments)) else {
            return String::new();
        };
        let mut fresh = String::new();
        while let Some(c) = arguments[at..].chars().next() {
            match c {
                '"' => {
                    self.closed = true;
                    break;
                }
                '\\' => match escape(&arguments[at..]) {
                    Some((decoded, len)) => {
                        fresh.push(decoded);
                        at += len;
                    }
                    None => break,
                },
                // A raw line break is not JSON, but models write it.
                c => {
                    fresh.push(c);
                    at += c.len_utf8();
                }
            }
        }
        self.at = Some(at);
        self.input.push_str(&fresh);
        fresh
    }

    /// Whether any input was recognised, i.e. handed out as it came.
    pub fn started(&self) -> bool {
        self.at.is_some()
    }

    /// The whole input once the arguments are complete. Arguments of another
    /// shape are read as JSON, and as the bare input when they are not that.
    pub fn finish(mut self, arguments: &str) -> String {
        self.read(arguments);
        if self.at.is_some() {
            return self.input;
        }
        match serde_json::from_str::<Value>(arguments) {
            Ok(Value::Object(fields)) if fields.is_empty() => String::new(),
            Ok(Value::Object(fields)) if fields.get(INPUT).is_some_and(Value::is_string) => {
                fields[INPUT].as_str().unwrap_or("").to_owned()
            }
            _ => arguments.to_owned(),
        }
    }
}

/// The offset just past `{"input": "`, or `None` if the arguments do not (or
/// not yet) begin that way.
fn value_start(arguments: &str) -> Option<usize> {
    let mut rest = arguments;
    for token in ["{", "\"input\"", ":", "\""] {
        rest = rest.trim_start().strip_prefix(token)?;
    }
    Some(arguments.len() - rest.len())
}

/// The character an escape at the start of `s` stands for and the escape's
/// length, or `None` while it is incomplete. Half a surrogate pair and an
/// unknown escape read as U+FFFD and as the character itself.
fn escape(s: &str) -> Option<(char, usize)> {
    let kind = s[1..].chars().next()?;
    let plain = match kind {
        'n' => '\n',
        't' => '\t',
        'r' => '\r',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'u' => {
            let unit = |from: usize| -> Option<Option<u32>> {
                let digits = s.as_bytes().get(from..from + 4)?;
                Some(
                    std::str::from_utf8(digits)
                        .ok()
                        .and_then(|d| u32::from_str_radix(d, 16).ok()),
                )
            };
            let Some(high) = unit(2)? else {
                return Some(('\u{fffd}', 2));
            };
            if !(0xD800..0xDC00).contains(&high) {
                return Some((char::from_u32(high).unwrap_or('\u{fffd}'), 6));
            }
            let next = s.as_bytes().get(6..8);
            let pair = match next {
                Some(b"\\u") => unit(8)?,
                Some(_) => None,
                // The other half may still be on its way.
                None => return None,
            };
            return Some(match pair {
                Some(low) if (0xDC00..0xE000).contains(&low) => (
                    char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
                        .unwrap_or('\u{fffd}'),
                    12,
                ),
                _ => ('\u{fffd}', 6),
            });
        }
        other => other,
    };
    Some((plain, 1 + kind.len_utf8()))
}

/// Report the tools that did not reach the model, so a client can tell "the
/// model did not use it" from "the model never saw it".
pub(crate) fn with_dropped_tools(
    mut response: axum::response::Response,
    dropped: &[String],
) -> axum::response::Response {
    // The names are the client's own; only what fits a header is repeated.
    let names: Vec<&str> = dropped
        .iter()
        .map(String::as_str)
        .filter(|n| n.len() <= 64 && n.bytes().all(|b| b.is_ascii_graphic() && b != b','))
        .take(20)
        .collect();
    if let Ok(value) = axum::http::HeaderValue::from_str(&names.join(", ")) {
        if !names.is_empty() {
            response.headers_mut().insert(DROPPED_TOOLS_HEADER, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(map: &ToolMap) -> Vec<&str> {
        map.functions
            .iter()
            .map(|f| f["function"]["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn custom_and_grouped_tools_become_functions_and_back() {
        let map = ToolMap::of(&json!({"tools": [
            {"type": "function", "name": "shell", "parameters": {"type": "object"}},
            {"type": "custom", "name": "apply_patch", "description": "Edit files.",
             "format": {"type": "grammar", "syntax": "lark", "definition": "start: \"x\""}},
            {"type": "namespace", "name": "crm", "description": "d", "tools": [
                {"type": "function", "name": "find", "defer_loading": true},
                {"type": "custom", "name": "note"},
                {"type": "web_search"},
            ]},
            {"type": "web_search"},
        ]}));
        assert_eq!(
            names(&map),
            ["shell", "apply_patch", "crm__find", "crm__note"]
        );
        assert_eq!(map.dropped, ["web_search"]);
        let patch = &map.functions[1]["function"];
        assert_eq!(
            patch["description"],
            "Edit files.\n\n`input` must match this lark grammar:\nstart: \"x\""
        );
        assert_eq!(patch["parameters"]["required"], json!(["input"]));
        for wire in ["shell", "apply_patch", "crm__find", "crm__note"] {
            assert_eq!(map.wire_name(&map.origin(wire)), wire);
        }
        assert_eq!(
            map.origin("crm__note"),
            Origin {
                name: "note".into(),
                namespace: Some("crm".into()),
                custom: true
            }
        );
        assert_eq!(map.origin("shell").namespace, None);
    }

    #[test]
    fn names_stay_unique_and_within_the_limit() {
        let long = "x".repeat(70);
        let map = ToolMap::of(&json!({"tools": [
            {"type": "function", "name": "a__b"},
            {"type": "namespace", "name": "a", "tools": [{"type": "function", "name": "b"}]},
            {"type": "namespace", "name": "a.b", "tools": [
                {"type": "function", "name": long}, {"type": "function", "name": format!("{long}y")}]},
            {"type": "custom", "name": "a__b"},
        ], "input": [
            {"type": "additional_tools", "tools": [{"type": "function", "name": "a__b"}, {"type": "function", "name": "late"}]},
        ]}));
        let names = names(&map);
        assert_eq!(names.len(), 6, "{names:?}");
        assert_eq!(names.iter().collect::<HashSet<_>>().len(), 6);
        assert_eq!((names[0], names[5]), ("a__b", "late"));
        for wire in names {
            assert!(wire.len() <= 64 && !wire.contains('.'), "{wire}");
            assert_eq!(map.wire_name(&map.origin(wire)), wire);
        }
        // A call to a tool no longer declared gets the name it had.
        let gone = Origin {
            name: long.clone(),
            namespace: Some("a.b".into()),
            custom: false,
        };
        assert_eq!(ToolMap::default().wire_name(&gone), map.wire_name(&gone));
    }

    #[test]
    fn input_reads_the_same_whole_and_in_any_split() {
        let input = "*** Begin \"Patch\"\n\\ tab\t é 😀 \u{1}/";
        let compact = input_to_arguments(Some(&json!(input)));
        let ascii =
            r#" { "input" : "*** Begin \"Patch\"\n\\ tab\t \u00e9 \ud83d\ude00 \u0001\/" }"#;
        for arguments in [compact.as_str(), ascii] {
            assert_eq!(InputReader::default().finish(arguments), input);
            let mut reader = InputReader::default();
            let mut streamed = String::new();
            for (end, _) in arguments.char_indices().skip(1) {
                streamed.push_str(&reader.read(&arguments[..end]));
            }
            assert_eq!(streamed, input);
            assert_eq!(reader.finish(arguments), input);
        }
    }

    #[test]
    fn odd_arguments_still_yield_an_input() {
        for (arguments, input) in [
            ("raw patch", "raw patch"),
            (r#"{"why":"x","input":"later"}"#, "later"),
            (r#"{"input":"cut of"#, "cut of"),
            (r#"{"input":"half \ud83d"#, "half "),
            (r#"{"input":"lone \ud83d."}"#, "lone \u{fffd}."),
            (r#"{"input":"bad \uZZZZ"}"#, "bad \u{fffd}ZZZZ"),
            ("{\"input\":\"a\nb\"}", "a\nb"),
            (r#"{"input":"first","input":"second"}"#, "first"),
            ("", ""),
            ("{}", ""),
        ] {
            assert_eq!(
                InputReader::default().finish(arguments),
                input,
                "{arguments}"
            );
        }
    }
}
