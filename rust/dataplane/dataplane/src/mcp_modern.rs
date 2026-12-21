//! MCP revision `2026-07-28`: the parts that differ from the handshake-based
//! revisions, free of I/O so `mcp.rs` can serve both on one endpoint.
//!
//! The revision has no `initialize` and no session: every request states its
//! protocol version and the client's capabilities in `params._meta`, mirrored
//! into headers that must agree with the body. A server that needs input
//! answers `input_required` and the client repeats the request with the
//! answers, instead of being called back mid-stream.

use std::collections::HashSet;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde_json::{json, Map, Value};

/// The revision this module implements.
pub const VERSION: &str = "2026-07-28";

/// Every `_meta` key the protocol itself defines starts with this.
const RESERVED: &str = "io.modelcontextprotocol/";
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const META_SUBSCRIPTION: &str = "io.modelcontextprotocol/subscriptionId";

pub const HEADER_MISMATCH: i64 = -32020;
pub const MISSING_CAPABILITY: i64 = -32021;
pub const UNSUPPORTED_VERSION: i64 = -32022;
const INVALID_PARAMS: i64 = -32602;

/// How long a client may take to answer an `input_required` result.
const STATE_TTL_SECONDS: i64 = 3600;
const STATE_DOMAIN: &str = "einfachllm:mcp-request-state:v1";

/// The methods that may answer `input_required`, which are also the ones
/// whose target is mirrored into `Mcp-Name`; the field it is taken from.
pub fn name_field(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        _ => None,
    }
}

/// A client request under this revision, checked.
#[derive(Clone)]
pub struct Modern {
    /// The client's declared capabilities this gateway can pass on.
    capabilities: Map<String, Value>,
    log_level: Option<Value>,
    server_info: Value,
    /// How long the client may keep a `tools/list` answer.
    tools_ttl_ms: u64,
}

/// A JSON-RPC error on the HTTP status this revision prescribes for it.
pub fn error(
    status: StatusCode,
    id: &Value,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> Response {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    (
        status,
        axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": error})),
    )
        .into_response()
}

/// Which revision a request is under: `Ok(None)` for the handshake-based ones,
/// the checked request for this one, or the refusal the client gets.
///
/// `legacy` are the older revisions this gateway serves. A request belongs to
/// this one when it says so in `_meta` or in the version header, or when it
/// uses a method only this one has.
pub fn detect(
    headers: &HeaderMap,
    id: &Value,
    method: &str,
    params: &Value,
    legacy: &[&str],
    gateway_version: &str,
    tools_ttl_secs: f64,
) -> Result<Option<Modern>, Box<Response>> {
    let meta = params.get("_meta");
    let stated = meta.and_then(|m| m.get(META_VERSION));
    let header = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok());
    if stated
        .and_then(Value::as_str)
        .is_some_and(|v| legacy.contains(&v))
    {
        return Ok(None);
    }
    // Revisions are dates, so the text order is the time order.
    if stated.is_none()
        && header.is_none_or(|v| v < VERSION)
        && !matches!(method, "server/discover" | "subscriptions/listen")
    {
        return Ok(None);
    }
    let refuse = |code: i64, message: String, data: Option<Value>| {
        Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            id,
            code,
            &message,
            data,
        )))
    };
    let Some(version) = stated.and_then(Value::as_str) else {
        return refuse(
            INVALID_PARAMS,
            format!("params._meta requires a string '{META_VERSION}'"),
            None,
        );
    };
    let mut expected = vec![
        ("MCP-Protocol-Version", version, false),
        ("Mcp-Method", method, false),
    ];
    if let Some(field) = name_field(method) {
        // A missing name is the method's own error, reported by the method.
        if let Some(name) = params.get(field).and_then(Value::as_str) {
            expected.push(("Mcp-Name", name, true));
        }
    }
    for (name, body, encoded) in expected {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            return refuse(
                HEADER_MISMATCH,
                format!("Header mismatch: the {name} header is required"),
                None,
            );
        };
        let value = value.to_str().ok().map(str::to_owned);
        let value = if encoded {
            value.and_then(|v| decode_header(&v))
        } else {
            value
        };
        if values.next().is_some() || value.as_deref() != Some(body) {
            return refuse(
                HEADER_MISMATCH,
                format!("Header mismatch: the {name} header does not match the request body"),
                None,
            );
        }
    }
    if version != VERSION {
        return refuse(
            UNSUPPORTED_VERSION,
            "Unsupported protocol version".to_owned(),
            Some(json!({"supported": supported(legacy), "requested": version})),
        );
    }
    let Some(declared) = meta
        .and_then(|m| m.get(META_CAPABILITIES))
        .and_then(Value::as_object)
    else {
        return refuse(
            INVALID_PARAMS,
            format!("params._meta requires an object '{META_CAPABILITIES}'"),
            None,
        );
    };
    // Extensions are left out: a server using one would answer in a form
    // this gateway neither checks nor relays.
    let capabilities = declared
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "elicitation" | "sampling" | "roots"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    Ok(Some(Modern {
        capabilities,
        log_level: meta
            .and_then(|m| m.get(META_LOG_LEVEL))
            .filter(|v| v.is_string())
            .cloned(),
        server_info: json!({"name": "einfachllm", "version": gateway_version}),
        tools_ttl_ms: (tools_ttl_secs.max(0.0) * 1000.0) as u64,
    }))
}

fn supported(legacy: &[&str]) -> Vec<String> {
    std::iter::once(VERSION)
        .chain(legacy.iter().copied())
        .map(str::to_owned)
        .collect()
}

impl Modern {
    /// The `server/discover` answer.
    pub fn discovery(&self, legacy: &[&str], capabilities: Value) -> Value {
        self.shape(
            "server/discover",
            json!({"supportedVersions": supported(legacy), "capabilities": capabilities}),
        )
    }

    /// A finished result in this revision's form. Nothing is ever `public`:
    /// what a key sees depends on the key.
    pub fn shape(&self, method: &str, mut result: Value) -> Value {
        let Some(object) = result.as_object_mut() else {
            return result;
        };
        let interim = object.get("resultType").and_then(Value::as_str) == Some("input_required");
        if !interim {
            object.insert("resultType".to_owned(), json!("complete"));
            object.remove("cacheScope");
            let upstream_ttl = object
                .remove("ttlMs")
                .and_then(|ttl| ttl.as_u64())
                .unwrap_or(0);
            let ttl = match method {
                "server/discover" => Some(3_600_000),
                "tools/list" => Some(self.tools_ttl_ms),
                "resources/list" | "resources/templates/list" | "prompts/list" => Some(0),
                "resources/read" => Some(upstream_ttl),
                _ => None,
            };
            if let Some(ttl) = ttl {
                object.insert("ttlMs".to_owned(), json!(ttl));
                object.insert("cacheScope".to_owned(), json!("private"));
            }
        }
        // The upstream's own identity is not the server the client talks to.
        let meta = object.entry("_meta").or_insert_with(|| json!({}));
        if !meta.is_object() {
            *meta = json!({});
        }
        meta[META_SERVER_INFO] = self.server_info.clone();
        result
    }

    /// Whether the client can answer a request of this kind.
    fn answers(&self, method: &str) -> bool {
        let capability = match method {
            "elicitation/create" => "elicitation",
            "sampling/createMessage" => "sampling",
            "roots/list" => "roots",
            _ => return false,
        };
        self.capabilities.contains_key(capability)
    }
}

/// What a result says about itself. Servers of older revisions send no
/// `resultType`, which means finished.
#[derive(Debug, PartialEq, Eq)]
pub enum ResultKind {
    Complete,
    InputRequired,
    /// A form this gateway does not know, and so cannot check.
    Unknown,
}

pub fn result_kind(result: &Value) -> ResultKind {
    match result.get("resultType") {
        None => ResultKind::Complete,
        Some(kind) => match kind.as_str() {
            Some("complete") => ResultKind::Complete,
            Some("input_required") => ResultKind::InputRequired,
            _ => ResultKind::Unknown,
        },
    }
}

/// The `inputRequests` and `requestState` of an `input_required` result, if
/// this client can act on it; otherwise why not.
pub fn input_required(
    client: Option<&Modern>,
    result: &Value,
) -> Result<(Option<Value>, Option<String>), String> {
    let Some(client) = client else {
        return Err(format!(
            "the server needs input from the client, which takes MCP {VERSION}"
        ));
    };
    let requests = match result.get("inputRequests") {
        None => None,
        Some(Value::Object(requests)) => {
            for request in requests.values() {
                let method = request.get("method").and_then(Value::as_str).unwrap_or("");
                if !client.answers(method) {
                    return Err(format!(
                        "the server asks for {}, which the client did not declare",
                        einfachllm_core::textfmt::quote(method)
                    ));
                }
            }
            Some(Value::Object(requests.clone()))
        }
        Some(_) => return Err("the server sent malformed input requests".to_owned()),
    };
    let state = match result.get("requestState") {
        None => None,
        Some(Value::String(state)) => Some(state.clone()),
        Some(_) => return Err("the server sent a malformed request state".to_owned()),
    };
    if requests.is_none() && state.is_none() {
        return Err("the server asks for input without saying which".to_owned());
    }
    Ok((requests, state))
}

/// What a request state is good for: one caller, one target on one server.
pub struct StateScope<'a> {
    pub key_id: &'a str,
    pub user: &'a str,
    pub server: &'a str,
    pub method: &'a str,
    pub target: &'a str,
}

impl StateScope<'_> {
    fn mac(&self, expires: i64, state: &str, master: &str) -> String {
        // JSON, so no field can run into the next.
        let payload = json!([
            self.key_id,
            self.user,
            self.server,
            self.method,
            self.target,
            expires,
            state
        ])
        .to_string();
        einfachllm_core::oidc::hmac_hex_domain(STATE_DOMAIN, &payload, master)
    }

    /// Seal an upstream's `requestState` before it goes through the client.
    /// The field travels to the upstream unread, so without the seal a caller
    /// could put any text there and have it skip the guardrails, or replay
    /// the state another key was given.
    pub fn seal(&self, state: &str, now: i64, master: &str) -> String {
        let expires = now + STATE_TTL_SECONDS;
        format!("{expires}.{}.{state}", self.mac(expires, state, master))
    }

    /// The upstream's own state back, if this gateway sealed it for exactly
    /// this scope and it has not lapsed.
    pub fn open(&self, sealed: &str, now: i64, master: &str) -> Option<String> {
        let mut parts = sealed.splitn(3, '.');
        let expires: i64 = parts.next()?.parse().ok()?;
        let mac = parts.next()?;
        let state = parts.next()?;
        let expected = self.mac(expires, state, master);
        let same = subtle_eq(mac.as_bytes(), expected.as_bytes());
        (same && now < expires).then(|| state.to_owned())
    }
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `params` as they leave the client-facing side: of the protocol's own
/// `_meta` only what this gateway passes on. The client's name stays here.
pub fn accepted_params(client: Option<&Modern>, mut params: Value) -> Value {
    strip_reserved(&mut params);
    if let Some(client) = client {
        let meta = meta_mut(&mut params);
        meta.insert(
            META_CAPABILITIES.to_owned(),
            Value::Object(client.capabilities.clone()),
        );
        if let Some(level) = &client.log_level {
            meta.insert(META_LOG_LEVEL.to_owned(), level.clone());
        }
    }
    params
}

/// `params` in the form the upstream's revision wants.
pub fn upstream_params(
    params: Option<Value>,
    modern: bool,
    gateway_version: &str,
) -> Option<Value> {
    if !modern {
        return params.map(|mut params| {
            strip_reserved(&mut params);
            if let Some(object) = params.as_object_mut() {
                object.remove("inputResponses");
                object.remove("requestState");
            }
            params
        });
    }
    let mut params = params.unwrap_or_else(|| json!({}));
    let meta = meta_mut(&mut params);
    meta.insert(META_VERSION.to_owned(), json!(VERSION));
    meta.insert(
        META_CLIENT_INFO.to_owned(),
        json!({"name": "einfachllm", "version": gateway_version}),
    );
    // An older client can answer nothing, and neither can the gateway itself.
    meta.entry(META_CAPABILITIES).or_insert_with(|| json!({}));
    Some(params)
}

fn meta_mut(params: &mut Value) -> &mut Map<String, Value> {
    if !params.get("_meta").is_some_and(Value::is_object) {
        params["_meta"] = json!({});
    }
    params["_meta"].as_object_mut().expect("just made one")
}

fn strip_reserved(params: &mut Value) {
    let Some(object) = params.as_object_mut() else {
        return;
    };
    let Some(meta) = object.get_mut("_meta").and_then(Value::as_object_mut) else {
        return;
    };
    let before = meta.len();
    meta.retain(|key, _| !key.starts_with(RESERVED));
    if meta.is_empty() && before > 0 {
        object.remove("_meta");
    }
}

/// The headers that mirror a request's body.
pub fn mirror_headers(method: &str, params: Option<&Value>) -> Vec<(String, String)> {
    let mut headers = vec![("Mcp-Method".to_owned(), method.to_owned())];
    if let Some(name) = name_field(method)
        .and_then(|field| params.and_then(|p| p.get(field)))
        .and_then(Value::as_str)
    {
        headers.push(("Mcp-Name".to_owned(), encode_header(name)));
    }
    headers
}

const ENCODED_PREFIX: &str = "=?base64?";
const ENCODED_SUFFIX: &str = "?=";

/// A value as an HTTP header: itself when it is plain ASCII, else Base64 in
/// the protocol's marker, so a line break in an argument stays data.
pub fn encode_header(value: &str) -> String {
    let plain = value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        && value.trim() == value
        && !(value.starts_with(ENCODED_PREFIX) && value.ends_with(ENCODED_SUFFIX));
    if plain {
        return value.to_owned();
    }
    format!(
        "{ENCODED_PREFIX}{}{ENCODED_SUFFIX}",
        base64::engine::general_purpose::STANDARD.encode(value)
    )
}

fn decode_header(value: &str) -> Option<String> {
    let Some(encoded) = value
        .strip_prefix(ENCODED_PREFIX)
        .and_then(|v| v.strip_suffix(ENCODED_SUFFIX))
    else {
        return Some(value.to_owned());
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    String::from_utf8(bytes).ok()
}

// --------------------------------------------------------------------------- //
// tool parameters a server wants mirrored into headers
// --------------------------------------------------------------------------- //

const PARAM_HEADER: &str = "x-mcp-header";

/// One argument a server wants to see as `Mcp-Param-{name}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamHeader {
    name: String,
    path: Vec<String>,
}

/// The parameter headers a tool's input schema asks for, or `Err` when an
/// annotation breaks the protocol's rules and the tool must not be offered.
pub fn param_headers(schema: &Value) -> Result<Vec<ParamHeader>, &'static str> {
    let mut found = Vec::new();
    reachable(schema, &mut Vec::new(), &mut found)?;
    let mut names = HashSet::new();
    if !found
        .iter()
        .all(|h| names.insert(h.name.to_ascii_lowercase()))
    {
        return Err("two parameters share one header name");
    }
    if annotations(schema) != found.len() {
        return Err("a header annotation is not on a plain property");
    }
    Ok(found)
}

fn reachable(
    schema: &Value,
    path: &mut Vec<String>,
    found: &mut Vec<ParamHeader>,
) -> Result<(), &'static str> {
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return Ok(());
    };
    for (key, property) in properties {
        path.push(key.clone());
        if let Some(name) = property.get(PARAM_HEADER) {
            let name = name.as_str().unwrap_or("");
            if name.is_empty() || !name.bytes().all(is_tchar) {
                return Err("a header name is not a valid token");
            }
            if !matches!(
                property.get("type").and_then(Value::as_str),
                Some("string" | "integer" | "boolean")
            ) {
                return Err("a header parameter is not a string, integer or boolean");
            }
            found.push(ParamHeader {
                name: name.to_owned(),
                path: path.clone(),
            });
        }
        reachable(property, path, found)?;
        path.pop();
    }
    Ok(())
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// How many schemas inside `schema` carry the annotation, wherever they sit.
fn annotations(schema: &Value) -> usize {
    match schema {
        Value::Object(object) => {
            usize::from(object.contains_key(PARAM_HEADER))
                + object
                    .iter()
                    .map(|(key, value)| match key.as_str() {
                        // Maps from a name to a schema: the names are data.
                        "properties" | "patternProperties" | "$defs" | "definitions"
                        | "dependentSchemas" => value
                            .as_object()
                            .map_or(0, |m| m.values().map(annotations).sum()),
                        // Example values, not schemas.
                        "default" | "examples" | "enum" | "const" => 0,
                        _ => annotations(value),
                    })
                    .sum::<usize>()
        }
        Value::Array(items) => items.iter().map(annotations).sum(),
        _ => 0,
    }
}

/// Drop the (valid) annotations from a listed schema. The gateway mirrors the
/// arguments to the upstream itself, so a client need not, and an argument
/// value does not end up in the header log of a proxy in between.
pub fn strip_param_headers(schema: &mut Value) {
    let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    for property in properties.values_mut() {
        if let Some(property) = property.as_object_mut() {
            property.remove(PARAM_HEADER);
        }
        strip_param_headers(property);
    }
}

/// The headers for one call's arguments.
pub fn param_header_values(
    wanted: &[ParamHeader],
    arguments: Option<&Value>,
) -> Vec<(String, String)> {
    wanted
        .iter()
        .filter_map(|header| {
            let value = header
                .path
                .iter()
                .try_fold(arguments?, |value, key| value.get(key))?;
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Bool(flag) => flag.to_string(),
                Value::Number(number) => number.to_string(),
                _ => return None,
            };
            Some((format!("Mcp-Param-{}", header.name), encode_header(&text)))
        })
        .collect()
}

// --------------------------------------------------------------------------- //
// subscriptions/listen
// --------------------------------------------------------------------------- //

/// The list changes a `subscriptions/listen` asked for: filter field and
/// notification.
const LIST_CHANGES: [(&str, &str); 3] = [
    ("toolsListChanged", "notifications/tools/list_changed"),
    ("promptsListChanged", "notifications/prompts/list_changed"),
    (
        "resourcesListChanged",
        "notifications/resources/list_changed",
    ),
];

/// One client's `subscriptions/listen`.
#[derive(Clone)]
pub struct Subscription {
    id: Value,
    wanted: Vec<(&'static str, &'static str)>,
}

impl Subscription {
    pub fn new(id: Value, params: &Value) -> Self {
        let asked = params.get("notifications");
        let wanted = LIST_CHANGES
            .into_iter()
            .filter(|(field, _)| {
                asked.and_then(|a| a.get(field)).and_then(Value::as_bool) == Some(true)
            })
            .collect();
        Self { id, wanted }
    }

    pub fn wants(&self, method: &str) -> bool {
        self.wanted.iter().any(|(_, m)| *m == method)
    }

    /// The first message of the stream: what this gateway will deliver.
    /// Updates of single resources are not among it.
    pub fn acknowledgement(&self) -> Value {
        let honoured: Map<String, Value> = self
            .wanted
            .iter()
            .map(|(field, _)| ((*field).to_owned(), json!(true)))
            .collect();
        self.tag(json!({
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": {"notifications": honoured},
        }))
    }

    /// A notification marked as belonging to this subscription.
    pub fn tag(&self, mut message: Value) -> Value {
        if !message.get("params").is_some_and(Value::is_object) {
            message["params"] = json!({});
        }
        meta_mut(&mut message["params"]).insert(META_SUBSCRIPTION.to_owned(), self.id.clone());
        message
    }

    /// The answer that ends the subscription from this side.
    pub fn closing(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": self.id,
            "result": {"resultType": "complete", "_meta": {META_SUBSCRIPTION: self.id}},
        })
    }
}

/// The `params` of the gateway's own subscription at an upstream.
pub fn listen_params() -> Value {
    let all: Map<String, Value> = LIST_CHANGES
        .iter()
        .map(|(field, _)| ((*field).to_owned(), json!(true)))
        .collect();
    json!({"notifications": all})
}

/// An upstream's notification without the mark of the gateway's own
/// subscription, which means nothing to a client.
pub fn untag(mut message: Value) -> Value {
    if let Some(params) = message.get_mut("params") {
        strip_reserved(params);
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: [&str; 1] = ["2025-06-18"];

    fn params(extra: Value) -> Value {
        let mut params = json!({"_meta": {
            META_VERSION: VERSION,
            META_CLIENT_INFO: {"name": "acme-desktop", "version": "9"},
            META_CAPABILITIES: {"elicitation": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}},
            "progressToken": 7,
        }});
        for (key, value) in extra.as_object().unwrap() {
            params[key] = value.clone();
        }
        params
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    fn check(pairs: &[(&str, &str)], method: &str, params: &Value) -> Result<Option<Modern>, u16> {
        detect(
            &headers(pairs),
            &json!(1),
            method,
            params,
            &LEGACY,
            "1.0",
            30.0,
        )
        .map_err(|r| r.status().as_u16())
    }

    fn client() -> Modern {
        check(
            &[
                ("mcp-protocol-version", VERSION),
                ("mcp-method", "tools/list"),
            ],
            "tools/list",
            &params(json!({})),
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn older_clients_are_left_to_the_older_revision() {
        for (pairs, body) in [
            (vec![], json!({})),
            (vec![("mcp-protocol-version", "2025-06-18")], json!({})),
            (vec![("mcp-protocol-version", "2025-11-25")], json!({})),
            (vec![], json!({"_meta": {"progressToken": 1}})),
            (vec![], json!({"_meta": {META_VERSION: "2025-06-18"}})),
        ] {
            assert!(check(&pairs, "tools/list", &body).unwrap().is_none());
        }
    }

    #[test]
    fn headers_must_repeat_the_body() {
        let call = params(json!({"name": "srv__do"}));
        let version = ("mcp-protocol-version", VERSION);
        let method = ("mcp-method", "tools/call");
        let name = ("mcp-name", "srv__do");
        assert!(check(&[version, method, name], "tools/call", &call)
            .unwrap()
            .is_some());
        for pairs in [
            vec![method, name],
            vec![version, name],
            vec![version, method],
            vec![version, method, ("mcp-name", "srv__other")],
            vec![version, ("mcp-method", "tools/list"), name],
            vec![version, method, name, ("mcp-name", "srv__other")],
            vec![("mcp-protocol-version", "2025-06-18"), method, name],
        ] {
            assert_eq!(check(&pairs, "tools/call", &call).err(), Some(400));
        }
        // The header alone claims the revision; the body has to as well.
        assert_eq!(
            check(&[version, method], "tools/list", &json!({})).err(),
            Some(400)
        );
        // Text outside ASCII comes encoded.
        let call = params(json!({"uri": "srv__file:///ü"}));
        let encoded = encode_header("srv__file:///ü");
        assert!(encoded.starts_with(ENCODED_PREFIX));
        let read = ("mcp-method", "resources/read");
        assert!(check(
            &[version, read, ("mcp-name", &encoded)],
            "resources/read",
            &call
        )
        .unwrap()
        .is_some());
    }

    #[test]
    fn a_header_value_never_carries_a_line_break() {
        assert_eq!(encode_header("us-west1"), "us-west1");
        assert_eq!(encode_header(" padded "), "=?base64?IHBhZGRlZCA=?=");
        assert_eq!(encode_header("line1\nline2"), "=?base64?bGluZTEKbGluZTI=?=");
        assert_eq!(
            encode_header("=?base64?literal?="),
            "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="
        );
        for value in ["a", " b", "ü\r\nX: 1", "=?base64?x?="] {
            assert_eq!(decode_header(&encode_header(value)).as_deref(), Some(value));
        }
    }

    #[test]
    fn results_are_shaped_and_never_shared() {
        let client = client();
        let list = client.shape("tools/list", json!({"tools": []}));
        assert_eq!(list["resultType"], "complete");
        assert_eq!(list["ttlMs"], 30_000);
        assert_eq!(list["cacheScope"], "private");
        assert_eq!(list["_meta"][META_SERVER_INFO]["name"], "einfachllm");
        let read = client.shape(
            "resources/read",
            json!({"contents": [], "ttlMs": 500, "cacheScope": "public",
                   "_meta": {META_SERVER_INFO: {"name": "upstream"}}}),
        );
        assert_eq!(read["ttlMs"], 500);
        assert_eq!(read["cacheScope"], "private");
        assert_eq!(read["_meta"][META_SERVER_INFO]["name"], "einfachllm");
        let call = client.shape("tools/call", json!({"content": []}));
        assert!(call.get("ttlMs").is_none());
    }

    #[test]
    fn the_client_is_only_asked_what_it_can_answer() {
        let client = client();
        let asks = |method: &str| json!({"resultType": "input_required", "inputRequests": {"a": {"method": method}}});
        assert!(input_required(Some(&client), &asks("elicitation/create")).is_ok());
        assert!(input_required(Some(&client), &asks("sampling/createMessage")).is_err());
        assert!(input_required(Some(&client), &asks("tools/call")).is_err());
        assert!(input_required(None, &asks("elicitation/create")).is_err());
        assert!(input_required(Some(&client), &json!({"resultType": "input_required"})).is_err());
        assert_eq!(result_kind(&json!({"content": []})), ResultKind::Complete);
        assert_eq!(
            result_kind(&json!({"resultType": "task"})),
            ResultKind::Unknown
        );
    }

    #[test]
    fn a_request_state_works_for_one_caller_and_one_target() {
        let scope = |key_id, target| StateScope {
            key_id,
            user: "u",
            server: "srv",
            method: "tools/call",
            target,
        };
        let sealed = scope("k1", "srv__a").seal("up.stream", 1000, "master");
        let open = |s: StateScope, sealed: &str, now| s.open(sealed, now, "master");
        assert_eq!(
            open(scope("k1", "srv__a"), &sealed, 1001).as_deref(),
            Some("up.stream")
        );
        assert!(open(scope("k2", "srv__a"), &sealed, 1001).is_none());
        assert!(open(scope("k1", "srv__b"), &sealed, 1001).is_none());
        assert!(open(scope("k1", "srv__a"), &sealed, 1000 + STATE_TTL_SECONDS).is_none());
        assert!(open(scope("k1", "srv__a"), &format!("{sealed}x"), 1001).is_none());
        assert!(open(scope("k1", "srv__a"), "free text", 1001).is_none());
    }

    #[test]
    fn upstreams_get_the_gateways_identity_and_their_own_form() {
        let accepted = accepted_params(
            Some(&client()),
            params(json!({"name": "a", "inputResponses": {}})),
        );
        let meta = &accepted["_meta"];
        assert!(meta.get(META_CLIENT_INFO).is_none());
        assert_eq!(meta[META_CAPABILITIES], json!({"elicitation": {}}));
        assert_eq!(meta["progressToken"], 7);

        let modern = upstream_params(Some(accepted.clone()), true, "1.0").unwrap();
        assert_eq!(modern["_meta"][META_VERSION], VERSION);
        assert_eq!(modern["_meta"][META_CLIENT_INFO]["name"], "einfachllm");
        let legacy = upstream_params(Some(accepted), false, "1.0").unwrap();
        assert_eq!(legacy, json!({"name": "a", "_meta": {"progressToken": 7}}));

        // An older client's call to a new server declares nothing.
        let modern = upstream_params(None, true, "1.0").unwrap();
        assert_eq!(modern["_meta"][META_CAPABILITIES], json!({}));
        assert!(upstream_params(None, false, "1.0").is_none());
        let plain = json!({"name": "a", "_meta": {}});
        assert_eq!(accepted_params(None, plain.clone()), plain);
    }

    #[test]
    fn parameter_headers_follow_the_schema() {
        let mut schema = json!({"type": "object", "properties": {
            "region": {"type": "string", "x-mcp-header": "Region"},
            "opts": {"type": "object", "properties": {
                "dry": {"type": "boolean", "x-mcp-header": "Dry"},
                "x-mcp-header": {"type": "string"},
            }},
        }});
        let wanted = param_headers(&schema).unwrap();
        let mut values = param_header_values(
            &wanted,
            Some(&json!({"region": "a\nb", "opts": {"dry": true}})),
        );
        values.sort();
        assert_eq!(
            values,
            [
                ("Mcp-Param-Dry".to_owned(), "true".to_owned()),
                ("Mcp-Param-Region".to_owned(), "=?base64?YQpi?=".to_owned()),
            ]
        );
        assert!(param_header_values(&wanted, Some(&json!({"region": null}))).is_empty());
        strip_param_headers(&mut schema);
        assert_eq!(annotations(&schema), 0);
        assert!(schema["properties"]["opts"]["properties"]
            .get("x-mcp-header")
            .is_some());

        for bad in [
            json!({"properties": {"a": {"type": "string", "x-mcp-header": ""}}}),
            json!({"properties": {"a": {"type": "string", "x-mcp-header": "a b"}}}),
            json!({"properties": {"a": {"type": "number", "x-mcp-header": "A"}}}),
            json!({"properties": {"a": {"type": "string", "x-mcp-header": "A"},
                                  "b": {"type": "string", "x-mcp-header": "a"}}}),
            json!({"properties": {"a": {"items": {"type": "string", "x-mcp-header": "A"}}}}),
            json!({"anyOf": [{"properties": {"a": {"type": "string", "x-mcp-header": "A"}}}]}),
        ] {
            assert!(param_headers(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_subscription_delivers_only_what_was_asked() {
        let subscription = Subscription::new(
            json!("s-1"),
            &json!({"notifications": {"toolsListChanged": true, "promptsListChanged": false,
                                      "resourceSubscriptions": ["a"]}}),
        );
        assert!(subscription.wants("notifications/tools/list_changed"));
        assert!(!subscription.wants("notifications/prompts/list_changed"));
        let ack = subscription.acknowledgement();
        assert_eq!(
            ack["params"]["notifications"],
            json!({"toolsListChanged": true})
        );
        assert_eq!(ack["params"]["_meta"][META_SUBSCRIPTION], "s-1");
        assert_eq!(subscription.closing()["id"], "s-1");
        let tagged = subscription.tag(json!({"jsonrpc": "2.0", "method": "m"}));
        assert_eq!(tagged["params"]["_meta"][META_SUBSCRIPTION], "s-1");
        assert_eq!(untag(tagged)["params"], json!({}));
    }
}
