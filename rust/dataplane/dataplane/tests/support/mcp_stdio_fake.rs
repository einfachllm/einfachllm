//! A tiny MCP server over stdio for the golden test: the gateway runs this
//! binary as a child process (`transport: stdio`) and speaks JSON-RPC over
//! newline-delimited JSON. It answers `initialize`, `tools/list`,
//! `tools/call` (echoing the arguments into the text, so a lost or rewritten
//! argument reads differently) and `ping`, and emits one
//! `notifications/tools/list_changed` after the handshake, which exercises
//! the gateway's stdio notification fan-out. A call whose `q` is `__env__`
//! answers instead with which of [`PROBED_ENV`] the child can see, so the
//! golden run pins what a stdio server inherits from the gateway. With
//! `STDIO_FAKE_MODERN` set it knows MCP 2026-07-28 only: no `initialize`, and
//! every request states its version.
//!
//! Deliberately dependency-light: std + serde_json only.

/// The gateway's secrets and markers the env probe reports on: what the
/// child must never see, plus `PATH` (inherited) and the variable the golden
/// config sets on the server itself.
const PROBED_ENV: &[&str] = &[
    "DATABASE_URL",
    "EINFACHLLM_MASTER_KEY",
    "EINFACHLLM_ENABLE_MCP_STDIO",
    "FAKE_STDIO_BIN",
    "GOLDEN_MCP_KEY",
    "PATH",
    "STDIO_FAKE_CONFIGURED",
];

fn main() {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    const MODERN: &str = "2026-07-28";
    let modern = std::env::var_os("STDIO_FAKE_MODERN").is_some();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let id = message
            .get("id")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let method = message
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or_default();
        let stated = message
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"));
        if modern && !id.is_null() && stated.and_then(|v| v.as_str()) != Some(MODERN) {
            let refusal = serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32022, "message": "unsupported protocol version",
                "data": {"supported": [MODERN]}}});
            writeln!(stdout.lock(), "{refusal}").ok();
            continue;
        }
        let reply = match method {
            "server/discover" if modern => {
                serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {
                    "resultType": "complete", "supportedVersions": [MODERN],
                    "capabilities": {"tools": {"listChanged": true}},
                }})
            }
            // Open for as long as the child runs, so not answered.
            "subscriptions/listen" if modern => continue,
            "initialize" => {
                // One notification right after the handshake: the gateway's
                // stdio reader must forward it to the GET-stream audience.
                let notification =
                    r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;
                writeln!(stdout.lock(), "{notification}").ok();
                serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {"listChanged": true}},
                    "serverInfo": {"name": "mcp-stdio-fake", "version": "0"},
                }})
            }
            "notifications/initialized" => continue,
            "tools/list" => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {
                "tools": [
                    {"name": "stdio_search", "description": "Search the stdio fake",
                     "inputSchema": {"type": "object",
                                     "properties": {"q": {"type": "string"}}}},
                ],
            }}),
            "tools/call" => {
                let name = message
                    .pointer("/params/name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("?");
                let arguments = message
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                let text = if arguments.get("q").and_then(|q| q.as_str()) == Some("__env__") {
                    let seen: Vec<&str> = PROBED_ENV
                        .iter()
                        .copied()
                        .filter(|key| std::env::var_os(key).is_some())
                        .collect();
                    format!("env: {}", seen.join(","))
                } else {
                    format!("{name}: {arguments}")
                };
                serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                }})
            }
            "ping" => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            "" => continue,
            other if id.is_null() => {
                // An unknown notification: accepted, nothing to answer.
                let _ = other;
                continue;
            }
            _ => serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32601, "message": "method not found",
            }}),
        };
        writeln!(stdout.lock(), "{reply}").ok();
    }
}
