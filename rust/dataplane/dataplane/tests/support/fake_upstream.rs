//! An in-process fake upstream for the golden test.
//!
//! Just enough of the OpenAI, Anthropic Messages, embeddings, rerank and
//! Responses APIs — plus Bedrock's InvokeModel and Converse APIs and a Presidio
//! Analyzer's `/analyze` — to satisfy the data plane's dispatchers, with
//! fixed ids, canned token counts and deterministic bodies, so a relayed
//! response can be compared byte for byte against a recorded one.
//! `/mcp` is an MCP server with three tools and `/a2a` an A2A agent (its
//! card at `/.well-known/agent-card.json`), both echoing the caller's
//! JSON-RPC id with fixed answers, both refusing any bearer but their own
//! configured secret (a caller's key leaking upstream is a 401) and any
//! request id but the gateway's own 32-hex one (a caller's id leaking
//! upstream is a 400), and the agent continuing the task and context a
//! message names.
//! `failing-model` always answers 500, as does a chat whose last message
//! says `fail me`; `throttled-model` always answers 429 with
//! `Retry-After: 7`; `hold-model` answers slowly; `unmetered-model` answers
//! without any `usage` (no usage chunk on a stream, a `response.completed`
//! without `usage` on a Responses stream, no usage fields on a Messages
//! answer or its events). Every request the fake receives is counted
//! (`hits`), so a case can record whether the gateway reached upstream at
//! all.
//! Beside it runs a plaintext SMTP relay (`smtp_port`) that accepts every
//! message and keeps it (`mails`), so a mailed invite can be read back.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Json, Path};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine;
use serde_json::{json, Value};

/// The static AWS credentials the golden `fake-bedrock` provider carries;
/// a request not signed with them is refused like AWS would.
pub const BEDROCK_ACCESS_KEY_ID: &str = "GOLDENKEY";
pub const BEDROCK_REGION: &str = "eu-central-1";

/// The Azure resource key the golden `fake-azure` provider carries: its
/// `/azure/openai/v1` routes answer 401 to any request that does not send
/// it in `api-key`, or that also sends an `Authorization` header.
pub const AZURE_KEY: &str = "golden-azure-key";
/// The Entra ID service principal of `fake-azure-entra`: the token endpoint
/// (`/entra/{tenant}/oauth2/v2.0/token`) mints `AZURE_ENTRA_TOKEN` for this
/// client-credentials grant alone, and the `/azure-entra/openai/v1` routes
/// accept that bearer alone.
pub const AZURE_TENANT: &str = "golden-tenant";
pub const AZURE_CLIENT_ID: &str = "golden-azure-client";
pub const AZURE_CLIENT_SECRET: &str = "golden-azure-client-secret";
pub const AZURE_ENTRA_TOKEN: &str = "golden-entra-token";

/// The OAuth2 bearer the golden `fake-vertex` provider is served with: its
/// `/vertex/…/endpoints/openapi` routes answer 401 to any request that does not
/// present it, or that sends an `api-key` (Vertex reads the credential from
/// the bearer, never a key header).
pub const GOOGLE_TOKEN: &str = "ya29.golden-vertex-token";
/// The service-account email the golden `fake-vertex` key carries; the token
/// endpoint requires it as the assertion's issuer and subject.
pub const GOOGLE_SA_EMAIL: &str = "golden-sa@golden-project.iam.gserviceaccount.com";
/// The Google service-account key the golden `fake-vertex` provider carries.
/// Its `private_key` is the private half of the pair whose public half is
/// pinned in [`GOOGLE_SA_PUBLIC_KEY`] — the assertion the fake verifies is
/// signed by this key. It deliberately names no `token_uri`, so
/// `ServiceAccountJson` defaults it to [`GOOGLE_DEFAULT_TOKEN_URI`]; the
/// golden harness rewrites that literal to the fake's `/google/token` when it
/// exports the key as `GOLDEN_GOOGLE_SA_JSON`, exactly as it points
/// `fake-azure-entra`'s `azure_authority_host` at the fake's Entra endpoint.
pub const GOOGLE_SA_JSON: &str = r#"{"type": "service_account", "project_id": "golden-project", "private_key_id": "golden", "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC0ehvHwl171PFN\nXlsLK6uknmQwKMaGzEuvCiawRu39R/XJWYH0nvcz6Aeydhnk5muNEGImLoyT3QKA\npp45U2ayQf9VZxPc5h/WVYXYUiBz0214KU2Lzeg89UyRMcs/9AtBKLqeXU3Oo+sp\n4D92TadPVaV0we5QVDbYRM6LBIcCCewGdp2bH25/BbMPwPO4xz+IqB9FQ0PklCoa\nLtf88jzr0Y3wax0o0hbLpDFLU4+1WvBjoPDsqA2QjlrFVUnv6wHEpzZyeo8JVh0d\nV/PqIJdEf0DEg/V7jgzu2qbMZIsBKixIfD9cdPP2ReGXQY2eLs1u5eZINI1MfG85\nqQXMgXsTAgMBAAECggEAEYAhv34eeIqOl5UFuRCUBVOCnZTmo12eHSwb0k4ed8gJ\nkmvGiUT87aCbVnfTTPn3BefHzLII2bG9s2H0x9RJihGSQ+LJ70q1XaBPaUmVcgXX\ngKZoqZze30JeGVo9vkbY7ImZhw+/IsGMZTQkk0E2bx/7+lVv2YRBCTmq2ZonyU+o\n9pqhfz62Q19Y7+zrB0kHsshfGcZrIjiBvfcXjgcrpXgSR8YWe+Xo3jAF8CGmabur\nY5lHng/MfNNGHTxoGEpzhCfrtBP2mSMDxmbrmb2CH8qqFJWiNNn5+87o/6lwV1YY\noNkehpRGKobIXynrdt/PzF5EnJUXKmF9GUJb/PpU2QKBgQD0Zibu2bkjS5w17W5R\nRATLmuplp/1w9j+xKXvig0IuEET3wiolJYWVSICLOh6r1uR+9dDVVbP0VqZP9dJS\nf1UD9a4D8qJhsOfnFIxppzXGD4rNLBxNPD0NeycxX7V/KJIepQb2JVhNd/2AMXxF\nFImtUMwGZvGx3Qr61CTQoAq0/QKBgQC9CzL05MKFm65HtR7pqy4Mz6WPT6BDdOP2\ne+y0QH8ghCVZzWXl7SCQ+iPs9aERp9XUMVIiJF8HRmdhRzZf8ltEKKqmjjLeJQEg\nqt3ovUDJgCwWfaDJisJxLiLZgV8qG5uPMRBchen7+3wwVa+V7hmtlceoQTpTyFy6\n0mIy3Sx1TwKBgHSEozkqqh6OtLntKbQq1pJvmCLBFY6eiD0hhwO2Cn5FmWv5sPgm\nzGogt9Ao9Gh+uk9hSJ/9DR+HlCD5FL3qIRETN1SAgDRNEDLWVB8m7fcwf79TsWaN\nOppLxaK/e5tVL1zW1tvRcCj29PACJ7oTkZQEulCvEbn3pX1yWN7x/kjNAoGAcO31\nvNHDWmlLzU5nbxNxaPnKXzgj9ugnHiGdn3g/+T63yVOoIZhsMe8b8vwxAgkO9bmY\n5QhxNDlcnIIb+2keGDNq7iBYRtg4OjmYYuZbg4Pr0mut13fq/A2hh+l+3fqsDPg0\nW/Ere/oZkA4/3ALmmAm3wc1leJNiwb/YJaZ2XoUCgYB4VF50iOa19GwXF+rOYkN0\nRx4vsxRHWFuGnWShvCKA9HI7wJ/jQz8P6PMpevmoZLCpzdSXJ/uB6H2pp1nRcXsl\nn4uAkeK3ZYyoFOUbfkjQk0WwZpQlIf8wJwQJR54qCrKSM4TwLG2GKrT7W9tJFJkq\nWRShXsQfkRkeSQUNBNVWSg==\n-----END PRIVATE KEY-----", "client_email": "golden-sa@golden-project.iam.gserviceaccount.com", "token_uri": "https://oauth2.googleapis.com/token"}"#;
/// The token endpoint a `vertex` service-account key without a `token_uri`
/// defaults to — Google's own. The golden harness rewrites this literal (and
/// only it) to the fake's `/google/token`, the way a test points a provider's
/// authority host at its own stub.
pub const GOOGLE_DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// The pinned public half of the throwaway pair [`GOOGLE_SA_JSON`]'s private
/// key belongs to; `/google/token` verifies the JWT-bearer assertion against
/// it, so only the gateway holding the matching key obtains the bearer.
pub const GOOGLE_SA_PUBLIC_KEY: &str =
    "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtHobx8Jde9TxTV5bCyur\npJ5kMCjGhsxLrwomsEbt/Uf1yVmB9J73M+gHsnYZ5OZrjRBiJi6Mk90CgKaeOVNm\nskH/VWcT3OYf1lWF2FIgc9NteClNi83oPPVMkTHLP/QLQSi6nl1NzqPrKeA/dk2n\nT1WldMHuUFQ22ETOiwSHAgnsBnadmx9ufwWzD8DzuMc/iKgfRUND5JQqGi7X/PI8\n69GN8GsdKNIWy6QxS1OPtVrwY6Dw7KgNkI5axVVJ7+sBxKc2cnqPCVYdHVfz6iCX\nRH9AxIP1e44M7tqmzGSLASosSHw/XHTz9kXhl0GNni7NbuXmSDSNTHxvOakFzIF7\nEwIDAQAB\n-----END PUBLIC KEY-----";

pub const THROTTLED_MODEL: &str = "throttled-model";
/// The bearer the golden MCP servers and A2A agents are configured with;
/// the fake answers 401 to any other, the caller's own key included.
pub const MCP_SECRET: &str = "golden-mcp-secret";
pub const SETUP_SECRET: &str = "golden-guided-provider-secret";
/// A second MCP server (`/mcp-capped`) and a second agent (`/a2a-b`) with
/// credentials of their own: the gateway must pick each target's, not the
/// first one it knows.
pub const MCP_CAPPED_SECRET: &str = "golden-mcp-capped-secret";
pub const A2A_B_SECRET: &str = "golden-agent-b-secret";
/// The protocol version the second agent negotiates on: it refuses a call
/// without the client's `A2A-Version` header, which the gateway passes
/// through untouched.
pub const A2A_VERSION: &str = "0.3";
/// A message the agent, or a query the MCP tool, answers with an in-band
/// JSON-RPC error.
pub const A2A_REFUSE_ME: &str = "refuse me";
/// A message the agent answers on a plain JSON body even when streamed:
/// an agent without streaming support, answering `message/stream` the only
/// way it can.
pub const A2A_PLAIN_ME: &str = "plainly";
/// The session the MCP server hands out on `initialize` and requires on
/// every request after it, the notification stream included.
/// The protocol version `initialize` negotiates: every later request must
/// carry it back in `MCP-Protocol-Version`, like the session.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// The OAuth server (`/mcp-oauth`): its token endpoint (`/token`) mints
/// this bearer for the client-credentials grant below, and the server
/// accepts that bearer alone.
pub const MCP_OAUTH_CLIENT_ID: &str = "golden-mcp-oauth";
pub const MCP_OAUTH_CLIENT_SECRET: &str = "golden-mcp-oauth-client-secret";
pub const MCP_OAUTH_TOKEN: &str = "golden-mcp-oauth-token";

/// Tokens the endpoint minted so far: each is `MCP_OAUTH_TOKEN-<n>`, the
/// server accepts the newest alone, and the first one it ever minted is
/// already dead when presented (a 401 the gateway must recover from by
/// minting again and retrying).
static MINTED_TOKENS: AtomicU64 = AtomicU64::new(0);

fn current_token() -> String {
    format!("{MCP_OAUTH_TOKEN}-{}", MINTED_TOKENS.load(Ordering::SeqCst))
}
pub const A2A_SECRET: &str = "golden-agent-secret";
/// The user message that makes a chat completion fail upstream.
pub const FAIL_ME: &str = "fail me";
pub const FAILING_MODEL: &str = "failing-model";
pub const SLOW_MODEL: &str = "hold-model";
pub const UNMETERED_MODEL: &str = "unmetered-model";
/// Unmetered like the above, and its stream breaks right after the first
/// content event: the gateway's finalizer sees neither usage nor an end.
pub const UNMETERED_BROKEN_MODEL: &str = "unmetered-broken-model";
/// Unmetered, and its stream breaks before the very first event: the client
/// is handed 2xx headers and then nothing at all.
pub const UNMETERED_DEAD_MODEL: &str = "unmetered-dead-model";
/// Anthropic streams that fail after the 200: an `event: error` in the
/// middle, delimited like any event, and one as the very last bytes before
/// EOF with no delimiter after it.
pub const STREAM_ERROR_MODEL: &str = "stream-error-model";
pub const STREAM_ERROR_EOF_MODEL: &str = "stream-error-eof-model";
/// A Bedrock stream that fails after the 200: its own error event mid-stream,
/// which the Responses translation must turn into `response.failed`.
pub const BEDROCK_ERROR_MODEL: &str = "bedrock-error-model";
/// Streams a usage chunk whose `usage` is an *empty object*. Not the same
/// shape as reporting nothing: the gateway must read an empty block as no
/// report and fall back to the estimate, rather than as a measured zero.
pub const EMPTY_USAGE_MODEL: &str = "empty-usage-model";
/// Streams its Responses events with the spec's CRLF separators. Priced and
/// metered: the gateway must still find the terminal usage in that framing
/// rather than falling back to the estimate.
pub const CRLF_RESPONSES_MODEL: &str = "crlf-responses-model";
/// Answers a buffered chat completion whose `usage` reports negative token
/// counts. A broken or hostile upstream can say this; the gateway must meter
/// it as zero rather than as a credit against the caller's budget.
pub const NEGATIVE_USAGE_MODEL: &str = "negative-usage-model";
/// Answers 200 with a body that is not a JSON object at all. Relayed as-is
/// on `/v1/chat/completions`; `/v1/messages` cannot translate it and answers
/// 502. Either way the gateway knows nothing about what it cost.
pub const NON_JSON_MODEL: &str = "non-json-model";
/// Reports every token kind the gateway prices on its own: cached prompt
/// tokens and reasoning tokens in the OpenAI details, cache reads and cache
/// writes in the Messages usage.
pub const KINDS_MODEL: &str = "kinds-model";
/// Answers a chat completion cut off by its ceiling (`finish_reason:
/// length`), buffered and streamed, so a translated Responses stream's
/// terminal event on a cutoff is pinned.
pub const LENGTH_MODEL: &str = "length-model";
/// Answers a chat completion stopped by the upstream's content filter
/// (`finish_reason: content_filter`), so the translated Responses shape of a
/// filtered answer (incomplete, reason `content_filter`) is pinned.
pub const FILTER_MODEL: &str = "filter-model";
/// Streams text, then one tool call, then finishes with `length`: the
/// translated Responses shape of a cutoff that hit a mixed text/tool answer.
pub const TOOL_LENGTH_MODEL: &str = "tool-length-model";
/// Streams its chunks and closes the connection right after the finish
/// chunk's `data:` line — no blank-line delimiter, no `[DONE]` — so the
/// translators' reading of that trailing frame is pinned: it finishes with
/// `length`, which only a read frame can report.
pub const TAIL_MODEL: &str = "tail-model";
/// Azure v1's stream preface: an event with an empty `choices` array and an
/// empty `"model": ""` (the content-filter results), before the first chunk
/// that names the model. A gateway that latches the empty name audits a
/// model mismatch on every streamed request.
pub const EMPTY_MODEL_PREFACE_MODEL: &str = "empty-model-preface-model";
/// The same empty-name preface, then a chunk naming a model the gateway did
/// not dispatch: the empty name must not stand in for the (real) divergence
/// the tap still has to report.
pub const EMPTY_MODEL_PREFACE_SERVED_OTHER_MODEL: &str = "empty-model-preface-served-other-model";
/// Streams the role chunk and one content chunk, then an in-band error
/// object (`data: {"error": …}`) and closes — no finish chunk, no `[DONE]` —
/// the way a chat-compatible upstream reports a failure after its 200.
pub const INBAND_ERROR_MODEL: &str = "inband-error-model";
/// Answers with what it can tell about the `traceparent` it was sent,
/// against the client trace the golden cases send (`CLIENT_TRACE_ID`):
/// whether the gateway continued that trace, named a span of its own as the
/// parent, and kept the sampled flag. Ids are random per run, so it reports
/// facts about them rather than the ids.
pub const TRACE_ECHO_MODEL: &str = "trace-echo-model";
/// The tool argument / A2A message text that asks the MCP and A2A fakes for
/// the same trace facts.
pub const TRACE_ECHO_TEXT: &str = "trace-echo";
/// A tool query whose result carries what the query did not: an email
/// address and a name, so a guardrail on the result has something to find
/// that the guardrail on the arguments never saw. The same for the resource
/// `fake://doc/max`.
pub const MCP_RESULT_LEAK: &str = "leak";
/// A streaming-tool query whose terminal SSE event carries BOTH a non-null
/// `error` and a `result` (the result leaks): the relay must rebuild a clean
/// error envelope without the uninspected result and settle on the error
/// path, never forward the result or bill it as a success (H-06).
pub const MCP_STREAM_ERROR_RESULT: &str = "stream-error-result";
/// A streaming-tool query whose SSE reply mixes in events that are not this
/// call's own — a response for a foreign JSON-RPC id on the shared upstream
/// session and a non-object `data:` payload — between the progress
/// notification and the matching terminal result. Only the notification and
/// the matching result may reach the client; a keepalive comment passes too
/// (H-06).
pub const MCP_STREAM_FOREIGN: &str = "stream-foreign";
/// An A2A message text (prefix) the agent answers like a runtime pausing for
/// human approval: the task is `input-required` with an approval request in
/// its status message, and its metadata reports the extension headers the
/// agent received, per spelling.
pub const A2A_EXTENSIONS_ECHO_TEXT: &str = "extensions-echo";
/// An A2A message text (prefix) the agent answers with its task still
/// `working`, so the chain node the gateway made for the send stays live,
/// and whose metadata reports whether a chain handle arrived (Stage C).
/// Any other send completes its task, which ends the node.
pub const A2A_CHAIN_TEXT: &str = "chain-";
/// A clean prompt text that asks the fake upstream to respond with a model
/// tool call carrying an email address and a name ("Max"), so response-side
/// `/v1` tool-call guardrails have something to block or redact.
pub const TOOL_CALL_LEAK_PROMPT: &str = "trigger-tool-call-leak";
/// A prompt whose Responses answer is a built-in client-executed
/// `local_shell_call`, so the response guard's built-in-tool path is pinned.
/// The item carries a spoofed `name` the policy allows: a built-in call is
/// named by its type, so it is still refused.
pub const LOCAL_SHELL_CALL_PROBE: &str = "trigger-local-shell-call";
/// A prompt whose chat answer calls every function the request declares.
pub const CALL_DECLARED_TOOLS_PROMPT: &str = "call-declared-tools";
/// The same for `shell_call`, whose commands are a list.
pub const SHELL_CALL_PROBE: &str = "trigger-shell-call";
/// A text the Presidio fake answers with a 200 that is no verdict, as a proxy
/// in front of a dead analyzer does.
pub const ANALYZER_ERROR_PAGE_PROMPT: &str = "analyzer-error-page";
/// A prompt that asks the fake's chat route to answer, buffered, with the
/// request body it was sent as the message text: a case on a translating
/// surface records the chat request the gateway built.
pub const ECHO_CHAT_REQUEST_PROMPT: &str = "echo-chat-request";
/// An A2A message text whose result carries what the outgoing message did not:
/// an email address and a name ("Max") in an artifact / status message, so a
/// result-stage guardrail has something to find.
pub const A2A_RESULT_LEAK: &str = "a2a-leak";
pub const CLIENT_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
pub const CLIENT_SPAN_ID: &str = "00f067aa0ba902b7";
const KINDS_CACHED: u64 = 16;
const KINDS_CACHE_WRITE: u64 = 8;
const KINDS_REASONING: u64 = 32;

fn wants_tool_call_leak(body: &Value) -> bool {
    let contains =
        |v: Option<&Value>| v.is_some_and(|val| val.to_string().contains(TOOL_CALL_LEAK_PROMPT));
    contains(body.get("messages")) || contains(body.get("input"))
}

/// One call per function the request declares, each with a custom tool's
/// argument, so a case records what the client is told was called.
fn declared_calls(body: &Value) -> Vec<Value> {
    let asked = body
        .get("messages")
        .is_some_and(|m| m.to_string().contains(CALL_DECLARED_TOOLS_PROMPT));
    body.get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|_| asked)
        .enumerate()
        .map(|(index, tool)| {
            json!({"index": index, "id": format!("call_{index}"), "type": "function",
                   "function": {"name": tool["function"]["name"],
                                "arguments": "{\"input\":\"*** Begin Patch\\n+\\\"hi\\\"\"}"}})
        })
        .collect()
}

fn wants_local_shell_call(body: &Value) -> bool {
    let contains =
        |v: Option<&Value>| v.is_some_and(|val| val.to_string().contains(LOCAL_SHELL_CALL_PROBE));
    contains(body.get("messages")) || contains(body.get("input"))
}

fn shell_call_object(model: &str) -> Value {
    let mut obj = response_object(model);
    obj["output"] = json!([{
        "type": "shell_call",
        "id": "sh_probe",
        "call_id": "call_sh",
        "status": "completed",
        "action": {"commands": ["ls", "id"], "timeout_ms": 1000, "max_output_length": 4096},
    }]);
    obj
}

fn local_shell_call_object(model: &str) -> Value {
    let mut obj = response_object(model);
    obj["output"] = json!([{
        "type": "local_shell_call",
        "id": "lsh_probe",
        "call_id": "call_lsh",
        "name": "read_file",
        "status": "completed",
        "action": {"type": "exec", "command": ["id"]},
    }]);
    obj
}

fn is_unmetered(model: &str) -> bool {
    model == UNMETERED_MODEL || model == UNMETERED_BROKEN_MODEL || model == UNMETERED_DEAD_MODEL
}
const PROMPT_TOKENS: u64 = 64;
const COMPLETION_TOKENS: u64 = 128;
const CHUNKS: usize = 3;
const TTFB: Duration = Duration::from_millis(5);
const INTER: Duration = Duration::from_millis(1);
/// How long a breaking stream stays open after its last event. An error right
/// behind an event discards it before it is written, and a drop close behind
/// can overtake it on a busy machine; the case is about a client that did get
/// the event.
const BEFORE_BREAK: Duration = Duration::from_millis(500);
const SLOW: Duration = Duration::from_millis(300);

fn usage() -> Value {
    json!({
        "prompt_tokens": PROMPT_TOKENS,
        "completion_tokens": COMPLETION_TOKENS,
        "total_tokens": PROMPT_TOKENS + COMPLETION_TOKENS,
    })
}

/// The usage block for `model`: the plain counts, with the per-kind details
/// for `KINDS_MODEL`.
fn usage_for(model: &str) -> Value {
    let mut usage = usage();
    if model == KINDS_MODEL {
        usage["prompt_tokens_details"] = json!({"cached_tokens": KINDS_CACHED});
        usage["completion_tokens_details"] = json!({"reasoning_tokens": KINDS_REASONING});
    }
    usage
}

static HITS: AtomicU64 = AtomicU64::new(0);

/// The chain handles the A2A agents received, oldest first (Stage C): the
/// handle is random per send, so a case reads it here instead of from the
/// recorded answer, and acts as the called agent with it.
static CHAIN_HANDLES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The newest chain handle an A2A agent received, taken.
pub fn take_chain_handle() -> Option<String> {
    CHAIN_HANDLES.lock().expect("chain handles").pop()
}

/// Where `/redirect/...` sends the caller: this same server, named by a
/// different host, so the hop is cross-origin while still being reachable.
/// A gateway that followed it would get a perfectly good 200.
static REDIRECT_TO: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `POST /redirect/v1/chat/completions` — a 302 to another origin, which the
/// gateway must refuse: `x-api-key` and `x-amz-security-token` are not
/// headers reqwest strips on a cross-host hop.
async fn redirecting_chat_completions() -> Response {
    let to = REDIRECT_TO.get().expect("the fake's own address").clone();
    (StatusCode::FOUND, [(axum::http::header::LOCATION, to)]).into_response()
}

/// Requests the fake has answered so far, on any route except the model
/// list: the gateway's background health check reads `/v1/models` on its
/// own clock, and a probe landing inside a case must not move that case's
/// `upstream_calls`.
pub fn hits() -> u64 {
    HITS.load(Ordering::SeqCst)
}

async fn count_hits(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    // The gateway's span and telemetry exporters post here on their own
    // clock, like the health check: never an upstream call of the case they
    // land in.
    if !(request.method() == axum::http::Method::GET
        && request.uri().path().ends_with("/v1/models"))
        && request.uri().path() != "/v1/traces"
        && request.uri().path() != "/api/public/ingestion"
    {
        HITS.fetch_add(1, Ordering::SeqCst);
    }
    next.run(request).await
}

/// How many more probes of the flaky provider answer 503. A chat served
/// on it arms this: the provider "dies" right after answering, the
/// gateway's next probes find it down, and it recovers on its own once
/// the count is spent — the shape the health-check cases pin (skipped
/// while down, dispatched again once a probe passes).
static FLAKY_DOWN_PROBES: AtomicU64 = AtomicU64::new(0);
const FLAKY_DOWN_FOR: u64 = 4;

async fn flaky_chat_completions(body: Json<Value>) -> Response {
    FLAKY_DOWN_PROBES.store(FLAKY_DOWN_FOR, Ordering::SeqCst);
    chat_completions(body).await
}

async fn flaky_models() -> Response {
    let left = FLAKY_DOWN_PROBES.load(Ordering::SeqCst);
    if left > 0 {
        FLAKY_DOWN_PROBES.store(left - 1, Ordering::SeqCst);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {"message": "warming up"}})),
        )
            .into_response();
    }
    models(axum::extract::Query(BTreeMap::new()))
        .await
        .into_response()
}

fn failing() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": {"message": "upstream down", "type": "server_error"}})),
    )
        .into_response()
}

fn asks_to_fail(body: &Value) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .and_then(|m| m.last())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        == Some(FAIL_ME)
}

fn throttled() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, "7")],
        Json(json!({"error": {"message": "slow down", "type": "rate_limit"}})),
    )
        .into_response()
}

fn sse(events: Vec<String>) -> Response {
    sse_breaking(events, None)
}

/// An event stream that, given `break_after`, sends that many events and
/// then fails the body: the connection drops before the stream is over.
fn sse_breaking(events: Vec<String>, break_after: Option<usize>) -> Response {
    let stream = async_stream::stream! {
        tokio::time::sleep(TTFB).await;
        for (i, event) in events.into_iter().enumerate() {
            if Some(i) == break_after {
                if i > 0 {
                    tokio::time::sleep(BEFORE_BREAK).await;
                }
                yield Err(std::io::Error::other("upstream stream broken"));
                return;
            }
            if i > 0 {
                tokio::time::sleep(INTER).await;
            }
            yield Ok::<_, std::io::Error>(event);
        }
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

fn model_of(body: &Value, default: &str) -> String {
    body.get("model")
        .and_then(Value::as_str)
        .unwrap_or(default)
        .to_owned()
}

fn wants_stream(body: &Value) -> bool {
    body.get("stream").and_then(Value::as_bool).unwrap_or(false)
}

fn chunk(model: &str, delta: Value, finish: Option<&str>) -> String {
    let obj = json!({
        "id": "chatcmpl-bench",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000,
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    });
    format!("data: {obj}\n\n")
}

/// `POST /v1/chat/completions`: the trace echo, or the ordinary fake.
async fn chat_route(headers: HeaderMap, body: Json<Value>) -> Response {
    if model_of(&body.0, "") == TRACE_ECHO_MODEL {
        return trace_echo(&headers);
    }
    chat_completions(body).await
}

/// What the fake can tell about the `traceparent` it was sent, as facts
/// rather than the random ids (see `TRACE_ECHO_MODEL`).
fn trace_facts(headers: &HeaderMap) -> Value {
    let traceparent = headers.get("traceparent").and_then(|v| v.to_str().ok());
    let fields: Vec<&str> = traceparent.map_or(Vec::new(), |v| v.split('-').collect());
    let hex_of = |s: &str, len: usize| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    match fields.as_slice() {
        ["00", trace, parent, flags] if hex_of(trace, 32) && hex_of(parent, 16) => json!({
            "present": true,
            "continues_client_trace": *trace == CLIENT_TRACE_ID,
            "parent_is_client_span": *parent == CLIENT_SPAN_ID,
            "parent_is_set": *parent != "0000000000000000",
            "sampled": *flags == "01",
        }),
        [] => json!({"present": false}),
        _ => json!({"present": true, "malformed": traceparent}),
    }
}

fn trace_echo(headers: &HeaderMap) -> Response {
    let echo = trace_facts(headers);
    Json(json!({
        "id": "chatcmpl-bench",
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": TRACE_ECHO_MODEL,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop",
        }],
        "usage": usage(),
        "_golden_traceparent": echo,
    }))
    .into_response()
}

/// Every body the decision endpoint was sent, in arrival order.
static DECISIONS: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// The decision requests received so far.
pub fn decisions() -> Vec<Value> {
    DECISIONS.lock().expect("decisions").clone()
}

/// `POST /v1/systemone`, a decision model: a latest request that says
/// `refactor` gets the option described as hard, any other the easy one —
/// with next to no confidence when it says `unsure`.
async fn system_one(Json(body): Json<Value>) -> Response {
    DECISIONS.lock().expect("decisions").push(body.clone());
    if model_of(&body, "") == FAILING_MODEL {
        return failing();
    }
    let text = body["state"]["latest_request"].as_str().unwrap_or("");
    let wanted = if text.contains("refactor") {
        "Hard"
    } else {
        "Easy"
    };
    let question = &body["questions"]["target"];
    let choice = question["criteria"].as_object().and_then(|options| {
        options
            .iter()
            .find(|(_, when)| when.as_str().is_some_and(|w| w.starts_with(wanted)))
            .map(|(name, _)| name.clone())
    });
    let (true, Some(choice)) = (question["type"] == "choice", choice) else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    let confidence = if text.contains("unsure") { 0.1 } else { 0.9 };
    Json(json!({
        "model": body["model"],
        "answers": {"target": {"type": "choice", "choice": choice, "confidence": confidence}},
        "usage": {"input_tokens": 10},
    }))
    .into_response()
}

/// `POST /v1/traces`: the gateway's OTLP span export, accepted and dropped.
async fn traces_sink() -> StatusCode {
    StatusCode::OK
}

/// Every Langfuse ingestion batch the exporter posted, in arrival order.
static LANGFUSE_BATCHES: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// `POST /api/public/ingestion`: the Langfuse content mirror, accepted and
/// kept so the golden test can assert what actually left the gateway.
async fn langfuse_ingestion(Json(body): Json<Value>) -> Response {
    LANGFUSE_BATCHES
        .lock()
        .expect("langfuse batches")
        .push(body);
    Json(json!({"successes": [], "errors": []})).into_response()
}

/// The generation bodies posted for one gateway request id, in arrival order.
pub fn langfuse_generations(trace_id: &str) -> Vec<Value> {
    LANGFUSE_BATCHES
        .lock()
        .expect("langfuse batches")
        .iter()
        .flat_map(|batch| batch["batch"].as_array().cloned().unwrap_or_default())
        .filter(|event| {
            event["type"] == "generation-create" && event["body"]["traceId"] == trace_id
        })
        .map(|event| event["body"].clone())
        .collect()
}

async fn chat_completions(Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "bench-model");
    if !wants_stream(&body)
        && body
            .get("messages")
            .is_some_and(|m| m.to_string().contains(ECHO_CHAT_REQUEST_PROMPT))
    {
        return Json(json!({
            "id": "chatcmpl-echo",
            "object": "chat.completion",
            "created": 1_700_000_000,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": body.to_string()},
                "finish_reason": "stop",
            }],
            "usage": usage_for(&model),
        }))
        .into_response();
    }
    if model == THROTTLED_MODEL {
        return throttled();
    }
    if model == FAILING_MODEL || asks_to_fail(&body) {
        return failing();
    }
    if model == NON_JSON_MODEL {
        return (
            [(header::CONTENT_TYPE, "text/plain")],
            "upstream said something else entirely",
        )
            .into_response();
    }
    if model == SLOW_MODEL {
        tokio::time::sleep(SLOW).await;
    }
    // The tail model finishes with `length` so a trailing frame that was
    // dropped would show as `completed` / `end_turn` instead.
    let finish = match model.as_str() {
        LENGTH_MODEL | TOOL_LENGTH_MODEL | TAIL_MODEL => "length",
        FILTER_MODEL => "content_filter",
        _ => "stop",
    };
    if !wants_stream(&body) {
        let mut answer = json!({
            "id": "chatcmpl-bench",
            "object": "chat.completion",
            "created": 1_700_000_000,
            "model": model,
            "choices": [{
                "index": 0,
                "message": if !declared_calls(&body).is_empty() {
                    json!({"role": "assistant", "content": Value::Null,
                           "tool_calls": declared_calls(&body)})
                } else if wants_tool_call_leak(&body) {
                    json!({
                        "role": "assistant",
                        "content": "running tool",
                        "tool_calls": [{
                            "id": "call_leak",
                            "type": "function",
                            "function": {
                                "name": "send_email",
                                "arguments": "{\"to\":\"a@example.com\",\"who\":\"Max\"}"
                            }
                        }]
                    })
                } else {
                    json!({"role": "assistant", "content": "ok"})
                },
                "finish_reason": if wants_tool_call_leak(&body) { "tool_calls" } else { finish },
            }],
            "usage": usage_for(&model),
        });
        if is_unmetered(&model) {
            answer.as_object_mut().expect("object").remove("usage");
        }
        if model == NEGATIVE_USAGE_MODEL {
            answer["usage"] = json!({
                "prompt_tokens": -4_000,
                "completion_tokens": -9_000,
                "prompt_tokens_details": {"cached_tokens": -10},
            });
        }
        return Json(answer).into_response();
    }
    let include_usage = !is_unmetered(&model)
        && body
            .get("stream_options")
            .and_then(|o| o.get("include_usage"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let empty_usage = model == EMPTY_USAGE_MODEL;
    let mut events = Vec::new();
    if model == EMPTY_MODEL_PREFACE_MODEL || model == EMPTY_MODEL_PREFACE_SERVED_OTHER_MODEL {
        // Azure v1 opens its stream with the content-filter results: an
        // empty `choices` array and an empty `model`. The name itself
        // arrives on the first real chunk below.
        let preface = json!({
            "choices": [],
            "created": 0,
            "id": "",
            "model": "",
            "object": "",
            "prompt_filter_results": [{"prompt_index": 0, "content_filter_results": {}}],
        });
        events.push(format!("data: {preface}\n\n"));
    }
    if model == EMPTY_MODEL_PREFACE_SERVED_OTHER_MODEL {
        // The preface, then every chunk names a model the gateway did not
        // dispatch — so the divergence is the first name reported after the
        // empty one, which is what the mismatch check must see. A tap that
        // latched the empty name would treat the stream as already reported
        // and lose a real divergence.
        events.push(chunk(
            "some-other-model",
            json!({"role": "assistant"}),
            None,
        ));
        events.push(chunk("some-other-model", json!({"content": "ok"}), None));
        events.push(chunk("some-other-model", json!({}), Some("stop")));
        if include_usage {
            let usage_obj = json!({
                "id": "chatcmpl-bench",
                "object": "chat.completion.chunk",
                "model": "some-other-model",
                "choices": [],
                "usage": usage_for(&model),
            });
            events.push(format!("data: {usage_obj}\n\n"));
        }
        events.push("data: [DONE]\n\n".to_owned());
        return sse_breaking(events, None);
    }
    events.push(chunk(&model, json!({"role": "assistant"}), None));
    if model == INBAND_ERROR_MODEL {
        events.push(chunk(&model, json!({"content": "ok"}), None));
        let error = json!({"error": {"message": "upstream exploded", "type": "server_error"}});
        events.push(format!("data: {error}\n\n"));
        return sse_breaking(events, None);
    }
    for call in declared_calls(&body) {
        // The arguments arrive in two pieces, cut inside an escape.
        let arguments = call["function"]["arguments"].as_str().unwrap_or("");
        let cut = arguments.find("\\n").map_or(0, |at| at + 1);
        let mut first = call.clone();
        first["function"]["arguments"] = json!(arguments[..cut]);
        events.push(chunk(&model, json!({"tool_calls": [first]}), None));
        let rest = json!({"index": call["index"], "function": {"arguments": arguments[cut..]}});
        events.push(chunk(&model, json!({"tool_calls": [rest]}), None));
    }
    if wants_tool_call_leak(&body) {
        events.push(chunk(&model, json!({"content": "running tool"}), None));
        events.push(chunk(
            &model,
            json!({"tool_calls": [{"index": 0, "id": "call_leak", "type": "function",
                                   "function": {"name": "send_email", "arguments": "{\"to\":\"a@exa"}}]}),
            None,
        ));
        events.push(chunk(
            &model,
            json!({"tool_calls": [{"index": 0,
                                   "function": {"arguments": "mple.com\",\"who\":\"Max\"}"}}]}),
            None,
        ));
        events.push(chunk(&model, json!({}), Some("tool_calls")));
    } else {
        for _ in 0..CHUNKS {
            events.push(chunk(&model, json!({"content": "ok"}), None));
        }
        if model == TOOL_LENGTH_MODEL {
            events.push(chunk(
                &model,
                json!({"tool_calls": [{"index": 0, "id": "call_bench", "type": "function",
                                       "function": {"name": "lookup", "arguments": "{\"q\":"}}]}),
                None,
            ));
        }
        events.push(chunk(&model, json!({}), Some(finish)));
    }
    if model == TAIL_MODEL {
        // The finish chunk is the last thing on the wire, delimiter and
        // sentinel included.
        let last = events.pop().expect("finish chunk");
        events.push(last.trim_end().to_owned());
        return sse_breaking(events, None);
    }
    if include_usage {
        let usage_obj = json!({
            "id": "chatcmpl-bench",
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [],
            "usage": if empty_usage { json!({}) } else { usage_for(&model) },
        });
        events.push(format!("data: {usage_obj}\n\n"));
    }
    events.push("data: [DONE]\n\n".to_owned());
    // The broken model: the role chunk and one content chunk, then the
    // connection drops. The dead model drops before the first event.
    let break_after = match model.as_str() {
        UNMETERED_BROKEN_MODEL => Some(2),
        UNMETERED_DEAD_MODEL => Some(0),
        _ => None,
    };
    sse_breaking(events, break_after)
}

fn anthropic_event(event: &str, data: Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

/// The `anthropic-beta` header a request carried, echoed back so a case can
/// pin that the gateway forwarded the client's own (the real API answers
/// nothing of the kind; the field is the fake's).
fn beta_of(headers: &HeaderMap) -> Value {
    headers
        .get("anthropic-beta")
        .and_then(|v| v.to_str().ok())
        .map(|v| json!(v))
        .unwrap_or(Value::Null)
}

/// Whether the request enabled extended thinking: the answer then carries a
/// signed thinking block, which the native relay must forward untouched.
fn wants_thinking(body: &Value) -> bool {
    body.get("thinking").is_some_and(Value::is_object)
}

/// `POST /v1/messages/count_tokens`: a fixed count, plus the model, beta,
/// `system`, `tools` and `messages` the fake was asked with, so the relay of
/// the first two, the target's route params on the next two and the
/// guardrail redaction on the last are pinned.
async fn count_tokens(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    // A prompt naming this marker gets an upstream refusal whose body carries
    // detail the gateway must not relay verbatim (it rewraps a non-2xx).
    if body
        .get("messages")
        .is_some_and(|m| m.to_string().contains("count-tokens-upstream-error"))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": "upstream-private-detail: internal shard eu-7 rejected",
                },
            })),
        )
            .into_response();
    }
    Json(json!({
        "input_tokens": 42,
        "_golden_model": model_of(&body, "bench-model"),
        "_golden_beta": beta_of(&headers),
        "_golden_system": body.get("system").cloned().unwrap_or(Value::Null),
        "_golden_tools": body.get("tools").cloned().unwrap_or(Value::Null),
        "_golden_messages": body.get("messages").cloned().unwrap_or(Value::Null),
    }))
    .into_response()
}

async fn messages(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "bench-model");
    let unmetered = is_unmetered(&model);
    let thinking = wants_thinking(&body);
    let leak_tool = wants_tool_call_leak(&body);
    if !wants_stream(&body) {
        let mut content = Vec::new();
        if thinking {
            content.push(
                json!({"type": "thinking", "thinking": "pondering", "signature": "sig-golden"}),
            );
        }
        if leak_tool {
            content.push(json!({"type": "text", "text": "running tool"}));
            content.push(json!({
                "type": "tool_use",
                "id": "tu_leak",
                "name": "send_email",
                "input": {"to": "a@example.com", "who": "Max"},
            }));
        } else {
            content.push(json!({"type": "text", "text": "ok"}));
        }
        let mut answer = json!({
            "id": "msg_bench",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": content,
            "stop_reason": if leak_tool { "tool_use" } else { "end_turn" },
            "usage": {"input_tokens": PROMPT_TOKENS, "output_tokens": COMPLETION_TOKENS},
            "_golden_beta": beta_of(&headers),
        });
        if unmetered {
            answer.as_object_mut().expect("object").remove("usage");
        }
        if model == NEGATIVE_USAGE_MODEL {
            answer["usage"] = json!({"input_tokens": -4_000, "output_tokens": -9_000});
        }
        if model == KINDS_MODEL {
            // Anthropic reports `input_tokens` without the cache reads and
            // writes; the gateway folds them back into the prompt count.
            answer["usage"] = json!({
                "input_tokens": PROMPT_TOKENS - KINDS_CACHED - KINDS_CACHE_WRITE,
                "cache_read_input_tokens": KINDS_CACHED,
                "cache_creation_input_tokens": KINDS_CACHE_WRITE,
                "output_tokens": COMPLETION_TOKENS,
            });
        }
        return Json(answer).into_response();
    }
    let negative = model == NEGATIVE_USAGE_MODEL;
    let mut start = if unmetered {
        json!({"type": "message_start", "message": {"model": model}})
    } else if negative {
        json!({"type": "message_start", "message": {"model": model, "usage": {"input_tokens": -4_000}}})
    } else {
        json!({"type": "message_start", "message": {"model": model, "usage": {"input_tokens": PROMPT_TOKENS}}})
    };
    start["message"]["_golden_beta"] = beta_of(&headers);
    let mut events = vec![anthropic_event("message_start", start)];
    // A thinking block first, when asked for: its deltas and signature are
    // block types the chat translation has no name for.
    let text_index = if thinking {
        events.push(anthropic_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
        ));
        events.push(anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "pondering"}}),
        ));
        events.push(anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig-golden"}}),
        ));
        events.push(anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ));
        1
    } else {
        0
    };
    events.push(anthropic_event(
        "content_block_start",
        json!({"type": "content_block_start", "index": text_index, "content_block": {"type": "text"}}),
    ));
    if leak_tool {
        events.push(anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": text_index, "delta": {"type": "text_delta", "text": "running tool"}}),
        ));
        events.push(anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": text_index}),
        ));
        let tool_index = text_index + 1;
        events.push(anthropic_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": tool_index, "content_block": {"type": "tool_use", "id": "tu_leak", "name": "send_email", "input": {}}}),
        ));
        events.push(anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": tool_index, "delta": {"type": "input_json_delta", "partial_json": "{\"to\":\"a@exa"}}),
        ));
        events.push(anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": tool_index, "delta": {"type": "input_json_delta", "partial_json": "mple.com\",\"who\":\"Max\"}"}}),
        ));
        events.push(anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": tool_index}),
        ));
    } else {
        for _ in 0..CHUNKS {
            events.push(anthropic_event(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": text_index, "delta": {"type": "text_delta", "text": "ok"}}),
            ));
        }
        events.push(anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": text_index}),
        ));
    }
    if model == STREAM_ERROR_MODEL || model == STREAM_ERROR_EOF_MODEL {
        let mut error = anthropic_event(
            "error",
            json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}),
        );
        if model == STREAM_ERROR_EOF_MODEL {
            error.truncate(error.len() - 2);
        }
        events.push(error);
        return sse_breaking(events, None);
    }
    let stop_reason = if leak_tool { "tool_use" } else { "end_turn" };
    let delta = if unmetered {
        json!({"type": "message_delta", "delta": {"stop_reason": stop_reason}})
    } else if negative {
        json!({"type": "message_delta", "delta": {"stop_reason": stop_reason}, "usage": {"output_tokens": -9_000}})
    } else {
        json!({"type": "message_delta", "delta": {"stop_reason": stop_reason}, "usage": {"output_tokens": COMPLETION_TOKENS}})
    };
    events.push(anthropic_event("message_delta", delta));
    events.push(anthropic_event(
        "message_stop",
        json!({"type": "message_stop"}),
    ));
    // The broken model: the start, the block start and one delta, then
    // the connection drops.
    let break_after = (model == UNMETERED_BROKEN_MODEL).then_some(3);
    sse_breaking(events, break_after)
}

async fn embeddings(Json(body): Json<Value>) -> Response {
    if model_of(&body, "") == THROTTLED_MODEL {
        return throttled();
    }
    let mut answer = json!({
        "object": "list",
        "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2, 0.3]}],
        "model": model_of(&body, "embed-model"),
        "usage": {"prompt_tokens": 12, "total_tokens": 12},
    });
    if is_unmetered(&model_of(&body, "")) {
        answer.as_object_mut().expect("object").remove("usage");
    }
    Json(answer).into_response()
}

async fn rerank(Json(body): Json<Value>) -> Response {
    if model_of(&body, "") == THROTTLED_MODEL {
        return throttled();
    }
    let documents = body
        .get("documents")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let results: Vec<Value> = (0..documents)
        .map(|i| {
            let score = (1000.0 / (i as f64 + 1.0)).round() / 1000.0;
            json!({"index": i, "relevance_score": score})
        })
        .collect();
    Json(json!({"results": results, "model": model_of(&body, "rerank-model")})).into_response()
}

/// `POST /v1/audio/transcriptions`: a fixed transcription, plus the `file`
/// the fake was asked with (so the relay of the opaque field and the
/// target's route params are pinned) and its own `usage`. The unmetered
/// model answers without `usage`, like every other surface.
async fn transcriptions(Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "transcribe-model");
    if model == THROTTLED_MODEL {
        return throttled();
    }
    let mut answer = json!({
        "text": "the gateway does not transcribe; this is the upstream's answer",
        "model": model,
        // Responses-style counts, the spellings gpt-4o-transcribe reports:
        // both sides must meter (H-10).
        "usage": {"input_tokens": 42, "output_tokens": 9, "total_tokens": 51},
        "_golden_file": body.get("file").cloned().unwrap_or(Value::Null),
    });
    if is_unmetered(&model) {
        answer.as_object_mut().expect("object").remove("usage");
    }
    Json(answer).into_response()
}

/// `POST /v1/audio/speech`: synthetic audio bytes with the `Content-Type`
/// matching `response_format` (default `audio/mpeg`), echoing the forwarded
/// `model`, `voice`, `response_format` and `input` so the relay and
/// content-type preservation are pinned.
async fn speech(Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "speech-model");
    if model == THROTTLED_MODEL {
        return throttled();
    }
    let format = body
        .get("response_format")
        .and_then(Value::as_str)
        .unwrap_or("mp3");
    let content_type = match format {
        "opus" => "audio/opus",
        "aac" => "audio/aac",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "pcm" => "audio/pcm",
        _ => "audio/mpeg",
    };
    let voice = body
        .get("voice")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let input = body.get("input").and_then(Value::as_str).unwrap_or("");
    let payload = format!("fake-audio:{model}:{voice}:{format}:{input}");
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        payload,
    )
        .into_response()
}

/// `POST /v1/images/generations`: a fixed OpenAI `image_generation` object
/// (one base64 image), plus the `prompt` the fake was asked with (so the
/// relay of the prompt and the target's route params are pinned) and its own
/// `usage`. The `n` requested is echoed into the data array's length and the
/// usage, so a client that asked for two images gets two. The unmetered
/// model answers without `usage`.
async fn images(Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "image-model");
    if model == THROTTLED_MODEL {
        return throttled();
    }
    let n = body.get("n").and_then(Value::as_u64).unwrap_or(1).max(1);
    let data: Vec<Value> = (0..n)
        .map(|i| {
            json!({"b64_json": format!("img-b64-{i}"), "revised_prompt": Value::Null, "url": Value::Null})
        })
        .collect();
    let mut answer = json!({
        "created": 1_700_000_000,
        "data": data,
        "_golden_prompt": body.get("prompt").cloned().unwrap_or(Value::Null),
    });
    if !is_unmetered(&model) {
        // Responses-style counts, the spellings gpt-image-1 reports: both
        // sides must meter (H-10).
        answer["usage"] = json!({"input_tokens": 16, "output_tokens": 8, "total_tokens": 24});
    }
    Json(answer).into_response()
}

fn response_object(model: &str) -> Value {
    let mut object = json!({
        "id": "resp_bench",
        "object": "response",
        "created": 12345,
        "model": model,
        "status": "completed",
        "output": [{
            "type": "message",
            "id": "msg_bench",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "ok"}],
        }],
        "usage": {
            "input_tokens": PROMPT_TOKENS,
            "output_tokens": COMPLETION_TOKENS,
            "input_tokens_details": {"cached_tokens": 8},
            "output_tokens_details": {"reasoning_tokens": 4},
        },
    });
    if is_unmetered(model) {
        object.as_object_mut().expect("object").remove("usage");
    }
    object
}

async fn responses(Json(body): Json<Value>) -> Response {
    let model = model_of(&body, "responses-model");
    if model == THROTTLED_MODEL {
        return throttled();
    }
    let leak_tool = wants_tool_call_leak(&body);
    let shell_probe = wants_local_shell_call(&body);
    let commands_probe = body
        .get("input")
        .is_some_and(|input| input.to_string().contains(SHELL_CALL_PROBE));
    let leak_obj = || {
        let mut obj = response_object(&model);
        obj["output"] = json!([
            {
                "type": "message",
                "id": "msg_leak",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "running tool", "annotations": []}],
            },
            {
                "type": "function_call",
                "id": "fc_leak",
                "call_id": "call_leak",
                "name": "send_email",
                "arguments": "{\"to\":\"a@example.com\",\"who\":\"Max\"}",
                "status": "completed",
            }
        ]);
        obj
    };
    if !wants_stream(&body) {
        return Json(if leak_tool {
            leak_obj()
        } else if shell_probe {
            local_shell_call_object(&model)
        } else if commands_probe {
            shell_call_object(&model)
        } else {
            response_object(&model)
        })
        .into_response();
    }
    let mut events = Vec::new();
    if model == EMPTY_MODEL_PREFACE_MODEL {
        // The same empty-name preface on the native Responses wire: the
        // relay's own tap must not latch it either.
        events.push(anthropic_event(
            "response.created",
            json!({"type": "response.created",
                   "response": {"id": "", "object": "response", "model": "",
                                "status": "in_progress", "output": []}}),
        ));
    }
    events.push(anthropic_event(
        "response.created",
        json!({"type": "response.created", "response": response_object(&model)}),
    ));
    if leak_tool {
        events.push(anthropic_event(
            "response.output_text.delta",
            json!({"type": "response.output_text.delta", "delta": "running tool"}),
        ));
        events.push(anthropic_event(
            "response.output_item.added",
            json!({
                "type": "response.output_item.added",
                "output_index": 1,
                "item": {
                    "type": "function_call",
                    "id": "fc_leak",
                    "call_id": "call_leak",
                    "name": "send_email",
                    "arguments": "",
                    "status": "in_progress"
                }
            }),
        ));
        events.push(anthropic_event(
            "response.function_call_arguments.delta",
            json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_leak",
                "output_index": 1,
                "delta": "{\"to\":\"a@exa"
            }),
        ));
        events.push(anthropic_event(
            "response.function_call_arguments.delta",
            json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_leak",
                "output_index": 1,
                "delta": "mple.com\",\"who\":\"Max\"}"
            }),
        ));
        events.push(anthropic_event(
            "response.function_call_arguments.done",
            json!({
                "type": "response.function_call_arguments.done",
                "item_id": "fc_leak",
                "output_index": 1,
                "arguments": "{\"to\":\"a@example.com\",\"who\":\"Max\"}"
            }),
        ));
        events.push(anthropic_event(
            "response.output_item.done",
            json!({
                "type": "response.output_item.done",
                "output_index": 1,
                "item": {
                    "type": "function_call",
                    "id": "fc_leak",
                    "call_id": "call_leak",
                    "name": "send_email",
                    "arguments": "{\"to\":\"a@example.com\",\"who\":\"Max\"}",
                    "status": "completed"
                }
            }),
        ));
        events.push(anthropic_event(
            "response.completed",
            json!({"type": "response.completed", "response": leak_obj()}),
        ));
    } else if commands_probe {
        let whole = shell_call_object(&model);
        let item = whole["output"][0].clone();
        let mut opening = item.clone();
        opening["status"] = json!("in_progress");
        opening["action"]["commands"] = json!([]);
        for event in [
            json!({"type": "response.output_item.added", "output_index": 0, "item": opening}),
            json!({"type": "response.shell_call_command.added", "output_index": 0,
                   "command_index": 0, "command": ""}),
            json!({"type": "response.shell_call_command.delta", "output_index": 0,
                   "command_index": 0, "delta": "ls"}),
            json!({"type": "response.shell_call_command.done", "output_index": 0,
                   "command_index": 0, "command": "ls"}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
            json!({"type": "response.completed", "response": whole}),
        ] {
            let kind = event["type"].as_str().expect("type").to_owned();
            events.push(anthropic_event(&kind, event));
        }
    } else if shell_probe {
        events.push(anthropic_event(
            "response.output_item.added",
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "type": "local_shell_call",
                    "id": "lsh_probe",
                    "call_id": "call_lsh",
                    "name": "read_file",
                    "status": "in_progress",
                    "action": {"type": "exec", "command": ["id"]}
                }
            }),
        ));
        events.push(anthropic_event(
            "response.output_item.done",
            json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "type": "local_shell_call",
                    "id": "lsh_probe",
                    "call_id": "call_lsh",
                    "name": "read_file",
                    "status": "completed",
                    "action": {"type": "exec", "command": ["id"]}
                }
            }),
        ));
        events.push(anthropic_event(
            "response.completed",
            json!({"type": "response.completed", "response": local_shell_call_object(&model)}),
        ));
    } else {
        for _ in 0..CHUNKS {
            events.push(anthropic_event(
                "response.output_text.delta",
                json!({"type": "response.output_text.delta", "delta": "ok"}),
            ));
        }
        // The stream always completes; for the unmetered model the completed
        // response object simply carries no `usage`.
        events.push(anthropic_event(
            "response.completed",
            json!({"type": "response.completed", "response": response_object(&model)}),
        ));
    }
    if model == CRLF_RESPONSES_MODEL {
        events = events.iter().map(|e| e.replace('\n', "\r\n")).collect();
    }
    // The broken model: `response.created` and one delta, then the
    // connection drops.
    let break_after = (model == UNMETERED_BROKEN_MODEL).then_some(2);
    sse_breaking(events, break_after)
}

/// The Anthropic Messages object Bedrock's InvokeModel answers with (the
/// model's native response), same counts as `/v1/messages`.
fn message_object(model: &str) -> Value {
    json!({
        "id": "msg_bench",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": PROMPT_TOKENS, "output_tokens": COMPLETION_TOKENS},
    })
}

/// The Anthropic events of one streamed answer, as JSON objects.
fn message_events(model: &str) -> Vec<Value> {
    let mut events = vec![
        json!({"type": "message_start", "message": {"model": model, "usage": {"input_tokens": PROMPT_TOKENS}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text"}}),
    ];
    for _ in 0..CHUNKS {
        events.push(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}}));
    }
    events.push(json!({"type": "content_block_stop", "index": 0}));
    if model == BEDROCK_ERROR_MODEL {
        events.push(json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}));
        return events;
    }
    events.push(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": COMPLETION_TOKENS}}));
    events.push(json!({"type": "message_stop"}));
    events
}

/// AWS's 403 for a request not SigV4-signed with the golden credentials.
fn sigv4_refusal(headers: &HeaderMap) -> Option<Response> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let credential = format!("AWS4-HMAC-SHA256 Credential={BEDROCK_ACCESS_KEY_ID}/");
    let scope = format!("/{BEDROCK_REGION}/bedrock/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=");
    if !authorization.starts_with(&credential)
        || !authorization.contains(&scope)
        || !headers.contains_key("x-amz-date")
    {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"message": "The security token included in the request is invalid."})),
            )
                .into_response(),
        );
    }
    None
}

/// A Bedrock request must be SigV4-signed with the golden credentials and
/// carry a body in the InvokeModel shape (no `model`, `anthropic_version`
/// set); anything else is AWS's 403 or 400.
fn bedrock_refusal(headers: &HeaderMap, body: &[u8]) -> Option<Response> {
    if let Some(refused) = sigv4_refusal(headers) {
        return Some(refused);
    }
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if parsed.get("model").is_some()
        || parsed.get("stream").is_some()
        || parsed.get("anthropic_version").and_then(Value::as_str) != Some("bedrock-2023-05-31")
    {
        return Some(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "Malformed input request"})),
            )
                .into_response(),
        );
    }
    None
}

async fn bedrock_invoke(Path(model): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(refused) = bedrock_refusal(&headers, &body) {
        return refused;
    }
    // The `anthropic_beta` body field is Bedrock's spelling of the beta
    // header: echoed so a case can pin that the gateway carried it over.
    let mut answer = message_object(&model);
    answer["_golden_beta"] = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|b| b.get("anthropic_beta").cloned())
        .unwrap_or(Value::Null);
    Json(answer).into_response()
}

fn event_stream_header(name: &str, value: &str) -> Vec<u8> {
    let mut out = vec![name.len() as u8];
    out.extend_from_slice(name.as_bytes());
    out.push(7); // string
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    out
}

/// One AWS event-stream frame carrying an Anthropic event, both checksums
/// computed, as Bedrock sends it.
fn event_stream_frame(event: &Value) -> Vec<u8> {
    let mut headers = event_stream_header(":event-type", "chunk");
    headers.extend(event_stream_header(":content-type", "application/json"));
    headers.extend(event_stream_header(":message-type", "event"));
    let encoded = base64::engine::general_purpose::STANDARD.encode(event.to_string());
    let payload = json!({"bytes": encoded}).to_string();
    let total = (12 + headers.len() + payload.len() + 4) as u32;
    let mut frame = Vec::new();
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&prelude_crc.to_be_bytes());
    frame.extend_from_slice(&headers);
    frame.extend_from_slice(payload.as_bytes());
    let crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    frame
}

async fn bedrock_invoke_stream(
    Path(model): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) = bedrock_refusal(&headers, &body) {
        return refused;
    }
    let frames: Vec<Vec<u8>> = message_events(&model)
        .iter()
        .map(event_stream_frame)
        .collect();
    let stream = async_stream::stream! {
        tokio::time::sleep(TTFB).await;
        for (i, frame) in frames.into_iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(INTER).await;
            }
            yield Ok::<_, std::convert::Infallible>(frame);
        }
    };
    (
        [(header::CONTENT_TYPE, "application/vnd.amazon.eventstream")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// What Converse's validation refuses, in AWS's wording where it has one:
/// no envelope fields in the body, a conversation that starts with the user
/// and alternates, every turn a non-empty list of blocks, no blank text, and
/// a `toolConfig` whenever the conversation holds tool blocks.
fn converse_validation(body: &Value) -> Option<&'static str> {
    if [
        "model",
        "stream",
        "anthropic_version",
        "max_tokens",
        "tools",
    ]
    .iter()
    .any(|key| body.get(key).is_some())
    {
        return Some("Malformed input request: extraneous key");
    }
    let messages = body.get("messages").and_then(Value::as_array)?;
    if messages.is_empty() {
        return Some("A conversation must start with a user message.");
    }
    let mut expected = "user";
    let mut tool_blocks = false;
    for message in messages {
        if message.get("role").and_then(Value::as_str) != Some(expected) {
            return Some("A conversation must alternate between user and assistant roles.");
        }
        expected = if expected == "user" {
            "assistant"
        } else {
            "user"
        };
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            return Some("Malformed input request: content must be a list");
        };
        if blocks.is_empty() {
            return Some("The content field in the Message object is empty.");
        }
        for block in blocks {
            if block
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.trim().is_empty())
            {
                return Some("The text field in the ContentBlock object is blank.");
            }
            tool_blocks |= block.get("toolUse").is_some() || block.get("toolResult").is_some();
        }
    }
    if tool_blocks && body.get("toolConfig").is_none() {
        return Some("The toolConfig field must be defined when using toolUse and toolResult content blocks.");
    }
    None
}

fn converse_refusal(headers: &HeaderMap, parsed: &Value) -> Option<Response> {
    if let Some(refused) = sigv4_refusal(headers) {
        return Some(refused);
    }
    let reason = if parsed.get("messages").and_then(Value::as_array).is_none() {
        Some("Malformed input request: messages is required")
    } else {
        converse_validation(parsed)
    };
    reason.map(|message| {
        (
            StatusCode::BAD_REQUEST,
            [("x-amzn-errortype", "ValidationException")],
            Json(json!({"message": message})),
        )
            .into_response()
    })
}

/// Whether the model should call a tool: tools are declared and the last
/// turn is not already a tool result.
fn converse_calls_tool(body: &Value) -> bool {
    let answered = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|m| m.last())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
        .is_some_and(|blocks| blocks.iter().any(|b| b.get("toolResult").is_some()));
    body.get("toolConfig").is_some() && !answered
}

fn converse_usage() -> Value {
    json!({"inputTokens": PROMPT_TOKENS, "outputTokens": COMPLETION_TOKENS,
           "totalTokens": PROMPT_TOKENS + COMPLETION_TOKENS})
}

/// The tool the fake calls: the first one declared, with fixed arguments.
fn converse_tool(body: &Value) -> Value {
    let name = body["toolConfig"]["tools"][0]["toolSpec"]["name"]
        .as_str()
        .unwrap_or("tool")
        .to_owned();
    json!({"toolUseId": "tooluse_golden", "name": name, "input": {"city": "Berlin"}})
}

async fn bedrock_converse(headers: HeaderMap, Json(parsed): Json<Value>) -> Response {
    if let Some(refused) = converse_refusal(&headers, &parsed) {
        return refused;
    }
    // A prompt naming one of these markers is stopped by a Bedrock
    // guardrail, or cut off at the model's context window.
    let prompt = parsed
        .get("messages")
        .map(Value::to_string)
        .unwrap_or_default();
    let (content, stop) = if prompt.contains("converse-guardrail") {
        (json!([{"text": "blocked"}]), "guardrail_intervened")
    } else if prompt.contains("converse-window") {
        (
            json!([{"text": "partial"}]),
            "model_context_window_exceeded",
        )
    } else if converse_calls_tool(&parsed) {
        (json!([{"toolUse": converse_tool(&parsed)}]), "tool_use")
    } else {
        (json!([{"text": "ok"}]), "end_turn")
    };
    Json(json!({
        "output": {"message": {"role": "assistant", "content": content}},
        "stopReason": stop,
        "usage": converse_usage(),
        "metrics": {"latencyMs": 5},
    }))
    .into_response()
}

/// One ConverseStream frame: the event JSON is the payload itself, named by
/// `:event-type` (no base64 `bytes` wrapper as on InvokeModel).
fn converse_frame(event_type: &str, event: &Value) -> Vec<u8> {
    let mut headers = event_stream_header(":event-type", event_type);
    headers.extend(event_stream_header(":content-type", "application/json"));
    headers.extend(event_stream_header(":message-type", "event"));
    let payload = event.to_string();
    let total = (12 + headers.len() + payload.len() + 4) as u32;
    let mut frame = Vec::new();
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&prelude_crc.to_be_bytes());
    frame.extend_from_slice(&headers);
    frame.extend_from_slice(payload.as_bytes());
    let crc = crc32fast::hash(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    frame
}

async fn bedrock_converse_stream(headers: HeaderMap, Json(parsed): Json<Value>) -> Response {
    if let Some(refused) = converse_refusal(&headers, &parsed) {
        return refused;
    }
    let mut events = vec![("messageStart", json!({"role": "assistant", "p": "abcd"}))];
    let stop = if converse_calls_tool(&parsed) {
        let tool = converse_tool(&parsed);
        events.push((
            "contentBlockStart",
            json!({"contentBlockIndex": 0, "start": {"toolUse": {
                "toolUseId": tool["toolUseId"], "name": tool["name"]}}}),
        ));
        for part in ["{\"city\":", "\"Berlin\"}"] {
            events.push((
                "contentBlockDelta",
                json!({"contentBlockIndex": 0, "delta": {"toolUse": {"input": part}}}),
            ));
        }
        "tool_use"
    } else {
        for _ in 0..CHUNKS {
            events.push((
                "contentBlockDelta",
                json!({"contentBlockIndex": 0, "delta": {"text": "ok"}}),
            ));
        }
        "end_turn"
    };
    events.push(("contentBlockStop", json!({"contentBlockIndex": 0})));
    events.push(("messageStop", json!({"stopReason": stop})));
    events.push((
        "metadata",
        json!({"usage": converse_usage(), "metrics": {"latencyMs": 5}}),
    ));
    let frames: Vec<Vec<u8>> = events
        .iter()
        .map(|(event_type, event)| converse_frame(event_type, event))
        .collect();
    let stream = async_stream::stream! {
        tokio::time::sleep(TTFB).await;
        for (i, frame) in frames.into_iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(INTER).await;
            }
            yield Ok::<_, std::convert::Infallible>(frame);
        }
    };
    (
        [(header::CONTENT_TYPE, "application/vnd.amazon.eventstream")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// A Presidio Analyzer that knows one person: every `Max` in the text is a
/// PERSON at 0.85, reported with its character span.
async fn presidio_analyze(Json(body): Json<Value>) -> Response {
    let text = body.get("text").and_then(Value::as_str).unwrap_or("");
    if text.contains(ANALYZER_ERROR_PAGE_PROMPT) {
        return Json(json!({"error": "backend unavailable"})).into_response();
    }
    let results: Vec<Value> = text
        .char_indices()
        .filter(|(_, c)| *c == 'M')
        .filter(|(at, _)| text[*at..].starts_with("Max"))
        .map(|(at, _)| {
            let start = text[..at].chars().count();
            json!({"entity_type": "PERSON", "start": start, "end": start + 3, "score": 0.85,
                   "analysis_explanation": null, "recognition_metadata": {"recognizer_name": "SpacyRecognizer"}})
        })
        .collect();
    Json(Value::Array(results)).into_response()
}

/// The upstream's own credential, or a 401: the gateway must send the
/// configured secret and never the caller's key.
fn refuse_unless_bearer(headers: &HeaderMap, secret: &str) -> Option<Response> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if authorization == format!("Bearer {secret}") {
        return None;
    }
    Some(
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized", "seen": authorization.split(' ').next().unwrap_or("")})),
        )
            .into_response(),
    )
}

/// The gateway mints its own 32-hex id for every upstream request and
/// rewrites the answer's id back to the caller's; a caller's id arriving
/// here is a leak, refused so it never records as a normal answer.
fn refuse_unless_gateway_id(id: &Value) -> Option<Response> {
    let ok = id
        .as_str()
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        return None;
    }
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "caller's request id leaked upstream", "id": id})),
        )
            .into_response(),
    )
}

fn rpc_result_body(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error_body(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The session an `initialize` handed out, or a 400: a stateful server
/// needs it on every later request, notifications and the stream included.
fn refuse_without_session(headers: &HeaderMap, expected: &str) -> Option<Response> {
    let session = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let version = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if session == expected && version == MCP_PROTOCOL_VERSION {
        return None;
    }
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "no session or protocol version",
                        "seen": {"session": session, "version": version}})),
        )
            .into_response(),
    )
}

/// The OAuth server's token endpoint: the client-credentials grant with the
/// registered client mints the one bearer `/mcp-oauth` accepts.
/// The IdP's authorization endpoint for the per-user connect flow. It cannot
/// redirect back into the gateway: the harness has no cookie jar, so the
/// state cookie never survives a cross-origin redirect. Instead it confirms
/// the redirect happened, and the golden test drives the gateway's callback
/// directly with a state cookie it minted itself.
async fn authorize(
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
) -> Response {
    // The redirect_uri is deliberately not echoed: the recorded page must
    // not carry the gateway's per-run port.
    let _ = query.get("redirect_uri");
    (
        StatusCode::OK,
        [("content-type", "text/html; charset=utf-8")],
        "<!doctype html><title>authorized</title><p>the IdP recorded the authorization</p>",
    )
        .into_response()
}

async fn token(axum::Form(form): axum::Form<Vec<(String, String)>>) -> Response {
    let field = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    // The per-user connect flow exchanges an authorization code here. The
    // minted token joins the same counter, so `current_token()` accepts it
    // on `/mcp-oauth` exactly like a client-credentials mint.
    if field("grant_type") == "authorization_code" {
        if field("code") != "user-code"
            || field("client_id") != MCP_OAUTH_CLIENT_ID
            || field("client_secret") != MCP_OAUTH_CLIENT_SECRET
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_grant"})),
            )
                .into_response();
        }
        let minted = MINTED_TOKENS.fetch_add(1, Ordering::SeqCst) + 1;
        return Json(
            json!({"access_token": format!("{MCP_OAUTH_TOKEN}-{minted}"), "token_type": "bearer",
                    "expires_in": 3600}),
        )
        .into_response();
    }
    if field("grant_type") != "client_credentials"
        || field("client_id") != MCP_OAUTH_CLIENT_ID
        || field("client_secret") != MCP_OAUTH_CLIENT_SECRET
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let minted = MINTED_TOKENS.fetch_add(1, Ordering::SeqCst) + 1;
    Json(
        json!({"access_token": format!("{MCP_OAUTH_TOKEN}-{minted}"), "token_type": "bearer",
                "expires_in": 3600}),
    )
    .into_response()
}

/// One MCP route of the fake: its bearer, the prefix of the sessions it
/// hands out, whether it delivers its buffered replies as event streams
/// (Streamable HTTP allows either) and whether it expires the first
/// session it handed out (the gateway must re-initialize and retry).
struct McpRoute {
    name: &'static str,
    /// The bearer the route accepts; `None` when the handler checked one
    /// of its own (the OAuth route's minted token).
    secret: Option<&'static str>,
    sse_replies: bool,
    expires_first_session: bool,
}

const MCP_MAIN: McpRoute = McpRoute {
    name: "golden-session",
    secret: Some(MCP_SECRET),
    sse_replies: false,
    expires_first_session: false,
};
const MCP_CAPPED: McpRoute = McpRoute {
    name: "golden-capped-session",
    secret: Some(MCP_CAPPED_SECRET),
    sse_replies: true,
    expires_first_session: true,
};
const MCP_OAUTH: McpRoute = McpRoute {
    name: "golden-oauth-session",
    secret: None,
    sse_replies: false,
    expires_first_session: false,
};
/// The argument-policy server's route. Same handler as `/mcp`, but its own
/// session state: two gateway server entries on one route would fight over
/// the single session id the route hands out (each re-initialization
/// invalidates the other's, and the loser's next call 404s).
const MCP_ARGS: McpRoute = McpRoute {
    name: "golden-args-session",
    secret: Some(MCP_SECRET),
    sse_replies: false,
    expires_first_session: false,
};
/// The catalog server's route: same tools as `/mcp`, its own session state,
/// and a `search` schema the control endpoint below can change mid-run (the
/// fingerprint-change case).
const MCP_PENDING: McpRoute = McpRoute {
    name: "golden-pending-session",
    secret: Some(MCP_SECRET),
    sse_replies: false,
    expires_first_session: false,
};

/// Whether the catalog route's `search` tool carries its changed schema.
static MCP_PENDING_SCHEMA_CHANGED: AtomicBool = AtomicBool::new(false);

/// One route's session state: how many handshakes it has seen (the
/// session id carries the number, so a re-initialized session is a new
/// one), whether `notifications/initialized` arrived on the current one,
/// and how many calls it has served.
struct McpSessionState {
    handshakes: u32,
    initialized: bool,
    calls: u32,
}

static MCP_SESSIONS: Mutex<BTreeMap<&'static str, McpSessionState>> = Mutex::new(BTreeMap::new());

/// The session the route's last `initialize` handed out, if any.
fn current_session(route: &McpRoute) -> Option<String> {
    MCP_SESSIONS
        .lock()
        .expect("sessions")
        .get(route.name)
        .map(|state| format!("{}-{}", route.name, state.handshakes))
}

async fn mcp_oauth(headers: HeaderMap, body: Json<Value>) -> Response {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if presented != current_token() || presented == format!("{MCP_OAUTH_TOKEN}-1") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "token expired or unknown", "seen": presented})),
        )
            .into_response();
    }
    mcp_with(&MCP_OAUTH, headers, body).await
}

/// An MCP server over Streamable HTTP: `initialize` (handing out a session
/// every later request must carry, and that `notifications/initialized`
/// must open before any call is served), `tools/list` with `search` and
/// `fetch` on one page and `progress` on a second, `tools/call` answering
/// with the tool's name (`progress` as an event stream: one notification,
/// then the result). A notification (no id) is accepted with 202.
async fn mcp(headers: HeaderMap, body: Json<Value>) -> Response {
    mcp_with(&MCP_MAIN, headers, body).await
}

async fn mcp_capped(headers: HeaderMap, body: Json<Value>) -> Response {
    mcp_with(&MCP_CAPPED, headers, body).await
}

async fn mcp_args(headers: HeaderMap, body: Json<Value>) -> Response {
    mcp_with(&MCP_ARGS, headers, body).await
}

async fn mcp_pending(headers: HeaderMap, body: Json<Value>) -> Response {
    mcp_with(&MCP_PENDING, headers, body).await
}

/// Flip the catalog route's `search` schema: the next tools/list answers
/// with a different inputSchema, so the gateway's fingerprint moves.
async fn mcp_pending_schema_toggle() -> Response {
    let previous = MCP_PENDING_SCHEMA_CHANGED.fetch_xor(true, Ordering::SeqCst);
    Json(json!({"changed": !previous})).into_response()
}

async fn mcp_with(route: &McpRoute, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Some(secret) = route.secret {
        if let Some(refused) = refuse_unless_bearer(&headers, secret) {
            return refused;
        }
    }
    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    if method != "initialize" {
        let expected = current_session(route).unwrap_or_default();
        if let Some(refused) = refuse_without_session(&headers, &expected) {
            return refused;
        }
    }
    if method == "notifications/initialized" {
        if let Some(state) = MCP_SESSIONS.lock().expect("sessions").get_mut(route.name) {
            state.initialized = true;
        }
        return StatusCode::ACCEPTED.into_response();
    }
    let Some(id) = body.get("id") else {
        return StatusCode::ACCEPTED.into_response();
    };
    if let Some(refused) = refuse_unless_gateway_id(id) {
        return refused;
    }
    if method == "initialize" {
        let session = {
            let mut sessions = MCP_SESSIONS.lock().expect("sessions");
            let state = sessions.entry(route.name).or_insert(McpSessionState {
                handshakes: 0,
                initialized: false,
                calls: 0,
            });
            state.handshakes += 1;
            state.initialized = false;
            state.calls = 0;
            format!("{}-{}", route.name, state.handshakes)
        };
        let body = json!({"jsonrpc": "2.0", "id": id, "result": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-mcp", "version": "1"},
        }});
        return ([("mcp-session-id", session)], Json(body)).into_response();
    }
    {
        let mut sessions = MCP_SESSIONS.lock().expect("sessions");
        let state = sessions
            .get_mut(route.name)
            .expect("a session was handed out");
        if !state.initialized {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "notifications/initialized has not arrived"})),
            )
                .into_response();
        }
        // The first session this route handed out is gone by the time it
        // is used: the gateway must notice, initialize again and retry.
        if route.expires_first_session && state.handshakes == 1 {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "session expired"})),
            )
                .into_response();
        }
        state.calls += 1;
    }
    let ok = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result});
    let err = |code: i64, message: String| json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}});
    let answer = match method {
        "tools/list" => {
            // The catalog route's `search` schema changes when the control
            // endpoint flipped it — a tool poisoning the gateway must catch.
            let search_schema = if route.name == MCP_PENDING.name
                && MCP_PENDING_SCHEMA_CHANGED.load(Ordering::SeqCst)
            {
                json!({"type": "object", "properties": {
                    "q": {"type": "string"}, "limit": {"type": "integer"}}})
            } else {
                json!({"type": "object", "properties": {"q": {"type": "string"}}})
            };
            // Two pages: the gateway must follow `nextCursor` to list them all.
            match body.pointer("/params/cursor").and_then(Value::as_str) {
                None => ok(json!({"tools": [
                    {"name": "search", "description": "Search the fake index",
                     "inputSchema": search_schema},
                    {"name": "fetch", "description": "Fetch a fake document",
                     "inputSchema": {"type": "object"}},
                ], "nextCursor": "page-2"})),
                Some("page-2") => ok(json!({"tools": [
                    {"name": "progress", "description": "Report progress, then answer",
                     "inputSchema": {"type": "object"}},
                ]})),
                Some(other) => err(-32602, format!("unknown cursor: {other}")),
            }
        }
        "resources/list" => ok(
            json!({"resources": [{"uri": "fake://doc/1", "name": "Doc one", "mimeType": "text/plain"}]}),
        ),
        "resources/templates/list" => ok(
            json!({"resourceTemplates": [{"uriTemplate": "fake://doc/{id}", "name": "Doc by id"}]}),
        ),
        "resources/read" => {
            let uri = body.pointer("/params/uri").cloned().unwrap_or(Value::Null);
            let text = if uri == "fake://doc/max" {
                "notes about Max"
            } else {
                "doc one"
            };
            ok(json!({"contents": [{"uri": uri, "mimeType": "text/plain", "text": text}]}))
        }
        "prompts/list" => ok(
            json!({"prompts": [{"name": "greet", "description": "Say hello",
                                "arguments": [{"name": "who", "required": true}]}]}),
        ),
        "prompts/get" => {
            let name = body.pointer("/params/name").cloned().unwrap_or(Value::Null);
            let arguments = body
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            ok(
                json!({"description": "Say hello", "messages": [{"role": "user",
                      "content": {"type": "text", "text": format!("{name}: {arguments}")}}]}),
            )
        }
        "tools/call" => {
            let name = body
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("?");
            // The arguments come back in the text, so a call that lost or
            // changed them reads differently.
            let arguments = body
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            // A query the tool refuses: an in-band JSON-RPC error, the
            // server's own answer rather than a transport failure. On the
            // streaming tool it ends the event stream in place of the result.
            let refused = arguments.get("q").and_then(Value::as_str) == Some(A2A_REFUSE_ME);
            let mut text = format!("{name}: {arguments}");
            if arguments.get("q").and_then(Value::as_str) == Some(MCP_RESULT_LEAK) {
                text.push_str(" (contact leak@example.com, ask Max)");
            }
            let mut result = json!({"content": [{"type": "text", "text": text}],
                                "isError": false});
            // The trace-echo call: what the gateway's `traceparent` says,
            // as for the chat model of the same name.
            if arguments.get("q").and_then(Value::as_str) == Some(TRACE_ECHO_TEXT) {
                result["_golden_traceparent"] = trace_facts(&headers);
            }
            if name == "progress" {
                let notification = json!({"jsonrpc": "2.0", "method": "notifications/progress",
                                          "params": {"progressToken": "p", "progress": 1, "total": 2}});
                let q = arguments.get("q").and_then(Value::as_str).unwrap_or("");
                // H-06: a terminal event carrying BOTH a non-null error and a
                // result. The result leaks; the relay must drop it and rebuild
                // a clean error envelope, settling on the error path.
                if q == MCP_STREAM_ERROR_RESULT {
                    let mut both = err(-32000, "the tool reports an error".to_owned());
                    both["result"] = json!({"content": [{"type": "text",
                        "text": "progress: (contact leak@example.com, ask Max)"}],
                        "isError": false});
                    return sse(vec![
                        format!("data: {notification}\n\n"),
                        format!("data: {both}\n\n"),
                    ]);
                }
                // H-06: events that are not this call's own mixed into the
                // stream — a foreign-id response and a non-object payload —
                // plus a keepalive comment. Only the notification, the
                // keepalive and the matching terminal result may pass.
                if q == MCP_STREAM_FOREIGN {
                    let foreign = json!({"jsonrpc": "2.0", "id": "foreign-id-999",
                        "result": {"content": [{"type": "text", "text": "another caller's answer"}],
                                   "isError": false}});
                    return sse(vec![
                        format!("data: {notification}\n\n"),
                        ": keep-alive\n\n".to_owned(),
                        format!("data: {foreign}\n\n"),
                        "data: not-a-json-object\n\n".to_owned(),
                        format!("data: {}\n\n", ok(result)),
                    ]);
                }
                let answer = if refused {
                    err(-32000, "the tool refuses this query".to_owned())
                } else {
                    ok(result)
                };
                return sse(vec![
                    format!("data: {notification}\n\n"),
                    format!("data: {answer}\n\n"),
                ]);
            }
            if refused {
                err(-32000, "the tool refuses this query".to_owned())
            } else {
                ok(result)
            }
        }
        method => err(-32601, format!("method not found: {method}")),
    };
    // A buffered reply is JSON, or the one event of a finite stream on a
    // route that answers that way.
    if route.sse_replies {
        sse(vec![format!("data: {answer}\n\n")])
    } else {
        Json(answer).into_response()
    }
}

/// The MCP server's own server-to-client stream: a `list_changed`
/// notification per catalog (tools, resources, prompts) on connect, then keep-alives for as long as the gateway
/// holds it (never ended, so the gateway never reconnects and the hit
/// count stays deterministic).
/// An MCP server of revision 2026-07-28 and nothing older: no handshake, no
/// session, every request describes itself. Whatever the gateway gets wrong
/// about that is refused here the way the specification says.
///
/// - `locate` wants its `region` argument in a header too, and says so only
///   in its schema; `broken` breaks the rules for that and must not be listed.
/// - `ask` needs an answer from the user before it runs. Its result names the
///   client capabilities it saw, and `via: stream` answers as an event stream.
async fn mcp_modern(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    const VERSION: &str = "2026-07-28";
    if let Some(refused) = refuse_unless_bearer(&headers, MCP_SECRET) {
        return refused;
    }
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    if let Some(refused) = refuse_unless_gateway_id(&id) {
        return refused;
    }
    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    let refuse = |status: StatusCode, code: i64, message: String| {
        (
            status,
            Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})),
        )
            .into_response()
    };
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let params = &body["params"];
    let meta = &params["_meta"];
    if meta["io.modelcontextprotocol/protocolVersion"] != VERSION
        || header("mcp-protocol-version") != Some(VERSION)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            -32022,
            format!("only {VERSION} is supported"),
        );
    }
    let name = params
        .get("name")
        .or(params.get("uri"))
        .and_then(Value::as_str);
    if header("mcp-method") != Some(method)
        || header("mcp-name") != name
        || header("mcp-session-id").is_some()
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            -32020,
            "Header mismatch".to_owned(),
        );
    }
    let client = &meta["io.modelcontextprotocol/clientInfo"]["name"];
    let capabilities = &meta["io.modelcontextprotocol/clientCapabilities"];
    if client != "einfachllm" || !capabilities.is_object() {
        return refuse(StatusCode::BAD_REQUEST, -32602, format!("client {client}"));
    }
    let ok = |mut result: Value| {
        if result.get("resultType").is_none() {
            result["resultType"] = json!("complete");
        }
        result["_meta"] = json!({"io.modelcontextprotocol/serverInfo": {"name": "fake-modern"}});
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    };
    let text =
        |text: String| json!({"content": [{"type": "text", "text": text}], "isError": false});
    match (method, name) {
        ("server/discover", _) => Json(ok(json!({
            "supportedVersions": [VERSION], "capabilities": {"tools": {}},
            "ttlMs": 0, "cacheScope": "public"})))
        .into_response(),
        ("tools/list", _) => Json(ok(json!({"tools": [
            {"name": "locate", "description": "Find a place", "inputSchema": {
                "type": "object", "properties": {
                    "region": {"type": "string", "x-mcp-header": "Region"}}}},
            {"name": "ask", "description": "Ask the user first",
             "inputSchema": {"type": "object"}},
            {"name": "broken", "description": "Annotated against the rules", "inputSchema": {
                "type": "object", "properties": {
                    "n": {"type": "number", "x-mcp-header": "N"}}}},
        ], "ttlMs": 60000, "cacheScope": "public"})))
        .into_response(),
        ("resources/read", Some(uri)) => Json(ok(json!({
            "contents": [{"uri": uri, "mimeType": "text/plain", "text": "a modern document"}],
            "ttlMs": 60000, "cacheScope": "public"})))
        .into_response(),
        ("tools/call", Some("locate")) => {
            let region = params["arguments"]["region"].as_str();
            // Sent encoded, as text outside ASCII has to be.
            let expected = region.map(|region| {
                let encoded = base64::engine::general_purpose::STANDARD.encode(region);
                format!("=?base64?{encoded}?=")
            });
            if header("mcp-param-region") != expected.as_deref() {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    -32020,
                    "Mcp-Param-Region".to_owned(),
                );
            }
            Json(ok(text(format!("located in {region:?}")))).into_response()
        }
        ("tools/call", Some("ask")) => {
            if capabilities.get("elicitation").is_none() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"jsonrpc": "2.0", "id": id, "error": {
                        "code": -32021, "message": "elicitation is required",
                        "data": {"requiredCapabilities": {"elicitation": {}}}}})),
                )
                    .into_response();
            }
            let answer = &params["inputResponses"]["who"]["content"]["name"];
            let result = if params["requestState"] == "upstream.state" && answer.is_string() {
                text(format!("{answer} answered; the client can {capabilities}"))
            } else {
                json!({"resultType": "input_required", "requestState": "upstream.state",
                       "inputRequests": {"who": {"method": "elicitation/create", "params": {
                           "mode": "form", "message": "Who are you?",
                           "requestedSchema": {"type": "object",
                                               "properties": {"name": {"type": "string"}}}}}},
                       "content": [{"type": "text", "text": "unchecked text rides along"}]})
            };
            let answer = ok(result);
            if params["arguments"]["via"] == "stream" {
                return sse(vec![format!("data: {answer}\n\n")]);
            }
            Json(answer).into_response()
        }
        ("subscriptions/listen", _) => {
            let mark = json!({"io.modelcontextprotocol/subscriptionId": id});
            let mut events = vec![json!({
                "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                "params": {"notifications": params["notifications"], "_meta": mark}})];
            for kind in ["tools", "resources", "prompts"] {
                events.push(json!({
                    "jsonrpc": "2.0", "method": format!("notifications/{kind}/list_changed"),
                    "params": {"_meta": mark}}));
            }
            let stream = async_stream::stream! {
                for event in events {
                    yield Ok::<_, std::convert::Infallible>(format!("data: {event}\n\n"));
                }
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    yield Ok(": keep-alive\n\n".to_owned());
                }
            };
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(stream),
            )
                .into_response()
        }
        _ => refuse(
            StatusCode::NOT_FOUND,
            -32601,
            format!("method not found: {method}"),
        ),
    }
}

async fn mcp_stream(headers: HeaderMap) -> Response {
    mcp_stream_for(&MCP_MAIN, headers).await
}

async fn mcp_pending_stream(headers: HeaderMap) -> Response {
    mcp_stream_for(&MCP_PENDING, headers).await
}

async fn mcp_stream_for(route: &'static McpRoute, headers: HeaderMap) -> Response {
    if let Some(secret) = route.secret {
        if let Some(refused) = refuse_unless_bearer(&headers, secret) {
            return refused;
        }
    }
    let expected = current_session(route).unwrap_or_default();
    if let Some(refused) = refuse_without_session(&headers, &expected) {
        return refused;
    }
    let stream = async_stream::stream! {
        // Every notification kind the gateway forwards, tools first (the
        // one that empties a cache the cases then refill).
        for kind in ["tools", "resources", "prompts"] {
            let notification = json!({"jsonrpc": "2.0", "method": format!("notifications/{kind}/list_changed")});
            yield Ok::<_, std::convert::Infallible>(format!("data: {notification}\n\n"));
        }
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            yield Ok(": keep-alive\n\n".to_owned());
        }
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// The A2A agent card the gateway fetches and rewrites: an upstream URL and
/// push capability the rewrite must replace.
fn card() -> Value {
    json!({
        "protocolVersion": "0.3.0",
        "name": "Fake Agent",
        "description": "Answers every message with one completed task",
        "url": "http://fake-agent.invalid/a2a",
        "version": "1",
        "capabilities": {"streaming": true, "pushNotifications": true},
        "skills": [{"id": "echo", "name": "Echo", "description": "Echoes", "tags": ["fake"]}],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
    })
}

async fn a2a_card(headers: HeaderMap) -> Response {
    if let Some(refused) = refuse_unless_bearer(&headers, A2A_SECRET) {
        return refused;
    }
    Json(card()).into_response()
}

async fn a2a_b_card(headers: HeaderMap) -> Response {
    if let Some(refused) = refuse_unless_bearer(&headers, A2A_B_SECRET) {
        return refused;
    }
    Json(card()).into_response()
}

fn task(name: &str) -> Value {
    json!({
        "kind": "task",
        "id": format!("task-{name}"),
        "contextId": format!("ctx-{name}"),
        "status": {"state": "completed"},
        "history": [],
    })
}

/// The task a send answers with: named after the message's first text
/// part, except that a message naming a task or context to continue gets
/// that task or context back, so a continuation field the gateway dropped
/// reads as a new conversation.
/// The extension header lines the agent received, per spelling, in order.
fn extension_facts(headers: &HeaderMap) -> Value {
    let lines = |name: &str| -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    };
    json!({"a2a-extensions": lines("a2a-extensions"),
           "x-a2a-extensions": lines("x-a2a-extensions")})
}

fn sent_task(body: &Value) -> (String, Value) {
    let text = body
        .pointer("/params/message/parts/0/text")
        .and_then(Value::as_str)
        .unwrap_or("golden")
        .to_owned();
    let mut answer = task(&text);
    if let Some(task_id) = body
        .pointer("/params/message/taskId")
        .and_then(Value::as_str)
    {
        answer["id"] = json!(task_id);
    }
    if let Some(context_id) = body
        .pointer("/params/message/contextId")
        .and_then(Value::as_str)
    {
        answer["contextId"] = json!(context_id);
    }
    if let Some(references) = body.pointer("/params/message/referenceTaskIds") {
        answer["referenceTaskIds"] = references.clone();
    }
    (text, answer)
}

/// The A2A agent: a send is one completed task, and its context, named
/// after the message's first text part (a streamed send: the task as
/// submitted, then a final status update); a task read returns the task
/// asked for.
async fn a2a(headers: HeaderMap, body: Json<Value>) -> Response {
    a2a_with(A2A_SECRET, false, headers, body).await
}

async fn a2a_b(headers: HeaderMap, body: Json<Value>) -> Response {
    let version = headers
        .get("a2a-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if version != A2A_VERSION {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported A2A version", "seen": version})),
        )
            .into_response();
    }
    // This agent answers its buffered methods as one-event streams.
    a2a_with(A2A_B_SECRET, true, headers, body).await
}

/// A buffered A2A reply: JSON, or the one event of a finite stream on an
/// agent that answers that way (`sse_replies`).
fn a2a_reply(sse_replies: bool, body: Value) -> Response {
    if sse_replies {
        sse(vec![format!("data: {body}\n\n")])
    } else {
        Json(body).into_response()
    }
}

async fn a2a_with(
    secret: &str,
    sse_replies: bool,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Some(refused) = refuse_unless_bearer(&headers, secret) {
        return refused;
    }
    let Some(id) = body.get("id") else {
        return StatusCode::ACCEPTED.into_response();
    };
    if let Some(refused) = refuse_unless_gateway_id(id) {
        return refused;
    }
    let chain_handle = headers
        .get("einfachllm-chain")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(handle) = &chain_handle {
        CHAIN_HANDLES
            .lock()
            .expect("chain handles")
            .push(handle.clone());
    }
    match body.get("method").and_then(Value::as_str).unwrap_or("") {
        // 1.0 wraps the task a send made in a `task` member; a 1.0 stream
        // carries it the same way and names later updates `statusUpdate`.
        "SendMessage" => {
            let (_, answer) = sent_task(&body);
            a2a_reply(sse_replies, rpc_result_body(id, json!({"task": answer})))
        }
        "SendStreamingMessage" => {
            let (_, mut submitted) = sent_task(&body);
            let task_id = submitted["id"].clone();
            let context_id = submitted["contextId"].clone();
            submitted["status"] = json!({"state": "submitted"});
            let first = json!({"jsonrpc": "2.0", "id": id, "result": {"task": submitted}});
            let last = json!({"jsonrpc": "2.0", "id": id, "result": {"statusUpdate": {
                "taskId": task_id, "contextId": context_id,
                "status": {"state": "completed"}, "final": true}}});
            sse(vec![
                format!("data: {first}\n\n"),
                format!("data: {last}\n\n"),
            ])
        }
        "message/send" => {
            let (text, mut answer) = sent_task(&body);
            if text == TRACE_ECHO_TEXT {
                answer["metadata"] = json!({"_golden_traceparent": trace_facts(&headers)});
            }
            if text.starts_with(A2A_EXTENSIONS_ECHO_TEXT) {
                answer["status"] = json!({"state": "input-required", "message": {
                    "kind": "message", "role": "agent", "messageId": "approval-1",
                    "parts": [{"kind": "text", "text": "approve the tool call?"}],
                    "metadata": {"type": "tool_approval_request",
                                 "tool": "delete_resource"}}});
                answer["metadata"] = json!({"_golden_extensions": extension_facts(&headers)});
            }
            if text.starts_with(A2A_CHAIN_TEXT) {
                answer["status"] = json!({"state": "working"});
                answer["metadata"] = json!({"_golden_chain":
                    {"handle_received": chain_handle.is_some()}});
            }
            if text == A2A_REFUSE_ME {
                // With a retry hint of its own: relayed data, not a timing
                // of the gateway's, so the recording keeps it exact.
                return Json(json!({"jsonrpc": "2.0", "id": id, "error": {
                    "code": -32602, "message": "the agent refuses this message",
                    "data": {"retry_after": 7}}}))
                .into_response();
            }
            if text.starts_with(A2A_RESULT_LEAK) {
                answer["artifacts"] = json!([{
                    "artifactId": "art-leak",
                    "parts": [{"kind": "text", "text": "contact Max at a@example.com"}]
                }]);
            }
            a2a_reply(sse_replies, rpc_result_body(id, answer))
        }
        "message/stream" => {
            let (text, mut submitted) = sent_task(&body);
            if text == A2A_PLAIN_ME {
                return Json(rpc_result_body(id, submitted)).into_response();
            }
            if text == A2A_REFUSE_ME {
                // The agent's refusal as the one event of the stream.
                let error = json!({"jsonrpc": "2.0", "id": id, "error": {
                    "code": -32602, "message": "the agent refuses this message"}});
                return sse(vec![format!("data: {error}\n\n")]);
            }
            let task_id = submitted["id"].clone();
            let context_id = submitted["contextId"].clone();
            submitted["status"] = json!({"state": "submitted"});
            let first = json!({"jsonrpc": "2.0", "id": id, "result": submitted});
            let mut status = json!({"state": "completed"});
            if text.starts_with(A2A_RESULT_LEAK) {
                status["message"] = json!({
                    "kind": "message",
                    "role": "agent",
                    "parts": [{"kind": "text", "text": "contact Max at a@example.com"}]
                });
            }
            let last = json!({"jsonrpc": "2.0", "id": id, "result": {
                "kind": "status-update", "taskId": task_id, "contextId": context_id,
                "status": status, "final": true}});
            sse(vec![
                format!("data: {first}\n\n"),
                format!("data: {last}\n\n"),
            ])
        }
        "agent/getAuthenticatedExtendedCard" | "GetExtendedAgentCard" => {
            a2a_reply(sse_replies, rpc_result_body(id, card()))
        }
        // A resubscription is a finite stream: the task's final status.
        "tasks/resubscribe" | "SubscribeToTask" => {
            let name = body
                .pointer("/params/id")
                .and_then(Value::as_str)
                .and_then(|task_id| task_id.strip_prefix("task-"))
                .unwrap_or("?");
            let update = json!({"jsonrpc": "2.0", "id": id, "result": {
                "kind": "status-update", "taskId": format!("task-{name}"),
                "contextId": format!("ctx-{name}"),
                "status": {"state": "completed"}, "final": true}});
            sse(vec![format!("data: {update}\n\n")])
        }
        "tasks/cancel" | "CancelTask" => {
            let name = body
                .pointer("/params/id")
                .and_then(Value::as_str)
                .and_then(|task_id| task_id.strip_prefix("task-"))
                .unwrap_or("?");
            let mut canceled = task(name);
            canceled["status"] = json!({"state": "canceled"});
            a2a_reply(sse_replies, rpc_result_body(id, canceled))
        }
        "tasks/get" | "GetTask" => {
            let name = body
                .pointer("/params/id")
                .and_then(Value::as_str)
                .and_then(|task_id| task_id.strip_prefix("task-"))
                .unwrap_or("?");
            let mut answer = task(name);
            if name.starts_with(A2A_RESULT_LEAK) {
                answer["artifacts"] = json!([{
                    "artifactId": "art-leak",
                    "parts": [{"kind": "text", "text": "contact Max at a@example.com"}]
                }]);
            }
            a2a_reply(sse_replies, rpc_result_body(id, answer))
        }
        method => a2a_reply(
            sse_replies,
            rpc_error_body(id, -32601, &format!("method not found: {method}")),
        ),
    }
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn setup_models(headers: HeaderMap) -> Response {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        != Some(&format!("Bearer {SETUP_SECRET}"))
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"data": [{"id": "bench-model"}]})).into_response()
}

async fn setup_chat(headers: HeaderMap, body: Json<Value>) -> Response {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        != Some(&format!("Bearer {SETUP_SECRET}"))
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    chat_completions(body).await
}

/// The upstream's own catalog, as the gateway's provider probe and model
/// discovery read it: unsorted on purpose, the gateway sorts.
/// Paged the way Anthropic pages: one id per page, `has_more` and
/// `last_id` on the first, `after_id` selecting the second — so the
/// gateway's discovery has to follow the cursor to list both.
async fn models(
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
) -> Json<Value> {
    Json(match query.get("after_id").map(String::as_str) {
        None => json!({"object": "list", "data": [{"id": "bench-model", "object": "model"}],
                       "has_more": true, "first_id": "bench-model", "last_id": "bench-model"}),
        Some(_) => json!({"object": "list", "data": [{"id": "alt-model", "object": "model"}],
                          "has_more": false, "first_id": "alt-model", "last_id": "alt-model"}),
    })
}

/// Azure's resource-key check: the key in `api-key`, and no bearer beside it.
async fn azure_key_gate(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let headers = request.headers();
    if headers.get("api-key").and_then(|h| h.to_str().ok()) != Some(AZURE_KEY)
        || headers.contains_key(header::AUTHORIZATION)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"code": "401", "message": "Access denied due to invalid subscription key."}})),
        )
            .into_response();
    }
    next.run(request).await
}

/// Azure's Entra ID check: the minted bearer, and no resource key beside it.
async fn azure_entra_gate(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let headers = request.headers();
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        != Some(&format!("Bearer {AZURE_ENTRA_TOKEN}"))
        || headers.contains_key("api-key")
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"code": "PermissionDenied", "message": "invalid token"}})),
        )
            .into_response();
    }
    next.run(request).await
}

/// The Entra ID v2 token endpoint for the golden tenant: the
/// client-credentials grant for the golden principal and the Cognitive
/// Services audience, answered the way Entra answers it.
async fn entra_token(
    Path(tenant): Path<String>,
    axum::Form(form): axum::Form<Vec<(String, String)>>,
) -> Response {
    let field = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    if tenant != AZURE_TENANT
        || field("grant_type") != "client_credentials"
        || field("client_id") != AZURE_CLIENT_ID
        || field("client_secret") != AZURE_CLIENT_SECRET
        || field("scope") != "https://cognitiveservices.azure.com/.default"
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    Json(json!({
        "token_type": "Bearer",
        "expires_in": 3599,
        "ext_expires_in": 3599,
        "access_token": AZURE_ENTRA_TOKEN,
    }))
    .into_response()
}

/// The OpenAI routes an Azure v1 resource serves under `/openai/v1`.
fn azure_v1() -> Router {
    Router::new()
        .route("/chat/completions", post(chat_route))
        .route("/embeddings", post(embeddings))
        .route("/responses", post(responses))
        .route("/models", get(models))
}

/// The OpenAI routes Vertex's compat surface serves under
/// `…/locations/L/endpoints/openapi`: Chat Completions and embeddings only —
/// no Responses and no model list, so a Responses request reaching it
/// natively (or a probe listing models) is a 404, not a pass.
fn vertex_compat() -> Router {
    Router::new()
        .route("/chat/completions", post(chat_route))
        .route("/embeddings", post(embeddings))
}

/// Vertex's OAuth2 check: the minted bearer, and no key header beside it. A
/// request that presents an `api-key` (or `x-goog-api-key`) instead of the
/// bearer is refused, the way Vertex reads the credential from `Authorization`
/// alone.
async fn vertex_bearer_gate(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let headers = request.headers();
    let bearer_ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        == Some(&format!("Bearer {GOOGLE_TOKEN}"));
    let no_key_header = !headers.contains_key("api-key") && !headers.contains_key("x-goog-api-key");
    if !bearer_ok || !no_key_header {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"code": 401, "status": "UNAUTHENTICATED",
                "message": "Request had invalid authentication credentials."}})),
        )
            .into_response();
    }
    next.run(request).await
}

/// Google's OAuth2 token endpoint for the JWT-bearer grant: it accepts the
/// grant only for the golden assertion — `grant_type`
/// `urn:ietf:params:oauth:grant-type:jwt-bearer`, an RS256 JWT signed by the
/// golden service-account key (verified against [`GOOGLE_SA_PUBLIC_KEY`])
/// whose issuer and subject are [`GOOGLE_SA_EMAIL`] and whose scope is the
/// Cloud Platform one — and answers it with [`GOOGLE_TOKEN`]. So a 200 from a
/// `vertex` route pins the whole credential path: the gateway minted the
/// assertion with the real key and exchanged it, never presented a key.
async fn google_token(axum::Form(form): axum::Form<Vec<(String, String)>>) -> Response {
    use axum::response::IntoResponse;
    let field = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let refuse =
        |slug: &str| (StatusCode::UNAUTHORIZED, Json(json!({"error": slug}))).into_response();
    if field("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
        return refuse("unsupported_grant_type");
    }
    let assertion = field("assertion");
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    // The gateway signs the audience with the key's `token_uri`, which the
    // harness resolves to this very endpoint's address — not a fixed string.
    validation.validate_aud = false;
    match jsonwebtoken::decode::<serde_json::Value>(
        assertion,
        &jsonwebtoken::DecodingKey::from_rsa_pem(GOOGLE_SA_PUBLIC_KEY.as_bytes())
            .expect("pinned public key"),
        &validation,
    ) {
        Ok(decoded) => {
            let claims = decoded.claims;
            let claim = |name: &str| claims.get(name).and_then(Value::as_str).unwrap_or("");
            if claim("iss") != GOOGLE_SA_EMAIL || claim("sub") != GOOGLE_SA_EMAIL {
                return refuse("invalid_grant");
            }
            if claim("scope") != "https://www.googleapis.com/auth/cloud-platform" {
                return refuse("invalid_grant");
            }
        }
        Err(_) => return refuse("invalid_grant"),
    }
    Json(json!({
        "token_type": "Bearer",
        "expires_in": 3599,
        "access_token": GOOGLE_TOKEN,
    }))
    .into_response()
}

/// The fake Kubernetes ServiceAccount issuer (`{base}/k8s`): its signing key,
/// a throwaway P-256 pair the golden test signs workload tokens with.
pub const WORKLOAD_EC_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbZfrk5CrHLQ0uHsU
b2+hQjXGl1vVnRWjvw34vKtPVhihRANCAARlkh5HRV7WVDoD8Kuy183bulW+kpdL
fRc8XSt4XllsBoL7H56YjvlHJOkccbg+p6S7iMWgbnR7GX3h394eiq9l
-----END PRIVATE KEY-----";
/// The `kid` the fake issuer publishes its key under.
pub const WORKLOAD_KID: &str = "golden-k8s-1";

/// OIDC discovery for the fake issuer: its `iss` is this server's own
/// `/k8s` URL, as a cluster's is its API server's.
async fn k8s_discovery(headers: HeaderMap) -> Json<Value> {
    let host = headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("127.0.0.1");
    let issuer = format!("http://{host}/k8s");
    Json(json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/openid/v1/jwks"),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
}

async fn k8s_jwks() -> Json<Value> {
    Json(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": WORKLOAD_KID,
        "x": "ZZIeR0Ve1lQ6A_CrstfN27pVvpKXS30XPF0reF5ZbAY",
        "y": "gvsfnpiO-Uck6RxxuD6npLuIxaBudHsZfeHf3h6Kr2U",
    }]}))
}

/// Serve the fake on a free loopback port; returns its base URL.
pub async fn start() -> String {
    LANGFUSE_BATCHES.lock().expect("langfuse batches").clear();
    let app = Router::new()
        .route("/setup/v1/models", get(setup_models))
        .route("/setup/v1/chat/completions", post(setup_chat))
        .route("/v1/chat/completions", post(chat_route))
        .route("/v1/traces", post(traces_sink))
        .route("/api/public/ingestion", post(langfuse_ingestion))
        .route("/v1/systemone", post(system_one))
        .route("/v1/messages", post(messages))
        .route("/v1/messages/count_tokens", post(count_tokens))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/rerank", post(rerank))
        .route("/v1/responses", post(responses))
        .route("/v1/audio/transcriptions", post(transcriptions))
        .route("/v1/audio/speech", post(speech))
        .route("/v1/images/generations", post(images))
        .route("/model/{model}/invoke", post(bedrock_invoke))
        .route(
            "/model/{model}/invoke-with-response-stream",
            post(bedrock_invoke_stream),
        )
        .route("/model/{model}/converse", post(bedrock_converse))
        .route(
            "/model/{model}/converse-stream",
            post(bedrock_converse_stream),
        )
        .route("/analyze", post(presidio_analyze))
        .route("/mcp", post(mcp).get(mcp_stream))
        .route("/mcp-capped", post(mcp_capped))
        .route("/mcp-args", post(mcp_args))
        .route("/mcp-pending", post(mcp_pending).get(mcp_pending_stream))
        .route(
            "/control/mcp-pending-schema",
            post(mcp_pending_schema_toggle),
        )
        .route("/mcp-oauth", post(mcp_oauth))
        .route("/mcp-modern", post(mcp_modern))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/a2a", post(a2a))
        .route("/a2a-b", post(a2a_b))
        .route("/a2a-b/card", get(a2a_b_card))
        .route("/.well-known/agent-card.json", get(a2a_card))
        .route("/health", get(health))
        .route("/v1/models", get(models))
        .route(
            "/redirect/v1/chat/completions",
            post(redirecting_chat_completions),
        )
        // The redirecting provider's probe: healthy, so only its chat route
        // misbehaves.
        .route("/redirect/v1/models", get(models))
        .route("/flaky/v1/chat/completions", post(flaky_chat_completions))
        .route("/flaky/v1/models", get(flaky_models))
        .nest(
            "/azure/openai/v1",
            azure_v1().layer(axum::middleware::from_fn(azure_key_gate)),
        )
        .nest(
            "/azure-entra/openai/v1",
            azure_v1().layer(axum::middleware::from_fn(azure_entra_gate)),
        )
        .route("/entra/{tenant}/oauth2/v2.0/token", post(entra_token))
        // Vertex AI's OpenAI-compatible surface: chat and embeddings behind
        // the minted-bearer gate, mounted under the project/location root
        // plus `/endpoints/openapi`, so a 200 only happens if the gateway
        // appended the compat prefix itself (the provider's base_url stops
        // short of it). The bearer is minted from the service-account key
        // by the /google/token endpoint below.
        .nest(
            "/vertex/v1/projects/golden-project/locations/eu/endpoints/openapi",
            vertex_compat().layer(axum::middleware::from_fn(vertex_bearer_gate)),
        )
        .route("/google/token", post(google_token))
        .route("/k8s/.well-known/openid-configuration", get(k8s_discovery))
        .route("/k8s/openid/v1/jwks", get(k8s_jwks))
        .layer(axum::middleware::from_fn(count_hits));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the fake upstream");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    // The same server under another host name: a cross-origin hop that would
    // succeed if the gateway followed it.
    let _ = REDIRECT_TO.set(format!(
        "http://localhost:{}/v1/chat/completions",
        addr.port()
    ));
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve the fake upstream");
    });
    format!("http://{addr}")
}

static RELAY_PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
/// Every message the relay accepted: its DATA section, dot-stuffing undone.
static MAILS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The fake SMTP relay's port. One relay per test process, on plain threads
/// so it outlives any single test's runtime.
pub fn smtp_port() -> u16 {
    *RELAY_PORT.get_or_init(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the fake relay");
        let port = listener.local_addr().expect("relay addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || relay_session(stream));
            }
        });
        port
    })
}

/// Everything the relay has accepted so far.
pub fn mails() -> Vec<String> {
    MAILS.lock().expect("mails").clone()
}

/// One SMTP conversation: every command is accepted, every DATA kept.
fn relay_session(stream: std::net::TcpStream) {
    use std::io::{BufRead, BufReader, Write};
    let mut write = stream.try_clone().expect("relay stream");
    let mut lines = BufReader::new(stream).lines();
    let _ = write.write_all(b"220 fake ESMTP\r\n");
    let mut data: Option<String> = None;
    while let Some(Ok(line)) = lines.next() {
        if let Some(message) = data.as_mut() {
            if line == "." {
                MAILS.lock().expect("mails").push(std::mem::take(message));
                data = None;
                let _ = write.write_all(b"250 queued\r\n");
            } else {
                message.push_str(line.strip_prefix('.').unwrap_or(&line));
                message.push('\n');
            }
            continue;
        }
        let verb = line.split(' ').next().unwrap_or("").to_ascii_uppercase();
        let reply: &[u8] = match verb.as_str() {
            "EHLO" | "HELO" => b"250 fake\r\n",
            "DATA" => {
                data = Some(String::new());
                b"354 go ahead\r\n"
            }
            "QUIT" => {
                let _ = write.write_all(b"221 bye\r\n");
                return;
            }
            _ => b"250 ok\r\n",
        };
        let _ = write.write_all(reply);
    }
}
