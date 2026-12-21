//! Amazon Bedrock Runtime for `protocol: bedrock` targets (Anthropic Claude
//! models).
//!
//! Bedrock serves the Anthropic Messages API inside an AWS envelope: the
//! model id moves from the body into the URL path, the body carries
//! `anthropic_version` instead of `model`, the request is signed with SigV4
//! instead of an API-key header, and a streaming response arrives as AWS
//! event-stream frames rather than SSE. What travels inside that envelope
//! is an ordinary Anthropic payload, so the OpenAI <-> Messages translation
//! in [`crate::anthropic`] is reused unchanged and this module only adds and
//! removes the envelope.
//!
//! SigV4 is implemented here (`hmac`/`sha2`) rather than pulled from the
//! AWS SDK: signing one known request shape is short, and the request path
//! must not gain a heavyweight dependency. Credentials are the provider's
//! static `aws_*` fields — the AWS credential chain is not consulted.

use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::Value;
use sha2::Digest;

use crate::anthropic;
use einfachllm_core::config::Target;

/// Bedrock's own versioning of the Anthropic Messages schema; required in
/// the body.
pub const ANTHROPIC_VERSION: &str = "bedrock-2023-05-31";
/// SigV4 service name of the Bedrock Runtime endpoint (not
/// `bedrock-runtime`).
const SERVICE: &str = "bedrock";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// Event-stream framing: 8-byte prelude + 4-byte prelude CRC, 4-byte
/// message CRC.
const PRELUDE_LEN: usize = 12;
const FRAME_OVERHEAD: usize = PRELUDE_LEN + 4;
/// A single Bedrock event is a few KB; anything past this is a desynced
/// stream.
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Header value types: byte array (6) and string (7) carry a 2-byte length
/// prefix; the rest are fixed-width (bool true/false carry no value).
const HEADER_STRING_TYPE: u8 = 7;
const HEADER_BYTES_TYPE: u8 = 6;
/// Bound on AWS's exception wording carried into our error, like upstream
/// error details elsewhere: a verbose upstream must not bloat logs.
const EXCEPTION_MESSAGE_MAX_CHARS: usize = 300;

/// Percent-encode everything but the RFC 3986 unreserved set.
const MODEL_ID: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
/// `quote(path, safe="/~")` over an already-encoded path: the second
/// encoding every AWS service except S3 applies to the canonical URI.
const CANONICAL_PATH: &AsciiSet = &MODEL_ID.remove(b'/');

/// Convert an OpenAI Chat Completions body to a Bedrock InvokeModel body.
/// The Anthropic translation does the real work; Bedrock differs only in
/// the envelope: the model id travels in the URL path and streaming is
/// chosen by the endpoint, so neither may appear in the body.
pub fn openai_body_to_bedrock(body: &Value) -> Value {
    let mut out = anthropic::openai_body_to_anthropic(body);
    if let Some(obj) = out.as_object_mut() {
        obj.remove("model");
        obj.remove("stream");
        obj.insert(
            "anthropic_version".into(),
            Value::String(ANTHROPIC_VERSION.into()),
        );
    }
    out
}

/// A native Messages body (the `/v1/messages` ingress) in the InvokeModel
/// envelope: the same body Anthropic would get, minus the two fields the
/// envelope carries elsewhere, plus the version marker Bedrock requires —
/// and the client's `anthropic-beta` header, which Bedrock takes as the
/// `anthropic_beta` body field (one entry per comma-separated flag), so a
/// negotiated feature survives the envelope.
pub fn messages_body_to_bedrock(body: &Value, beta: Option<&str>) -> Value {
    let mut out = body.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.remove("model");
        obj.remove("stream");
        obj.insert(
            "anthropic_version".into(),
            Value::String(ANTHROPIC_VERSION.into()),
        );
        let flags: Vec<Value> = beta
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|flag| !flag.is_empty())
            .map(|flag| Value::String(flag.to_owned()))
            .collect();
        if !flags.is_empty() {
            obj.insert("anthropic_beta".into(), Value::Array(flags));
        }
    }
    out
}

/// `{base}/model/{id}/invoke` or `…/invoke-with-response-stream`, the model
/// id percent-encoded as the AWS SDKs send it (its `:` becomes `%3A`).
pub fn invoke_url(base_url: &str, model_id: &str, stream: bool) -> String {
    let action = if stream {
        "invoke-with-response-stream"
    } else {
        "invoke"
    };
    model_url(base_url, model_id, action)
}

/// `{base}/model/{id}/{action}` with the model id percent-encoded.
pub(crate) fn model_url(base_url: &str, model_id: &str, action: &str) -> String {
    format!(
        "{}/model/{}/{action}",
        base_url.trim_end_matches('/'),
        utf8_percent_encode(model_id, MODEL_ID)
    )
}

/// The static credentials a `protocol: bedrock` or `bedrock_converse` target
/// carries.
pub struct Credentials<'a> {
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
}

impl<'a> Credentials<'a> {
    /// The loader refuses a bedrock provider without the three required
    /// fields, so `None` here is a snapshot this binary did not build.
    pub fn of(target: &'a Target) -> Option<Self> {
        Some(Credentials {
            region: target.aws_region.as_deref()?,
            access_key_id: target.aws_access_key_id.as_deref()?,
            secret_access_key: target.aws_secret_access_key.as_deref()?,
            session_token: target.aws_session_token.as_deref(),
        })
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac accepts any key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(data))
}

fn signing_key(secret_access_key: &str, datestamp: &str, region: &str) -> Vec<u8> {
    let key = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        datestamp.as_bytes(),
    );
    let key = hmac_sha256(&key, region.as_bytes());
    let key = hmac_sha256(&key, SERVICE.as_bytes());
    hmac_sha256(&key, b"aws4_request")
}

/// The SigV4 canonical request for a POST with a JSON body. `signed` is
/// sorted by header name (a `BTreeMap`), as the canonical form requires.
fn canonical_request(
    path: &str,
    query: &str,
    body: &[u8],
    signed: &std::collections::BTreeMap<&str, String>,
) -> String {
    let canonical_headers: String = signed
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed_names: Vec<&str> = signed.keys().copied().collect();
    [
        "POST",
        &utf8_percent_encode(path, CANONICAL_PATH).to_string(),
        query,
        &canonical_headers,
        &signed_names.join(";"),
        &sha256_hex(body),
    ]
    .join("\n")
}

/// Sign `body` for `url` and return the headers the request must carry
/// (`host` included, so what is signed is exactly what is sent), or `None`
/// when the URL has no host to sign for.
///
/// The loader refuses a `base_url` that is not an absolute http(s) URL, so
/// this is the second lock on the same door — but it is a panic in a request
/// task if it is missing, and a killed connection is not an answer the error
/// object can carry.
pub fn sigv4_headers(
    url: &str,
    body: &[u8],
    creds: &Credentials<'_>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<Vec<(&'static str, String)>> {
    let parsed = url::Url::parse(url).ok()?;
    let mut host = parsed.host_str().filter(|h| !h.is_empty())?.to_owned();
    if let Some(port) = parsed.port() {
        host = format!("{host}:{port}");
    }
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let datestamp = now.format("%Y%m%d").to_string();
    let mut signed = std::collections::BTreeMap::new();
    signed.insert("content-type", "application/json".to_owned());
    signed.insert("host", host);
    signed.insert("x-amz-date", amz_date.clone());
    if let Some(token) = creds.session_token.filter(|t| !t.is_empty()) {
        signed.insert("x-amz-security-token", token.to_owned());
    }
    let scope = format!("{datestamp}/{}/{SERVICE}/aws4_request", creds.region);
    let string_to_sign = [
        ALGORITHM,
        &amz_date,
        &scope,
        &sha256_hex(
            canonical_request(parsed.path(), parsed.query().unwrap_or(""), body, &signed)
                .as_bytes(),
        ),
    ]
    .join("\n");
    let signature = hex::encode(hmac_sha256(
        &signing_key(creds.secret_access_key, &datestamp, creds.region),
        string_to_sign.as_bytes(),
    ));
    let signed_names: Vec<&str> = signed.keys().copied().collect();
    let authorization = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={}, Signature={signature}",
        creds.access_key_id,
        signed_names.join(";")
    );
    let mut headers: Vec<(&'static str, String)> = signed.into_iter().collect();
    headers.push(("authorization", authorization));
    Some(headers)
}

// ---------------------------------------------------------------------------
// Event-stream framing
// ---------------------------------------------------------------------------

/// The frame's string headers by name (`:message-type`, `:event-type`, …),
/// and whether the block was walked to its end.
///
/// Entries are `[name_len][name][value_type][value]`. Only string values are
/// returned — the `:`-prefixed ones say what the frame is, which is all the
/// framing needs; other types are stepped over by their fixed or
/// length-prefixed size. A block that cannot be walked (an unknown value type,
/// a truncated entry) stops where it stops, and the caller is told: the
/// headers it did collect are a prefix, and `:message-type` may be one of the
/// ones it never reached.
fn parse_frame_headers(raw: &[u8]) -> (std::collections::HashMap<String, String>, bool) {
    let mut headers = std::collections::HashMap::new();
    let mut pos = 0usize;
    let fixed_size = |value_type: u8| -> Option<usize> {
        match value_type {
            0 | 1 => Some(0),
            2 => Some(1),
            3 => Some(2),
            4 => Some(4),
            5 | 8 => Some(8),
            9 => Some(16),
            _ => None,
        }
    };
    while pos < raw.len() {
        let name_len = raw[pos] as usize;
        let Some(name) = raw.get(pos + 1..pos + 1 + name_len) else {
            break;
        };
        let name = String::from_utf8_lossy(name).into_owned();
        pos += 1 + name_len;
        let Some(&value_type) = raw.get(pos) else {
            break;
        };
        pos += 1;
        if value_type == HEADER_STRING_TYPE || value_type == HEADER_BYTES_TYPE {
            let Some(size) = raw
                .get(pos..pos + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
            else {
                break;
            };
            pos += 2;
            if value_type == HEADER_STRING_TYPE {
                let Some(value) = raw.get(pos..pos + size) else {
                    break;
                };
                headers.insert(name, String::from_utf8_lossy(value).into_owned());
            }
            pos += size;
        } else {
            match fixed_size(value_type) {
                Some(size) => pos += size,
                None => return (headers, false), // the rest cannot be walked
            }
        }
    }
    // Exactly at the end, not past it: the bytes-type branch steps over a
    // value it never read, so a length that overshoots leaves headers behind
    // just as a truncated entry does.
    (headers, pos == raw.len())
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// AWS's own wording for an exception frame, bounded. Operational text only
/// — an exception payload carries no prompt or completion content.
fn exception_message(payload: &[u8]) -> String {
    let message = serde_json::from_slice::<Value>(payload)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    let collapsed: Vec<&str> = message.split_whitespace().collect();
    if collapsed.is_empty() {
        return "no message".to_owned();
    }
    collapsed
        .join(" ")
        .chars()
        .take(EXCEPTION_MESSAGE_MAX_CHARS)
        .collect()
}

/// One event-stream frame's `:event-type` and payload. Frame layout:
/// `[total_len][headers_len][prelude_crc][headers][payload][crc]`. Both
/// checksums are verified — an unnoticed corrupt frame would desync every
/// frame after it. An `exception` frame (Bedrock throttling or a model error
/// raised *after* the 200) is the upstream failing mid-answer, so it is an
/// error rather than an event. Shared by InvokeModel and Converse, which
/// differ only in what the payload carries.
pub(crate) fn frame_message(frame: &[u8]) -> Result<(Option<String>, &[u8]), String> {
    if crc32fast::hash(&frame[..8]) != be_u32(&frame[8..PRELUDE_LEN]) {
        return Err("bedrock event-stream prelude checksum mismatch".to_owned());
    }
    if crc32fast::hash(&frame[..frame.len() - 4]) != be_u32(&frame[frame.len() - 4..]) {
        return Err("bedrock event-stream message checksum mismatch".to_owned());
    }
    let headers_len = be_u32(&frame[4..8]) as usize;
    let max_headers_len = frame.len().saturating_sub(PRELUDE_LEN + 4);
    if headers_len > max_headers_len {
        return Err("bedrock event-stream frame headers exceed frame length".to_owned());
    }
    let headers_end = PRELUDE_LEN + headers_len;
    let (headers, complete) = parse_frame_headers(&frame[PRELUDE_LEN..headers_end]);
    let payload = &frame[headers_end..frame.len() - 4];
    // A block that stopped early may have stopped before `:message-type`.
    // Treating it as the default — a chunk — would report an upstream
    // exception as a clean end of stream, which is the one mistake this
    // decoder must not make.
    if !complete {
        return Err("bedrock event-stream frame has an unreadable header block".to_owned());
    }
    if headers.get(":message-type").map(String::as_str) == Some("exception") {
        return Err(format!(
            "bedrock stream exception {}: {}",
            headers
                .get(":exception-type")
                .map(String::as_str)
                .unwrap_or("unknown"),
            exception_message(payload)
        ));
    }
    Ok((headers.get(":event-type").cloned(), payload))
}

/// The Anthropic event carried by one InvokeModel frame, if it carries one:
/// anything that is not a chunk (the trailing invocation metrics, future
/// event types) yields `None`.
fn frame_event(frame: &[u8]) -> Result<Option<Value>, String> {
    let (event_type, payload) = frame_message(frame)?;
    if event_type.as_deref().unwrap_or("chunk") != "chunk" {
        return Ok(None);
    }
    let Ok(envelope) = serde_json::from_slice::<Value>(payload) else {
        return Ok(None);
    };
    let Some(encoded) = envelope.get("bytes").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<Value>(&decoded)
        .ok()
        .filter(Value::is_object))
}

/// Unwraps a Bedrock event-stream body into the Anthropic events it carries
/// and hands each to the Anthropic translator, so chunk emission, tool-call
/// bookkeeping and token metering stay in one place. The decoder owns only
/// the framing state.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Feed raw upstream bytes; returns the OpenAI SSE bytes to forward now.
    /// An exception frame, a checksum mismatch or an unreadable length is a
    /// broken answer (`Err`), not a quiet stop. A trailing partial frame
    /// when the body ends is simply never completed — its events are lost,
    /// like a truncated SSE tail.
    pub fn feed(
        &mut self,
        raw: &[u8],
        translator: &mut anthropic::StreamTranslator,
    ) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(raw);
        let mut out = Vec::new();
        while let Some(frame) = self.take_frame()? {
            let Some(event) = frame_event(&frame)? else {
                continue;
            };
            let event_type = event.get("type").and_then(Value::as_str).map(str::to_owned);
            out.extend(translator.feed_event(event_type.as_deref(), &event));
            if let Some(metrics) = event
                .get("amazon-bedrock-invocationMetrics")
                .filter(|m| m.is_object())
            {
                apply_invocation_metrics(translator, metrics);
            }
        }
        Ok(out)
    }

    fn take_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        take_frame(&mut self.buf)
    }
}

/// Split the next complete event-stream frame off `buf`, or `None` while one
/// is pending.
pub(crate) fn take_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    if buf.len() < PRELUDE_LEN {
        return Ok(None);
    }
    let total = be_u32(&buf[..4]) as usize;
    if !(FRAME_OVERHEAD..=MAX_FRAME_BYTES).contains(&total) {
        // Nothing after an unreadable length can be located, so the rest
        // of the body is lost.
        buf.clear();
        return Err(format!(
            "bedrock event-stream frame length {total} is out of range"
        ));
    }
    if buf.len() < total {
        return Ok(None);
    }
    let rest = buf.split_off(total);
    Ok(Some(std::mem::replace(buf, rest)))
}

/// Bedrock's own token counts, applied only where the Anthropic usage
/// events left a gap. They ride on the last chunk, so nothing can overwrite
/// them afterwards — but the Anthropic `usage` blocks are the primary
/// source, and this keeps metering working if a model ever stops emitting
/// them. Cache reads are folded into the prompt total, matching the
/// Anthropic convention.
fn apply_invocation_metrics(translator: &mut anthropic::StreamTranslator, metrics: &Value) {
    let count = |key: &str| einfachllm_core::metering::to_int(metrics.get(key)).max(0);
    let cached = count("cacheReadInputTokenCount");
    if translator.input_tokens == 0 {
        translator.input_tokens = count("inputTokenCount").saturating_add(cached);
    }
    if translator.output_tokens == 0 {
        translator.output_tokens = count("outputTokenCount");
        translator.output_reported |= metrics.get("outputTokenCount").is_some();
    }
    if translator.cached_tokens == 0 {
        translator.cached_tokens = cached;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MODEL: &str = "eu.anthropic.claude-sonnet-4-5-20250929-v1:0";
    const ENCODED: &str = "eu.anthropic.claude-sonnet-4-5-20250929-v1%3A0";
    const HOST: &str = "bedrock-runtime.eu-central-1.amazonaws.com";

    fn creds(session_token: Option<&'static str>) -> Credentials<'static> {
        Credentials {
            region: "eu-central-1",
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "secret",
            session_token,
        }
    }

    fn at() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-08-13T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    fn header<'a>(headers: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn body_moves_model_and_stream_out_of_the_payload() {
        let body = json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}], "stream": true});
        let out = openai_body_to_bedrock(&body);
        assert!(out.get("model").is_none());
        assert!(out.get("stream").is_none());
        assert_eq!(out["anthropic_version"], "bedrock-2023-05-31");
        assert_eq!(out["messages"], json!([{"role": "user", "content": "hi"}]));
        assert_eq!(out["max_tokens"], 1024);
    }

    #[test]
    fn native_body_carries_the_beta_flags_into_the_envelope() {
        let body = json!({"model": "m", "stream": true, "max_tokens": 5,
            "messages": [{"role": "user", "content": "hi"}]});
        let out = messages_body_to_bedrock(
            &body,
            Some(" interleaved-thinking-2025-05-14, context-1m-2025-08-07 ,"),
        );
        assert!(out.get("model").is_none() && out.get("stream").is_none());
        assert_eq!(out["anthropic_version"], ANTHROPIC_VERSION);
        assert_eq!(
            out["anthropic_beta"],
            json!(["interleaved-thinking-2025-05-14", "context-1m-2025-08-07"])
        );
        assert_eq!(out["max_tokens"], 5);
        // No header, no field: Bedrock refuses an empty list.
        assert!(messages_body_to_bedrock(&body, None)
            .get("anthropic_beta")
            .is_none());
        assert!(messages_body_to_bedrock(&body, Some(" "))
            .get("anthropic_beta")
            .is_none());
    }

    #[test]
    fn url_percent_encodes_the_model_id_and_picks_the_endpoint() {
        assert_eq!(
            invoke_url(&format!("https://{HOST}/"), MODEL, false),
            format!("https://{HOST}/model/{ENCODED}/invoke")
        );
        assert_eq!(
            invoke_url(&format!("https://{HOST}"), MODEL, true),
            format!("https://{HOST}/model/{ENCODED}/invoke-with-response-stream")
        );
    }

    #[test]
    fn canonical_request_double_encodes_the_path() {
        let body = b"{\"a\":1}";
        let mut signed = std::collections::BTreeMap::new();
        signed.insert("content-type", "application/json".to_owned());
        signed.insert("host", HOST.to_owned());
        signed.insert("x-amz-date", "20260813T120000Z".to_owned());
        assert_eq!(
            canonical_request(&format!("/model/{ENCODED}/invoke"), "", body, &signed),
            [
                "POST",
                "/model/eu.anthropic.claude-sonnet-4-5-20250929-v1%253A0/invoke",
                "",
                &format!(
                    "content-type:application/json\nhost:{HOST}\nx-amz-date:20260813T120000Z\n"
                ),
                "content-type;host;x-amz-date",
                &sha256_hex(body),
            ]
            .join("\n")
        );
    }

    #[test]
    fn sigv4_headers_carry_credential_scope_and_signed_headers() {
        let url = format!("https://{HOST}/model/{ENCODED}/invoke");
        let headers = sigv4_headers(&url, b"{}", &creds(None), at()).expect("signed");
        assert_eq!(header(&headers, "x-amz-date"), Some("20260813T120000Z"));
        assert_eq!(header(&headers, "host"), Some(HOST));
        let auth = header(&headers, "authorization").unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260813/eu-central-1/bedrock/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, Signature="
        ));
        assert_eq!(auth.rsplit('=').next().unwrap().len(), 64);
        assert!(header(&headers, "x-amz-security-token").is_none());
        // A non-default port is part of the signed host.
        let local = sigv4_headers(
            "http://127.0.0.1:18100/model/m/invoke",
            b"{}",
            &creds(None),
            at(),
        )
        .expect("signed");
        assert_eq!(header(&local, "host"), Some("127.0.0.1:18100"));
    }

    #[test]
    fn a_base_url_without_a_host_is_refused_rather_than_panicked_on() {
        // The loader refuses these, but a panic here is a dropped connection
        // rather than the 502 the caller renders from `None`.
        for url in [
            "bedrock-runtime.eu-central-1.amazonaws.com/model/m/invoke",
            "not a url",
            "file:///model/m/invoke",
        ] {
            assert!(
                sigv4_headers(url, b"{}", &creds(None), at()).is_none(),
                "{url} should not sign"
            );
        }
    }

    #[test]
    fn sigv4_signs_the_session_token_when_present() {
        let url = format!("https://{HOST}/model/{ENCODED}/invoke");
        let headers = sigv4_headers(&url, b"{}", &creds(Some("sts-token")), at()).expect("signed");
        assert_eq!(header(&headers, "x-amz-security-token"), Some("sts-token"));
        assert!(header(&headers, "authorization")
            .unwrap()
            .contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token"));
    }

    #[test]
    fn sigv4_signature_matches_the_reference_implementation() {
        // A reference signature for these exact inputs, computed by an
        // independent SigV4 implementation; the body is covered too.
        let url = format!("https://{HOST}/model/{ENCODED}/invoke");
        let headers = sigv4_headers(&url, b"{}", &creds(None), at()).expect("signed");
        assert!(header(&headers, "authorization").unwrap().ends_with(
            "Signature=b16a8c67d787065bb6cbfa9deee1f570de1d28a1cf5534455916cc6eac1ccbcc"
        ));
        let signed_a = sigv4_headers(&url, b"{\"a\":1}", &creds(None), at()).expect("signed");
        let signed_b = sigv4_headers(&url, b"{\"a\":2}", &creds(None), at()).expect("signed");
        assert_ne!(
            header(&signed_a, "authorization"),
            header(&signed_b, "authorization")
        );
    }

    // --- framing --------------------------------------------------------

    fn string_header(name: &str, value: &str) -> Vec<u8> {
        let mut out = vec![name.len() as u8];
        out.extend_from_slice(name.as_bytes());
        out.push(HEADER_STRING_TYPE);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        out
    }

    fn chunk_headers() -> Vec<u8> {
        let mut h = string_header(":event-type", "chunk");
        h.extend(string_header(":message-type", "event"));
        h
    }

    /// One event-stream frame with both checksums computed, as AWS sends it.
    fn frame(payload: &[u8], headers: &[u8]) -> Vec<u8> {
        let total = (PRELUDE_LEN + headers.len() + payload.len() + 4) as u32;
        let mut body = Vec::new();
        body.extend_from_slice(&total.to_be_bytes());
        body.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        let prelude_crc = crc32fast::hash(&body);
        body.extend_from_slice(&prelude_crc.to_be_bytes());
        body.extend_from_slice(headers);
        body.extend_from_slice(payload);
        let crc = crc32fast::hash(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        body
    }

    fn event_frame(event: Value) -> Vec<u8> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(event.to_string());
        frame(
            json!({"bytes": encoded}).to_string().as_bytes(),
            &chunk_headers(),
        )
    }

    fn stream_bytes() -> Vec<u8> {
        [
            json!({"type": "message_start", "message": {"usage": {"input_tokens": 7}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hi"}}),
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}}),
            json!({"type": "message_stop"}),
        ]
        .into_iter()
        .flat_map(event_frame)
        .collect()
    }

    fn texts(sse: &[u8]) -> Vec<String> {
        String::from_utf8_lossy(sse)
            .split("\n\n")
            .filter_map(|block| block.strip_prefix("data: "))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .filter_map(|chunk| {
                chunk["choices"][0]["delta"]["content"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect()
    }

    #[test]
    fn frames_become_openai_chunks() {
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("claude-public");
        let out = decoder.feed(&stream_bytes(), &mut translator).unwrap();
        assert_eq!(texts(&out), vec!["hi"]);
        assert_eq!(translator.finish_reason, Some("stop"));
        assert_eq!((translator.input_tokens, translator.output_tokens), (7, 3));
    }

    #[test]
    fn frames_split_across_reads_are_reassembled() {
        let raw = stream_bytes();
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("claude-public");
        let mut out = Vec::new();
        // One byte at a time: every frame boundary lands mid-read.
        for byte in raw {
            out.extend(decoder.feed(&[byte], &mut translator).unwrap());
        }
        assert_eq!(texts(&out), vec!["hi"]);
        assert_eq!((translator.input_tokens, translator.output_tokens), (7, 3));
    }

    #[test]
    fn frames_that_carry_no_event_are_skipped_and_metrics_fill_gaps() {
        let mut headers = string_header(":event-type", "metadata");
        headers.extend(string_header(":message-type", "event"));
        let mut raw = frame(b"{\"x\": 1}", &headers);
        raw.extend(event_frame(json!({
            "type": "message_stop",
            "amazon-bedrock-invocationMetrics": {
                "inputTokenCount": 11, "outputTokenCount": 5, "cacheReadInputTokenCount": 2
            }
        })));
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        decoder.feed(&raw, &mut translator).unwrap();
        assert_eq!(
            (
                translator.input_tokens,
                translator.output_tokens,
                translator.cached_tokens
            ),
            (13, 5, 2)
        );
    }

    #[test]
    fn a_header_block_that_cannot_be_walked_is_an_error_not_a_chunk() {
        // An unknown value type stops the walk. If the frame were then
        // treated as the default — a chunk — an exception whose
        // `:message-type` sits behind that header would be reported to the
        // client as a clean end of stream.
        let mut headers = vec![5u8];
        headers.extend_from_slice(b"weird");
        headers.push(200); // no such value type
        headers.extend(string_header(":message-type", "exception"));
        let err = FrameDecoder::default()
            .feed(
                &frame(br#"{"message": "throttled"}"#, &headers),
                &mut anthropic::StreamTranslator::new("claude-public"),
            )
            .unwrap_err();
        assert_eq!(
            err,
            "bedrock event-stream frame has an unreadable header block"
        );
    }

    #[test]
    fn an_exception_frame_is_an_error_with_bounded_wording() {
        let mut headers = string_header(":message-type", "exception");
        headers.extend(string_header(":exception-type", "throttlingException"));
        let raw = frame(
            format!(
                "{{\"message\": \"Too   many\\nrequests {}\"}}",
                "x".repeat(400)
            )
            .as_bytes(),
            &headers,
        );
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        let err = decoder.feed(&raw, &mut translator).unwrap_err();
        assert!(
            err.starts_with("bedrock stream exception throttlingException: Too many requests x")
        );
        assert!(err.len() < 400);
    }

    #[test]
    fn corrupt_checksums_and_lengths_are_errors() {
        let mut raw = event_frame(json!({"type": "message_stop"}));
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        assert_eq!(
            decoder.feed(&raw, &mut translator).unwrap_err(),
            "bedrock event-stream message checksum mismatch"
        );
        let mut decoder = FrameDecoder::default();
        let err = decoder
            .feed(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], &mut translator)
            .unwrap_err();
        assert_eq!(err, "bedrock event-stream frame length 1 is out of range");
    }

    #[test]
    fn exception_frames_map_bedrock_error_types_and_missing_message() {
        for exception in [
            "accessDeniedException",
            "internalServerException",
            "modelStreamErrorException",
            "serviceUnavailableException",
            "throttlingException",
            "validationException",
        ] {
            let mut headers = string_header(":message-type", "exception");
            headers.extend(string_header(":exception-type", exception));
            let mut decoder = FrameDecoder::default();
            let mut translator = anthropic::StreamTranslator::new("m");
            let err = decoder
                .feed(
                    &frame(br#"{"message": "  busy   now  "}"#, &headers),
                    &mut translator,
                )
                .unwrap_err();
            assert_eq!(
                err,
                format!("bedrock stream exception {exception}: busy now")
            );
        }

        let mut headers = string_header(":message-type", "exception");
        headers.extend(string_header(":exception-type", "internalServerException"));
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        let err = decoder
            .feed(&frame(b"{}", &headers), &mut translator)
            .unwrap_err();
        assert_eq!(
            err,
            "bedrock stream exception internalServerException: no message"
        );

        let headers = string_header(":message-type", "exception");
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        let err = decoder
            .feed(
                &frame(br#"{"message": "denied"}"#, &headers),
                &mut translator,
            )
            .unwrap_err();
        assert_eq!(err, "bedrock stream exception unknown: denied");
    }

    #[test]
    fn malformed_frames_are_errors_and_skipped_events_do_not_fail() {
        let headers = chunk_headers();
        let raw = frame(br#"{"bytes":"not-base64!"}"#, &headers);
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        assert!(decoder.feed(&raw, &mut translator).unwrap().is_empty());

        let not_object = base64::engine::general_purpose::STANDARD.encode("[]");
        let raw = frame(
            format!("{{\"bytes\":\"{not_object}\"}}").as_bytes(),
            &headers,
        );
        assert!(decoder.feed(&raw, &mut translator).unwrap().is_empty());

        let mut metadata = string_header(":event-type", "metadata");
        metadata.extend(string_header(":message-type", "event"));
        let raw = frame(br#"{"x":1}"#, &metadata);
        assert!(decoder.feed(&raw, &mut translator).unwrap().is_empty());

        let mut wrong_length = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes().to_vec();
        wrong_length.extend_from_slice(&[0u8; 8]);
        let mut buf = wrong_length;
        let err = take_frame(&mut buf).unwrap_err();
        assert_eq!(
            err,
            format!(
                "bedrock event-stream frame length {} is out of range",
                MAX_FRAME_BYTES + 1
            )
        );
        assert!(buf.is_empty());

        let body = b"{}";
        let total = (PRELUDE_LEN + body.len() + 4) as u32;
        let mut oversize_headers = Vec::new();
        oversize_headers.extend_from_slice(&total.to_be_bytes());
        oversize_headers.extend_from_slice(&1234u32.to_be_bytes());
        let prelude_crc = crc32fast::hash(&oversize_headers);
        oversize_headers.extend_from_slice(&prelude_crc.to_be_bytes());
        oversize_headers.extend_from_slice(body);
        let crc = crc32fast::hash(&oversize_headers);
        oversize_headers.extend_from_slice(&crc.to_be_bytes());
        assert_eq!(
            frame_message(&oversize_headers).unwrap_err(),
            "bedrock event-stream frame headers exceed frame length"
        );

        let mut bad_prelude = event_frame(json!({"type": "message_stop"}));
        bad_prelude[8] ^= 0xff;
        assert_eq!(
            frame_message(&bad_prelude).unwrap_err(),
            "bedrock event-stream prelude checksum mismatch"
        );
    }

    #[test]
    fn long_streams_are_consumed_without_dropping_frames() {
        let mut raw = event_frame(
            json!({"type": "message_start", "message": {"usage": {"input_tokens": 1}}}),
        );
        raw.extend(event_frame(json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text"}
        })));
        for _ in 0..2000 {
            raw.extend(event_frame(json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "x"}
            })));
        }
        raw.extend(event_frame(json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn"},
            "usage": {"output_tokens": 2000}
        })));
        raw.extend(event_frame(json!({"type": "message_stop"})));
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("long");
        let out = decoder.feed(&raw, &mut translator).unwrap();
        let chunks = texts(&out);
        assert_eq!(chunks.len(), 2000);
        assert!(chunks.iter().all(|chunk| chunk == "x"));
        assert_eq!(translator.finish_reason, Some("stop"));
        assert_eq!(
            (translator.input_tokens, translator.output_tokens),
            (1, 2000)
        );
    }

    #[test]
    fn a_trailing_partial_frame_is_held_until_the_rest_arrives() {
        let raw = stream_bytes();
        let split = raw.len() / 2;
        let mut decoder = FrameDecoder::default();
        let mut translator = anthropic::StreamTranslator::new("m");
        let first = decoder.feed(&raw[..split], &mut translator).unwrap();
        assert!(translator.finish_reason.is_none());
        let second = decoder.feed(&raw[split..], &mut translator).unwrap();
        let combined = [first, second].concat();
        assert_eq!(texts(&combined), vec!["hi"]);
        assert_eq!(translator.finish_reason, Some("stop"));
    }

    #[test]
    fn sigv4_scope_tracks_eu_region_and_utc_date_rollover() {
        let before = chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let after = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        for region in [
            "eu-central-1",
            "eu-central-2",
            "eu-west-1",
            "eu-west-2",
            "eu-west-3",
            "eu-north-1",
            "eu-south-1",
            "eu-south-2",
        ] {
            let creds = Credentials {
                region,
                ..creds(None)
            };
            let url =
                format!("https://bedrock-runtime.{region}.amazonaws.com/model/{ENCODED}/invoke");
            let signed = sigv4_headers(&url, b"{}", &creds, before).expect("signed");
            assert_eq!(header(&signed, "x-amz-date"), Some("20261231T235959Z"));
            let auth = header(&signed, "authorization").unwrap();
            assert!(
                auth.contains(&format!(
                    "Credential=AKIDEXAMPLE/20261231/{region}/bedrock/aws4_request"
                )),
                "{region}: {auth}"
            );
            let next_day = sigv4_headers(&url, b"{}", &creds, after).expect("signed");
            assert_eq!(header(&next_day, "x-amz-date"), Some("20270101T000000Z"));
            assert!(header(&next_day, "authorization")
                .unwrap()
                .contains(&format!(
                    "Credential=AKIDEXAMPLE/20270101/{region}/bedrock/aws4_request"
                )));
            assert_ne!(
                header(&signed, "authorization"),
                header(&next_day, "authorization")
            );
        }
    }

    #[test]
    fn canonical_request_sorts_headers_and_carries_the_query() {
        let mut signed = std::collections::BTreeMap::new();
        signed.insert("x-amz-security-token", "token".to_owned());
        signed.insert("host", HOST.to_owned());
        signed.insert("content-type", "application/json".to_owned());
        signed.insert("x-amz-date", "20261231T235959Z".to_owned());
        let out = canonical_request(
            &format!("/model/{ENCODED}/invoke"),
            "a=1&b=two",
            b"{}",
            &signed,
        );
        let expected = [
            "POST",
            &format!(
                "/model/{}/invoke",
                ENCODED.replace("%3A", "%253A")
            ),
            "a=1&b=two",
            &format!(
                "content-type:application/json\nhost:{HOST}\nx-amz-date:20261231T235959Z\nx-amz-security-token:token\n"
            ),
            "content-type;host;x-amz-date;x-amz-security-token",
            &sha256_hex(b"{}"),
        ]
        .join("\n");
        assert_eq!(out, expected);
    }

    #[test]
    fn model_url_encodes_arn_profile_and_special_characters() {
        let base = format!("https://{HOST}/");
        let arn = "arn:aws:bedrock:eu-central-1:111122223333:inference-profile/eu.anthropic.claude";
        assert_eq!(
            model_url(&base, arn, "invoke"),
            format!(
                "https://{HOST}/model/arn%3Aaws%3Abedrock%3Aeu-central-1%3A111122223333%3Ainference-profile%2Feu.anthropic.claude/invoke"
            )
        );
        assert_eq!(
            model_url(&base, "model with space+percent%", "converse-stream"),
            format!("https://{HOST}/model/model%20with%20space%2Bpercent%25/converse-stream")
        );
        assert_eq!(
            model_url("https://h///", "a/b", "invoke"),
            "https://h/model/a%2Fb/invoke"
        );
    }
}
