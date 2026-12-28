//! The router's ordering pipeline, on the snapshot's targets: the per-alias
//! strategy within local-first tiers (`order_candidates`), the suitability
//! demotions (`order_by_health`, `order_by_context`, `order_by_capabilities`),
//! the request estimates behind them and the response-model check
//! (`model_diverges`). Every sort is stable, so config order breaks ties.

use std::collections::HashMap;

use blake2::digest::consts::U8;
use blake2::digest::Digest;
use blake2::Blake2b;

use einfachllm_core::config::{ModelCfg, Strategy, Target};

/// Live signals the ordering reads from `proxy::Health`.
pub struct Signals<'a> {
    /// In-flight requests per provider (this process).
    pub inflight: &'a HashMap<String, u32>,
    /// The estimate when the provider is over its `degraded_after_secs`,
    /// else 0.0.
    pub degraded: &'a dyn Fn(&str, Option<f64>) -> f64,
}

/// A random fraction in `[0, 1)` from UUIDv4 bytes — the weighted draw and
/// the retry backoff jitter need one per call; no rand dependency for that.
pub fn random_fraction() -> f64 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let x = u64::from_be_bytes(bytes[0..8].try_into().expect("8 bytes"));
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// Whether the strategy spreads requests over its targets. Only then does
/// session affinity mean anything: priority already keeps every conversation
/// on its first target.
fn spreads(strategy: Strategy) -> bool {
    matches!(strategy, Strategy::Balanced | Strategy::Weighted)
}

/// The session id that picks this request's leader, if one does. Not under
/// `Decision`, where the session's first decision does (`proxy`).
pub fn session_pin<'s>(model: &ModelCfg, session_id: Option<&'s str>) -> Option<&'s str> {
    session_id.filter(|_| model.session_affinity && spreads(model.strategy))
}

/// Session affinity: weighted rendezvous hashing. Every target gets a score
/// from the session id, its own identity and its `weight`, and the lowest
/// leads, so sessions split over the targets by `weight` (evenly under
/// `balanced`, where every weight is 1). A score depends on no other target:
/// adding one only takes over the sessions it wins, removing one only moves
/// the sessions it led, and the order of the targets means nothing. The next
/// lowest follows, so the sessions of a target that cannot serve spread over
/// the others. Nothing pod-local goes in: every pod running the same config
/// pins a session to the same target.
fn affinity_order<'a>(session: &str, tier: Vec<&'a Target>) -> Vec<&'a Target> {
    let mut scored: Vec<(f64, &Target)> = Vec::with_capacity(tier.len());
    for target in tier {
        // Two entries can name the same upstream model (with other
        // parameters, say); counting them gives each its own share.
        let twins = scored
            .iter()
            .filter(|(_, t)| {
                t.provider_id == target.provider_id && t.upstream_model == target.upstream_model
            })
            .count();
        let hash = affinity_hash(session, target, twins as u64);
        // In (0, 1), so the logarithm is finite and negative.
        let fraction = ((hash >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
        scored.push((-fraction.ln() / f64::from(target.weight), target));
    }
    scored.sort_by(|a, b| a.0.total_cmp(&b.0));
    scored.into_iter().map(|(_, t)| t).collect()
}

/// BLAKE2b (digest 8, big-endian) of the session id and the provider and
/// upstream model that hold its prompt cache, each behind its length.
fn affinity_hash(session: &str, target: &Target, twin: u64) -> u64 {
    let mut hasher = Blake2b::<U8>::new();
    for part in [session, &target.provider_id, &target.upstream_model] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.update(twin.to_be_bytes());
    let digest: [u8; 8] = hasher.finalize().into();
    u64::from_be_bytes(digest)
}

fn weighted_order(pairs: Vec<&Target>) -> Vec<&Target> {
    let mut remaining = pairs;
    let mut ordered = Vec::with_capacity(remaining.len());
    while !remaining.is_empty() {
        let total: f64 = remaining.iter().map(|t| f64::from(t.weight)).sum();
        let pick = random_fraction() * total;
        let mut chosen = remaining.len() - 1; // float-edge guard (pick == total)
        let mut acc = 0.0;
        for (i, t) in remaining.iter().enumerate() {
            acc += f64::from(t.weight);
            if pick < acc {
                chosen = i;
                break;
            }
        }
        ordered.push(remaining.remove(chosen));
    }
    ordered
}

/// One tier, by strategy. `rotate` lets `balanced` rotate among equally busy
/// targets, `pin` is the session id that orders the tier instead.
fn order_tier<'a>(
    tier: Vec<&'a Target>,
    strategy: Strategy,
    rotate: bool,
    pin: Option<&str>,
    signals: &Signals,
    cursor: &mut u64,
) -> Vec<&'a Target> {
    if let Some(pin) = pin {
        return affinity_order(pin, tier);
    }
    match strategy {
        Strategy::Weighted => weighted_order(tier),
        Strategy::Balanced => {
            let mut routes = tier;
            if rotate && routes.len() > 1 {
                let idx = (*cursor % routes.len() as u64) as usize;
                *cursor += 1;
                routes.rotate_left(idx);
            }
            // Stable, so the rotation decides between equally busy targets.
            routes.sort_by_key(|t| signals.inflight.get(&t.provider_id).copied().unwrap_or(0));
            routes
        }
        // A decision alias starts from config order: the decision model is
        // asked once guardrails have run (`proxy::decide`).
        Strategy::Priority | Strategy::Decision => tier,
    }
}

/// `Router.resolve_candidates` after eligibility: strategy (within
/// local-first tiers), then `fallback: false` narrows to the leader — except
/// for `Strategy::Decision`, whose leader is not known yet: the caller
/// narrows once it is.
/// `cursor` is the alias's rotation counter. Only the leading tier rotates:
/// cloud overflow behind a local tier keeps config order between equally busy
/// targets.
pub fn order_candidates<'a>(
    model: &ModelCfg,
    eligible: Vec<&'a Target>,
    session_id: Option<&str>,
    signals: &Signals,
    cursor: &mut u64,
) -> Vec<&'a Target> {
    let pin = session_pin(model, session_id);
    let mut ordered = if model.local_first {
        let (local, cloud): (Vec<&Target>, Vec<&Target>) = eligible
            .into_iter()
            .partition(|t| t.provider_type == "local");
        let mut ordered = order_tier(local, model.strategy, true, pin, signals, cursor);
        ordered.extend(order_tier(
            cloud,
            model.strategy,
            false,
            pin,
            signals,
            cursor,
        ));
        ordered
    } else {
        order_tier(eligible, model.strategy, true, pin, signals, cursor)
    };
    if !model.fallback && model.strategy != Strategy::Decision {
        ordered.truncate(1);
    }
    ordered
}

/// The targets after eligibility, read-only: every target `model` can
/// ever be served by. No cursor advance and no live-signal draw — the read the
/// feature endpoints' ceiling re-check asks, where a mutating resolve would
/// rotate load-balancing state for a request that never dispatches.
/// `eligible` arrives region-filtered; which ceiling filtered it is the
/// caller's choice (the ceiling re-check lifts the caller's own and keeps the
/// alias's).
pub fn targets_of<'a>(model: &ModelCfg, eligible: Vec<&'a Target>) -> Vec<&'a Target> {
    if model.fallback {
        return eligible;
    }
    let mut eligible = eligible;
    if model.local_first {
        let local: Vec<&Target> = eligible
            .iter()
            .copied()
            .filter(|t| t.provider_type == "local")
            .collect();
        if !local.is_empty() {
            eligible = local;
        }
    }
    // Config alone picks the leader only for priority; balanced follows load,
    // weighted draws per request (or hashes the session) and decision asks a
    // model, so under those any eligible target can lead.
    if model.strategy == Strategy::Priority {
        eligible.truncate(1);
    }
    eligible
}

/// `order_by_health`: providers over their `degraded_after_secs` move to the
/// back, least slow first. A demotion, never a filter. With `pinned`, the
/// leader is a session's affinity target and stays put: a slow provider is
/// still the one holding the conversation's prompt cache, and moving the
/// session off it (and back, once the estimate expires) would lose exactly
/// what affinity is for. Only a target that cannot serve — full, broken or
/// parked at dispatch, too small for the request, or lacking a capability
/// the request needs — un-pins a session.
pub fn order_by_health<'a>(
    routes: Vec<&'a Target>,
    signals: &Signals,
    pinned: bool,
) -> Vec<&'a Target> {
    let mut healthy = Vec::new();
    let mut slow: Vec<(f64, &Target)> = Vec::new();
    for (i, t) in routes.into_iter().enumerate() {
        let latency = (signals.degraded)(&t.provider_id, t.degraded_after_secs);
        if latency > 0.0 && !(pinned && i == 0) {
            slow.push((latency, t));
        } else {
            healthy.push(t);
        }
    }
    if slow.is_empty() {
        return healthy;
    }
    slow.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    healthy.extend(slow.into_iter().map(|(_, t)| t));
    healthy
}

/// Whether `pinned`, a session's affinity target, still leads `candidates`
/// after a filter ran over them: the filter keeps order, so a surviving pin
/// is at the front, and a removed one leaves a leader the session was never
/// pinned to.
pub fn still_leads(pinned: Option<&Target>, candidates: &[&Target]) -> bool {
    match (pinned, candidates.first()) {
        (Some(pinned), Some(leader)) => std::ptr::eq(pinned, *leader),
        _ => false,
    }
}

/// `order_by_context`: targets whose window cannot hold `needed` move to the
/// back, largest window first; an unknown window always fits.
pub fn order_by_context(routes: Vec<&Target>, needed: u64) -> Vec<&Target> {
    if needed == 0 {
        return routes;
    }
    let mut fits = Vec::new();
    let mut too_small = Vec::new();
    for t in routes {
        match t.context_length {
            Some(window) if window < needed => too_small.push(t),
            _ => fits.push(t),
        }
    }
    if too_small.is_empty() {
        return fits;
    }
    too_small.sort_by(|a, b| {
        b.context_length
            .unwrap_or(0)
            .cmp(&a.context_length.unwrap_or(0))
    });
    fits.extend(too_small);
    fits
}

/// `order_by_capabilities`: targets that declare capabilities but lack one
/// the request needs move to the back, the one missing the least first.
pub fn order_by_capabilities<'a>(routes: Vec<&'a Target>, required: &[&str]) -> Vec<&'a Target> {
    if required.is_empty() {
        return routes;
    }
    let missing = |t: &Target| -> usize {
        if t.capabilities.is_empty() {
            return 0; // undeclared = unknown, never demoted
        }
        required
            .iter()
            .filter(|c| !t.capabilities.iter().any(|d| d == *c))
            .count()
    };
    let mut capable = Vec::new();
    let mut lacking: Vec<(usize, &Target)> = Vec::new();
    for t in routes {
        let gap = missing(t);
        if gap == 0 {
            capable.push(t);
        } else {
            lacking.push((gap, t));
        }
    }
    if lacking.is_empty() {
        return capable;
    }
    lacking.sort_by_key(|(gap, _)| *gap);
    capable.extend(lacking.into_iter().map(|(_, t)| t));
    capable
}

const CHARS_PER_TOKEN: u64 = 4;

fn str_len(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::String(s) => s.chars().count() as u64,
        serde_json::Value::Null => 0,
        other => einfachllm_core::textfmt::json_compact_utf8_char_len(other) as u64,
    }
}

/// A string's length, or the summed `text` of a parts list.
fn content_len(content: Option<&serde_json::Value>) -> u64 {
    match content {
        Some(serde_json::Value::String(s)) => s.chars().count() as u64,
        Some(serde_json::Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.as_object())
            .map(|p| p.get("text").map(str_len).unwrap_or(0))
            .sum(),
        _ => 0,
    }
}

/// `estimate_prompt_tokens`: chars / 4 (rounded up) over message contents,
/// assistant tool calls and the tool definitions.
pub fn estimate_prompt_tokens(payload: &serde_json::Value) -> u64 {
    let mut chars: u64 = 0;
    if let Some(messages) = payload.get("messages").and_then(|m| m.as_array()) {
        for message in messages.iter().filter_map(|m| m.as_object()) {
            chars += content_len(message.get("content"));
            if let Some(calls) = message.get("tool_calls").and_then(|c| c.as_array()) {
                for call in calls.iter().filter_map(|c| c.as_object()) {
                    if let Some(function) = call.get("function").and_then(|f| f.as_object()) {
                        chars += function.get("name").map(str_len).unwrap_or(0);
                        chars += function.get("arguments").map(str_len).unwrap_or(0);
                    }
                }
            }
        }
    }
    if let Some(tools) = payload.get("tools").and_then(|t| t.as_array()) {
        for tool in tools.iter().filter(|t| t.is_object()) {
            let schema = tool
                .get("function")
                .filter(|f| !f.is_null())
                .unwrap_or(tool);
            // The `json_spaced` length, not serde's compact form: `", "` / `": "` separators and
            // `ensure_ascii`, or every space-separated key and non-ASCII
            // character undercounts against the gateway.
            chars += einfachllm_core::textfmt::json_spaced_len(schema) as u64;
        }
    }
    chars.div_ceil(CHARS_PER_TOKEN)
}

/// The prompt of a native Anthropic Messages body, at the same ~4
/// characters/token: the `system` prompt (a string or text blocks), every
/// message's text, tool-use inputs and tool-result contents, and the tool
/// definitions (name, description, input schema). The chat estimator reads
/// `messages[].content` text blocks already — the Messages shape puts more
/// of a coding agent's turn elsewhere, and counting only the text would let
/// a tool-heavy turn reserve almost nothing.
pub fn estimate_messages_tokens(payload: &serde_json::Value) -> u64 {
    let mut chars: u64 = match payload.get("system") {
        Some(serde_json::Value::String(s)) => s.chars().count() as u64,
        other => content_len(other),
    };
    for message in payload
        .get("messages")
        .and_then(|m| m.as_array())
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_object())
    {
        chars += match message.get("content") {
            Some(serde_json::Value::Array(blocks)) => blocks
                .iter()
                .filter_map(|b| b.as_object())
                .map(|block| {
                    let doc_chars = match block.get("type").and_then(|t| t.as_str()) {
                        Some("document") => {
                            let source = block.get("source").and_then(|s| s.as_object());
                            let source_chars =
                                match source.and_then(|s| s.get("type")).and_then(|t| t.as_str()) {
                                    Some("text") => {
                                        source.and_then(|s| s.get("data")).map(str_len).unwrap_or(0)
                                    }
                                    Some("content") => {
                                        content_len(source.and_then(|s| s.get("content")))
                                    }
                                    _ => 0,
                                };
                            block.get("title").map(str_len).unwrap_or(0)
                                + block.get("context").map(str_len).unwrap_or(0)
                                + source_chars
                        }
                        Some("search_result") => block.get("title").map(str_len).unwrap_or(0),
                        _ => 0,
                    };
                    block.get("text").map(str_len).unwrap_or(0)
                        + block.get("input").map(str_len).unwrap_or(0)
                        + content_len(block.get("content"))
                        + doc_chars
                })
                .sum(),
            other => content_len(other),
        };
    }
    for tool in payload
        .get("tools")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
    {
        chars += str_len(tool);
    }
    chars.div_ceil(CHARS_PER_TOKEN)
}

/// The prompt an `input` field carries, at the same ~4 characters/token.
///
/// `estimate_prompt_tokens` mirrors the gateway's chat estimator, which
/// reads `messages`. The Responses surface and `/v1/embeddings` put their
/// prompt in `input` instead — a string, or an array of strings or content
/// parts — so on those endpoints the chat estimator alone reads zero, and
/// anything sized from it (the TPM reservation, the billed figure when an
/// upstream reports no usage) would be sized from nothing.
pub fn estimate_input_tokens(payload: &serde_json::Value) -> u64 {
    // A Responses request can carry most of its prompt in `instructions`
    // rather than `input`; the guardrail collector treats both as content for
    // the same reason. Counting only `input` would let a one-word `input`
    // with a long system prompt reserve almost nothing.
    let instructions = payload.get("instructions").map(str_len).unwrap_or(0);
    let Some(input) = payload.get("input") else {
        return instructions.div_ceil(CHARS_PER_TOKEN);
    };
    // Pre-tokenized input: OpenAI-compatible embeddings accept token ids, as
    // one array or a batch of them. Those are already tokens, so they are
    // counted, not measured — rendering them and dividing by four would size
    // the reservation by decimal width and JSON punctuation instead.
    if let Some(tokens) = token_array_len(input) {
        return tokens + instructions.div_ceil(CHARS_PER_TOKEN);
    }
    let chars = match input {
        serde_json::Value::Array(items) => items.iter().map(input_item_len).sum(),
        other => str_len(other),
    };
    (chars + instructions).div_ceil(CHARS_PER_TOKEN)
}

/// One `input` item's text. A Responses conversation is not only messages,
/// and the bulk of a replayed turn is rarely in `content`: a tool result
/// carries it in `output`, a function call in `arguments`, and a custom tool
/// call in its own `input`. Reading `content` alone let a follow-up turn full
/// of tool traffic reserve nothing.
///
/// A field that is not a string is measured by its rendering, which is what
/// `str_len` does, so a structured payload still counts for something.
fn input_item_len(item: &serde_json::Value) -> u64 {
    let Some(object) = item.as_object() else {
        return str_len(item);
    };
    let field = |name: &str| object.get(name).map(str_len).unwrap_or(0);
    content_len(object.get("content")) + field("output") + field("arguments") + field("input")
}

/// The number of token ids in a pre-tokenized embeddings `input`, or `None`
/// when it is text. Accepts one array of integers and a batch of them; a
/// mixed or empty array is not treated as token ids.
fn token_array_len(input: &serde_json::Value) -> Option<u64> {
    let items = input.as_array().filter(|items| !items.is_empty())?;
    if items.iter().all(serde_json::Value::is_number) {
        return Some(items.len() as u64);
    }
    let mut total = 0;
    for item in items {
        let inner = item.as_array().filter(|inner| !inner.is_empty())?;
        if !inner.iter().all(serde_json::Value::is_number) {
            return None;
        }
        total += inner.len() as u64;
    }
    Some(total)
}

/// The most a client's completion ceiling counts for. The hold and the
/// no-usage bill are sized from `max_tokens`, which is client input: left
/// unbounded, one request could pin an org's whole budget while in flight,
/// bill an abandoned stream at billions of tokens, or overflow the estimate.
pub const MAX_CLIENT_COMPLETION_TOKENS: u64 = 1 << 20;

/// A positive integer field as the client wrote it. Read as `u64`, so a
/// value past `i64::MAX` (a valid JSON integer serde keeps as `u64`) is a
/// huge number rather than an absent field.
fn positive_int(payload: &serde_json::Value, field: &str) -> Option<u64> {
    payload
        .get(field)
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0)
}

/// The client's completion ceiling as the accounting reads it: capped, so it
/// sizes a hold or a bill but never without bound. Routing reads the raw
/// figure (`estimate_request_tokens`): a target whose window cannot hold what
/// the client asked for must still be demoted.
fn client_ceiling(payload: &serde_json::Value, field: &str) -> Option<u64> {
    positive_int(payload, field).map(|n| n.min(MAX_CLIENT_COMPLETION_TOKENS))
}

/// `estimate_request_tokens`: the prompt plus the completion the client
/// explicitly reserved (no default: guessing would rule out targets over a
/// request that might well have fit). Reads both surfaces — `messages` /
/// `max_tokens` and the Responses `input` / `instructions` /
/// `max_output_tokens` — so the context demotion sees a Responses request
/// as the TPM reserve and the budget hold already do.
pub fn estimate_request_tokens(payload: &serde_json::Value) -> u64 {
    let reserved = positive_int(payload, "max_completion_tokens")
        .or_else(|| positive_int(payload, "max_tokens"))
        .or_else(|| positive_int(payload, "max_output_tokens"))
        .unwrap_or(0);
    estimate_prompt_tokens(payload)
        .saturating_add(estimate_input_tokens(payload))
        .saturating_add(reserved)
}

/// The Messages surface's figure for the same demotion: its own prompt
/// estimate (system prompt, tool inputs and results included) plus the
/// `max_tokens` the client named. The chat estimator reads neither the
/// top-level `system` nor a `tool_use` input, so sized from it a tool-heavy
/// Messages request could lead with a target whose window cannot hold it —
/// and a context-length 4xx is terminal, with no fallback to the larger one.
pub fn estimate_messages_request_tokens(payload: &serde_json::Value) -> u64 {
    estimate_messages_tokens(payload)
        .saturating_add(positive_int(payload, "max_tokens").unwrap_or(0))
}

/// The request's completion ceiling, else the
/// deployment default.
/// Every completion ceiling the client named, in the precedence order the
/// estimate reads them. A target can drop a field before dispatch, and a
/// client that named several keeps whichever survives — so the whole list
/// travels, not just the first entry.
pub fn completion_ceilings(payload: &serde_json::Value) -> Vec<(&'static str, i64)> {
    ["max_completion_tokens", "max_tokens", "max_output_tokens"]
        .into_iter()
        .filter_map(|field| client_ceiling(payload, field).map(|n| (field, n as i64)))
        .collect()
}

pub fn completion_estimate(payload: &serde_json::Value, default_completion: u64) -> u64 {
    client_ceiling(payload, "max_completion_tokens")
        .or_else(|| client_ceiling(payload, "max_tokens"))
        .or_else(|| client_ceiling(payload, "max_output_tokens"))
        .unwrap_or(default_completion)
}

/// The raw-body prompt estimate, body length / 4: one of the two upper
/// bounds a budget hold is sized from, the other being the semantic count.
pub fn body_prompt_tokens(body_len: usize) -> u64 {
    (body_len as u64).div_ceil(CHARS_PER_TOKEN)
}

/// `estimate_max_cost`: what a request of `total_tokens` could cost at
/// most over every candidate — every token priced at the dearest rate of
/// the dearest candidate, the per-kind rates included (a cache write at
/// 1.25× input or reasoning above plain output is the dearest a token can
/// settle at). Sizes a budget hold, never bills: an under-estimate would
/// not close the concurrency window the hold exists to close.
pub fn estimate_max_cost(targets: &[&Target], total_tokens: u64) -> f64 {
    let price = targets
        .iter()
        .flat_map(|t| {
            [
                t.input_price,
                t.output_price,
                t.cached_input_price,
                t.cache_write_price,
                t.reasoning_output_price,
            ]
        })
        .flatten()
        .fold(0.0, f64::max);
    total_tokens as f64 / 1e6 * price
}

fn has_image_part(content: Option<&serde_json::Value>) -> bool {
    content.and_then(|c| c.as_array()).is_some_and(|parts| {
        parts.iter().any(|p| {
            matches!(
                p.get("type").and_then(|t| t.as_str()),
                Some("image_url") | Some("input_image") | Some("image")
            )
        })
    })
}

/// `required_capabilities`: `tools` for a non-empty tools list, `vision`
/// for an image part in `messages`/`input`, `json_schema` for strict
/// schema-constrained output. A Responses request carries the schema in
/// `text.format` rather than the chat `response_format`; both spellings are
/// recognized before the request is translated, so capability ordering sees
/// the same requirement whichever target shape it later dispatches.
pub fn required_capabilities(payload: &serde_json::Value) -> Vec<&'static str> {
    let mut required = Vec::new();
    if payload
        .get("tools")
        .and_then(|t| t.as_array())
        .is_some_and(|t| !t.is_empty())
    {
        required.push("tools");
    }
    for field in ["messages", "input"] {
        let entries = payload.get(field).and_then(|e| e.as_array());
        if entries.is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.is_object() && has_image_part(e.get("content")))
        }) {
            required.push("vision");
            break;
        }
    }
    let strict_schema = payload
        .get("response_format")
        .and_then(|f| f.get("type"))
        .and_then(|t| t.as_str())
        == Some("json_schema")
        // A Responses request names it `text.format` (the translation to the
        // chat `response_format` runs per target, after this ordering).
        || payload
            .get("text")
            .and_then(|t| t.get("format"))
            .and_then(|f| f.get("type"))
            .and_then(|t| t.as_str())
            == Some("json_schema");
    if strict_schema {
        required.push("json_schema");
    }
    required
}

/// Case-insensitive, tolerating one name extending the
/// other across a separator boundary (`gpt-4o` → `gpt-4o-2024-05-13`,
/// `llama3` → `llama3:latest`).
pub fn model_diverges(expected: &str, got: &str) -> bool {
    let e = expected.to_lowercase();
    let g = got.to_lowercase();
    if e == g {
        return false;
    }
    let (longer, shorter) = if g.chars().count() > e.chars().count() {
        (g.as_str(), e.as_str())
    } else {
        (e.as_str(), g.as_str())
    };
    match longer
        .strip_prefix(shorter)
        .and_then(|rest| rest.chars().next())
    {
        Some(c) => !"-.:@/ ".contains(c),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::config::{DpConfig, Protocol};

    fn target(id: &str, provider_type: &str) -> Target {
        Target {
            provider_id: id.to_owned(),
            base_url: format!("http://{id}"),
            upstream_model: "up".to_owned(),
            region: "eu".to_owned(),
            provider_type: provider_type.to_owned(),
            protocol: Protocol::OpenAi,
            api_key: None,
            aws_region: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            aws_session_token: None,
            azure_tenant_id: None,
            azure_client_id: None,
            azure_client_secret: None,
            azure_authority_host: None,
            google_service_account_json: None,
            input_price: None,
            output_price: None,
            cached_input_price: None,
            cache_write_price: None,
            reasoning_output_price: None,
            reference_input_price: None,
            reference_output_price: None,
            cache_ratio: 1.0,
            parameter_drop: vec![],
            parameter_override: serde_json::Map::new(),
            weight: 1,
            max_concurrency: None,
            first_byte_timeout_secs: None,
            read_timeout_secs: None,
            degraded_after_secs: None,
            context_length: None,
            max_output_tokens: None,
            capabilities: vec![],
            decision_option: None,
        }
    }

    fn model(strategy: Strategy, fallback: bool) -> ModelCfg {
        ModelCfg {
            direct: false,
            description: None,
            fallback,
            strategy,
            local_first: false,
            session_affinity: false,
            decision: None,
            targets: vec![],
        }
    }

    fn ids(routes: &[&Target]) -> Vec<String> {
        routes.iter().map(|t| t.provider_id.clone()).collect()
    }

    fn quiet<'a>(inflight: &'a HashMap<String, u32>) -> Signals<'a> {
        Signals {
            inflight,
            degraded: &|_, _| 0.0,
        }
    }

    #[test]
    fn balanced_leads_with_the_least_busy_and_rotates_ties() {
        let (a, b, c) = (
            target("a", "cloud"),
            target("b", "cloud"),
            target("c", "cloud"),
        );
        let idle = HashMap::new();
        let mut cursor = 0;
        let balanced = model(Strategy::Balanced, true);
        let mut order = |model: &ModelCfg, inflight: &HashMap<String, u32>| {
            ids(&order_candidates(
                model,
                vec![&a, &b, &c],
                None,
                &quiet(inflight),
                &mut cursor,
            ))
        };
        assert_eq!(order(&balanced, &idle), ["a", "b", "c"]);
        assert_eq!(order(&balanced, &idle), ["b", "c", "a"]);
        // Load outranks the rotation, which would have led with c.
        let busy = HashMap::from([("c".to_owned(), 3), ("a".to_owned(), 1)]);
        assert_eq!(order(&balanced, &busy), ["b", "a", "c"]);
        // Without fallback it still spreads: one target per request, rotating.
        let single = model(Strategy::Balanced, false);
        assert_eq!(order(&single, &idle), ["a"]);
        assert_eq!(order(&single, &idle), ["b"]);
        assert_eq!(ids(&targets_of(&single, vec![&a, &b])), ["a", "b"]);
    }

    #[test]
    fn priority_keeps_config_order_whatever_the_load_or_session() {
        let (a, b) = (target("a", "cloud"), target("b", "cloud"));
        let busy = HashMap::from([("b".to_owned(), 3)]);
        let mut cursor = 7;
        let mut prio = model(Strategy::Priority, true);
        prio.session_affinity = true;
        for session in [None, Some("session-1"), Some("session-2"), Some("s3")] {
            assert_eq!(session_pin(&prio, session), None);
            let ordered =
                order_candidates(&prio, vec![&b, &a], session, &quiet(&busy), &mut cursor);
            assert_eq!(ids(&ordered), ["b", "a"]);
        }
        assert_eq!(cursor, 7);
        prio.fallback = false;
        assert_eq!(ids(&targets_of(&prio, vec![&b, &a])), ["b"]);
    }

    #[test]
    fn affinity_splits_sessions_by_weight() {
        let mut heavy = target("heavy", "cloud");
        heavy.weight = 95;
        let mut light = target("light", "cloud");
        light.weight = 5;
        let mut weighted = model(Strategy::Weighted, true);
        weighted.session_affinity = true;
        let inflight = HashMap::new();
        let lead = |session: &str| {
            let ordered = order_candidates(
                &weighted,
                vec![&heavy, &light],
                Some(session),
                &quiet(&inflight),
                &mut 0,
            );
            assert_eq!(ordered.len(), 2);
            ordered[0].provider_id.clone()
        };
        let mut light_leads = 0;
        for i in 0..2000 {
            let session = format!("session-{i}");
            let leader = lead(&session);
            assert_eq!(leader, lead(&session), "{session} moved");
            light_leads += usize::from(leader == "light");
        }
        assert!((50..=150).contains(&light_leads), "{light_leads}/2000");
    }

    #[test]
    fn weighted_draw_covers_every_target_and_leads_by_weight() {
        let mut heavy = target("heavy", "cloud");
        heavy.weight = 9;
        let light = target("light", "cloud");
        let inflight = HashMap::new();
        let weighted = model(Strategy::Weighted, true);
        let mut heavy_leads = 0;
        for _ in 0..200 {
            let mut cursor = 0;
            let ordered = order_candidates(
                &weighted,
                vec![&light, &heavy],
                None,
                &quiet(&inflight),
                &mut cursor,
            );
            assert_eq!(ordered.len(), 2);
            if ordered[0].provider_id == "heavy" {
                heavy_leads += 1;
            }
        }
        assert!(heavy_leads > 140, "heavy led {heavy_leads}/200");
    }

    #[test]
    fn a_decision_alias_keeps_every_target_until_it_is_decided() {
        let (a, b) = (target("a", "local"), target("b", "cloud"));
        let inflight = HashMap::new();
        let decided = model(Strategy::Decision, false);
        let ordered = order_candidates(&decided, vec![&a, &b], None, &quiet(&inflight), &mut 0);
        assert_eq!(ids(&ordered), ["a", "b"]);
        assert_eq!(ids(&targets_of(&decided, vec![&a, &b])), ["a", "b"]);
    }

    #[test]
    fn local_first_tiers_and_session_affinity() {
        let (l1, l2, c1) = (
            target("l1", "local"),
            target("l2", "local"),
            target("c1", "cloud"),
        );
        let inflight = HashMap::new();
        let mut m = model(Strategy::Balanced, true);
        m.local_first = true;
        let mut cursor = 1;
        // Only the local tier rotates; cloud stays behind as overflow.
        assert_eq!(
            ids(&order_candidates(
                &m,
                vec![&c1, &l1, &l2],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["l2", "l1", "c1"]
        );
        let mut pinned = model(Strategy::Balanced, true);
        pinned.session_affinity = true;
        let (a, b, c) = (
            target("a", "cloud"),
            target("b", "cloud"),
            target("c", "cloud"),
        );
        let mut cursor = 0;
        let first = ids(&order_candidates(
            &pinned,
            vec![&a, &b, &c],
            Some("session-1"),
            &quiet(&inflight),
            &mut cursor,
        ));
        let again = ids(&order_candidates(
            &pinned,
            vec![&a, &b, &c],
            Some("session-1"),
            &quiet(&inflight),
            &mut cursor,
        ));
        assert_eq!(first, again, "a session pins the same leader every time");
        assert_eq!(cursor, 0, "affinity supersedes rotation");
        // Listing the targets in another order moves nothing.
        let relisted = ids(&order_candidates(
            &pinned,
            vec![&c, &a, &b],
            Some("session-1"),
            &quiet(&inflight),
            &mut cursor,
        ));
        assert_eq!(first, relisted);
    }

    /// The leader of each of 4000 sessions over `targets`.
    fn session_leaders(targets: &[&Target]) -> Vec<String> {
        (0..4000)
            .map(|i| {
                affinity_order(&format!("session-{i}"), targets.to_vec())[0]
                    .provider_id
                    .clone()
            })
            .collect()
    }

    #[test]
    fn changing_the_targets_moves_only_the_sessions_it_must() {
        let (a, b, c, d) = (
            target("a", "cloud"),
            target("b", "cloud"),
            target("c", "cloud"),
            target("d", "cloud"),
        );
        let three = session_leaders(&[&a, &b, &c]);
        let four = session_leaders(&[&a, &b, &c, &d]);
        for id in ["a", "b", "c", "d"] {
            let led = four.iter().filter(|l| *l == id).count();
            assert!((850..=1150).contains(&led), "{id} led {led}/4000");
        }
        // Adding d moves the quarter it now leads and nobody else; read the
        // other way round, removing d moves only the sessions it led.
        for (before, after) in three.iter().zip(&four) {
            assert!(before == after || after == "d", "{before} -> {after}");
        }
        // The sessions of a removed target spread over all the others.
        for id in ["a", "b", "c"] {
            let taken = three
                .iter()
                .zip(&four)
                .filter(|(before, after)| *before == id && *after == "d")
                .count();
            assert!((250..=420).contains(&taken), "{id} takes {taken} of d's");
        }
        // Raising a weight only pulls sessions towards that target.
        let mut heavy = target("a", "cloud");
        heavy.weight = 2;
        let raised = session_leaders(&[&heavy, &b, &c]);
        for (before, after) in three.iter().zip(&raised) {
            assert!(before == after || after == "a", "{before} -> {after}");
        }
        let led = raised.iter().filter(|l| *l == "a").count();
        assert!((1850..=2150).contains(&led), "a led {led}/4000 at 2:1:1");
    }

    #[test]
    fn entries_for_the_same_upstream_model_each_get_their_share() {
        let (a, twin, b) = (
            target("a", "cloud"),
            target("a", "cloud"),
            target("b", "cloud"),
        );
        let led = session_leaders(&[&a, &twin, &b])
            .iter()
            .filter(|l| *l == "b")
            .count();
        assert!((1180..=1490).contains(&led), "b led {led}/4000");
    }

    /// Every pod, whatever its version, must agree on the hash. Reference
    /// value from an independent BLAKE2b (Python's hashlib, digest size 8).
    #[test]
    fn the_affinity_hash_is_pinned() {
        let mut a = target("a", "cloud");
        a.upstream_model = "m".into();
        assert_eq!(affinity_hash("session-1", &a, 0), 0x7c4d7d5d4058ea4a);
    }

    #[test]
    fn demotions_reorder_and_never_drop() {
        let inflight = HashMap::new();
        let mut slow = target("slow", "cloud");
        slow.degraded_after_secs = Some(1.0);
        let fast = target("fast", "cloud");
        let signals = Signals {
            inflight: &inflight,
            degraded: &|id, threshold| {
                if id == "slow" && threshold.is_some() {
                    4.0
                } else {
                    0.0
                }
            },
        };
        assert_eq!(
            ids(&order_by_health(vec![&slow, &fast], &signals, false)),
            ["fast", "slow"]
        );
        // The pin survives a filter only while its target still leads.
        assert!(still_leads(Some(&slow), &[&slow, &fast]));
        assert!(!still_leads(Some(&slow), &[&fast]));
        assert!(!still_leads(None, &[&slow, &fast]));
        // A pinned leader stays put however slow; a pinned follower does not.
        assert_eq!(
            ids(&order_by_health(vec![&slow, &fast], &signals, true)),
            ["slow", "fast"]
        );
        assert_eq!(
            ids(&order_by_health(vec![&fast, &slow], &signals, true)),
            ["fast", "slow"]
        );

        let mut small = target("small", "cloud");
        small.context_length = Some(100);
        let mut mid = target("mid", "cloud");
        mid.context_length = Some(500);
        let unknown = target("unknown", "cloud");
        assert_eq!(
            ids(&order_by_context(vec![&small, &mid, &unknown], 800)),
            ["unknown", "mid", "small"]
        );
        assert_eq!(
            ids(&order_by_context(vec![&small, &mid], 0)),
            ["small", "mid"]
        );

        let mut tools_only = target("tools", "cloud");
        tools_only.capabilities = vec!["tools".to_owned()];
        let mut both = target("both", "cloud");
        both.capabilities = vec!["tools".to_owned(), "vision".to_owned()];
        let undeclared = target("undeclared", "cloud");
        assert_eq!(
            ids(&order_by_capabilities(
                vec![&tools_only, &undeclared, &both],
                &["tools", "vision"]
            )),
            ["undeclared", "both", "tools"]
        );
        assert_eq!(
            ids(&order_by_capabilities(vec![&tools_only, &both], &[])),
            ["tools", "both"]
        );
    }

    #[test]
    fn a_responses_request_is_estimated_from_its_own_fields() {
        let body = serde_json::json!({
            "model": "m",
            "instructions": "x".repeat(400),
            "input": "y".repeat(800),
            "max_output_tokens": 50
        });
        assert_eq!(estimate_request_tokens(&body), 100 + 200 + 50);
        let chat = serde_json::json!({
            "messages": [{"role": "user", "content": "z".repeat(400)}],
            "max_tokens": 10,
            "max_output_tokens": 999
        });
        assert_eq!(estimate_request_tokens(&chat), 100 + 10);
    }

    #[test]
    fn max_cost_prices_every_token_at_the_dearest_side() {
        let mut cheap = target("a", "eu");
        cheap.input_price = Some(1.0);
        cheap.output_price = Some(2.0);
        let mut dear = target("b", "eu");
        dear.input_price = Some(5.0);
        dear.output_price = None;
        assert_eq!(estimate_max_cost(&[&cheap, &dear], 1_000_000), 5.0);
        assert_eq!(estimate_max_cost(&[&cheap], 500_000), 1.0);
        assert_eq!(estimate_max_cost(&[], 500_000), 0.0);
        // A per-kind rate above both sides is the dearest a token can
        // settle at, so the hold is sized from it.
        cheap.cache_write_price = Some(2.5);
        cheap.reasoning_output_price = Some(8.0);
        assert_eq!(estimate_max_cost(&[&cheap, &dear], 1_000_000), 8.0);
    }

    #[test]
    fn request_estimates_match_the_gateway_rules() {
        let body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "hello world"},
                {"role": "user", "content": [{"type": "text", "text": "abcd"}, {"type": "image_url"}]},
                {"role": "assistant", "content": null,
                 "tool_calls": [{"function": {"name": "fn", "arguments": "{\"a\":1}"}}]}
            ],
            "max_tokens": 50
        });
        // 11 + 4 + (2 + 7) = 24 chars -> 6 tokens, plus the reserved 50.
        assert_eq!(estimate_prompt_tokens(&body), 6);
        assert_eq!(estimate_request_tokens(&body), 56);
        assert_eq!(completion_estimate(&body, 1024), 50);
        let bare = serde_json::json!({"messages": []});
        assert_eq!(completion_estimate(&bare, 1024), 1024);
        assert_eq!(
            body_prompt_tokens(9) + completion_estimate(&bare, 1024),
            3 + 1024
        );
        assert_eq!(required_capabilities(&body), ["vision"]);
        let tooled = serde_json::json!({
            "tools": [{"type": "function", "function": {"name": "f"}}],
            "response_format": {"type": "json_schema"},
            "input": [{"role": "user", "content": [{"type": "input_image"}]}]
        });
        assert_eq!(
            required_capabilities(&tooled),
            ["tools", "vision", "json_schema"]
        );
        assert!(estimate_prompt_tokens(&tooled) > 0);
        // A Responses request carries the strict schema in `text.format`;
        // the requirement must be seen before the chat translation runs.
        let responses_schema = serde_json::json!({
            "input": [{"role": "user", "content": "hi"}],
            "text": {"format": {"type": "json_schema", "name": "answer",
                                "schema": {"type": "object"}}}
        });
        assert_eq!(required_capabilities(&responses_schema), ["json_schema"]);
        let plain_text = serde_json::json!({
            "input": [{"role": "user", "content": "hi"}],
            "text": {"format": {"type": "text"}}
        });
        assert!(required_capabilities(&plain_text).is_empty());
    }

    #[test]
    fn the_input_field_estimates_where_messages_would_read_nothing() {
        // The chat estimator reads `messages`, which the Responses and
        // embeddings surfaces do not send. Sized from it alone they estimate
        // at zero, so anything built on the estimate — the TPM reservation,
        // the figure billed when an upstream reports no usage — is built on
        // nothing.
        let responses = serde_json::json!({"model": "m", "input": "hello there"});
        assert_eq!(estimate_prompt_tokens(&responses), 0);
        assert_eq!(estimate_input_tokens(&responses), 3); // 11 chars

        // A parts list counts its text, like a chat content list.
        let parts = serde_json::json!({"input": [
            {"role": "user", "content": [{"type": "input_text", "text": "12345678"}]}
        ]});
        assert_eq!(estimate_input_tokens(&parts), 2);

        // An embeddings batch counts every string.
        let batch = serde_json::json!({"input": ["1234", "5678"]});
        assert_eq!(estimate_input_tokens(&batch), 2);

        // A chat body has no `input` at all, so nothing is double counted.
        assert_eq!(
            estimate_input_tokens(&serde_json::json!({"messages": [{"content": "x"}]})),
            0
        );

        // Responses can put most of the prompt in `instructions`, with or
        // without an `input` beside it.
        let instructed = serde_json::json!({"input": "hi", "instructions": "12345678"});
        assert_eq!(estimate_input_tokens(&instructed), 3); // 2 + 8 chars
        let bare = serde_json::json!({"instructions": "1234"});
        assert_eq!(estimate_input_tokens(&bare), 1);

        // Pre-tokenized embeddings input is counted, not measured: four token
        // ids are four tokens whatever their decimal width.
        let ids = serde_json::json!({"input": [1, 2, 3, 4]});
        assert_eq!(estimate_input_tokens(&ids), 4);
        let wide = serde_json::json!({"input": [100000, 200000, 300000, 400000]});
        assert_eq!(estimate_input_tokens(&wide), 4);
        let batched = serde_json::json!({"input": [[1, 2], [3, 4, 5]]});
        assert_eq!(estimate_input_tokens(&batched), 5);

        // A Responses follow-up carries its bulk in a tool result's `output`
        // and a tool call's `arguments`, not in `content`.
        let tool_turn = serde_json::json!({"input": [
            {"type": "function_call", "arguments": "12345678"},
            {"type": "function_call_output", "output": "12345678"},
            {"type": "custom_tool_call", "input": "12345678"}
        ]});
        assert_eq!(estimate_input_tokens(&tool_turn), 6);
    }

    #[test]
    fn model_divergence_tolerates_versioned_variants() {
        assert!(!model_diverges("gpt-4o", "gpt-4o-2024-05-13"));
        assert!(!model_diverges("llama3", "llama3:latest"));
        assert!(!model_diverges("Qwen3-27B", "qwen3-27b"));
        assert!(!model_diverges("gpt-4o-2024-05-13", "gpt-4o"));
        assert!(model_diverges("qwen3.6-27b-mlx", "gemma-4-e4b-it"));
        assert!(model_diverges("gpt-4o", "gpt-4o1"));
    }

    #[test]
    fn snapshot_models_carry_the_policy_the_pipeline_reads() {
        use einfachllm_core::config::testutil::{
            model as model_json, snapshot_json, target as target_json,
        };
        let json = snapshot_json(&format!(
            r#"{{"m": {}}}"#,
            model_json(
                &[target_json("a", "eu", ""), target_json("b", "local", "")],
                ""
            )
            .replace("\"priority\"", "\"balanced\"")
            .replace("\"local_first\": false", "\"local_first\": true")
        ));
        let cfg = DpConfig::from_json(&json).unwrap();
        let m = &cfg.models["m"];
        assert_eq!(m.strategy, Strategy::Balanced);
        assert!(m.local_first);
        let inflight = HashMap::new();
        let mut cursor = 0;
        let ordered = order_candidates(
            m,
            m.targets.iter().collect(),
            None,
            &quiet(&inflight),
            &mut cursor,
        );
        assert_eq!(ids(&ordered), ["b", "a"]); // local tier leads
    }

    #[test]
    fn absurd_client_ceilings_are_capped_for_accounting_but_not_for_routing() {
        for huge in [
            serde_json::json!({"max_tokens": i64::MAX}),
            // Past i64::MAX serde keeps a u64: still a ceiling, not absent.
            serde_json::json!({"max_tokens": u64::MAX}),
            serde_json::json!({"max_tokens": 9_223_372_036_854_775_808u64}),
        ] {
            assert_eq!(completion_estimate(&huge, 16), MAX_CLIENT_COMPLETION_TOKENS);
            assert_eq!(
                completion_ceilings(&huge),
                vec![("max_tokens", MAX_CLIENT_COMPLETION_TOKENS as i64)]
            );
            // The context demotion sees what the client asked for.
            assert!(estimate_request_tokens(&huge) > MAX_CLIENT_COMPLETION_TOKENS);
        }
        assert_eq!(
            completion_estimate(&serde_json::json!({"max_tokens": 0}), 16),
            16
        );
        assert_eq!(
            completion_estimate(&serde_json::json!({"max_tokens": -5}), 16),
            16
        );
    }

    #[test]
    fn messages_estimate_counts_system_blocks_tools_and_results() {
        let body = serde_json::json!({
            "system": "12345678",
            "messages": [
                {"role": "user", "content": "1234"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "1234"},
                    {"type": "tool_use", "id": "t", "name": "f", "input": {"q": "12"}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t", "content": "12345678"}
                ]}
            ],
            "tools": [{"name": "f", "input_schema": {"type": "object"}}]
        });
        // system 8 + user 4 + text 4 + input `{"q":"12"}` 10 + result 8 +
        // the tool definition's rendering (44 chars) = 78 chars → 20 tokens.
        assert_eq!(estimate_messages_tokens(&body), 20);
        let blocks = serde_json::json!({"system": [{"type": "text", "text": "12345678"}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "1234"}]}]});
        assert_eq!(estimate_messages_tokens(&blocks), 3);
        let doc_blocks = serde_json::json!({
            "messages": [{"role": "user", "content": [
                {"type": "document", "title": "1234", "context": "1234",
                 "source": {"type": "text", "media_type": "text/plain", "data": "12345678"}},
                {"type": "document", "title": "1234",
                 "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQ="}}
            ]}]
        });
        // title 4 + context 4 + text data 8 + pdf title 4 = 20 chars → 5 tokens (base64 data ignored).
        assert_eq!(estimate_messages_tokens(&doc_blocks), 5);
        let custom_and_search = serde_json::json!({
            "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "content",
                    "content": [{"type": "text", "text": "12345678"}]}},
                {"type": "search_result", "source": "https://e.x", "title": "1234",
                 "content": [{"type": "text", "text": "1234"}]}
            ]}]
        });
        // custom-content document 8 + search_result title 4 + its text 4 = 16 chars → 4 tokens.
        assert_eq!(estimate_messages_tokens(&custom_and_search), 4);
        assert_eq!(estimate_messages_tokens(&serde_json::json!({})), 0);
    }

    #[test]
    fn messages_request_estimate_adds_the_named_ceiling() {
        let body = serde_json::json!({"system": "12345678", "max_tokens": 50,
            "messages": [{"role": "user", "content": "1234"}]});
        // 12 chars → 3 tokens, plus the 50 the client reserved.
        assert_eq!(estimate_messages_request_tokens(&body), 53);
        let unbounded = serde_json::json!({"messages": [{"role": "user", "content": "1234"}]});
        assert_eq!(estimate_messages_request_tokens(&unbounded), 1);
    }

    #[test]
    fn anthropic_image_blocks_require_vision() {
        let body = serde_json::json!({"messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AA=="}}
        ]}]});
        assert_eq!(required_capabilities(&body), vec!["vision"]);
    }
}
