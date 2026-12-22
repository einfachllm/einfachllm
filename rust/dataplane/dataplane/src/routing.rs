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
    /// Time-to-first-byte estimate per provider, `None` = not enough fresh
    /// evidence to rank (unknown leads).
    pub latency: &'a dyn Fn(&str) -> Option<f64>,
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

/// Cheapest first by `input + output`, a missing side counting as 0 exactly
/// as billing reads it; a wholly unpriced local target sorts as free, a
/// wholly unpriced cloud target last.
fn price_key(t: &Target) -> (u8, f64) {
    match (t.input_price, t.output_price) {
        (None, None) if t.provider_type == "local" => (0, 0.0),
        (None, None) => (1, 0.0),
        (i, o) => (0, i.unwrap_or(0.0) + o.unwrap_or(0.0)),
    }
}

/// Session affinity: BLAKE2b (digest 8) of the session id, big-endian, mod
/// the tier size. Nothing pod-local goes in, so every pod running the same
/// config pins a session to the same target.
fn affinity_index(session: &str, len: usize) -> usize {
    let mut hasher = Blake2b::<U8>::new();
    hasher.update(session.as_bytes());
    let digest: [u8; 8] = hasher.finalize().into();
    (u64::from_be_bytes(digest) % len as u64) as usize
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

/// `Router._order`: one tier, by strategy. `rotate` is round-robin's
/// per-request rotation (only with `fallback`), `pin` the session id.
#[allow(clippy::too_many_arguments)]
fn order_tier<'a>(
    tier: Vec<&'a Target>,
    strategy: Strategy,
    rotate: bool,
    pin: Option<&str>,
    signals: &Signals,
    cursor: &mut u64,
) -> Vec<&'a Target> {
    if let Some(pin) = pin {
        if tier.len() > 1 {
            let mut routes = tier;
            let idx = affinity_index(pin, routes.len());
            routes.rotate_left(idx);
            return routes;
        }
    }
    match strategy {
        Strategy::Weighted => weighted_order(tier),
        Strategy::LeastBusy => {
            let mut routes = tier;
            routes.sort_by_key(|t| signals.inflight.get(&t.provider_id).copied().unwrap_or(0));
            routes
        }
        Strategy::Cost => {
            let mut routes = tier;
            routes.sort_by(|a, b| {
                price_key(a)
                    .partial_cmp(&price_key(b))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            routes
        }
        Strategy::Latency => {
            // Unknown leads (a new target must get measured), known fastest first.
            let mut unknown = Vec::new();
            let mut known: Vec<(f64, &Target)> = Vec::new();
            for t in tier {
                match (signals.latency)(&t.provider_id) {
                    None => unknown.push(t),
                    Some(secs) => known.push((secs, t)),
                }
            }
            if known.is_empty() {
                return unknown;
            }
            known.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            unknown.extend(known.into_iter().map(|(_, t)| t));
            unknown
        }
        // A decision alias starts from config order: the decision model is
        // asked once guardrails have run (`proxy::decide`).
        Strategy::RoundRobin | Strategy::Priority | Strategy::Decision => {
            let mut routes = tier;
            if rotate && routes.len() > 1 {
                let idx = (*cursor % routes.len() as u64) as usize;
                *cursor += 1;
                routes.rotate_left(idx);
            }
            routes
        }
    }
}

/// `Router.resolve_candidates` after eligibility: strategy (within
/// local-first tiers), then `fallback: false` narrows to the leader — except
/// for `Strategy::Decision`, whose leader is not known yet: the caller
/// narrows once it is.
/// `cursor` is the alias's round-robin counter.
pub fn order_candidates<'a>(
    model: &ModelCfg,
    eligible: Vec<&'a Target>,
    session_id: Option<&str>,
    signals: &Signals,
    cursor: &mut u64,
) -> Vec<&'a Target> {
    let rotate = model.strategy == Strategy::RoundRobin && model.fallback;
    let pin = if model.session_affinity {
        session_id
    } else {
        None
    };
    let mut ordered = if model.local_first {
        let (local, cloud): (Vec<&Target>, Vec<&Target>) = eligible
            .into_iter()
            .partition(|t| t.provider_type == "local");
        let mut ordered = order_tier(local, model.strategy, rotate, pin, signals, cursor);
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
        order_tier(eligible, model.strategy, rotate, pin, signals, cursor)
    };
    if !model.fallback && model.strategy != Strategy::Decision {
        ordered.truncate(1);
    }
    ordered
}

/// `Router.targets_of` after eligibility, read-only: every target `model` can
/// ever be served by. No cursor advance and no live-signal draw — the read the
/// feature endpoints' ceiling re-check asks, where a mutating resolve would
/// rotate load-balancing state for a request that never dispatches.
/// `eligible` arrives region-filtered; which ceiling filtered it is the
/// caller's choice (the ceiling re-check lifts the caller's own and keeps the
/// alias's). Session affinity counts through its *policy*: an affinity alias
/// can lead any eligible target, so narrowing never applies.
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
    // `Router._leader_is_fixed`: config alone picks the leader for priority,
    // round_robin (its rotation needs fallback) and cost; weighted draws per
    // request, least_busy and latency rank on live signals, decision asks a
    // model, session affinity hashes the caller — under those, any eligible
    // target can lead.
    let fixed = !model.session_affinity
        && matches!(
            model.strategy,
            Strategy::Priority | Strategy::RoundRobin | Strategy::Cost
        );
    if !fixed {
        return eligible;
    }
    // Pure leader pick, reusing the real ordering rather than restating the
    // policy: config order (priority / non-rotating round_robin) or the
    // cheapest first (cost), then the one target a no-fallback alias serves.
    let mut leader = eligible;
    if model.strategy == Strategy::Cost {
        leader.sort_by(|a, b| {
            price_key(a)
                .partial_cmp(&price_key(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    leader.truncate(1);
    leader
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
        other => other.to_string().chars().count() as u64,
    }
}

/// `_content_len`: a string's length, or the summed `text` of a parts list.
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
        for tool in tools.iter().filter_map(|t| t.as_object()) {
            let schema = tool
                .get("function")
                .filter(|f| !f.is_null())
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Object(tool.clone()));
            // `json_spaced`, not serde's compact form: `", "` / `": "` separators and
            // `ensure_ascii`, or every space-separated key and non-ASCII
            // character undercounts against the gateway.
            chars += einfachllm_core::textfmt::json_spaced(&schema)
                .chars()
                .count() as u64;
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

/// `_completion_estimate`: the request's completion ceiling, else the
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

/// `_model_diverges`: case-insensitive, tolerating one name extending the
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
            latency: &|_| None,
            degraded: &|_, _| 0.0,
        }
    }

    #[test]
    fn round_robin_rotates_only_with_fallback_and_priority_never() {
        let (a, b, c) = (
            target("a", "cloud"),
            target("b", "cloud"),
            target("c", "cloud"),
        );
        let inflight = HashMap::new();
        let mut cursor = 0;
        let rr = model(Strategy::RoundRobin, true);
        assert_eq!(
            ids(&order_candidates(
                &rr,
                vec![&a, &b, &c],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["a", "b", "c"]
        );
        assert_eq!(
            ids(&order_candidates(
                &rr,
                vec![&a, &b, &c],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["b", "c", "a"]
        );
        // No fallback: round_robin keeps the first eligible target, always.
        let single = model(Strategy::RoundRobin, false);
        let mut cursor = 5;
        assert_eq!(
            ids(&order_candidates(
                &single,
                vec![&a, &b],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["a"]
        );
        let prio = model(Strategy::Priority, true);
        let mut cursor = 7;
        assert_eq!(
            ids(&order_candidates(
                &prio,
                vec![&b, &a],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["b", "a"]
        );
        assert_eq!(cursor, 7);
    }

    #[test]
    fn cost_least_busy_and_latency_order_by_their_signal() {
        let mut cheap = target("cheap", "cloud");
        cheap.input_price = Some(1.0);
        cheap.output_price = Some(1.0);
        let mut dear = target("dear", "cloud");
        dear.input_price = Some(5.0);
        dear.output_price = Some(5.0);
        let free_local = target("local", "local");
        let unpriced_cloud = target("unknown", "cloud");
        let inflight = HashMap::new();
        let mut cursor = 0;
        let cost = model(Strategy::Cost, true);
        let ordered = order_candidates(
            &cost,
            vec![&dear, &unpriced_cloud, &cheap, &free_local],
            None,
            &quiet(&inflight),
            &mut cursor,
        );
        // Unpriced local sorts as free (ties keep config order), unpriced cloud last.
        assert_eq!(ids(&ordered), ["local", "cheap", "dear", "unknown"]);
        // No fallback + cost: the cheapest eligible target alone.
        let pick = model(Strategy::Cost, false);
        assert_eq!(
            ids(&order_candidates(
                &pick,
                vec![&dear, &cheap],
                None,
                &quiet(&inflight),
                &mut cursor
            )),
            ["cheap"]
        );

        let (a, b) = (target("a", "cloud"), target("b", "cloud"));
        let mut busy = HashMap::new();
        busy.insert("a".to_owned(), 3);
        let least = model(Strategy::LeastBusy, true);
        assert_eq!(
            ids(&order_candidates(
                &least,
                vec![&a, &b],
                None,
                &quiet(&busy),
                &mut cursor
            )),
            ["b", "a"]
        );

        let latency = model(Strategy::Latency, true);
        let signals = Signals {
            inflight: &inflight,
            latency: &|id| match id {
                "a" => Some(0.9),
                "b" => Some(0.2),
                _ => None,
            },
            degraded: &|_, _| 0.0,
        };
        let c = target("c", "cloud");
        // Unknown leads, then fastest first.
        assert_eq!(
            ids(&order_candidates(
                &latency,
                vec![&a, &b, &c],
                None,
                &signals,
                &mut cursor
            )),
            ["c", "b", "a"]
        );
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
        let mut m = model(Strategy::RoundRobin, true);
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
        let mut pinned = model(Strategy::RoundRobin, true);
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
        // The pinned leader is followed by the rest in config order.
        let idx = ["a", "b", "c"].iter().position(|x| *x == first[0]).unwrap();
        let expected: Vec<String> = ["a", "b", "c"]
            .iter()
            .cycle()
            .skip(idx)
            .take(3)
            .map(|s| s.to_string())
            .collect();
        assert_eq!(first, expected);
        // The router's own hash: blake2b(b"session-1", digest_size=8) big-endian mod 3.
        assert_eq!(
            affinity_index("session-1", 3),
            reference_affinity("session-1", 3)
        );
    }

    /// Reference value from an independent BLAKE2b (digest size 8) for
    /// "session-1": 0xae49bd2cd463e7ac.
    fn reference_affinity(session: &str, len: usize) -> usize {
        assert_eq!(session, "session-1");
        (0xae49bd2cd463e7acu64 % len as u64) as usize
    }

    #[test]
    fn demotions_reorder_and_never_drop() {
        let inflight = HashMap::new();
        let mut slow = target("slow", "cloud");
        slow.degraded_after_secs = Some(1.0);
        let fast = target("fast", "cloud");
        let signals = Signals {
            inflight: &inflight,
            latency: &|_| None,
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
    fn a_half_priced_target_ranks_by_the_side_it_names() {
        let inflight = HashMap::new();
        let signals = Signals {
            inflight: &inflight,
            latency: &|_| None,
            degraded: &|_, _| 0.0,
        };
        let mut dear = target("dear", "cloud");
        dear.input_price = Some(5.0);
        dear.output_price = Some(5.0);
        let mut half = target("half", "cloud");
        half.input_price = Some(0.5);
        let unpriced = target("unpriced", "cloud");
        let mut model = model(Strategy::Cost, true);
        model.local_first = false;
        let mut cursor = 0;
        assert_eq!(
            ids(&order_candidates(
                &model,
                vec![&unpriced, &dear, &half],
                None,
                &signals,
                &mut cursor
            )),
            ["half", "dear", "unpriced"]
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
            .replace("\"priority\"", "\"least_busy\"")
            .replace("\"local_first\": false", "\"local_first\": true")
        ));
        let cfg = DpConfig::from_json(&json).unwrap();
        let m = &cfg.models["m"];
        assert_eq!(m.strategy, Strategy::LeastBusy);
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
