//! Usage metering with write-behind batching, plus the soft budget check.
//!
//! Handlers enqueue a `UsageEvent` per completed request (success or upstream
//! error) on a bounded channel (`QUEUE_CAPACITY`, 65,536 events; a full queue
//! drops the row and counts it); a background flusher batches them and, in
//! one transaction, inserts the `usage_logs` rows and bumps the denormalized
//! `spend` counters on `api_keys` / `teams` / `organizations` — the same
//! canonical-spend-in-DB model as `einfachllm.usage`. Decoupling the write
//! from the request means DB write load scales with the flush interval, not
//! the request rate.
//!
//! Budgets are enforced softly (like `BudgetTracker`): fresh persisted spend
//! plus this process's not-yet-flushed deltas plus its live *holds* — the
//! worst-case cost of every request still in flight (`reserve`), checked
//! before dispatch. A hold is an RAII guard: it is released when the request
//! settles (the real cost enters the unflushed delta) or fails, and swept
//! after `budget_hold_secs` if the request outlives that, so a burst of
//! concurrent requests on a nearly exhausted key cannot all read the same
//! pre-request spend and all pass.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};

use crate::auth::{Db, Principal};
use crate::limits::cost::{BudgetReading, BudgetScope, ScopedCostExceeded};

/// One fallback candidate a dispatch walked past before the target that
/// served (`usage_logs.tried_targets`). When nothing served, the list
/// names every candidate that was tried.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct TriedTarget {
    pub provider_id: String,
    pub upstream_model: String,
    pub status: u16,
}

#[derive(Clone)]
pub struct UsageEvent {
    pub key_id: String,
    pub request_id: String,
    pub team_id: String,
    pub org_id: Option<String>,
    pub user_id: String,
    pub model: String,
    pub provider_id: Option<String>,
    pub upstream_model: Option<String>,
    /// The gateway's `ProviderType` of the serving target: `local` | `cloud`.
    /// The local-savings aggregates filter on this column, so a row without
    /// it drops out of those views.
    pub provider_type: Option<String>,
    /// Wire protocol of the serving target (`usage_logs.protocol`); `None`
    /// when no target was reached — the gateway writes NULL there too.
    pub protocol: Option<&'static str>,
    pub status: &'static str, // "success" | "error"
    pub status_code: Option<i64>,
    pub stream: bool,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cached_tokens: i64,
    /// Anthropic cache-creation tokens (a subset of `tokens_in`); OpenAI-style
    /// upstreams report no cache write, so 0 there — like `UsageSummary`.
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost: f64,
    /// Cloud-equivalent cost from the model's `reference_*_price`;
    /// `None` when no reference price is authored (not the same as 0).
    pub reference_cost: Option<f64>,
    /// The cost receipt: the per-1M-token prices and the cache ratio
    /// this row's cost was computed from, so the amount stays reconstructable
    /// after the config's prices change. `None` when no target — and so no
    /// price rule — applies.
    pub price_input: Option<f64>,
    pub price_output: Option<f64>,
    pub price_cache_ratio: Option<f64>,
    /// The per-token-kind prices (`cached_input_price`, `cache_write_price`,
    /// `reasoning_output_price`); `None` where the entry sets none, in which
    /// case the row was settled by the ratio / the plain side price.
    pub price_cached_input: Option<f64>,
    pub price_cache_write: Option<f64>,
    pub price_reasoning_output: Option<f64>,
    /// The accounting currency at settlement (`settings.currency`); a row's
    /// amount stays labelled even if the deployment relabels later.
    pub currency: Option<String>,
    /// The config hash that authored the prices above — the price-version
    /// anchor a receipt is audited against.
    pub config_hash: Option<String>,
    /// Candidates walked past before the serving target, in walk order.
    /// Persisted as JSON; empty serializes to NULL ("nothing was walked
    /// past", which is also every row written before the column existed).
    pub tried: Vec<TriedTarget>,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    /// Arrival until the first upstream request was sent (auth, body read,
    /// admission, guardrails, routing); `None` when nothing was dispatched.
    /// See `crate::timing`.
    pub gateway_overhead_ms: Option<i64>,
    /// The serving attempt's send until its response headers; `None` when
    /// no attempt got an answer.
    pub upstream_ttfb_ms: Option<i64>,
    /// The phase timeline for the span exporter, `None` unless OTLP traces
    /// are on. Not persisted.
    pub trace: Option<std::sync::Arc<crate::timing::RequestTrace>>,
    pub finish_reason: Option<String>,
    /// Client-supplied attribution tags from the `X-EinfachLLM-*` headers —
    /// log tags only, never a security input (the gateway treats them the
    /// same way).
    pub end_user: Option<String>,
    /// Stage B: the human a delegated call was made for. Attribution only:
    /// the key's team pays (`docs/delegation.md`).
    pub delegator_id: Option<String>,
    /// Stage C: the chain node the call was made within, and its depth
    /// (`docs/agent-chains.md`). Attribution only.
    pub chain_id: Option<String>,
    pub chain_depth: Option<i32>,
    pub agent: Option<String>,
    pub session_id: Option<String>,
    /// Tool names invoked by the response, one entry per tool-call slot in
    /// call order; `tool_call_logs` rows aggregate per name.
    pub tool_calls: Vec<String>,
    /// What became of earlier tool calls: the results this request carried
    /// back (an agent turn), or the MCP call this event meters. One
    /// `tool_results` row each: names, verdicts and action labels, plus the
    /// command itself for a caller that opted into content capture.
    pub tool_results: Vec<crate::tool_outcomes::ToolOutcome>,
    /// Whether the event lands a `usage_logs` row. `false` only for an event
    /// that exists to carry tool outcomes (a failed MCP call), which is not a
    /// request anyone is billed or counted for.
    pub usage_row: bool,
    pub risk_class: Option<String>,
    pub use_case: Option<String>,
    /// Whether the token counts and the cost came from the gateway's own
    /// estimate rather than the upstream's `usage`. A row that says nothing
    /// about this is the reason a synthesized figure used to be
    /// indistinguishable from a measured one downstream. Never carries the
    /// content it was estimated from.
    pub estimated: bool,
    /// The request was answered from the response cache
    /// (`crate::response_cache`): no provider, no tokens, no cost. The two
    /// `response_cache_saved_*` figures are what the replayed answer cost
    /// when it was first served — what this hit saved. Zero otherwise.
    pub response_cache_hit: bool,
    pub response_cache_saved_tokens: i64,
    pub response_cache_saved_cost: f64,
    pub ts: chrono::DateTime<chrono::Utc>,
}

impl UsageEvent {
    /// Remove `\0` from every text field. Postgres refuses the byte in a text
    /// value, and one refused row fails the statement its whole batch, every
    /// tenant's rows, is written with. Several fields carry client or upstream
    /// text (session, tool names and call ids, finish reason).
    fn strip_nul(&mut self) {
        use crate::textfmt::strip_nul;
        // Destructured, so a new field has to be placed here too.
        let UsageEvent {
            key_id,
            request_id,
            team_id,
            org_id,
            user_id,
            model,
            provider_id,
            upstream_model,
            provider_type,
            protocol: _,
            status: _,
            status_code: _,
            stream: _,
            tokens_in: _,
            tokens_out: _,
            cached_tokens: _,
            cache_write_tokens: _,
            reasoning_tokens: _,
            cost: _,
            reference_cost: _,
            price_input: _,
            price_output: _,
            price_cache_ratio: _,
            price_cached_input: _,
            price_cache_write: _,
            price_reasoning_output: _,
            currency,
            config_hash,
            // Config-owned ids, serialized as JSON.
            tried: _,
            latency_ms: _,
            ttft_ms: _,
            gateway_overhead_ms: _,
            upstream_ttfb_ms: _,
            trace: _,
            finish_reason,
            end_user,
            delegator_id,
            chain_id,
            chain_depth: _,
            agent,
            session_id,
            tool_calls,
            tool_results,
            usage_row: _,
            risk_class,
            use_case,
            estimated: _,
            response_cache_hit: _,
            response_cache_saved_tokens: _,
            response_cache_saved_cost: _,
            ts: _,
        } = self;
        for text in [key_id, request_id, team_id, user_id, model] {
            strip_nul(text);
        }
        for text in [
            org_id,
            provider_id,
            upstream_model,
            provider_type,
            currency,
            config_hash,
            finish_reason,
            end_user,
            delegator_id,
            chain_id,
            agent,
            session_id,
            risk_class,
            use_case,
        ]
        .into_iter()
        .flatten()
        {
            strip_nul(text);
        }
        tool_calls.iter_mut().for_each(strip_nul);
        for outcome in tool_results {
            strip_nul(&mut outcome.name);
            if let Some(call_id) = &mut outcome.call_id {
                strip_nul(call_id);
            }
            if let Some(command) = &mut outcome.command {
                strip_nul(command);
            }
        }
    }
}

/// The price rule of one model entry, per 1M tokens (`ModelMapping`'s price
/// fields plus the effective cache ratio).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Prices {
    pub input: Option<f64>,
    pub output: Option<f64>,
    /// Cached prompt tokens bill at this share of `input` unless
    /// `cached_input` names a price of their own.
    pub cache_ratio: f64,
    pub cached_input: Option<f64>,
    /// Cache-write tokens (Anthropic's cache creation) bill at this instead of
    /// the input price; `None` = the input price, the pre-existing under-count.
    pub cache_write: Option<f64>,
    /// Reasoning tokens (a subset of the completion) bill at this instead of
    /// the output price; `None` = the output price.
    pub reasoning_output: Option<f64>,
}

/// Per-1M-token prices: a missing price bills 0 for that side. Cached prompt
/// tokens bill at `cached_input`, else at `cache_ratio` of the input price;
/// cache-write tokens at `cache_write`, else the input price; reasoning
/// tokens at `reasoning_output`, else the output price. Every count is
/// floored and clamped first (`ParsedUsage::floored`), so one malformed
/// usage block can never produce a negative cost — a negative
/// `usage_logs.cost` row subtracts from the windowed budget sums in
/// `limits::cost` and reopens a window other requests had closed.
/// Per-token-class cost breakdown computed from a row's stored price receipt.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CostBreakdown {
    pub input: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub output: f64,
    pub reasoning: f64,
}

impl CostBreakdown {
    pub fn total(&self) -> f64 {
        self.input + self.cache_read + self.cache_write + self.output + self.reasoning
    }
}

/// Exact per-token-class breakdown matching [`compute_cost`].
pub fn compute_cost_breakdown(prices: Prices, usage: ParsedUsage) -> CostBreakdown {
    let usage = usage.floored();
    let in_price = prices.input.unwrap_or(0.0);
    let out_price = prices.output.unwrap_or(0.0);
    let cached = usage.cached_tokens as f64;
    let cache_write = usage.cache_write_tokens as f64;
    let reasoning = usage.reasoning_tokens as f64;
    let billable_in = usage.tokens_in as f64 - cached - cache_write;
    let billable_out = usage.tokens_out as f64 - reasoning;
    let cached_price = prices.cached_input.unwrap_or(in_price * prices.cache_ratio);
    let cache_write_price = prices.cache_write.unwrap_or(in_price);
    let reasoning_price = prices.reasoning_output.unwrap_or(out_price);
    CostBreakdown {
        input: billable_in / 1e6 * in_price,
        cache_read: cached / 1e6 * cached_price,
        cache_write: cache_write / 1e6 * cache_write_price,
        output: billable_out / 1e6 * out_price,
        reasoning: reasoning / 1e6 * reasoning_price,
    }
}

pub fn compute_cost(prices: Prices, usage: ParsedUsage) -> f64 {
    compute_cost_breakdown(prices, usage).total()
}

/// A token count as `i64`: an integer, a float (truncated toward zero), a
/// numeric string, or a bool (0 / 1); anything else is 0. So a
/// float-typed `"prompt_tokens": 15234.0` from a JS-based upstream meters the
/// same on both sides instead of silently billing nothing.
pub fn to_int(value: Option<&serde_json::Value>) -> i64 {
    match value {
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.trunc() as i64))
            .unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        Some(serde_json::Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// Mirror of `usage.budget.compute_reference_cost`: the cloud-equivalent
/// cost from the route's reference prices (the local-savings metric).
/// Flat — no cache-ratio modelling, it estimates a counterfactual, not a
/// bill — and `None` when no reference price is authored (distinguishable
/// from a genuine 0). Never feeds budgets or spend.
pub fn compute_reference_cost(
    reference_input_price: Option<f64>,
    reference_output_price: Option<f64>,
    tokens_in: i64,
    tokens_out: i64,
) -> Option<f64> {
    if reference_input_price.is_none() && reference_output_price.is_none() {
        return None;
    }
    let in_price = reference_input_price.unwrap_or(0.0);
    let out_price = reference_output_price.unwrap_or(0.0);
    Some(tokens_in as f64 / 1e6 * in_price + tokens_out as f64 / 1e6 * out_price)
}

/// Token counts from an OpenAI-style `usage` block, floored at 0 — a
/// malformed or hostile block must never crash metering or produce negative
/// counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUsage {
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    /// The gateway-only `prompt_tokens_details.cache_write_tokens` extension
    /// that the Anthropic translation emits; the gateway's `extract_usage`
    /// never reads it from an OpenAI upstream, so callers store it only for
    /// Anthropic targets.
    pub cache_write_tokens: i64,
}

impl ParsedUsage {
    /// Every count floored at 0, with the subsets clamped into their whole:
    /// `cached_tokens` into `[0, tokens_in]`, `cache_write_tokens` into what
    /// the cached ones leave of it, `reasoning_tokens` into `[0, tokens_out]`.
    /// An upstream is free to report nonsense; a negative count must never
    /// reach the cost, the `usage_logs` row or the TPM settlement, because a
    /// negative row reopens a windowed budget (`limits::cost` sums the
    /// column) and a negative settlement credits a token bucket the request
    /// drew from — and a subset larger than its whole would bill a negative
    /// remainder at the plain price.
    pub fn floored(self) -> ParsedUsage {
        let tokens_in = self.tokens_in.max(0);
        let tokens_out = self.tokens_out.max(0);
        let cached_tokens = self.cached_tokens.clamp(0, tokens_in);
        ParsedUsage {
            tokens_in,
            tokens_out,
            cached_tokens,
            reasoning_tokens: self.reasoning_tokens.clamp(0, tokens_out),
            cache_write_tokens: self.cache_write_tokens.clamp(0, tokens_in - cached_tokens),
        }
    }
}

/// The token counts a `usage` block reports, floored: the Chat spellings
/// (`prompt_tokens` / `completion_tokens` and their `*_details` blocks), or —
/// when neither total is present — the Responses / Anthropic-style spellings
/// (`input_tokens` / `output_tokens`, `input_tokens_details` /
/// `output_tokens_details`), which is what gpt-image-1 and gpt-4o-transcribe
/// report on the feature endpoints. Presence decides per side, like
/// `extract_responses_usage`: a reported 0 is a figure, not an absence, and
/// the Chat spellings win when a block carries both.
pub fn parse_usage(usage: &serde_json::Value) -> ParsedUsage {
    let get = |name: &str| to_int(usage.get(name));
    let detail = |block: &str, name: &str| {
        usage
            .get(block)
            .and_then(|d| d.get(name))
            .map(|v| to_int(Some(v)))
            .unwrap_or(0)
    };
    let responses_in = usage.get("input_tokens").is_some();
    let responses_out = usage.get("output_tokens").is_some();
    ParsedUsage {
        tokens_in: if usage.get("prompt_tokens").is_some() {
            get("prompt_tokens")
        } else if responses_in {
            get("input_tokens")
        } else {
            0
        },
        tokens_out: if usage.get("completion_tokens").is_some() {
            get("completion_tokens")
        } else if responses_out {
            get("output_tokens")
        } else {
            0
        },
        cached_tokens: if usage.get("prompt_tokens_details").is_some() {
            detail("prompt_tokens_details", "cached_tokens")
        } else {
            detail("input_tokens_details", "cached_tokens")
        },
        reasoning_tokens: if usage.get("completion_tokens_details").is_some() {
            detail("completion_tokens_details", "reasoning_tokens")
        } else {
            detail("output_tokens_details", "reasoning_tokens")
        },
        cache_write_tokens: detail("prompt_tokens_details", "cache_write_tokens"),
    }
    .floored()
}

#[cfg(test)]
impl UsageEvent {
    /// A zeroed event the exporter tests fill in; the request path always
    /// builds one through `RequestCtx::event`.
    pub(crate) fn blank() -> UsageEvent {
        UsageEvent {
            key_id: String::new(),
            request_id: String::new(),
            team_id: String::new(),
            org_id: None,
            user_id: String::new(),
            model: String::new(),
            provider_id: None,
            upstream_model: None,
            provider_type: None,
            protocol: None,
            status: "success",
            status_code: None,
            stream: false,
            tokens_in: 0,
            tokens_out: 0,
            cached_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cost: 0.0,
            reference_cost: None,
            price_input: None,
            price_output: None,
            price_cache_ratio: None,
            price_cached_input: None,
            price_cache_write: None,
            price_reasoning_output: None,
            currency: None,
            config_hash: None,
            tried: Vec::new(),
            latency_ms: 0,
            ttft_ms: None,
            gateway_overhead_ms: None,
            upstream_ttfb_ms: None,
            trace: None,
            finish_reason: None,
            end_user: None,
            delegator_id: None,
            chain_id: None,
            chain_depth: None,
            agent: None,
            session_id: None,
            tool_calls: Vec::new(),
            tool_results: Vec::new(),
            usage_row: true,
            risk_class: None,
            use_case: None,
            estimated: false,
            response_cache_hit: false,
            response_cache_saved_tokens: 0,
            response_cache_saved_cost: 0.0,
            ts: chrono::Utc::now(),
        }
    }
}

impl UsageEvent {
    /// One MCP or A2A call, metered as a tool call (`record_tool_call`).
    /// Zero tokens, zero latency: the fact is the call, not its size. Every
    /// call lands a tool-call row and a token-free usage row; a priced one
    /// also moves spend and names the tool as the row's model, which is why
    /// the caller sets `model`.
    pub fn tool_call(p: &Principal, provider_id: &str, tool_name: &str, cost: f64) -> UsageEvent {
        UsageEvent {
            key_id: p.key_id.clone(),
            request_id: String::new(),
            team_id: p.team_id.clone(),
            org_id: p.org_id.clone(),
            user_id: p.user_id.clone(),
            model: String::new(),
            provider_id: Some(provider_id.to_owned()),
            upstream_model: None,
            provider_type: None,
            protocol: None,
            status: "success",
            status_code: None,
            stream: false,
            tokens_in: 0,
            tokens_out: 0,
            cached_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cost,
            reference_cost: None,
            price_input: None,
            price_output: None,
            price_cache_ratio: None,
            price_cached_input: None,
            price_cache_write: None,
            price_reasoning_output: None,
            currency: None,
            config_hash: None,
            tried: Vec::new(),
            latency_ms: 0,
            ttft_ms: None,
            gateway_overhead_ms: None,
            upstream_ttfb_ms: None,
            trace: None,
            finish_reason: None,
            end_user: None,
            delegator_id: p.delegator_id(),
            chain_id: p.chain.as_ref().map(|c| c.id.clone()),
            chain_depth: p.chain.as_ref().map(|c| c.depth as i32),
            agent: None,
            session_id: None,
            tool_calls: vec![tool_name.to_owned()],
            tool_results: Vec::new(),
            usage_row: true,
            risk_class: p.risk_class.clone(),
            use_case: p.use_case.clone(),
            // A tool call is a fact, not a measurement: its cost is the
            // configured per-call price, never an estimate of one.
            estimated: false,
            response_cache_hit: false,
            response_cache_saved_tokens: 0,
            response_cache_saved_cost: 0.0,
            ts: chrono::Utc::now(),
        }
    }
}

/// Spend charged locally but not yet flushed to the DB, per budget scope.
#[derive(Default)]
pub struct PendingSpend {
    key: HashMap<String, f64>,
    team: HashMap<String, f64>,
    org: HashMap<String, f64>,
    /// Per `(user_id, team_id)` — the member money ceiling's predicate.
    member: HashMap<(String, String), f64>,
    model: HashMap<String, f64>,
    provider: HashMap<String, f64>,
    /// Per `(key_id, session_id)` — the per-session money ceiling's predicate.
    session: HashMap<(String, String), f64>,
}

enum MeterMsg {
    Event(Box<UsageEvent>),
    /// Flush everything queued before this message, then ack — the graceful
    /// shutdown path, so a SIGTERM does not discard write-behind usage.
    Drain(oneshot::Sender<()>),
}

/// One in-flight reservation (`BudgetHold`): its worst-case amount, held
/// against every budget scope the request spends on.
struct Hold {
    /// For the expiry warning only.
    key_id: String,
    scopes: Vec<BudgetScope>,
    amount: f64,
    expires: Instant,
}

/// Live holds plus their per-scope totals. The TTL can shrink on a reload, so
/// the sweep looks at every live hold rather than stopping at the first one
/// still running.
#[derive(Default)]
struct Holds {
    next_id: u64,
    live: HashMap<u64, Hold>,
    held: HashMap<BudgetScope, f64>,
}

impl Holds {
    fn add(&mut self, scope: &BudgetScope, amount: f64) {
        *self.held.entry(scope.clone()).or_default() += amount;
    }

    fn drop_hold(&mut self, hold: &Hold) {
        for scope in &hold.scopes {
            if let Some(v) = self.held.get_mut(scope) {
                *v -= hold.amount;
                if *v <= 1e-12 {
                    self.held.remove(scope);
                }
            }
        }
    }

    fn held(&self, scope: &BudgetScope) -> f64 {
        self.held.get(scope).copied().unwrap_or(0.0)
    }

    /// `_sweep_holds`: expire holds past their TTL.
    fn sweep(&mut self, now: Instant) {
        let expired: Vec<u64> = self
            .live
            .iter()
            .filter(|(_, hold)| hold.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let hold = self.live.remove(&id).expect("live hold");
            self.drop_hold(&hold);
            eprintln!(
                "budget hold for key {} expired without settling; the request was never metered or outlived budget_hold_seconds",
                hold.key_id
            );
        }
    }
}

/// A reservation that releases itself when dropped (`BudgetTracker.release`
/// in a `finally`): every exit from the request path — settled, failed,
/// cancelled by a disconnect — returns the held amount.
pub struct HoldGuard {
    meter: Arc<Meter>,
    id: u64,
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        self.meter.release_hold(self.id);
    }
}

pub struct Meter {
    tx: mpsc::Sender<MeterMsg>,
    pending: Mutex<PendingSpend>,
    holds: Mutex<Holds>,
    dropped: AtomicU64,
    /// Total cost of events whose row was dropped or whose flush failed. The
    /// pending delta for these is deliberately never released, so the budget
    /// keeps counting them; this is the running total of how much of that
    /// there is, for the operator and nothing else.
    stranded: Mutex<f64>,
    /// A span sink (the OTLP tracer). Fed the completed event because it
    /// already carries the request id, the start instant, the duration and
    /// every attribute a span needs — the alternative was widening the
    /// metrics hook, which has none of them.
    spans: std::sync::OnceLock<Vec<Arc<dyn SpanSink>>>,
    /// The budget-alert evaluator, when one is configured. Set once after
    /// construction because it needs the meter's own database handle; a
    /// deployment with no alert channel never sets it and the flush hook
    /// costs nothing.
    alerts: std::sync::OnceLock<Arc<crate::alerts::Alerts>>,
    /// The pod's budget spend cache, so `after_commit` can fold committed
    /// batch deltas into cached entries right before `meter.forget` drops
    /// `pending` (keeping `cached + pending` continuous across flushes).
    spend_cache: std::sync::OnceLock<Arc<crate::limits::cost::SpendCache>>,
    /// When each agent session's last served turn ended, per key: what the
    /// client's time between turns — its tool execution — is measured from.
    turn_ends: Mutex<HashMap<(String, String), chrono::DateTime<chrono::Utc>>>,
}

/// The most sessions whose last turn end is remembered; past it the stale
/// ones are dropped, and if every one is fresh, all of them.
const TURN_ENDS_CAP: usize = 50_000;
/// A gap longer than this is the user walking away, not a tool running.
const TURN_GAP_MAX_MS: i64 = 30 * 60 * 1000;

/// One completed request, as a span. A trait so the OpenTelemetry SDK stays
/// out of this crate.
pub trait SpanSink: Send + Sync {
    fn record(&self, event: &UsageEvent);

    /// Whether the sink also takes an event that lands no usage row (a gateway
    /// call that failed upstream). Off by default: a sink that reports
    /// requests (Langfuse) must not count a call nobody is billed for.
    fn takes_unbilled(&self) -> bool {
        false
    }
}

impl Meter {
    /// Attach the sinks a completed request is reported to. A deployment can
    /// run the OTLP tracer and Langfuse at once, so this is a list rather
    /// than a slot.
    pub fn set_spans(&self, spans: Vec<Arc<dyn SpanSink>>) {
        let _ = self.spans.set(spans);
    }

    /// Attach the evaluator a flush should notify. Idempotent by
    /// construction — a second call is ignored.
    pub fn set_alerts(&self, alerts: Arc<crate::alerts::Alerts>) {
        let _ = self.alerts.set(alerts);
    }

    /// Attach the budget spend cache so committed flushes fold their cost
    /// deltas into cached entries before `pending` is cleared.
    pub fn set_spend_cache(&self, cache: Arc<crate::limits::cost::SpendCache>) {
        let _ = self.spend_cache.set(cache);
    }

    /// The alert evaluator's health, when one is configured.
    pub fn alerts_stats(&self) -> Option<(i64, u64)> {
        self.alerts.get().map(|alerts| alerts.sink_stats())
    }
}

/// The budget scopes one caller's spend lands on: its membership, its team,
/// its org and — on `/v1` — the model. What a hold is placed against, and
/// the scopes a budget reading is built from.
pub fn caller_scopes(p: &Principal, model: &str) -> Vec<BudgetScope> {
    caller_scopes_with_session(p, model, None)
}

/// Caller scopes including the per-session scope when a session tag is present.
pub fn caller_scopes_with_session(
    p: &Principal,
    model: &str,
    session_id: Option<&str>,
) -> Vec<BudgetScope> {
    let mut scopes = vec![
        BudgetScope::Member {
            user: p.user_id.clone(),
            team: p.team_id.clone(),
        },
        BudgetScope::Team(p.team_id.clone()),
    ];
    if let Some(org) = p.org_id.as_deref().filter(|org| !org.is_empty()) {
        scopes.push(BudgetScope::Org(org.to_owned()));
    }
    if !model.is_empty() {
        scopes.push(BudgetScope::Model(model.to_owned()));
    }
    if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
        scopes.push(BudgetScope::Session {
            key_id: p.key_id.clone(),
            session_id: sid.to_owned(),
        });
    }
    scopes
}

impl Meter {
    /// This process's flushed-but-not-yet-persisted cost for one scope.
    fn pending_for(pending: &PendingSpend, scope: &BudgetScope) -> f64 {
        let get = |map: &HashMap<String, f64>, id: &str| map.get(id).copied().unwrap_or(0.0);
        match scope {
            BudgetScope::Member { user, team } => pending
                .member
                .get(&(user.clone(), team.clone()))
                .copied()
                .unwrap_or(0.0),
            BudgetScope::Team(id) => get(&pending.team, id),
            BudgetScope::Org(id) => get(&pending.org, id),
            BudgetScope::Model(name) => get(&pending.model, name),
            BudgetScope::Provider(id) => get(&pending.provider, id),
            BudgetScope::Session { key_id, session_id } => pending
                .session
                .get(&(key_id.clone(), session_id.clone()))
                .copied()
                .unwrap_or(0.0),
        }
    }

    /// Pending (charged, unflushed) cost for one scope, excluding in-flight
    /// holds — used for exact live session cost headers after settlement.
    pub fn pending_spend(&self, scope: &BudgetScope) -> f64 {
        let pending = self.pending.lock().expect("pending lock");
        Self::pending_for(&pending, scope)
    }

    /// Reconciled cumulative spend for one scope (DB/cache reading + unflushed
    /// local deltas, excluding in-flight holds) under the `pending` lock so a
    /// concurrent flush cannot double-count or miss a batch.
    pub fn reconciled_scope_spend(
        &self,
        scope_reading: &crate::limits::cost::ScopeReading,
        window: &crate::limits::cost::WindowReading,
    ) -> f64 {
        let pending = self.pending.lock().expect("pending lock");
        let persisted = match self.spend_cache.get() {
            Some(cache) => cache.reconciled_spent(scope_reading, window).unwrap_or(0.0),
            None => window.spent.unwrap_or(0.0),
        };
        persisted + Self::pending_for(&pending, &scope_reading.scope)
    }

    /// Reconciled spend for one window including this pod's pending cost and
    /// in-flight holds — the same figure the admission check compares, for
    /// the remaining-budget response header.
    pub fn live_spend(
        &self,
        scope_reading: &crate::limits::cost::ScopeReading,
        window: &crate::limits::cost::WindowReading,
    ) -> f64 {
        // Same lock order as `over_locked`: holds first, then pending.
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        let pending = self.pending.lock().expect("pending lock");
        let persisted = match self.spend_cache.get() {
            Some(cache) => cache.reconciled_spent(scope_reading, window).unwrap_or(0.0),
            None => window.spent.unwrap_or(0.0),
        };
        persisted
            + Self::pending_for(&pending, &scope_reading.scope)
            + holds.held(&scope_reading.scope)
    }

    /// Reconciled spend for every window in one reading, using one holds/pending lock pair.
    pub fn live_spend_many(&self, reading: &crate::limits::cost::BudgetReading) -> Vec<f64> {
        if reading.is_empty() {
            return Vec::new();
        }
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        let pending = self.pending.lock().expect("pending lock");
        let spend_cache = self.spend_cache.get();
        let mut spent = Vec::new();
        for scope in &reading.scopes {
            let pending = Self::pending_for(&pending, &scope.scope);
            let held = holds.held(&scope.scope);
            for window in &scope.windows {
                let persisted = match spend_cache {
                    Some(cache) => cache.reconciled_spent(scope, window).unwrap_or(0.0),
                    None => window.spent.unwrap_or(0.0),
                };
                spent.push(persisted + pending + held);
            }
        }
        spent
    }

    /// What this process adds to a scope's persisted spend: charged but not
    /// yet flushed, plus every live hold (expired ones swept first).
    pub fn local_spend(&self, scope: &BudgetScope) -> f64 {
        let pending = {
            let pending = self.pending.lock().expect("pending lock");
            Self::pending_for(&pending, scope)
        };
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        pending + holds.held(scope)
    }

    /// The soft budget check: every window of every scope in `reading`, its
    /// persisted spend (reconciled against any flush that committed after the
    /// reading was taken) plus this process's local spend. `Err` names the
    /// first spent scope.
    pub fn admit(&self, reading: &BudgetReading) -> Result<(), ScopedCostExceeded> {
        if reading.is_empty() {
            return Ok(());
        }
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        self.over_locked(&holds, reading)
    }

    /// `BudgetTracker.reserve`: hold `amount` against every scope in `scopes`
    /// for one in-flight request — so the hold counts in every window those
    /// scopes have, not only a lifetime one (D7). `Ok(None)` when holds are
    /// disabled (TTL 0) or the amount is not positive — nothing to release
    /// then.
    ///
    /// Refuses instead of reserving when a window is already spent —
    /// re-running the predicate **while holding the holds lock**, so the
    /// check and the placement are one atomic step. Tokio runs tasks in
    /// parallel, so without this both siblings can pass the same pre-hold
    /// check and both be admitted.
    ///
    /// The predicate is the *pre-hold* one (`spend + existing local >=
    /// limit`), not one that adds this request's own amount: the first request
    /// must be admitted even when its worst-case hold alone exceeds the
    /// remaining budget, which is what makes the hold refuse its siblings
    /// rather than itself.
    pub fn reserve(
        self: &Arc<Self>,
        key_id: &str,
        scopes: Vec<BudgetScope>,
        reading: &BudgetReading,
        amount: f64,
        ttl_secs: f64,
    ) -> Result<Option<HoldGuard>, ScopedCostExceeded> {
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        self.over_locked(&holds, reading)?;
        if ttl_secs <= 0.0 || amount <= 0.0 || !amount.is_finite() {
            // Nothing to hold. An infinite amount is refused too: `inf - inf`
            // on release is NaN, which no comparison ever clears and which
            // would disable the scope's budget on this pod for good.
            return Ok(None);
        }
        holds.next_id += 1;
        let id = holds.next_id;
        for scope in &scopes {
            holds.add(scope, amount);
        }
        holds.live.insert(
            id,
            Hold {
                key_id: key_id.to_owned(),
                scopes,
                amount,
                expires: Instant::now()
                    + Duration::try_from_secs_f64(ttl_secs)
                        .unwrap_or(Duration::from_secs(365 * 86_400)),
            },
        );
        Ok(Some(HoldGuard {
            meter: self.clone(),
            id,
        }))
    }

    /// Add `scope` to a live hold, after checking `reading` under the same
    /// lock: the provider scope of the dispatch loop, known only once a
    /// candidate is chosen. The hold's amount counts against the provider's
    /// windows from then on and is released with the rest of the hold. A
    /// request with no hold (holds disabled) is only checked.
    pub fn extend_hold(
        &self,
        guard: Option<&HoldGuard>,
        scope: BudgetScope,
        reading: &BudgetReading,
    ) -> Result<(), ScopedCostExceeded> {
        let mut holds = self.holds.lock().expect("holds lock");
        holds.sweep(Instant::now());
        self.over_locked(&holds, reading)?;
        let Some(guard) = guard else {
            return Ok(());
        };
        let Some(hold) = holds.live.get_mut(&guard.id) else {
            return Ok(());
        };
        if hold.scopes.contains(&scope) {
            return Ok(());
        }
        hold.scopes.push(scope.clone());
        let amount = hold.amount;
        holds.add(&scope, amount);
        Ok(())
    }

    /// The budget predicate with the holds lock already taken.
    fn over_locked(
        &self,
        holds: &Holds,
        reading: &BudgetReading,
    ) -> Result<(), ScopedCostExceeded> {
        if reading.is_empty() {
            return Ok(());
        }
        let pending = self.pending.lock().expect("pending lock");
        let spend_cache = self.spend_cache.get();
        match reading.over_with(
            |scope, window| match spend_cache {
                Some(cache) => cache.reconciled_spent(scope, window),
                None => window.spent,
            },
            |scope| Self::pending_for(&pending, scope) + holds.held(scope),
        ) {
            Some(denied) => Err(denied),
            None => Ok(()),
        }
    }

    /// Idempotent: a hold the sweep already expired is a no-op.
    fn release_hold(&self, id: u64) {
        let mut holds = self.holds.lock().expect("holds lock");
        if let Some(hold) = holds.live.remove(&id) {
            holds.drop_hold(&hold);
        }
    }

    /// A meter with no flusher behind it (nothing is ever written), for tests.
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Self::queued().0
    }

    #[cfg(test)]
    fn queued() -> (Arc<Self>, mpsc::Receiver<MeterMsg>) {
        let (tx, rx) = mpsc::channel::<MeterMsg>(QUEUE_CAPACITY);
        let meter = Arc::new(Meter {
            tx,
            pending: Mutex::new(PendingSpend::default()),
            holds: Mutex::new(Holds::default()),
            dropped: AtomicU64::new(0),
            stranded: Mutex::new(0.0),
            spans: std::sync::OnceLock::new(),
            alerts: std::sync::OnceLock::new(),
            spend_cache: std::sync::OnceLock::new(),
            turn_ends: Mutex::new(HashMap::new()),
        });
        (meter, rx)
    }

    /// Held amounts per caller scope (member, team, org), for tests.
    #[cfg(test)]
    fn held(&self, p: &Principal) -> (f64, f64, f64) {
        let holds = self.holds.lock().expect("holds lock");
        let scopes = caller_scopes(p, "");
        let at = |i: usize| scopes.get(i).map_or(0.0, |scope| holds.held(scope));
        (at(0), at(1), at(2))
    }

    /// Pending (charged, unflushed) cost per caller scope (member, team,
    /// org), for tests.
    #[cfg(test)]
    fn pending_deltas(&self, p: &Principal) -> (f64, f64, f64) {
        let pending = self.pending.lock().expect("pending lock");
        let scopes = caller_scopes(p, "");
        let at = |i: usize| {
            scopes
                .get(i)
                .map_or(0.0, |scope| Self::pending_for(&pending, scope))
        };
        (at(0), at(1), at(2))
    }

    /// Queue an event for the flusher and account its cost as pending spend,
    /// releasing the request's budget hold in the same step.
    ///
    /// The hold has to outlive the registration, not the other way round.
    /// Released first, the request is covered by neither the reservation nor
    /// the pending delta for as long as it takes to record, and a request
    /// arriving in that gap reads a budget with the money missing. Passing
    /// the guard in closes the window: the pending spend is registered, and
    /// only then does the reservation go.
    pub fn record_settling(&self, event: UsageEvent, hold: Option<HoldGuard>) {
        self.record(event);
        drop(hold);
    }

    /// Time the agent's tool turn and remember when this turn ended.
    ///
    /// An LLM row's tool outcomes were produced by the client between the end
    /// of the session's previous served turn and this request's arrival; that
    /// gap is their `duration_ms`. Per key and session, so two tenants
    /// reusing a session label never time each other. A gap that is negative
    /// (a parallel request of the same session ended in between) or longer
    /// than `TURN_GAP_MAX_MS` measures nothing and stays `None`. In-process
    /// only: on another pod the previous turn is unknown and nothing is set.
    fn stamp_turn(&self, event: &mut UsageEvent) {
        // A served turn: a provider answered, or the response cache did.
        let Some(session) = event
            .session_id
            .as_ref()
            .filter(|_| event.protocol.is_some() || event.response_cache_hit)
        else {
            return;
        };
        let key = (event.key_id.clone(), session.clone());
        let mut ends = self.turn_ends.lock().expect("turn ends lock");
        if let Some(prev) = ends.get(&key) {
            let gap = (event.ts - *prev).num_milliseconds();
            if (0..=TURN_GAP_MAX_MS).contains(&gap) {
                for outcome in event.tool_results.iter_mut().filter(|o| o.source == "llm") {
                    outcome.duration_ms = Some(gap);
                }
            }
        }
        if event.status != "success" {
            return;
        }
        let end = event.ts + chrono::Duration::milliseconds(event.latency_ms.max(0));
        if ends.len() >= TURN_ENDS_CAP && !ends.contains_key(&key) {
            let stale = chrono::Utc::now() - chrono::Duration::milliseconds(TURN_GAP_MAX_MS);
            ends.retain(|_, ended| *ended > stale);
            if ends.len() >= TURN_ENDS_CAP {
                ends.clear();
            }
        }
        let latest = ends.get(&key).map_or(end, |prev| (*prev).max(end));
        ends.insert(key, latest);
    }

    /// Queue an event for the flusher and account its cost as pending spend.
    pub fn record(&self, mut event: UsageEvent) {
        event.strip_nul();
        self.stamp_turn(&mut event);
        if let Some(sinks) = self.spans.get() {
            for sink in sinks {
                if event.usage_row || sink.takes_unbilled() {
                    sink.record(&event);
                }
            }
        }
        if event.cost > 0.0 && event.cost.is_finite() {
            let mut pending = self.pending.lock().expect("pending lock");
            *pending.key.entry(event.key_id.clone()).or_default() += event.cost;
            *pending.team.entry(event.team_id.clone()).or_default() += event.cost;
            if let Some(org) = &event.org_id {
                *pending.org.entry(org.clone()).or_default() += event.cost;
            }
            *pending
                .member
                .entry((event.user_id.clone(), event.team_id.clone()))
                .or_default() += event.cost;
            if !event.model.is_empty() {
                *pending.model.entry(event.model.clone()).or_default() += event.cost;
            }
            if let Some(provider) = &event.provider_id {
                *pending.provider.entry(provider.clone()).or_default() += event.cost;
            }
            if let Some(session_id) = event.session_id.as_deref().filter(|s| !s.is_empty()) {
                *pending
                    .session
                    .entry((event.key_id.clone(), session_id.to_owned()))
                    .or_default() += event.cost;
            }
        }
        // Bounded: when the flusher cannot keep up (a DB stall under load)
        // the queue must not grow until the process is OOM-killed. A full
        // queue drops the *row* and counts it — but not the money. The
        // pending delta stays, so the budget still sees the request it was
        // supposed to bound. Un-accounting it here would hand out free spend
        // for exactly as long as the database is in trouble.
        if let Err(
            mpsc::error::TrySendError::Full(MeterMsg::Event(event))
            | mpsc::error::TrySendError::Closed(MeterMsg::Event(event)),
        ) = self.tx.try_send(MeterMsg::Event(Box::new(event)))
        {
            self.strand(std::slice::from_ref(&*event));
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!("metering queue unavailable: {dropped} usage events dropped so far");
            }
        }
    }

    /// Flush all queued events and wait for the ack (FIFO: everything recorded
    /// before this call is already ahead of the drain message in the queue).
    pub async fn drain(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(MeterMsg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// Sink-health numbers for the Prometheus series
    /// (`einfachllm_sink_queue_depth` / `_dropped_total{sink="usage"}`): the
    /// queued-event count and the total dropped (queue-full plus failed
    /// flushes after retries), mirroring the gateway's batcher stats.
    pub fn sink_stats(&self) -> (i64, u64) {
        let depth = self.tx.max_capacity() - self.tx.capacity();
        (depth as i64, self.dropped.load(Ordering::Relaxed))
    }

    /// Cost this process is holding against budgets with no row behind it:
    /// events whose write was dropped or failed outright. It is real spend and
    /// it keeps counting, but nothing will ever persist it, so an operator
    /// seeing this rise is watching billing detail being lost while the
    /// budgets stay honest.
    pub fn stranded_spend(&self) -> f64 {
        *self.stranded.lock().expect("stranded lock")
    }

    /// Cost that is now the database's to remember: the persisted counters
    /// carry it, so this process stops adding it on top of what it reads.
    /// Only a *successful* write may call this — dropping the local delta for
    /// a write that never landed forgives the spend outright.
    /// The opposite decision: a write that will never happen. The pending
    /// delta stays exactly where it is — the money was spent and the budget
    /// must keep seeing it — and the amount is totalled separately so it is
    /// visible as billing detail this process can no longer account for.
    fn strand(&self, events: &[UsageEvent]) {
        let lost: f64 = events
            .iter()
            .filter(|e| e.cost > 0.0 && e.cost.is_finite())
            .map(|e| e.cost)
            .sum();
        if lost > 0.0 && lost.is_finite() {
            *self.stranded.lock().expect("stranded lock") += lost;
        }
    }

    /// A batch reported stranded turned out to have landed after all
    /// (`reconcile`): its cost is billing detail the database does hold.
    fn unstrand(&self, events: &[UsageEvent]) {
        let found: f64 = events
            .iter()
            .filter(|e| e.cost > 0.0 && e.cost.is_finite())
            .map(|e| e.cost)
            .sum();
        if found > 0.0 && found.is_finite() {
            let mut stranded = self.stranded.lock().expect("stranded lock");
            *stranded = (*stranded - found).max(0.0);
        }
    }

    #[cfg(test)]
    fn forget(&self, events: &[UsageEvent]) {
        self.commit_and_forget(events, None, &[], &[]);
    }

    fn commit_and_forget(
        &self,
        events: &[UsageEvent],
        flush_meta: Option<(u64, u64)>,
        touched_scopes: &[BudgetScope],
        deltas: &[crate::limits::cost::CommittedDelta],
    ) {
        // Pre-aggregate per-scope totals *before* acquiring `self.pending` so
        // the global Mutex shared with every request's `record()` and
        // `over_locked()` is held for O(unique scopes), not O(batch_size).
        let mut key_totals: HashMap<&str, f64> = HashMap::new();
        let mut team_totals: HashMap<&str, f64> = HashMap::new();
        let mut org_totals: HashMap<&str, f64> = HashMap::new();
        let mut member_totals: HashMap<(&str, &str), f64> = HashMap::new();
        let mut model_totals: HashMap<&str, f64> = HashMap::new();
        let mut provider_totals: HashMap<&str, f64> = HashMap::new();
        let mut session_totals: HashMap<(&str, &str), f64> = HashMap::new();
        for event in events.iter().filter(|e| e.cost > 0.0 && e.cost.is_finite()) {
            *key_totals.entry(event.key_id.as_str()).or_default() += event.cost;
            *team_totals.entry(event.team_id.as_str()).or_default() += event.cost;
            if let Some(org) = &event.org_id {
                *org_totals.entry(org.as_str()).or_default() += event.cost;
            }
            *member_totals
                .entry((event.user_id.as_str(), event.team_id.as_str()))
                .or_default() += event.cost;
            if !event.model.is_empty() {
                *model_totals.entry(event.model.as_str()).or_default() += event.cost;
            }
            if let Some(provider) = &event.provider_id {
                *provider_totals.entry(provider.as_str()).or_default() += event.cost;
            }
            if let Some(session_id) = event.session_id.as_deref().filter(|s| !s.is_empty()) {
                *session_totals
                    .entry((event.key_id.as_str(), session_id))
                    .or_default() += event.cost;
            }
        }

        let mut pending = self.pending.lock().expect("pending lock");
        if let Some(cache) = self.spend_cache.get() {
            match flush_meta {
                Some((flush_id, start_seq)) => {
                    cache.apply_committed_deltas(flush_id, start_seq, deltas)
                }
                None => cache.invalidate_scopes(touched_scopes, deltas),
            }
        }
        let sub = |map: &mut HashMap<String, f64>, id: &str, cost: f64| {
            if let Some(v) = map.get_mut(id) {
                *v -= cost;
                if *v <= 1e-12 {
                    map.remove(id);
                }
            }
        };
        for (id, cost) in key_totals {
            sub(&mut pending.key, id, cost);
        }
        for (id, cost) in team_totals {
            sub(&mut pending.team, id, cost);
        }
        for (id, cost) in org_totals {
            sub(&mut pending.org, id, cost);
        }
        for ((user, team), cost) in member_totals {
            let member_key = (user.to_owned(), team.to_owned());
            if let Some(v) = pending.member.get_mut(&member_key) {
                *v -= cost;
                if *v <= 1e-12 {
                    pending.member.remove(&member_key);
                }
            }
        }
        for (id, cost) in model_totals {
            sub(&mut pending.model, id, cost);
        }
        for (id, cost) in provider_totals {
            sub(&mut pending.provider, id, cost);
        }
        for ((key_id, session_id), cost) in session_totals {
            let session_key = (key_id.to_owned(), session_id.to_owned());
            if let Some(v) = pending.session.get_mut(&session_key) {
                *v -= cost;
                if *v <= 1e-12 {
                    pending.session.remove(&session_key);
                }
            }
        }
    }
}

const FLUSH_MAX_BATCH: usize = 1024;
/// Upper bound when events are already queued behind a slow flush: Postgres
/// `UNNEST` sends a single statement regardless of row count, so draining up
/// to 4096 queued events in one batch cuts transaction frequency 4× during
/// backlog recovery.
const FLUSH_BURST_BATCH: usize = 4096;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);
/// How often staged `spend_deltas` rows are folded into `api_keys.spend`,
/// `teams.spend`, and `organizations.spend`. On Postgres a transaction-scoped
/// advisory lock ensures only one pod folds at a time.
const SPEND_FOLD_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum `spend_deltas` rows folded per transaction; loops until drained.
const SPEND_FOLD_BATCH_LIMIT: i64 = 10_000;
/// Postgres transaction-scoped advisory lock key (`"einfspen"`) so only one
/// replica folds `spend_deltas` at a time. Safe under PgBouncer transaction
/// pooling because `pg_try_advisory_xact_lock` releases on commit/rollback.
const SPEND_FOLD_LOCK_KEY: i64 = 0x6569_6E66_7370_656E;
/// Emit a phase-level timing diagnostic when a flush takes at least this long.
const SLOW_FLUSH_WARN: Duration = Duration::from_secs(2);
/// How often expired `usage_flushes` markers are pruned. Kept off the hot
/// `write_batch` transaction so concurrent pods do not contend on `DELETE`
/// during every flush.
const FLUSH_MARKER_PRUNE_INTERVAL: Duration = Duration::from_secs(300);
/// ~64 full flush batches of headroom before events are dropped (bounded memory
/// under a DB stall).
const QUEUE_CAPACITY: usize = 65_536;

pub fn start(db: Arc<Db>) -> Arc<Meter> {
    let (tx, mut rx) = mpsc::channel::<MeterMsg>(QUEUE_CAPACITY);
    let meter = Arc::new(Meter {
        tx,
        pending: Mutex::new(PendingSpend::default()),
        holds: Mutex::new(Holds::default()),
        dropped: AtomicU64::new(0),
        stranded: Mutex::new(0.0),
        spans: std::sync::OnceLock::new(),
        alerts: std::sync::OnceLock::new(),
        spend_cache: std::sync::OnceLock::new(),
        turn_ends: Mutex::new(HashMap::new()),
    });
    let flusher = meter.clone();
    tokio::spawn(async move {
        let mut batch: Vec<UsageEvent> = Vec::with_capacity(FLUSH_MAX_BATCH);
        let mut recv_buf: Vec<MeterMsg> = Vec::with_capacity(FLUSH_MAX_BATCH);
        let mut unconfirmed: Vec<(String, Vec<UsageEvent>)> = Vec::new();
        let mut tick = tokio::time::interval(FLUSH_INTERVAL);
        let mut fold_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + SPEND_FOLD_INTERVAL,
            SPEND_FOLD_INTERVAL,
        );
        fold_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + FLUSH_MARKER_PRUNE_INTERVAL,
            FLUSH_MARKER_PRUNE_INTERVAL,
        );
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut folding: Option<tokio::task::JoinHandle<()>> = None;
        let mut pruning: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                n = rx.recv_many(&mut recv_buf, FLUSH_BURST_BATCH) => {
                    if n == 0 {
                        return;
                    }
                    for msg in recv_buf.drain(..) {
                        match msg {
                            MeterMsg::Event(event) => {
                                batch.push(*event);
                                if batch.len() >= FLUSH_BURST_BATCH {
                                    flush(&db, &flusher, &mut batch, &mut unconfirmed).await;
                                }
                            }
                            MeterMsg::Drain(ack) => {
                                flush(&db, &flusher, &mut batch, &mut unconfirmed).await;
                                if let Err(err) = fold_spend_deltas_for_drain(&db).await {
                                    eprintln!("spend delta fold on drain failed: {err}");
                                }
                                let _ = ack.send(());
                            }
                        }
                    }
                    if batch.len() >= FLUSH_MAX_BATCH {
                        flush(&db, &flusher, &mut batch, &mut unconfirmed).await;
                    }
                }
                _ = tick.tick() => {
                    if !batch.is_empty() || !unconfirmed.is_empty() {
                        flush(&db, &flusher, &mut batch, &mut unconfirmed).await;
                    }
                }
                _ = fold_tick.tick() => {
                    // Fold staged `spend_deltas` off the flusher's own task,
                    // one at a time, so folding never delays usage ingestion.
                    if folding.as_ref().is_none_or(|h| h.is_finished()) {
                        let db = db.clone();
                        folding = Some(tokio::spawn(async move {
                            if let Err(err) = fold_spend_deltas_all(&db).await {
                                eprintln!("spend delta fold failed: {err}");
                            }
                        }));
                    }
                }
                _ = prune_tick.tick() => {
                    // Off the flusher's own task, so a slow or lock-waiting
                    // DELETE never delays a flush or the queue behind it; and
                    // one at a time, so a stalled database does not pile them up.
                    if pruning.as_ref().is_none_or(|h| h.is_finished()) {
                        let db = db.clone();
                        let keep: Vec<String> =
                            unconfirmed.iter().map(|(id, _)| id.clone()).collect();
                        pruning = Some(tokio::spawn(async move {
                            if let Err(err) = prune_flush_markers(&db, &keep).await {
                                eprintln!("usage flush marker prune failed: {err}");
                            }
                        }));
                    }
                }
            }
        }
    });
    meter
}

/// The usage writer's retry policy: a transient DB error must not silently
/// delete the billing batch.
const FLUSH_RETRIES: usize = 3;
const FLUSH_RETRY_BACKOFF: Duration = Duration::from_secs(1);
/// Postgres deadlock (`40P01`), serialization (`40001`), and lock-timeout
/// (`55P03`) errors are not ambiguous: the transaction rolled back. They get
/// their own, larger budget that does not consume `FLUSH_RETRIES` (kept for
/// errors that may hide a commit), and a short jittered backoff instead of the
/// flat second, because another writer holding the same rows typically lets go
/// within milliseconds.
const CONTENTION_RETRIES: usize = 8;
const CONTENTION_BACKOFF_MIN_MS: u64 = 20;
const CONTENTION_BACKOFF_MAX_MS: u64 = 100;
/// The backoff grows with the attempt up to this factor (≤ 400 ms a wait, so
/// a fully spent contention budget costs a few seconds, not tens).
const CONTENTION_BACKOFF_MAX_SCALE: u64 = 4;

fn is_pg_retryable_contention(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err)
            if matches!(db_err.code().as_deref(), Some("40P01" | "40001" | "55P03"))
    )
}

/// SQLSTATE class 22 (data exception): a value the database refuses. The same
/// rows fail the same way on every retry, so only splitting the batch helps.
fn is_pg_data_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err)
            if db_err.code().is_some_and(|code| code.len() == 5 && code.starts_with("22"))
    )
}

fn contention_retry_backoff(attempt: usize) -> Duration {
    use rand::Rng;
    let mut byte = [0u8; 1];
    rand::rng().fill_bytes(&mut byte);
    let span = CONTENTION_BACKOFF_MAX_MS - CONTENTION_BACKOFF_MIN_MS + 1;
    let base = CONTENTION_BACKOFF_MIN_MS + (u64::from(byte[0]) % span);
    let scale = (attempt as u64)
        .saturating_add(1)
        .min(CONTENTION_BACKOFF_MAX_SCALE);
    Duration::from_millis(base * scale)
}
/// Batches whose last write was ambiguous (committed or not, the database
/// could not say) and are re-asked about on later flushes. Bounded: past
/// this, the oldest stays stranded, which over-counts rather than forgives.
const UNCONFIRMED_MAX: usize = 64;
/// How many of them one flush asks about before writing its own batch: in
/// an outage every lookup can cost a connection timeout, and the fresh
/// events must not wait behind the whole backlog. The rest wait their turn.
const RECONCILE_PER_FLUSH: usize = 4;

/// Re-ask the database about batches whose last attempt could not be
/// confirmed. One that did land has been double-counted since (the persisted
/// counters carry it and so does the pending delta): drop the delta and take
/// it out of the stranded total. One that did not land stays stranded, as
/// the failed flush already reported. One the database still cannot answer
/// for waits for the next flush.
async fn reconcile(db: &Db, meter: &Meter, unconfirmed: &mut Vec<(String, Vec<UsageEvent>)>) {
    for _ in 0..RECONCILE_PER_FLUSH.min(unconfirmed.len()) {
        let (batch_id, events) = unconfirmed.remove(0);
        match batch_landed(db, &batch_id).await {
            Ok(true) => {
                meter.unstrand(&events);
                // Delayed confirmation: a prior DB refresh may already have
                // included this batch, so invalidate the touched scopes instead
                // of adding the delta again.
                after_commit(meter, &events, None).await;
            }
            Ok(false) => {}
            // Still unanswerable: back of the queue, so the next flush asks
            // about the others first.
            Err(_) => unconfirmed.push((batch_id, events)),
        }
    }
}

/// What a batch's landing in the database means for this process: the
/// persisted rows and counters carry it now, so the local delta drops it,
/// and the budget-alert evaluator is nudged. The same for a flush that just
/// committed and for a batch `reconcile` confirmed later.
///
/// The key cache is deliberately not touched: a cached `Principal` carries
/// no spend (budget windows are read via `limits::cost::read_scope`), so there
/// is nothing stale to drop. Dropping it anyway emptied the auth cache for
/// every hot key on every flush and bumped its generation, which discards every
/// fill in flight — under load the cache never warmed and each request re-ran
/// the principal query.
async fn after_commit(meter: &Meter, events: &[UsageEvent], flush_meta: Option<(u64, u64)>) {
    let mut teams: Vec<String> = Vec::new();
    let mut orgs: Vec<String> = Vec::new();
    for event in events.iter().filter(|e| e.cost > 0.0 && e.cost.is_finite()) {
        if !teams.contains(&event.team_id) {
            teams.push(event.team_id.clone());
        }
        if let Some(org) = &event.org_id {
            if !orgs.contains(org) {
                orgs.push(org.clone());
            }
        }
    }
    let mut deltas: Vec<crate::limits::cost::CommittedDelta> = Vec::new();
    let mut touched_scopes: Vec<BudgetScope> = Vec::new();
    if meter.spend_cache.get().is_some() {
        let mut push_delta = |scope: BudgetScope, ts: chrono::DateTime<chrono::Utc>, cost: f64| {
            if !touched_scopes.contains(&scope) {
                touched_scopes.push(scope.clone());
            }
            deltas.push(crate::limits::cost::CommittedDelta { scope, ts, cost });
        };
        for event in events.iter().filter(|e| e.cost > 0.0 && e.cost.is_finite()) {
            push_delta(
                BudgetScope::Member {
                    user: event.user_id.clone(),
                    team: event.team_id.clone(),
                },
                event.ts,
                event.cost,
            );
            push_delta(
                BudgetScope::Team(event.team_id.clone()),
                event.ts,
                event.cost,
            );
            if let Some(org) = event.org_id.as_deref().filter(|o| !o.is_empty()) {
                push_delta(BudgetScope::Org(org.to_owned()), event.ts, event.cost);
            }
            if !event.model.is_empty() {
                push_delta(
                    BudgetScope::Model(event.model.clone()),
                    event.ts,
                    event.cost,
                );
            }
            if let Some(provider) = event.provider_id.as_deref().filter(|p| !p.is_empty()) {
                push_delta(
                    BudgetScope::Provider(provider.to_owned()),
                    event.ts,
                    event.cost,
                );
            }
            if let Some(session_id) = event.session_id.as_deref().filter(|s| !s.is_empty()) {
                push_delta(
                    BudgetScope::Session {
                        key_id: event.key_id.clone(),
                        session_id: session_id.to_owned(),
                    },
                    event.ts,
                    event.cost,
                );
            }
        }
    }
    // Publish the cache update and drop pending spend under the same `pending`
    // lock that `over_locked` acquires, so admission never observes the torn
    // state where both the cache and `pending` carry the same batch.
    meter.commit_and_forget(events, flush_meta, &touched_scopes, &deltas);
    // The same touched scopes feed the budget-alert evaluator (`on_flush` on
    // the gateway's usage writer): spend moved, so a threshold may have been
    // crossed. Non-blocking — the evaluation itself happens on the alert
    // task, never on the flush.
    if let Some(alerts) = meter.alerts.get() {
        let mut scopes = std::collections::BTreeSet::new();
        for (kind, ids) in [("team", &teams), ("org", &orgs)] {
            for id in ids {
                scopes.insert(crate::alerts::Scope {
                    kind,
                    id: id.clone(),
                });
            }
        }
        // The team-member scope: a member's ceiling is per (user, team), so
        // that pair — not the key — is what the evaluator resolves.
        for event in events.iter().filter(|e| e.cost > 0.0 && e.cost.is_finite()) {
            scopes.insert(crate::alerts::Scope {
                kind: "member",
                id: format!("{}/{}", event.user_id, event.team_id),
            });
        }
        alerts.notify_flush(scopes);
    }
}

/// Per-phase durations of a single `write_batch` attempt, used for slow-flush
/// diagnostics so operators can distinguish pool starvation (`acquire`),
/// `usage_logs` ingestion (`insert`), spend staging (`spend`), and WAL sync
/// (`commit`).
#[derive(Default, Debug, Clone, Copy)]
struct FlushTiming {
    acquire_ms: u64,
    insert_ms: u64,
    spend_ms: u64,
    commit_ms: u64,
}

async fn flush(
    db: &Db,
    meter: &Meter,
    batch: &mut Vec<UsageEvent>,
    unconfirmed: &mut Vec<(String, Vec<UsageEvent>)>,
) {
    reconcile(db, meter, unconfirmed).await;
    // A batch holding a row the database refuses comes back unwritten and is
    // halved until that row stands alone, so it costs itself and not the rows
    // of every other tenant that happened to share the flush.
    let mut pending = vec![std::mem::take(batch)];
    while let Some(events) = pending.pop() {
        if let Some(mut head) = flush_events(db, meter, events, unconfirmed).await {
            let tail = head.split_off(head.len() / 2);
            pending.push(tail);
            pending.push(head);
        }
    }
}

/// Write one batch, with retries. Returns the events when the database
/// refused a value in them and there is more than one row to split.
async fn flush_events(
    db: &Db,
    meter: &Meter,
    events: Vec<UsageEvent>,
    unconfirmed: &mut Vec<(String, Vec<UsageEvent>)>,
) -> Option<Vec<UsageEvent>> {
    if events.is_empty() {
        return None;
    }
    let started = Instant::now();
    // Mark the flush active against SpendCache before the first write attempt
    // so concurrent DB refreshes know a commit is in flight and will neither
    // cache an ambiguous snapshot nor be double-counted by `after_commit`.
    let flush_guard = meter.spend_cache.get().map(|cache| cache.begin_flush());
    // One id for the batch, not one per attempt: every retry writes the same
    // marker, which is what lets the database recognize a redo.
    let batch_id = uuid::Uuid::new_v4().to_string();
    let mut outcome: Result<FlushTiming, sqlx::Error>;
    // Attempts spent on each kind of failure; the loop ends when either
    // budget is exhausted or the write succeeds.
    let mut ambiguous_failures = 0usize;
    let mut contention_failures = 0usize;
    let mut attempts = 0usize;
    loop {
        // A failed write does not mean the batch did not land. A commit can
        // succeed and have its acknowledgement lost on the way back, and then
        // redoing it inserts every usage row twice and adds every spend delta
        // twice — permanently over-charging a budget to recover from a
        // network blip. So a retry asks first whether the work is already
        // there (unless Postgres explicitly rolled back with 40P01/40001/55P03).
        // If the question itself cannot be answered the retry still proceeds:
        // the marker's primary key aborts the redo on its own, and this lookup
        // only decides whether that abort is reported as a loss or as the
        // success it actually is (the tail check below asks once more after
        // the last attempt, and remembers a question the database could not
        // answer).
        //
        // A contention error does not rule out an earlier committed attempt:
        // a table lock can abort the marker INSERT with `55P03` before its
        // unique check runs, so run the lookup after every failed attempt.
        if attempts > 0 && batch_landed(db, &batch_id).await.unwrap_or(false) {
            outcome = Ok(FlushTiming::default());
            break;
        }
        attempts += 1;
        outcome = write_batch(db, &events, &batch_id).await;
        let Err(err) = &outcome else { break };
        if is_pg_data_error(err) {
            break;
        }
        let last_was_contention = is_pg_retryable_contention(err);
        let delay = if last_was_contention {
            contention_failures += 1;
            if contention_failures >= CONTENTION_RETRIES {
                break;
            }
            contention_retry_backoff(contention_failures - 1)
        } else {
            ambiguous_failures += 1;
            if ambiguous_failures >= FLUSH_RETRIES {
                break;
            }
            FLUSH_RETRY_BACKOFF
        };
        tokio::time::sleep(delay).await;
    }
    // The last attempt's commit is ambiguous in exactly the same way, and no
    // iteration follows to notice. Without this the batch is written off
    // while the database holds it: the rows and the spend deltas are durable,
    // and the pending delta is kept on top of them, so every budget check
    // counts the same money twice until the process restarts. When the
    // database cannot even answer the question, the batch is kept aside and
    // asked about again on the next flush (`reconcile`).
    let mut unanswered = false;
    if outcome.is_err() {
        match batch_landed(db, &batch_id).await {
            Ok(true) => outcome = Ok(FlushTiming::default()),
            Ok(false) => {}
            Err(_) => unanswered = true,
        }
    }
    if !unanswered && events.len() > 1 && outcome.as_ref().is_err_and(is_pg_data_error) {
        return Some(events);
    }
    let elapsed = started.elapsed();
    match outcome {
        Ok(timing) => {
            if elapsed >= SLOW_FLUSH_WARN || contention_failures > 0 || ambiguous_failures > 0 {
                eprintln!(
                    "usage flush slow/retried: total_ms={} events={} attempts={} \
                     contention_retries={} ambiguous_retries={} acquire_ms={} \
                     insert_ms={} spend_ms={} commit_ms={}",
                    elapsed.as_millis(),
                    events.len(),
                    attempts,
                    contention_failures,
                    ambiguous_failures,
                    timing.acquire_ms,
                    timing.insert_ms,
                    timing.spend_ms,
                    timing.commit_ms,
                );
            }
            after_commit(
                meter,
                &events,
                flush_guard.as_ref().map(|g| (g.flush_id(), g.start_seq())),
            )
            .await;
        }
        Err(err) => {
            eprintln!(
                "usage flush failed after {attempts} attempts ({}ms, contention_retries={contention_failures}, ambiguous_retries={ambiguous_failures}), dropping {} events: {err}",
                elapsed.as_millis(),
                events.len()
            );
            meter
                .dropped
                .fetch_add(events.len() as u64, Ordering::Relaxed);
            // The rows are gone, the money is not. Keeping the pending delta
            // means a database outage costs this deployment its usage detail
            // and not its budgets: the alternative discards the spend of
            // every request made while the database was unreachable.
            meter.strand(&events);
            if unanswered {
                if unconfirmed.len() >= UNCONFIRMED_MAX {
                    unconfirmed.remove(0);
                }
                unconfirmed.push((batch_id, events));
            }
        }
    }
    None
}

/// Per-scope spend deltas: (key, team, org), one UPDATE each per batch.
/// Ordered by id so SQLite applies them in a deterministic order; Postgres
/// takes its row locks in the statement's own `ORDER BY id` (see
/// `PG_UPDATE_API_KEY_SPEND`).
type ScopeDeltas<'a> = (
    BTreeMap<&'a str, f64>,
    BTreeMap<&'a str, f64>,
    BTreeMap<&'a str, f64>,
);

fn spend_deltas(events: &[UsageEvent]) -> ScopeDeltas<'_> {
    let mut keys: BTreeMap<&str, f64> = BTreeMap::new();
    let mut teams: BTreeMap<&str, f64> = BTreeMap::new();
    let mut orgs: BTreeMap<&str, f64> = BTreeMap::new();
    for event in events.iter().filter(|e| e.cost > 0.0 && e.cost.is_finite()) {
        *keys.entry(&event.key_id).or_default() += event.cost;
        *teams.entry(&event.team_id).or_default() += event.cost;
        if let Some(org) = &event.org_id {
            *orgs.entry(org.as_str()).or_default() += event.cost;
        }
    }
    (keys, teams, orgs)
}

const INSERT_COLUMNS: &str = "api_key_id, request_id, team_id, org_id, user_id, model, status, \
     status_code, provider_id, upstream_model, protocol, stream, tokens_in, tokens_out, \
     cached_tokens, cache_write_tokens, reasoning_tokens, tool_call_count, cost, latency_ms, \
     ttft_ms, risk_class, use_case, ts, provider_type, reference_cost, finish_reason, end_user, \
     agent, session_id, estimated, price_input, price_output, price_cache_ratio, currency, \
     config_hash, tried_targets, price_cached_input, price_cache_write, price_reasoning_output, \
     gateway_overhead_ms, upstream_ttfb_ms, delegator_id, chain_id, chain_depth, \
     response_cache_hit, response_cache_saved_tokens, response_cache_saved_cost";

const OUTCOME_COLUMNS: &str = "ts, request_id, api_key_id, team_id, org_id, user_id, model, \
     agent, session_id, source, tool_name, call_id, is_error, duration_ms, batch_size, \
     actions, confidence, command";

/// The receipt's fallback chain as it is stored: JSON, or NULL when nothing
/// was walked past — including every row written before the column existed,
/// so a bare NULL never claims a first-candidate serve it cannot know about.
fn tried_targets_json(tried: &[TriedTarget]) -> Option<String> {
    if tried.is_empty() {
        None
    } else {
        serde_json::to_string(tried).ok()
    }
}

/// One `tool_call_logs` row per distinct tool name per response, with the
/// number of call slots carrying it (the gateway's `record_tool_call`).
fn tool_name_counts(tool_calls: &[String]) -> Vec<(&str, i64)> {
    let mut counts: Vec<(&str, i64)> = Vec::new();
    for name in tool_calls {
        if let Some(entry) = counts.iter_mut().find(|(n, _)| *n == name.as_str()) {
            entry.1 += 1;
        } else {
            counts.push((name.as_str(), 1));
        }
    }
    counts
}

/// Whether a previous attempt at this batch committed after all. Only the
/// marker is consulted: it is written inside the batch's transaction, so its
/// presence means the whole transaction landed and its absence means none of
/// it did.
async fn batch_landed(db: &Db, batch_id: &str) -> Result<bool, sqlx::Error> {
    // The marker's own column, not a literal: Postgres types a bare `SELECT 1`
    // as `int4`, so decoding it as `i64` fails to decode rather than returning
    // a row, and both callers read that error as "did not land". The bug would
    // be invisible here — the golden and the unit tests run SQLite, which is
    // dynamically typed — and would strand every ambiguous commit in
    // production. Selecting `id` is a VARCHAR in both dialects.
    let found: Option<String> = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar("SELECT id FROM usage_flushes WHERE id = ?1")
                .bind(batch_id)
                .fetch_optional(pool)
                .await?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar("SELECT id FROM usage_flushes WHERE id = $1")
                .bind(batch_id)
                .fetch_optional(pool)
                .await?
        }
    };
    Ok(found.is_some())
}

/// Markers are only needed for as long as a batch can still be retried, which
/// is a few seconds, or re-asked about by `reconcile` after an outage. An hour
/// is a generous margin and keeps the table from growing without bound.
const FLUSH_MARKER_RETENTION: Duration = Duration::from_secs(3600);

/// Delete markers past `FLUSH_MARKER_RETENTION`, except `keep`: the batches
/// this process still has in `unconfirmed`. Their marker is the only evidence
/// of whether they landed, and an outage longer than the retention would
/// otherwise let the pruner (which runs on a timer, even on an idle pod) erase
/// it just before `reconcile` asks, turning a landed batch into a stranded,
/// double-counted one. Peers do not know this process's list; for them the
/// hour stays the margin, as it was when pruning rode on every write.
async fn prune_flush_markers(db: &Db, keep: &[String]) -> Result<(), sqlx::Error> {
    let cutoff =
        chrono::Utc::now() - chrono::Duration::from_std(FLUSH_MARKER_RETENTION).expect("in range");
    match db {
        Db::Sqlite(pool) => {
            let keep = serde_json::to_string(keep).expect("strings serialize");
            sqlx::query(
                "DELETE FROM usage_flushes WHERE ts < ?1 \
                 AND id NOT IN (SELECT value FROM json_each(?2))",
            )
            .bind(cutoff.format("%Y-%m-%d %H:%M:%S%.6f").to_string())
            .bind(keep)
            .execute(pool)
            .await?;
        }
        Db::Postgres(pool) => {
            sqlx::query(
                "DELETE FROM usage_flushes WHERE ts < $1::timestamptz \
                 AND id <> ALL($2::text[])",
            )
            .bind(cutoff.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string())
            .bind(keep)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// The most parameters one multi-row `INSERT` binds: well under SQLite's
/// 32766 and Postgres' 65535, so a statement is never refused for its size.
/// Larger batches split cleanly across a handful of chunked statements.
const MAX_BINDS_PER_INSERT: usize = 16_384;
const USAGE_COLUMN_COUNT: usize = 48;
const OUTCOME_COLUMN_COUNT: usize = 18;
const TOOL_CALL_COLUMN_COUNT: usize = 11;

/// Each event's timestamp in the dialect's text form, indexed like `events`.
fn stamps(events: &[UsageEvent], format: &str) -> Vec<String> {
    events
        .iter()
        .map(|e| e.ts.format(format).to_string())
        .collect()
}

/// The batch's `usage_logs`, `tool_results` and `tool_call_logs` rows as
/// multi-row `INSERT`s — a few round trips per batch instead of one per row,
/// which is what bounded the single flusher's throughput. Rows keep the
/// events' order within each table. One expansion per dialect: the binds are
/// the same, only the builder type and the timestamp cast differ. The
/// statements are not kept prepared: their text varies with the row count,
/// and caching every shape would evict the hot request-path statements from
/// the connection's statement cache.
/// `tool_results` and `tool_call_logs` multi-row inserts shared by both
/// dialects. Kept separate from `usage_logs` because Postgres ingests
/// `usage_logs` via `UNNEST` in one prepared statement.
macro_rules! insert_tool_rows {
    ($tx:ident, $db:ty, $ts_cast:literal, $events:expr, $stamps:expr, $usage:expr) => {{
        let events: &[UsageEvent] = $events;
        let stamps: &[String] = $stamps;
        let usage: &[(&UsageEvent, &String)] = $usage;

        let outcomes: Vec<(&UsageEvent, &String, &crate::tool_outcomes::ToolOutcome)> = events
            .iter()
            .zip(stamps)
            .flat_map(|(e, ts)| e.tool_results.iter().map(move |o| (e, ts, o)))
            .collect();
        for chunk in outcomes.chunks(MAX_BINDS_PER_INSERT / OUTCOME_COLUMN_COUNT) {
            let mut q = sqlx::QueryBuilder::<$db>::new(format!(
                "INSERT INTO tool_results ({OUTCOME_COLUMNS}) "
            ));
            q.push_values(chunk, |mut row, (e, ts, o)| {
                row.push_bind(*ts)
                    .push_unseparated($ts_cast)
                    .push_bind(&e.request_id)
                    .push_bind(&e.key_id)
                    .push_bind(&e.team_id)
                    .push_bind(&e.org_id)
                    .push_bind(&e.user_id)
                    .push_bind(&e.model)
                    .push_bind(&e.agent)
                    .push_bind(&e.session_id)
                    .push_bind(o.source)
                    .push_bind(&o.name)
                    .push_bind(&o.call_id)
                    .push_bind(o.is_error)
                    .push_bind(o.duration_ms)
                    .push_bind(o.batch_size)
                    .push_bind(&o.actions)
                    .push_bind(o.confidence)
                    .push_bind(&o.command);
            });
            q.build().persistent(false).execute(&mut *$tx).await?;
        }

        let tool_calls: Vec<(&UsageEvent, &String, &str, i64)> = usage
            .iter()
            .flat_map(|&(e, ts)| {
                tool_name_counts(&e.tool_calls)
                    .into_iter()
                    .map(move |(name, count)| (e, ts, name, count))
            })
            .collect();
        for chunk in tool_calls.chunks(MAX_BINDS_PER_INSERT / TOOL_CALL_COLUMN_COUNT) {
            let mut q = sqlx::QueryBuilder::<$db>::new(
                "INSERT INTO tool_call_logs (api_key_id, team_id, org_id, model, provider_id, \
                 agent, session_id, tool_name, count, ts, request_id) ",
            );
            q.push_values(chunk, |mut row, &(e, ts, name, count)| {
                row.push_bind(&e.key_id)
                    .push_bind(&e.team_id)
                    .push_bind(&e.org_id)
                    .push_bind(&e.model)
                    .push_bind(&e.provider_id)
                    .push_bind(&e.agent)
                    .push_bind(&e.session_id)
                    .push_bind(name)
                    .push_bind(count)
                    .push_bind(ts)
                    .push_unseparated($ts_cast)
                    .push_bind(&e.request_id);
            });
            q.build().persistent(false).execute(&mut *$tx).await?;
        }
    }};
}

/// SQLite multi-row `INSERT`s for `usage_logs`, `tool_results`, and
/// `tool_call_logs`. Rows keep the events' order within each table.
macro_rules! insert_rows_sqlite {
    ($tx:ident, $events:expr, $stamps:expr) => {{
        let events: &[UsageEvent] = $events;
        let stamps: &[String] = $stamps;
        let usage: Vec<(&UsageEvent, &String)> = events
            .iter()
            .zip(stamps)
            .filter(|(e, _)| e.usage_row)
            .collect();
        for chunk in usage.chunks(MAX_BINDS_PER_INSERT / USAGE_COLUMN_COUNT) {
            let mut q = sqlx::QueryBuilder::<sqlx::Sqlite>::new(format!(
                "INSERT INTO usage_logs ({INSERT_COLUMNS}) "
            ));
            q.push_values(chunk, |mut row, (e, ts)| {
                row.push_bind(&e.key_id)
                    .push_bind(&e.request_id)
                    .push_bind(&e.team_id)
                    .push_bind(&e.org_id)
                    .push_bind(&e.user_id)
                    .push_bind(&e.model)
                    .push_bind(e.status)
                    .push_bind(e.status_code)
                    .push_bind(&e.provider_id)
                    .push_bind(&e.upstream_model)
                    .push_bind(e.protocol)
                    .push_bind(e.stream)
                    .push_bind(e.tokens_in)
                    .push_bind(e.tokens_out)
                    .push_bind(e.cached_tokens)
                    .push_bind(e.cache_write_tokens)
                    .push_bind(e.reasoning_tokens)
                    .push_bind(e.tool_calls.len() as i64)
                    .push_bind(if e.cost.is_finite() { e.cost } else { 0.0 })
                    .push_bind(e.latency_ms)
                    .push_bind(e.ttft_ms)
                    .push_bind(&e.risk_class)
                    .push_bind(&e.use_case)
                    .push_bind(*ts)
                    .push_bind(&e.provider_type)
                    .push_bind(e.reference_cost)
                    .push_bind(&e.finish_reason)
                    .push_bind(&e.end_user)
                    .push_bind(&e.agent)
                    .push_bind(&e.session_id)
                    .push_bind(e.estimated)
                    .push_bind(e.price_input)
                    .push_bind(e.price_output)
                    .push_bind(e.price_cache_ratio)
                    .push_bind(&e.currency)
                    .push_bind(&e.config_hash)
                    .push_bind(tried_targets_json(&e.tried))
                    .push_bind(e.price_cached_input)
                    .push_bind(e.price_cache_write)
                    .push_bind(e.price_reasoning_output)
                    .push_bind(e.gateway_overhead_ms)
                    .push_bind(e.upstream_ttfb_ms)
                    .push_bind(&e.delegator_id)
                    .push_bind(&e.chain_id)
                    .push_bind(e.chain_depth)
                    .push_bind(e.response_cache_hit)
                    .push_bind(e.response_cache_saved_tokens)
                    .push_bind(e.response_cache_saved_cost);
            });
            q.build().persistent(false).execute(&mut *$tx).await?;
        }
        insert_tool_rows!($tx, sqlx::Sqlite, "", events, stamps, &usage);
    }};
}

/// Postgres `UNNEST` bulk `INSERT` for `usage_logs`: one constant SQL statement
/// with 48 typed array binds regardless of batch size (100, 1024, or 4096 rows),
/// eliminating multi-chunk SQL parsing/planning overhead and round trips.
/// Compatible with PgBouncer transaction pooling.
const PG_INSERT_USAGE_LOGS_UNNEST: &str = "\
    INSERT INTO usage_logs (\
        api_key_id, request_id, team_id, org_id, user_id, model, status, \
        status_code, provider_id, upstream_model, protocol, stream, tokens_in, tokens_out, \
        cached_tokens, cache_write_tokens, reasoning_tokens, tool_call_count, cost, latency_ms, \
        ttft_ms, risk_class, use_case, ts, provider_type, reference_cost, finish_reason, end_user, \
        agent, session_id, estimated, price_input, price_output, price_cache_ratio, currency, \
        config_hash, tried_targets, price_cached_input, price_cache_write, price_reasoning_output, \
        gateway_overhead_ms, upstream_ttfb_ms, delegator_id, chain_id, chain_depth, \
        response_cache_hit, response_cache_saved_tokens, response_cache_saved_cost\
    ) \
    SELECT \
        u.c1, u.c2, u.c3, u.c4, u.c5, u.c6, u.c7, \
        u.c8::int4, u.c9, u.c10, u.c11, u.c12, u.c13::int4, u.c14::int4, \
        u.c15::int4, u.c16::int4, u.c17::int4, u.c18::int4, u.c19, u.c20::int4, \
        u.c21::int4, u.c22, u.c23, u.c24::timestamptz, u.c25, u.c26, u.c27, u.c28, \
        u.c29, u.c30, u.c31, u.c32, u.c33, u.c34, u.c35, \
        u.c36, u.c37, u.c38, u.c39, u.c40, \
        u.c41::int4, u.c42::int4, u.c43, u.c44, u.c45, \
        u.c46, u.c47, u.c48 \
    FROM UNNEST(\
        $1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], \
        $8::int8[], $9::text[], $10::text[], $11::text[], $12::bool[], $13::int8[], $14::int8[], \
        $15::int8[], $16::int8[], $17::int8[], $18::int8[], $19::float8[], $20::int8[], \
        $21::int8[], $22::text[], $23::text[], $24::text[], $25::text[], $26::float8[], $27::text[], $28::text[], \
        $29::text[], $30::text[], $31::bool[], $32::float8[], $33::float8[], $34::float8[], $35::text[], \
        $36::text[], $37::text[], $38::float8[], $39::float8[], $40::float8[], \
        $41::int8[], $42::int8[], $43::text[], $44::text[], $45::int4[], \
        $46::bool[], $47::int8[], $48::float8[]\
    ) AS u(\
        c1, c2, c3, c4, c5, c6, c7, \
        c8, c9, c10, c11, c12, c13, c14, \
        c15, c16, c17, c18, c19, c20, \
        c21, c22, c23, c24, c25, c26, c27, c28, \
        c29, c30, c31, c32, c33, c34, c35, \
        c36, c37, c38, c39, c40, \
        c41, c42, c43, c44, c45, \
        c46, c47, c48\
    )";

async fn insert_pg_usage_logs_unnest(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    usage: &[(&UsageEvent, &String)],
) -> Result<(), sqlx::Error> {
    if usage.is_empty() {
        return Ok(());
    }
    let n = usage.len();
    let mut key_id = Vec::with_capacity(n);
    let mut request_id = Vec::with_capacity(n);
    let mut team_id = Vec::with_capacity(n);
    let mut org_id = Vec::with_capacity(n);
    let mut user_id = Vec::with_capacity(n);
    let mut model = Vec::with_capacity(n);
    let mut status = Vec::with_capacity(n);
    let mut status_code = Vec::with_capacity(n);
    let mut provider_id = Vec::with_capacity(n);
    let mut upstream_model = Vec::with_capacity(n);
    let mut protocol = Vec::with_capacity(n);
    let mut stream = Vec::with_capacity(n);
    let mut tokens_in = Vec::with_capacity(n);
    let mut tokens_out = Vec::with_capacity(n);
    let mut cached_tokens = Vec::with_capacity(n);
    let mut cache_write_tokens = Vec::with_capacity(n);
    let mut reasoning_tokens = Vec::with_capacity(n);
    let mut tool_call_count = Vec::with_capacity(n);
    let mut cost = Vec::with_capacity(n);
    let mut latency_ms = Vec::with_capacity(n);
    let mut ttft_ms = Vec::with_capacity(n);
    let mut risk_class = Vec::with_capacity(n);
    let mut use_case = Vec::with_capacity(n);
    let mut ts = Vec::with_capacity(n);
    let mut provider_type = Vec::with_capacity(n);
    let mut reference_cost = Vec::with_capacity(n);
    let mut finish_reason = Vec::with_capacity(n);
    let mut end_user = Vec::with_capacity(n);
    let mut agent = Vec::with_capacity(n);
    let mut session_id = Vec::with_capacity(n);
    let mut estimated = Vec::with_capacity(n);
    let mut price_input = Vec::with_capacity(n);
    let mut price_output = Vec::with_capacity(n);
    let mut price_cache_ratio = Vec::with_capacity(n);
    let mut currency = Vec::with_capacity(n);
    let mut config_hash = Vec::with_capacity(n);
    let mut tried_targets = Vec::with_capacity(n);
    let mut price_cached_input = Vec::with_capacity(n);
    let mut price_cache_write = Vec::with_capacity(n);
    let mut price_reasoning_output = Vec::with_capacity(n);
    let mut gateway_overhead_ms = Vec::with_capacity(n);
    let mut upstream_ttfb_ms = Vec::with_capacity(n);
    let mut delegator_id = Vec::with_capacity(n);
    let mut chain_id = Vec::with_capacity(n);
    let mut chain_depth = Vec::with_capacity(n);
    let mut response_cache_hit = Vec::with_capacity(n);
    let mut response_cache_saved_tokens = Vec::with_capacity(n);
    let mut response_cache_saved_cost = Vec::with_capacity(n);

    let clamp_i32 = |v: i64| v.clamp(i32::MIN as i64, i32::MAX as i64);
    let clamp_opt_i32 = |v: Option<i64>| v.map(clamp_i32);

    for &(e, stamp) in usage {
        key_id.push(e.key_id.as_str());
        request_id.push(e.request_id.as_str());
        team_id.push(e.team_id.as_str());
        org_id.push(e.org_id.as_deref());
        user_id.push(e.user_id.as_str());
        model.push(e.model.as_str());
        status.push(e.status);
        status_code.push(clamp_opt_i32(e.status_code));
        provider_id.push(e.provider_id.as_deref());
        upstream_model.push(e.upstream_model.as_deref());
        protocol.push(e.protocol);
        stream.push(e.stream);
        tokens_in.push(clamp_i32(e.tokens_in));
        tokens_out.push(clamp_i32(e.tokens_out));
        cached_tokens.push(clamp_i32(e.cached_tokens));
        cache_write_tokens.push(clamp_i32(e.cache_write_tokens));
        reasoning_tokens.push(clamp_i32(e.reasoning_tokens));
        tool_call_count.push(clamp_i32(e.tool_calls.len() as i64));
        cost.push(if e.cost.is_finite() { e.cost } else { 0.0 });
        latency_ms.push(clamp_i32(e.latency_ms));
        ttft_ms.push(clamp_opt_i32(e.ttft_ms));
        risk_class.push(e.risk_class.as_deref());
        use_case.push(e.use_case.as_deref());
        ts.push(stamp.as_str());
        provider_type.push(e.provider_type.as_deref());
        reference_cost.push(e.reference_cost);
        finish_reason.push(e.finish_reason.as_deref());
        end_user.push(e.end_user.as_deref());
        agent.push(e.agent.as_deref());
        session_id.push(e.session_id.as_deref());
        estimated.push(e.estimated);
        price_input.push(e.price_input);
        price_output.push(e.price_output);
        price_cache_ratio.push(e.price_cache_ratio);
        currency.push(e.currency.as_deref());
        config_hash.push(e.config_hash.as_deref());
        tried_targets.push(tried_targets_json(&e.tried));
        price_cached_input.push(e.price_cached_input);
        price_cache_write.push(e.price_cache_write);
        price_reasoning_output.push(e.price_reasoning_output);
        gateway_overhead_ms.push(clamp_opt_i32(e.gateway_overhead_ms));
        upstream_ttfb_ms.push(clamp_opt_i32(e.upstream_ttfb_ms));
        delegator_id.push(e.delegator_id.as_deref());
        chain_id.push(e.chain_id.as_deref());
        chain_depth.push(e.chain_depth);
        response_cache_hit.push(e.response_cache_hit);
        response_cache_saved_tokens.push(e.response_cache_saved_tokens);
        response_cache_saved_cost.push(e.response_cache_saved_cost);
    }

    sqlx::query(PG_INSERT_USAGE_LOGS_UNNEST)
        .bind(&key_id)
        .bind(&request_id)
        .bind(&team_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(&model)
        .bind(&status)
        .bind(&status_code)
        .bind(&provider_id)
        .bind(&upstream_model)
        .bind(&protocol)
        .bind(&stream)
        .bind(&tokens_in)
        .bind(&tokens_out)
        .bind(&cached_tokens)
        .bind(&cache_write_tokens)
        .bind(&reasoning_tokens)
        .bind(&tool_call_count)
        .bind(&cost)
        .bind(&latency_ms)
        .bind(&ttft_ms)
        .bind(&risk_class)
        .bind(&use_case)
        .bind(&ts)
        .bind(&provider_type)
        .bind(&reference_cost)
        .bind(&finish_reason)
        .bind(&end_user)
        .bind(&agent)
        .bind(&session_id)
        .bind(&estimated)
        .bind(&price_input)
        .bind(&price_output)
        .bind(&price_cache_ratio)
        .bind(&currency)
        .bind(&config_hash)
        .bind(&tried_targets)
        .bind(&price_cached_input)
        .bind(&price_cache_write)
        .bind(&price_reasoning_output)
        .bind(&gateway_overhead_ms)
        .bind(&upstream_ttfb_ms)
        .bind(&delegator_id)
        .bind(&chain_id)
        .bind(&chain_depth)
        .bind(&response_cache_hit)
        .bind(&response_cache_saved_tokens)
        .bind(&response_cache_saved_cost)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Bulk spend updates for Postgres: one round trip per scope table regardless
/// of key/team/org fan-out. The `locked` CTE takes the row locks in the
/// explicit `ORDER BY id`, so concurrent writers queue up in the same order
/// instead of deadlocking (`40P01`) on each other. That order comes from the
/// SQL, not from the Rust map: on Postgres the order of the bound arrays is
/// irrelevant (and byte order may differ from the column's collation, which is
/// fine as long as every writer uses this same statement).
///
/// `FOR NO KEY UPDATE`, not `FOR UPDATE`: it is the lock the `UPDATE` of a
/// non-key column (`spend`) takes anyway, and unlike `FOR UPDATE` it does not
/// conflict with the `FOR KEY SHARE` that foreign-key checks take, so creating
/// a team, user or membership under a locked row does not wait for the fold.
const PG_UPDATE_API_KEY_SPEND: &str = "\
    WITH locked AS MATERIALIZED (\
        SELECT id FROM api_keys WHERE id = ANY($1::text[]) ORDER BY id FOR NO KEY UPDATE\
    ) \
    UPDATE api_keys AS t \
    SET spend = t.spend + v.delta \
    FROM unnest($1::text[], $2::float8[]) AS v(id, delta) \
    JOIN locked ON locked.id = v.id \
    WHERE t.id = v.id";

const PG_UPDATE_TEAM_SPEND: &str = "\
    WITH locked AS MATERIALIZED (\
        SELECT id FROM teams WHERE id = ANY($1::text[]) ORDER BY id FOR NO KEY UPDATE\
    ) \
    UPDATE teams AS t \
    SET spend = t.spend + v.delta \
    FROM unnest($1::text[], $2::float8[]) AS v(id, delta) \
    JOIN locked ON locked.id = v.id \
    WHERE t.id = v.id";

const PG_UPDATE_ORG_SPEND: &str = "\
    WITH locked AS MATERIALIZED (\
        SELECT id FROM organizations WHERE id = ANY($1::text[]) ORDER BY id FOR NO KEY UPDATE\
    ) \
    UPDATE organizations AS t \
    SET spend = t.spend + v.delta \
    FROM unnest($1::text[], $2::float8[]) AS v(id, delta) \
    JOIN locked ON locked.id = v.id \
    WHERE t.id = v.id";

const PG_STAGE_SPEND_DELTAS: &str = "\
    INSERT INTO spend_deltas (scope, scope_id, delta) \
    SELECT * FROM UNNEST($1::text[], $2::text[], $3::float8[])";

async fn apply_pg_spend_deltas(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sql: &'static str,
    deltas: &BTreeMap<String, f64>,
) -> Result<(), sqlx::Error> {
    if deltas.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = deltas.keys().map(String::as_str).collect();
    let amounts: Vec<f64> = deltas.values().copied().collect();
    sqlx::query(sql)
        .bind(&ids)
        .bind(&amounts)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn stage_spend_deltas_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    keys: &BTreeMap<&str, f64>,
    teams: &BTreeMap<&str, f64>,
    orgs: &BTreeMap<&str, f64>,
) -> Result<(), sqlx::Error> {
    let total = keys.len() + teams.len() + orgs.len();
    if total == 0 {
        return Ok(());
    }
    let mut scopes: Vec<&str> = Vec::with_capacity(total);
    let mut ids: Vec<&str> = Vec::with_capacity(total);
    let mut amounts: Vec<f64> = Vec::with_capacity(total);
    for (scope, map) in [("key", keys), ("team", teams), ("org", orgs)] {
        for (&id, &delta) in map {
            scopes.push(scope);
            ids.push(id);
            amounts.push(delta);
        }
    }
    sqlx::query(PG_STAGE_SPEND_DELTAS)
        .bind(&scopes)
        .bind(&ids)
        .bind(&amounts)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn stage_spend_deltas_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    keys: &BTreeMap<&str, f64>,
    teams: &BTreeMap<&str, f64>,
    orgs: &BTreeMap<&str, f64>,
) -> Result<(), sqlx::Error> {
    let rows: Vec<(&str, &str, f64)> = [("key", keys), ("team", teams), ("org", orgs)]
        .into_iter()
        .flat_map(|(scope, map)| map.iter().map(move |(&id, &delta)| (scope, id, delta)))
        .collect();
    for chunk in rows.chunks(MAX_BINDS_PER_INSERT / 3) {
        let mut q = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "INSERT INTO spend_deltas (scope, scope_id, delta) ",
        );
        q.push_values(chunk, |mut row, &(scope, id, delta)| {
            row.push_bind(scope).push_bind(id).push_bind(delta);
        });
        q.build().persistent(false).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Result of a single `spend_deltas` fold attempt: distinguishes an empty
/// table (`Folded(0)`) from another replica currently holding the Postgres
/// advisory lock (`Busy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldOutcome {
    Folded(usize),
    Busy,
}

/// How long `Meter::drain` retries acquiring the advisory fold lock before
/// giving up (bounds graceful shutdown latency under contention).
const DRAIN_FOLD_BUDGET: Duration = Duration::from_secs(5);
const DRAIN_FOLD_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// Fold one chunk (up to `SPEND_FOLD_BATCH_LIMIT`) of staged `spend_deltas`
/// rows (optionally bounded to `id <= max_id`) into `api_keys.spend`,
/// `teams.spend`, and `organizations.spend`.
///
/// On Postgres, `pg_try_advisory_xact_lock` ensures at most one pod folds at
/// a time (zero write-write contention on hot team/org rows) and is released
/// automatically on commit/rollback (safe under PgBouncer transaction pooling).
async fn fold_spend_deltas_up_to(db: &Db, max_id: Option<i64>) -> Result<FoldOutcome, sqlx::Error> {
    use sqlx::Row;
    match db {
        Db::Sqlite(pool) => {
            let mut tx = pool.begin().await?;
            let claimed = if let Some(cutoff) = max_id {
                sqlx::query(
                    "DELETE FROM spend_deltas \
                     WHERE id IN (SELECT id FROM spend_deltas WHERE id <= ?1 ORDER BY id LIMIT ?2) \
                     RETURNING scope, scope_id, delta",
                )
                .bind(cutoff)
                .bind(SPEND_FOLD_BATCH_LIMIT)
                .fetch_all(&mut *tx)
                .await?
            } else {
                sqlx::query(
                    "DELETE FROM spend_deltas \
                     WHERE id IN (SELECT id FROM spend_deltas ORDER BY id LIMIT ?1) \
                     RETURNING scope, scope_id, delta",
                )
                .bind(SPEND_FOLD_BATCH_LIMIT)
                .fetch_all(&mut *tx)
                .await?
            };
            let count = claimed.len();
            if count == 0 {
                tx.commit().await?;
                return Ok(FoldOutcome::Folded(0));
            }
            let mut keys: BTreeMap<String, f64> = BTreeMap::new();
            let mut teams: BTreeMap<String, f64> = BTreeMap::new();
            let mut orgs: BTreeMap<String, f64> = BTreeMap::new();
            for row in claimed {
                let scope: String = row.try_get("scope")?;
                let scope_id: String = row.try_get("scope_id")?;
                let delta: f64 = row.try_get("delta")?;
                match scope.as_str() {
                    "key" => *keys.entry(scope_id).or_default() += delta,
                    "team" => *teams.entry(scope_id).or_default() += delta,
                    "org" => *orgs.entry(scope_id).or_default() += delta,
                    _ => {}
                }
            }
            for (id, delta) in keys {
                sqlx::query("UPDATE api_keys SET spend = spend + ?1 WHERE id = ?2")
                    .bind(delta)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            for (id, delta) in teams {
                sqlx::query("UPDATE teams SET spend = spend + ?1 WHERE id = ?2")
                    .bind(delta)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            for (id, delta) in orgs {
                sqlx::query("UPDATE organizations SET spend = spend + ?1 WHERE id = ?2")
                    .bind(delta)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(FoldOutcome::Folded(count))
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                .bind(SPEND_FOLD_LOCK_KEY)
                .fetch_one(&mut *tx)
                .await?;
            if !acquired {
                tx.rollback().await?;
                return Ok(FoldOutcome::Busy);
            }
            let claimed = if let Some(cutoff) = max_id {
                sqlx::query(
                    "DELETE FROM spend_deltas \
                     WHERE id IN (SELECT id FROM spend_deltas WHERE id <= $1 ORDER BY id LIMIT $2) \
                     RETURNING scope, scope_id, delta",
                )
                .bind(cutoff)
                .bind(SPEND_FOLD_BATCH_LIMIT)
                .fetch_all(&mut *tx)
                .await?
            } else {
                sqlx::query(
                    "DELETE FROM spend_deltas \
                     WHERE id IN (SELECT id FROM spend_deltas ORDER BY id LIMIT $1) \
                     RETURNING scope, scope_id, delta",
                )
                .bind(SPEND_FOLD_BATCH_LIMIT)
                .fetch_all(&mut *tx)
                .await?
            };
            let count = claimed.len();
            if count == 0 {
                tx.commit().await?;
                return Ok(FoldOutcome::Folded(0));
            }
            let mut keys: BTreeMap<String, f64> = BTreeMap::new();
            let mut teams: BTreeMap<String, f64> = BTreeMap::new();
            let mut orgs: BTreeMap<String, f64> = BTreeMap::new();
            for row in claimed {
                let scope: String = row.try_get("scope")?;
                let scope_id: String = row.try_get("scope_id")?;
                let delta: f64 = row.try_get("delta")?;
                match scope.as_str() {
                    "key" => *keys.entry(scope_id).or_default() += delta,
                    "team" => *teams.entry(scope_id).or_default() += delta,
                    "org" => *orgs.entry(scope_id).or_default() += delta,
                    _ => {}
                }
            }
            apply_pg_spend_deltas(&mut tx, PG_UPDATE_API_KEY_SPEND, &keys).await?;
            apply_pg_spend_deltas(&mut tx, PG_UPDATE_TEAM_SPEND, &teams).await?;
            apply_pg_spend_deltas(&mut tx, PG_UPDATE_ORG_SPEND, &orgs).await?;
            tx.commit().await?;
            Ok(FoldOutcome::Folded(count))
        }
    }
}

/// Fold one chunk of staged `spend_deltas`.
pub async fn fold_spend_deltas(db: &Db) -> Result<FoldOutcome, sqlx::Error> {
    fold_spend_deltas_up_to(db, None).await
}

/// Drain every pending chunk in `spend_deltas` for the periodic background
/// folder; returns immediately if another replica holds the fold lock.
async fn fold_spend_deltas_all(db: &Db) -> Result<usize, sqlx::Error> {
    let mut total = 0usize;
    loop {
        match fold_spend_deltas_up_to(db, None).await? {
            FoldOutcome::Busy => return Ok(total),
            FoldOutcome::Folded(n) => {
                total += n;
                if n < SPEND_FOLD_BATCH_LIMIT as usize {
                    return Ok(total);
                }
            }
        }
    }
}

/// Synchronous fold for `Meter::drain`: captures the highest `spend_deltas.id`
/// committed so far (so drain does not loop indefinitely on rows arriving from
/// peer replicas) and retries `FoldOutcome::Busy` within `DRAIN_FOLD_BUDGET`.
async fn fold_spend_deltas_for_drain(db: &Db) -> Result<usize, sqlx::Error> {
    let cutoff: Option<i64> = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar("SELECT MAX(id) FROM spend_deltas")
                .fetch_one(pool)
                .await?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar("SELECT MAX(id) FROM spend_deltas")
                .fetch_one(pool)
                .await?
        }
    };
    let Some(max_id) = cutoff else {
        return Ok(0);
    };
    let deadline = Instant::now() + DRAIN_FOLD_BUDGET;
    let mut total = 0usize;
    loop {
        match fold_spend_deltas_up_to(db, Some(max_id)).await? {
            FoldOutcome::Busy => {
                if Instant::now() >= deadline {
                    eprintln!(
                        "spend delta fold on drain timed out waiting for fold lock \
                         (cutoff id={max_id}, folded={total})"
                    );
                    return Ok(total);
                }
                tokio::time::sleep(DRAIN_FOLD_RETRY_BACKOFF).await;
            }
            FoldOutcome::Folded(n) => {
                total += n;
                if n < SPEND_FOLD_BATCH_LIMIT as usize {
                    return Ok(total);
                }
            }
        }
    }
}

/// Atomically claim and remove every pending `spend_deltas` row for
/// `(scope, scope_id)` inside the caller's entity-deletion transaction,
/// returning the summed pending delta.
///
/// On Postgres this acquires the transaction-scoped `SPEND_FOLD_LOCK_KEY`
/// advisory lock first so any in-flight `fold_spend_deltas` commits before
/// the caller re-reads the entity's base `spend` column, and no new fold can
/// race the deletion. Removing the rows inside the delete transaction also
/// prevents old spend from attaching to a replacement entity if the same ID
/// is recreated later.
pub async fn drain_scope_spend_deltas(
    tx: &mut crate::dbx::Tx,
    scope: &str,
    scope_id: &str,
) -> Result<f64, sqlx::Error> {
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[crate::dbx::Val::OptI64(Some(SPEND_FOLD_LOCK_KEY))],
        )
        .await?;
    }
    let rows = tx
        .fetch_all(
            "DELETE FROM spend_deltas WHERE scope = ? AND scope_id = ? RETURNING delta",
            &[crate::dbx::Val::str(scope), crate::dbx::Val::str(scope_id)],
        )
        .await?;
    let total = rows
        .iter()
        .map(|row| row.opt_f64("delta").unwrap_or(0.0))
        .sum();
    Ok(total)
}

async fn write_batch(
    db: &Db,
    events: &[UsageEvent],
    batch_id: &str,
) -> Result<FlushTiming, sqlx::Error> {
    let (keys, teams, orgs) = spend_deltas(events);
    let now = chrono::Utc::now();
    match db {
        Db::Sqlite(pool) => {
            let t0 = Instant::now();
            let mut tx = pool.begin().await?;
            let t1 = Instant::now();
            // First, so a redo of a batch that already committed collides
            // here and aborts the transaction before a single row is written.
            sqlx::query("INSERT INTO usage_flushes (id, ts) VALUES (?1, ?2)")
                .bind(batch_id)
                .bind(now.format("%Y-%m-%d %H:%M:%S%.6f").to_string())
                .execute(&mut *tx)
                .await?;
            // Stored naive; the gateway treats SQLite datetimes as UTC.
            let stamps = stamps(events, "%Y-%m-%d %H:%M:%S%.6f");
            insert_rows_sqlite!(tx, events, &stamps);
            let t2 = Instant::now();
            stage_spend_deltas_sqlite(&mut tx, &keys, &teams, &orgs).await?;
            let t3 = Instant::now();
            tx.commit().await?;
            let t4 = Instant::now();
            Ok(FlushTiming {
                acquire_ms: (t1 - t0).as_millis() as u64,
                insert_ms: (t2 - t1).as_millis() as u64,
                spend_ms: (t3 - t2).as_millis() as u64,
                commit_ms: (t4 - t3).as_millis() as u64,
            })
        }
        Db::Postgres(pool) => {
            let t0 = Instant::now();
            let mut tx = pool.begin().await?;
            let t1 = Instant::now();
            // First, for the same reason as the SQLite arm above.
            sqlx::query("INSERT INTO usage_flushes (id, ts) VALUES ($1, $2::timestamptz)")
                .bind(batch_id)
                .bind(now.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string())
                .execute(&mut *tx)
                .await?;
            let stamps = stamps(events, "%Y-%m-%d %H:%M:%S%.6f+00:00");
            let usage: Vec<(&UsageEvent, &String)> = events
                .iter()
                .zip(&stamps)
                .filter(|(e, _)| e.usage_row)
                .collect();
            insert_pg_usage_logs_unnest(&mut tx, &usage).await?;
            insert_tool_rows!(tx, sqlx::Postgres, "::timestamptz", events, &stamps, &usage);
            let t2 = Instant::now();
            stage_spend_deltas_pg(&mut tx, &keys, &teams, &orgs).await?;
            let t3 = Instant::now();
            tx.commit().await?;
            let t4 = Instant::now();
            Ok(FlushTiming {
                acquire_ms: (t1 - t0).as_millis() as u64,
                insert_ms: (t2 - t1).as_millis() as u64,
                spend_ms: (t3 - t2).as_millis() as u64,
                commit_ms: (t4 - t3).as_millis() as u64,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[test]
    fn closed_queue_counts_loss_and_preserves_budget_spend() {
        let meter = Meter::detached();
        let mut event = UsageEvent::blank();
        event.key_id = "key".into();
        event.team_id = "team".into();
        event.org_id = Some("org".into());
        event.cost = 1.5;
        meter.record(event.clone());
        meter.record(event);
        assert_eq!(meter.sink_stats(), (0, 2));
        assert_eq!(meter.stranded_spend(), 3.0);
        let pending = meter.pending.lock().unwrap();
        assert_eq!(pending.key["key"], 3.0);
        assert_eq!(pending.team["team"], 3.0);
        assert_eq!(pending.org["org"], 3.0);
    }

    fn plain(input: Option<f64>, output: Option<f64>, cache_ratio: f64) -> Prices {
        Prices {
            input,
            output,
            cache_ratio,
            ..Prices::default()
        }
    }

    fn tokens(tokens_in: i64, tokens_out: i64, cached_tokens: i64) -> ParsedUsage {
        ParsedUsage {
            tokens_in,
            tokens_out,
            cached_tokens,
            ..ParsedUsage::default()
        }
    }

    #[test]
    fn cost_matches_reference_formula() {
        // 1000 in (200 cached at ratio 0.1) + 500 out, 3.0/15.0 per 1M.
        let cost = compute_cost(plain(Some(3.0), Some(15.0), 0.1), tokens(1000, 500, 200));
        let expected = 800.0 / 1e6 * 3.0 + 200.0 / 1e6 * 3.0 * 0.1 + 500.0 / 1e6 * 15.0;
        assert!((cost - expected).abs() < 1e-12);
        // Missing prices bill 0 for that side only.
        assert_eq!(
            compute_cost(plain(None, Some(15.0), 0.1), tokens(1000, 0, 0)),
            0.0
        );
        // Cached can never exceed prompt tokens.
        let capped = compute_cost(plain(Some(1.0), None, 0.5), tokens(10, 0, 999));
        assert!((capped - 10.0 / 1e6 * 1.0 * 0.5).abs() < 1e-12);
    }

    #[test]
    fn per_kind_prices_replace_the_ratio_and_the_side_price() {
        // 1000 in: 200 cached, 100 cache writes, 700 plain. 500 out: 300
        // reasoning, 200 plain. Anthropic-shaped prices: cached at a tenth,
        // writes at 1.25x, reasoning dearer than plain output.
        let prices = Prices {
            input: Some(3.0),
            output: Some(15.0),
            cache_ratio: 0.5, // ignored: cached_input names its own price
            cached_input: Some(0.3),
            cache_write: Some(3.75),
            reasoning_output: Some(20.0),
        };
        let usage = ParsedUsage {
            tokens_in: 1000,
            tokens_out: 500,
            cached_tokens: 200,
            cache_write_tokens: 100,
            reasoning_tokens: 300,
        };
        let cost = compute_cost(prices, usage);
        let expected = 700.0 / 1e6 * 3.0
            + 200.0 / 1e6 * 0.3
            + 100.0 / 1e6 * 3.75
            + 200.0 / 1e6 * 15.0
            + 300.0 / 1e6 * 20.0;
        assert!((cost - expected).abs() < 1e-12);
        // Without the per-kind prices the same usage bills writes and
        // reasoning at the plain side price — the pre-existing formula.
        let cost = compute_cost(plain(Some(3.0), Some(15.0), 0.5), usage);
        let expected = 800.0 / 1e6 * 3.0 + 200.0 / 1e6 * 3.0 * 0.5 + 500.0 / 1e6 * 15.0;
        assert!((cost - expected).abs() < 1e-12);
    }

    #[test]
    fn subsets_are_clamped_into_their_whole() {
        // Reasoning beyond the completion and writes beyond what the cached
        // tokens leave of the prompt would bill a negative remainder at the
        // plain price; clamped, the whole bills at the per-kind price.
        let usage = ParsedUsage {
            tokens_in: 100,
            tokens_out: 50,
            cached_tokens: 80,
            cache_write_tokens: 60,
            reasoning_tokens: 90,
        }
        .floored();
        assert_eq!(usage.cache_write_tokens, 20);
        assert_eq!(usage.reasoning_tokens, 50);
    }

    fn counts(usage: &str) -> (i64, i64, i64, i64) {
        let usage: serde_json::Value = serde_json::from_str(usage).unwrap();
        let u = parse_usage(&usage);
        (
            u.tokens_in,
            u.tokens_out,
            u.cached_tokens,
            u.reasoning_tokens,
        )
    }

    #[test]
    fn parses_cached_tokens_detail() {
        assert_eq!(
            counts(
                r#"{"prompt_tokens": 100, "completion_tokens": 5,
                    "prompt_tokens_details": {"cached_tokens": 40}}"#
            ),
            (100, 5, 40, 0)
        );
        // The gateway-only cache-write extension (Anthropic translation).
        let usage: serde_json::Value = serde_json::from_str(
            r#"{"prompt_tokens": 100, "completion_tokens": 5,
                "prompt_tokens_details": {"cached_tokens": 40, "cache_write_tokens": 10}}"#,
        )
        .unwrap();
        assert_eq!(parse_usage(&usage).cache_write_tokens, 10);
    }

    /// H-10: the Responses / Anthropic-style spellings meter the same counts
    /// as the Chat ones — gpt-image-1 and gpt-4o-transcribe report
    /// `input_tokens` / `output_tokens`, which used to bill as 0.
    #[test]
    fn parses_responses_style_usage() {
        assert_eq!(
            counts(
                r#"{"input_tokens": 100, "output_tokens": 5,
                    "input_tokens_details": {"cached_tokens": 40},
                    "output_tokens_details": {"reasoning_tokens": 2}}"#
            ),
            (100, 5, 40, 2)
        );
        // Totals without details, the gpt-image-1 shape.
        assert_eq!(
            counts(r#"{"input_tokens": 32, "output_tokens": 4160, "total_tokens": 4192}"#),
            (32, 4160, 0, 0)
        );
        // A reported zero is a figure, not an absence: the other spelling is
        // not consulted for a side that is present.
        assert_eq!(
            counts(r#"{"prompt_tokens": 0, "input_tokens": 99, "output_tokens": 7}"#),
            (0, 7, 0, 0)
        );
        assert_eq!(
            counts(r#"{"completion_tokens": 0, "output_tokens": 99, "input_tokens": 3}"#),
            (3, 0, 0, 0)
        );
        // The Chat details block wins over the Responses one when both exist.
        assert_eq!(
            counts(
                r#"{"prompt_tokens": 100, "completion_tokens": 5,
                    "prompt_tokens_details": {"cached_tokens": 40},
                    "input_tokens_details": {"cached_tokens": 90}}"#
            ),
            (100, 5, 40, 0)
        );
        // Negatives floor exactly like the Chat spellings.
        assert_eq!(
            counts(
                r#"{"input_tokens": -1, "output_tokens": -7,
                    "input_tokens_details": {"cached_tokens": -3}}"#
            ),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn hostile_usage_never_meters_a_negative() {
        // A negative count is floored, not passed through: it would write a
        // negative `usage_logs.cost` row, and `limits::cost` sums that column
        // over the window — one such row reopens a budget other requests
        // closed. `cached` stays clamped into `[0, tokens_in]`.
        assert_eq!(
            counts(
                r#"{"prompt_tokens": -1, "completion_tokens": -7,
                    "prompt_tokens_details": {"cached_tokens": -3},
                    "completion_tokens_details": {"reasoning_tokens": -9}}"#
            ),
            (0, 0, 0, 0)
        );
        // Reported cached above a floored prompt total is still capped by it.
        assert_eq!(
            counts(
                r#"{"prompt_tokens": -1, "completion_tokens": 4,
                    "prompt_tokens_details": {"cached_tokens": 50}}"#
            ),
            (0, 4, 0, 0)
        );
        // And the pricing floors independently, for any caller that does not
        // come through `parse_usage`.
        assert_eq!(
            compute_cost(plain(Some(3.0), Some(15.0), 0.1), tokens(-1, -5, 7)),
            0.0
        );
        assert_eq!(
            compute_cost(plain(Some(3.0), Some(15.0), 0.1), tokens(-1, 5, 7)),
            5.0 / 1e6 * 15.0
        );
    }

    #[test]
    fn compute_cost_breakdown_splits_all_five_token_classes_and_sums_to_compute_cost() {
        let prices = Prices {
            input: Some(3.0),
            output: Some(15.0),
            cache_ratio: 0.1,
            cached_input: Some(0.3),
            cache_write: Some(3.75),
            reasoning_output: Some(20.0),
        };
        let usage = ParsedUsage {
            tokens_in: 1_000_000,
            tokens_out: 500_000,
            cached_tokens: 200_000,
            cache_write_tokens: 100_000,
            reasoning_tokens: 100_000,
        };
        let b = compute_cost_breakdown(prices, usage);
        assert!((b.input - 2.1).abs() < 1e-12); // 700k * $3/1M
        assert!((b.cache_read - 0.06).abs() < 1e-12); // 200k * $0.30/1M
        assert!((b.cache_write - 0.375).abs() < 1e-12); // 100k * $3.75/1M
        assert!((b.output - 6.0).abs() < 1e-12); // 400k * $15/1M
        assert!((b.reasoning - 2.0).abs() < 1e-12); // 100k * $20/1M
        assert!((b.total() - compute_cost(prices, usage)).abs() < 1e-12);
    }

    #[test]
    fn float_and_string_token_counts_truncate_to_int() {
        // int(float) truncates toward zero; numeric strings parse; a string
        // that is not an integer ("12.5") is 0. Without this,
        // a JS-based upstream's float-typed counts silently billed nothing.
        assert_eq!(
            counts(
                r#"{"prompt_tokens": 15234.0, "completion_tokens": "57",
                    "prompt_tokens_details": {"cached_tokens": 200.9},
                    "completion_tokens_details": {"reasoning_tokens": "12.5"}}"#
            ),
            (15234, 57, 200, 0)
        );
        assert_eq!(
            counts(
                r#"{"prompt_tokens": true, "completion_tokens": [1],
                    "prompt_tokens_details": {"cached_tokens": {"a": 1}}}"#
            ),
            (1, 0, 0, 0)
        );
    }

    fn budgeted() -> Principal {
        let mut p = crate::auth::testutil::principal();
        p.org_id = Some("o".into());
        p
    }

    /// The member's lifetime window, 1.0 with 0.4 already persisted: the
    /// budget every hold test below spends against.
    fn reading(p: &Principal) -> BudgetReading {
        BudgetReading {
            scopes: vec![crate::limits::cost::ScopeReading {
                scope: BudgetScope::Member {
                    user: p.user_id.clone(),
                    team: p.team_id.clone(),
                },
                windows: vec![crate::limits::cost::WindowReading {
                    window: crate::limits::cost::Window {
                        limit: 1.0,
                        period: crate::limits::cost::Period::Lifetime,
                    },
                    spent: Some(0.4),
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: chrono::DateTime::UNIX_EPOCH,
            }],
        }
    }

    fn reserve(
        meter: &Arc<Meter>,
        p: &Principal,
        amount: f64,
        ttl: f64,
    ) -> Result<Option<HoldGuard>, &'static str> {
        meter
            .reserve(&p.key_id, caller_scopes(p, ""), &reading(p), amount, ttl)
            .map_err(|denied| denied.scope)
    }

    #[test]
    fn local_spend_tracks_every_budget_scope() {
        let meter = Meter::detached();
        let p = budgeted();
        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 1.5);
        event.model = "m".to_owned();
        meter.record(event.clone());

        let scopes = caller_scopes(&p, "m");
        for scope in &scopes {
            assert_eq!(meter.local_spend(scope), 1.5, "{scope:?}");
        }
        assert_eq!(
            meter.local_spend(&BudgetScope::Provider("prov".into())),
            1.5
        );
        assert_eq!(
            meter.local_spend(&BudgetScope::Provider("other".into())),
            0.0
        );
        // A different model is not charged.
        assert_eq!(meter.local_spend(&BudgetScope::Model("other".into())), 0.0);

        // A write that lands hands the cost to the DB: every scope clears.
        meter.forget(&[event]);
        for scope in &scopes {
            assert_eq!(meter.local_spend(scope), 0.0, "{scope:?}");
        }
    }

    #[test]
    fn live_spend_many_matches_individual_reads() {
        let meter = Meter::detached();
        let p = budgeted();
        let reading = reading(&p);
        assert!(meter.live_spend_many(&Default::default()).is_empty());
        meter.record(UsageEvent::tool_call(&p, "prov", "tool", 0.1));
        let _guard = meter
            .reserve(&p.key_id, caller_scopes(&p, ""), &reading, 0.1, 60.0)
            .unwrap();
        let mut expected = Vec::new();
        for scope in &reading.scopes {
            for window in &scope.windows {
                expected.push(meter.live_spend(scope, window));
            }
        }
        assert_eq!(meter.live_spend_many(&reading), expected);
    }

    #[test]
    fn session_scope_tracks_pending_holds_and_isolates_by_key() {
        let meter = Meter::detached();
        let p = budgeted();
        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 0.75);
        event.session_id = Some("ses-1".into());
        meter.record(event.clone());

        let mine = BudgetScope::Session {
            key_id: p.key_id.clone(),
            session_id: "ses-1".into(),
        };
        let other_key = BudgetScope::Session {
            key_id: "other-key".into(),
            session_id: "ses-1".into(),
        };
        let other_ses = BudgetScope::Session {
            key_id: p.key_id.clone(),
            session_id: "ses-2".into(),
        };
        assert_eq!(meter.pending_spend(&mine), 0.75);
        assert_eq!(meter.local_spend(&mine), 0.75);
        assert_eq!(meter.local_spend(&other_key), 0.0);
        assert_eq!(meter.local_spend(&other_ses), 0.0);

        // Session budget reading of 1.0: 0.75 pending passes first hold of 0.5,
        // and the second concurrent request is refused under the holds lock.
        let ses_reading = BudgetReading {
            scopes: vec![crate::limits::cost::ScopeReading {
                scope: mine.clone(),
                windows: vec![crate::limits::cost::WindowReading {
                    window: crate::limits::cost::Window {
                        limit: 1.0,
                        period: crate::limits::cost::Period::Session,
                    },
                    spent: Some(0.0),
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: chrono::DateTime::UNIX_EPOCH,
            }],
        };
        let scopes = caller_scopes_with_session(&p, "", Some("ses-1"));
        let hold = meter
            .reserve(&p.key_id, scopes.clone(), &ses_reading, 0.5, 60.0)
            .unwrap();
        assert!(hold.is_some());
        let denied = meter
            .reserve(&p.key_id, scopes, &ses_reading, 0.5, 60.0)
            .err()
            .expect("second concurrent request must be refused");
        assert_eq!(denied.scope, "session");
        drop(hold);

        meter.forget(&[event]);
        assert_eq!(meter.pending_spend(&mine), 0.0);
    }

    /// Counts what a span sink is handed.
    struct CountingSink {
        takes_unbilled: bool,
        seen: Mutex<Vec<bool>>,
    }

    impl SpanSink for CountingSink {
        fn record(&self, event: &UsageEvent) {
            self.seen.lock().expect("seen").push(event.usage_row);
        }

        fn takes_unbilled(&self) -> bool {
            self.takes_unbilled
        }
    }

    /// A call that failed upstream lands no usage row. A sink that reports
    /// requests must not see it; a sink that opted in (the tracer) does, so
    /// the call is in the run's trace where the run broke.
    #[tokio::test]
    async fn an_unbilled_event_reaches_only_the_sinks_that_opt_in() {
        let meter = Meter::detached();
        let reporting = Arc::new(CountingSink {
            takes_unbilled: false,
            seen: Mutex::new(Vec::new()),
        });
        let tracing = Arc::new(CountingSink {
            takes_unbilled: true,
            seen: Mutex::new(Vec::new()),
        });
        meter.set_spans(vec![reporting.clone(), tracing.clone()]);

        let p = budgeted();
        let billed = UsageEvent::tool_call(&p, "srv", "srv__t", 0.0);
        let mut failed = UsageEvent::tool_call(&p, "srv", "srv__t", 0.0);
        failed.usage_row = false;
        meter.record(billed);
        meter.record(failed);

        assert_eq!(reporting.seen.lock().unwrap().as_slice(), &[true]);
        assert_eq!(tracing.seen.lock().unwrap().as_slice(), &[true, false]);
    }

    async fn no_db() -> Db {
        // No tables: every flush fails, which is what these tests pin.
        Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap())
    }

    /// Reads the meter's own books from inside `record`, which is the one
    /// moment the old order left a request covered by nothing at all.
    struct WatchWhileRecording {
        meter: std::sync::Weak<Meter>,
        principal: Principal,
        seen: Mutex<Vec<(f64, f64)>>,
    }

    impl SpanSink for WatchWhileRecording {
        fn record(&self, _event: &UsageEvent) {
            let meter = self.meter.upgrade().expect("meter");
            let held = meter.held(&self.principal).0;
            let pending = meter.pending_deltas(&self.principal).0;
            self.seen.lock().expect("seen").push((held, pending));
        }
    }

    /// A flush that cannot reach the database loses the usage rows. It must
    /// not lose the spend with them: the money left the budget, and the
    /// requests that spent it were admitted against a limit that has to keep
    /// seeing them until something persists them. Before this the failure arm
    /// fell through to `forget`, so a database outage handed out free spend
    /// for as long as it lasted.
    /// A commit whose acknowledgement is lost looks exactly like a commit
    /// that never happened, and the writer retries. Redoing a batch that did
    /// land would insert every usage row a second time and add every spend
    /// delta twice — turning a network blip into a permanent over-charge.
    /// The batch marker's primary key is what stops it: the redo collides
    /// before a single row is written and the whole transaction aborts.
    #[tokio::test]
    async fn a_batch_that_already_committed_cannot_be_written_twice() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k', 't', 'u', 'h', 'ein_', 'n', '[]', 0.0, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");

        let p = budgeted();
        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 0.25);
        event.key_id = "k".to_owned();
        let events = [event];

        write_batch(&db, &events, "batch-1")
            .await
            .expect("first write");
        assert!(batch_landed(&db, "batch-1").await.expect("lookup"));

        // The retry the lost acknowledgement would provoke.
        let redo = write_batch(&db, &events, "batch-1").await;
        assert!(
            redo.is_err(),
            "a redo of a committed batch must not succeed"
        );

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM usage_logs")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(rows, 1, "the redo must not have inserted a second row");
        fold_spend_deltas_all(&db).await.expect("fold");
        let spend: f64 = sqlx::query_scalar("SELECT spend FROM api_keys WHERE id = 'k'")
            .fetch_one(&pool)
            .await
            .expect("spend");
        assert_eq!(spend, 0.25, "and must not have charged the key twice");

        // A different batch is unaffected: the marker keys the batch, not the
        // rows, so identical events under a new id still write.
        write_batch(&db, &events, "batch-2")
            .await
            .expect("second batch");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM usage_logs")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(rows, 2);
    }

    /// A batch whose last write was ambiguous and whose landing the database
    /// could not confirm is asked about again: one that did land stops being
    /// double-counted (delta and stranded total both drop), one that did not
    /// stays stranded and is forgotten as a question.
    #[tokio::test]
    async fn an_unconfirmed_batch_is_reconciled_once_the_database_answers() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k', 't', 'u', 'h', 'ein_', 'n', '[]', 0.0, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");
        let (meter, _rx) = Meter::queued();
        let p = budgeted();
        let mut landed = UsageEvent::tool_call(&p, "prov", "tool", 0.25);
        landed.key_id = "k".to_owned();
        landed.team_id = p.team_id.clone();
        landed.org_id = p.org_id.clone();
        let mut lost = landed.clone();
        lost.cost = 0.5;
        meter.record(landed.clone());
        meter.record(lost.clone());
        // Both batches were written off as stranded; only the first is in
        // the database.
        write_batch(&db, &[landed.clone()], "landed")
            .await
            .expect("write");
        meter.strand(&[landed.clone()]);
        meter.strand(&[lost.clone()]);
        assert_eq!(meter.pending_deltas(&p).0, 0.75);
        assert_eq!(meter.stranded_spend(), 0.75);

        let mut unconfirmed = vec![
            ("landed".to_owned(), vec![landed]),
            ("lost".to_owned(), vec![lost]),
        ];
        reconcile(&db, &meter, &mut unconfirmed).await;
        assert!(unconfirmed.is_empty(), "both questions were answered");
        assert_eq!(
            meter.pending_deltas(&p).0,
            0.5,
            "the landed batch left the delta, the lost one stays"
        );
        assert_eq!(meter.stranded_spend(), 0.5);
    }

    /// A batch nothing ever wrote is not "already landed" — the lookup must
    /// not report success for work that was never done.
    #[tokio::test]
    async fn an_unwritten_batch_is_not_reported_as_landed() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        assert!(!batch_landed(&db, "never-written").await.expect("lookup"));
    }

    /// Once a flush commits, its cost moves from this pod's local delta to
    /// the ledger the budget windows read — counted exactly once, before and
    /// after. Nothing in between depends on the key cache: a principal
    /// carries no spend, so the flush leaves the cache alone.
    #[tokio::test]
    async fn a_committed_flush_moves_spend_from_the_delta_to_the_ledger() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k', 't', 'u', 'h', 'ein_', 'n', '[]', 0.0, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");
        let (meter, _rx) = Meter::queued();
        let p = budgeted();
        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 0.75);
        event.key_id = "k".to_owned();
        event.team_id = p.team_id.clone();
        event.org_id = p.org_id.clone();
        meter.record(event.clone());

        let now = chrono::Utc::now();
        let seen = |scope: BudgetScope| {
            let db = &db;
            let meter = &meter;
            async move {
                let ledger = crate::limits::cost::scope_spend(
                    db,
                    &scope,
                    crate::limits::cost::Period::Day,
                    now,
                )
                .await
                .expect("ledger read");
                (ledger, meter.local_spend(&scope))
            }
        };
        for scope in caller_scopes(&p, "") {
            assert_eq!(seen(scope.clone()).await, (0.0, 0.75), "{scope:?}");
        }

        let mut batch = vec![event];
        let mut unconfirmed = Vec::new();
        flush(&db, &meter, &mut batch, &mut unconfirmed).await;
        assert!(unconfirmed.is_empty());

        for scope in caller_scopes(&p, "") {
            assert_eq!(seen(scope.clone()).await, (0.75, 0.0), "{scope:?}");
        }
    }

    #[tokio::test]
    async fn a_flush_that_never_lands_keeps_the_spend_against_the_budget() {
        let (meter, _rx) = Meter::queued();
        let db = no_db().await;
        let p = budgeted();

        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 0.5);
        event.key_id = p.key_id.clone();
        event.team_id = p.team_id.clone();
        event.org_id = p.org_id.clone();
        meter.record(event.clone());
        assert_eq!(meter.pending_deltas(&p).0, 0.5, "recorded, not yet flushed");

        // `no_db` has no tables, so every attempt fails and the batch is
        // dropped after the retries (which is why this test spends a couple
        // of seconds in the backoff).
        let mut batch = vec![event];
        let mut unconfirmed = Vec::new();
        flush(&db, &meter, &mut batch, &mut unconfirmed).await;
        assert_eq!(
            unconfirmed.len(),
            1,
            "a landing the database cannot answer for is asked about again"
        );

        assert_eq!(
            meter.pending_deltas(&p).0,
            0.5,
            "the write failed, so the budget is still the only thing counting this"
        );
        assert_eq!(
            meter.stranded_spend(),
            0.5,
            "and it is reported as stranded"
        );
        assert_eq!(meter.sink_stats().1, 1, "the row itself is counted as lost");
    }

    /// The success arm is the one that may release the delta: the database
    /// counters carry the cost now, so continuing to add it locally would
    /// double it.
    #[tokio::test]
    async fn a_flush_that_lands_hands_the_spend_to_the_database() {
        let (meter, _rx) = Meter::queued();
        let p = budgeted();
        let mut event = UsageEvent::tool_call(&p, "prov", "tool", 0.5);
        event.key_id = p.key_id.clone();
        event.team_id = p.team_id.clone();
        event.org_id = p.org_id.clone();
        meter.record(event.clone());
        assert_eq!(meter.pending_deltas(&p).0, 0.5);

        meter.forget(std::slice::from_ref(&event));
        assert_eq!(meter.pending_deltas(&p).0, 0.0);
        assert_eq!(meter.stranded_spend(), 0.0, "nothing was lost");
    }

    #[tokio::test]
    async fn a_settled_request_is_never_uncovered_between_the_hold_and_the_spend() {
        let meter = Meter::detached();
        let p = budgeted();
        let watcher = Arc::new(WatchWhileRecording {
            meter: Arc::downgrade(&meter),
            principal: budgeted(),
            seen: Mutex::new(Vec::new()),
        });
        meter.set_spans(vec![watcher.clone()]);
        let hold = reserve(&meter, &p, 0.5, 300.0)
            .expect("admitted")
            .expect("hold");
        assert_eq!(meter.held(&p).0, 0.5);

        let mut event = UsageEvent::blank();
        event.key_id = p.key_id.clone();
        event.user_id = p.user_id.clone();
        event.team_id = p.team_id.clone();
        event.org_id = p.org_id.clone();
        event.cost = 0.5;
        meter.record_settling(event, Some(hold));

        // Mid-record the reservation was still standing, so a request
        // arriving then could not read a budget with the money missing.
        // Released first, this reads (0.0, 0.0).
        assert_eq!(watcher.seen.lock().expect("seen").as_slice(), &[(0.5, 0.0)]);
        // And afterwards the pending spend has taken the reservation's place.
        assert_eq!(meter.held(&p).0, 0.0);
        assert_eq!(meter.pending_deltas(&p).0, 0.5);
    }

    #[tokio::test]
    async fn holds_count_against_every_window_until_released() {
        let meter = Meter::detached();
        let p = budgeted();
        let hold = reserve(&meter, &p, 0.5, 300.0)
            .expect("admitted")
            .expect("hold");
        // Held against member, team and org alike (D7).
        assert_eq!(meter.held(&p), (0.5, 0.5, 0.5));
        let second = reserve(&meter, &p, 0.25, 300.0)
            .expect("admitted")
            .expect("hold");
        // 0.4 persisted + 0.75 held >= 1.0: the concurrent request is refused
        // even though nothing has been billed yet.
        assert_eq!(
            meter.admit(&reading(&p)).map_err(|d| d.scope),
            Err("member")
        );
        drop(second);
        assert_eq!(meter.held(&p), (0.5, 0.5, 0.5));
        assert!(meter.admit(&reading(&p)).is_ok());
        drop(hold);
        assert_eq!(meter.held(&p), (0.0, 0.0, 0.0));
    }

    /// A windowed budget sees the hold too, not only a lifetime one: the
    /// plan's D7, which the old key/team/org holds could not express.
    #[tokio::test]
    async fn a_hold_counts_in_a_calendar_month_window_and_in_the_provider_scope() {
        let meter = Meter::detached();
        let p = budgeted();
        let team = BudgetScope::Team(p.team_id.clone());
        let monthly = BudgetReading {
            scopes: vec![crate::limits::cost::ScopeReading {
                scope: team.clone(),
                windows: vec![crate::limits::cost::WindowReading {
                    window: crate::limits::cost::Window {
                        limit: 1.0,
                        period: crate::limits::cost::Period::CalendarMonth,
                    },
                    spent: Some(0.0),
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: chrono::DateTime::UNIX_EPOCH,
            }],
        };
        let hold = meter
            .reserve(&p.key_id, caller_scopes(&p, ""), &monthly, 1.0, 300.0)
            .expect("admitted")
            .expect("hold");
        assert!(
            meter.admit(&monthly).is_err(),
            "the in-flight 1.0 fills the month"
        );
        // The provider joins the hold once a candidate is chosen.
        let provider = BudgetScope::Provider("prov".into());
        let provider_reading = BudgetReading {
            scopes: vec![crate::limits::cost::ScopeReading {
                scope: provider.clone(),
                windows: vec![crate::limits::cost::WindowReading {
                    window: crate::limits::cost::Window {
                        limit: 5.0,
                        period: crate::limits::cost::Period::Day,
                    },
                    spent: Some(0.0),
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: chrono::DateTime::UNIX_EPOCH,
            }],
        };
        meter
            .extend_hold(Some(&hold), provider.clone(), &provider_reading)
            .expect("admitted");
        assert_eq!(meter.local_spend(&provider), 1.0);
        drop(hold);
        assert_eq!(meter.local_spend(&provider), 0.0);
        assert_eq!(meter.local_spend(&team), 0.0);
    }

    #[tokio::test]
    async fn a_burst_that_all_passed_the_same_check_is_admitted_once() {
        // The race a concurrent hold-burst caught: every request in a burst
        // reads the same pre-hold spend and passes the check, so admission
        // has to be decided again where the hold is placed. The reading below
        // is deliberately the *one* snapshot they all saw.
        let meter = Meter::detached();
        let p = budgeted();

        // One hold's worth exceeds what is left (0.4 spent of 1.0), so only
        // the first may be admitted — and it must be, or the hold would be
        // refusing its own request rather than its siblings.
        let mut admitted = 0;
        let mut refused = 0;
        let mut guards = Vec::new();
        for _ in 0..4 {
            match reserve(&meter, &p, 0.8, 300.0) {
                Ok(Some(guard)) => {
                    admitted += 1;
                    guards.push(guard);
                }
                Ok(None) => unreachable!("holds are enabled and the amount is positive"),
                Err(scope) => {
                    refused += 1;
                    assert_eq!(scope, "member");
                }
            }
        }
        assert_eq!((admitted, refused), (1, 3));
    }

    /// The test above replays one snapshot in a loop, which is the shape of
    /// the race but not the race. This is the real thing: tasks on separate
    /// worker threads released together, so the hold lock is contended rather
    /// than merely re-entered. It is also the failure-injection case — every
    /// flush errors — and the budget has to hold anyway, because a spend the
    /// gateway could not persist is still a spend it must not hand out twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_real_burst_of_tasks_is_admitted_once_and_stays_bounded() {
        const TASKS: usize = 16;
        let meter = Meter::detached();
        let p = Arc::new(budgeted());

        let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
        let mut tasks = Vec::with_capacity(TASKS);
        for _ in 0..TASKS {
            let (meter, p, barrier) = (Arc::clone(&meter), Arc::clone(&p), Arc::clone(&barrier));
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                match reserve(&meter, &p, 0.8, 300.0) {
                    Ok(Some(guard)) => {
                        // Settle it the way a served request does: register
                        // the spend, then release the hold.
                        let mut event = UsageEvent::blank();
                        event.key_id = p.key_id.clone();
                        event.user_id = p.user_id.clone();
                        event.team_id = p.team_id.clone();
                        event.org_id = p.org_id.clone();
                        event.cost = 0.8;
                        meter.record_settling(event, Some(guard));
                        true
                    }
                    Ok(None) => unreachable!("holds are enabled and the amount is positive"),
                    Err(scope) => {
                        assert_eq!(scope, "member");
                        false
                    }
                }
            }));
        }
        let mut admitted = 0;
        for task in tasks {
            admitted += usize::from(task.await.expect("task"));
        }

        // 0.4 of 1.0 is already spent, so exactly one 0.8 hold fits.
        assert_eq!(admitted, 1);
        // The hold is gone and the spend took its place.
        assert_eq!(meter.held(&p), (0.0, 0.0, 0.0));
        assert_eq!(meter.pending_deltas(&p), (0.8, 0.8, 0.8));
        // And the next request meets it, with nothing having reached the DB.
        assert!(reserve(&meter, &p, 0.8, 300.0).is_err_and(|scope| scope == "member"));
    }

    #[tokio::test]
    async fn a_burst_within_budget_is_admitted_in_full() {
        // The guard above must not become a blanket refusal: four small holds
        // that together stay under the limit are all legitimate.
        let meter = Meter::detached();
        let p = budgeted();
        let mut guards = Vec::new();
        for _ in 0..4 {
            guards.push(
                reserve(&meter, &p, 0.05, 300.0)
                    .expect("admitted")
                    .expect("hold"),
            );
        }
        assert_eq!(guards.len(), 4);
    }

    #[tokio::test]
    async fn expired_holds_are_swept_and_a_late_release_is_harmless() {
        let meter = Meter::detached();
        let p = budgeted();
        let hold = reserve(&meter, &p, 0.7, 0.001)
            .expect("admitted")
            .expect("hold");
        std::thread::sleep(Duration::from_millis(5));
        // The sweep runs inside the check: the stale hold no longer blocks.
        assert!(meter.admit(&reading(&p)).is_ok());
        assert_eq!(meter.held(&p), (0.0, 0.0, 0.0));
        assert!(meter.holds.lock().unwrap().live.is_empty());
        drop(hold);
        assert_eq!(meter.held(&p), (0.0, 0.0, 0.0));
    }

    #[tokio::test]
    async fn a_shortened_ttl_sweeps_the_newer_hold_behind_an_older_one() {
        let meter = Meter::detached();
        let p = budgeted();
        // An older hold with a long TTL, then a reload lowers the TTL and a
        // newer hold expires first: it must not hide behind the older one.
        let _long = reserve(&meter, &p, 0.3, 300.0).expect("admitted");
        let _short = reserve(&meter, &p, 0.3, 0.001).expect("admitted");
        std::thread::sleep(Duration::from_millis(5));
        assert!(meter.admit(&reading(&p)).is_ok());
        let (member, _, _) = meter.held(&p);
        assert!(
            (member - 0.3).abs() < 1e-9,
            "only the long hold remains: {member}"
        );
    }

    #[test]
    fn holds_are_off_for_a_zero_ttl_or_amount() {
        let meter = Meter::detached();
        let p = budgeted();
        assert!(reserve(&meter, &p, 0.5, 0.0).expect("admitted").is_none());
        assert!(reserve(&meter, &p, 0.0, 300.0).expect("admitted").is_none());
        assert_eq!(meter.held(&p), (0.0, 0.0, 0.0));
    }

    #[test]
    fn tool_calls_aggregate_per_name_in_order() {
        let names = ["search".to_owned(), "read".to_owned(), "search".to_owned()];
        let counts = tool_name_counts(&names);
        assert_eq!(counts, vec![("search", 2), ("read", 1)]);
        assert!(tool_name_counts(&[]).is_empty());
    }

    #[test]
    fn an_empty_fallback_chain_stays_null_not_an_empty_array() {
        // NULL is "nothing was walked past" — which is also every row written
        // before the column existed — so a bare NULL must never be mistaken
        // for a receipt that says something.
        assert_eq!(tried_targets_json(&[]), None);
        let tried = vec![TriedTarget {
            provider_id: "p".to_owned(),
            upstream_model: "m".to_owned(),
            status: 503,
        }];
        assert_eq!(
            tried_targets_json(&tried).as_deref(),
            Some(r#"[{"provider_id":"p","upstream_model":"m","status":503}]"#)
        );
    }

    fn outcome(name: &str, is_error: bool, batch_size: i64) -> crate::tool_outcomes::ToolOutcome {
        crate::tool_outcomes::ToolOutcome {
            call_id: Some(format!("call-{name}")),
            name: name.to_owned(),
            is_error,
            duration_ms: None,
            source: "llm",
            batch_size,
            actions: Some("reads_files".to_owned()),
            confidence: Some("high"),
            command: None,
        }
    }

    fn turn(ts: chrono::DateTime<chrono::Utc>, latency_ms: i64) -> UsageEvent {
        let mut event = UsageEvent::blank();
        event.key_id = "k".to_owned();
        event.session_id = Some("s".to_owned());
        event.protocol = Some("openai");
        event.ts = ts;
        event.latency_ms = latency_ms;
        event
    }

    /// The client's time between turns times the outcomes it reports: from
    /// the previous served turn's end to this request's start, per key and
    /// session, and nothing when the gap is not a gap.
    #[test]
    fn a_tool_turn_is_timed_from_the_previous_turn_end() {
        let meter = Meter::detached();
        let t0 = chrono::Utc::now() - chrono::Duration::minutes(5);
        meter.stamp_turn(&mut turn(t0, 2_000));

        let mut next = turn(t0 + chrono::Duration::milliseconds(3_500), 1_000);
        next.tool_results = vec![outcome("read", false, 1)];
        meter.stamp_turn(&mut next);
        assert_eq!(next.tool_results[0].duration_ms, Some(1_500));

        // Another key reusing the label is a different session.
        let mut other = turn(t0 + chrono::Duration::seconds(10), 0);
        other.key_id = "other".to_owned();
        other.tool_results = vec![outcome("read", false, 1)];
        meter.stamp_turn(&mut other);
        assert_eq!(other.tool_results[0].duration_ms, None);

        // A request that started before the last turn ended (a parallel
        // one) measures nothing.
        let mut overlap = turn(t0 + chrono::Duration::milliseconds(4_000), 0);
        overlap.tool_results = vec![outcome("bash", true, 1)];
        meter.stamp_turn(&mut overlap);
        assert_eq!(overlap.tool_results[0].duration_ms, None);

        // A failed turn is not where the next one is timed from.
        let mut failed = turn(t0 + chrono::Duration::seconds(20), 60_000);
        failed.status = "error";
        meter.stamp_turn(&mut failed);
        let mut after = turn(t0 + chrono::Duration::seconds(30), 0);
        after.tool_results = vec![outcome("grep", false, 1)];
        meter.stamp_turn(&mut after);
        assert_eq!(after.tool_results[0].duration_ms, Some(30_000 - 4_500));

        // An MCP row (no protocol) is neither timed nor a turn.
        let mut mcp = turn(t0 + chrono::Duration::seconds(40), 0);
        mcp.protocol = None;
        mcp.tool_results = vec![outcome("srv__t", false, 1)];
        meter.stamp_turn(&mut mcp);
        assert_eq!(mcp.tool_results[0].duration_ms, None);

        // A response-cache hit (no protocol either) is a served turn: its
        // outcomes are timed, and the next turn is timed from its end.
        let mut hit = turn(t0 + chrono::Duration::seconds(50), 100);
        hit.protocol = None;
        hit.response_cache_hit = true;
        hit.tool_results = vec![outcome("read", false, 1)];
        meter.stamp_turn(&mut hit);
        assert_eq!(hit.tool_results[0].duration_ms, Some(50_000 - 30_000));
        let mut after_hit = turn(t0 + chrono::Duration::milliseconds(50_600), 0);
        after_hit.tool_results = vec![outcome("bash", false, 1)];
        meter.stamp_turn(&mut after_hit);
        assert_eq!(after_hit.tool_results[0].duration_ms, Some(500));
    }

    /// Outcomes land one `tool_results` row each, and an outcome-only event
    /// (a failed MCP call) lands no usage row and no tool-call row.
    #[tokio::test]
    async fn outcomes_are_written_and_an_outcome_only_event_is_not_a_request() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k', 't', 'u', 'h', 'ein_', 'n', '[]', 0.0, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");

        let mut served = turn(chrono::Utc::now(), 10);
        served.team_id = "t".to_owned();
        served.request_id = "r1".to_owned();
        served.tool_calls = vec!["edit".to_owned()];
        served.tool_results = vec![outcome("read", false, 2), outcome("bash", true, 2)];
        let mut failed =
            UsageEvent::tool_call(&crate::auth::testutil::principal(), "srv", "srv__t", 0.0);
        failed.key_id = "k".to_owned();
        failed.request_id = "r2".to_owned();
        failed.status = "error";
        failed.tool_calls = Vec::new();
        failed.usage_row = false;
        failed.tool_results = vec![outcome("srv__t", true, 1)];

        write_batch(&db, &[served, failed], "outcomes-1")
            .await
            .expect("write");
        let usage: Vec<String> = sqlx::query_scalar("SELECT request_id FROM usage_logs")
            .fetch_all(&pool)
            .await
            .expect("usage");
        assert_eq!(usage, vec!["r1".to_owned()]);
        let calls: Vec<(String, String)> =
            sqlx::query_as("SELECT tool_name, request_id FROM tool_call_logs")
                .fetch_all(&pool)
                .await
                .expect("calls");
        assert_eq!(calls, vec![("edit".to_owned(), "r1".to_owned())]);
        let rows: Vec<(String, String, bool, i64, Option<String>)> = sqlx::query_as(
            "SELECT request_id, tool_name, is_error, batch_size, session_id \
             FROM tool_results ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .expect("outcomes");
        assert_eq!(
            rows,
            vec![
                (
                    "r1".to_owned(),
                    "read".to_owned(),
                    false,
                    2,
                    Some("s".to_owned())
                ),
                (
                    "r1".to_owned(),
                    "bash".to_owned(),
                    true,
                    2,
                    Some("s".to_owned())
                ),
                ("r2".to_owned(), "srv__t".to_owned(), true, 1, None),
            ]
        );
    }

    /// The bulk inserts bind one parameter per column; a list and its count
    /// drifting apart would fail every flush at runtime, so pin them here.
    #[test]
    fn insert_column_counts_match_the_column_lists() {
        let count = |list: &str| list.split(',').count();
        assert_eq!(count(INSERT_COLUMNS), USAGE_COLUMN_COUNT);
        assert_eq!(count(OUTCOME_COLUMNS), OUTCOME_COLUMN_COUNT);
    }

    /// A batch whose rows do not fit one statement is split across several
    /// multi-row INSERTs: every row lands, once, in event order, in all
    /// three tables, each bind on its own row — and the spend deltas still
    /// add up. Run on both dialects: their statements differ in the
    /// timestamp cast.
    async fn a_batch_larger_than_one_statement_round_trips(db: &Db) {
        let (seed_orgs, seed_teams, seed_keys) = match db {
            Db::Sqlite(_) => (
                "INSERT INTO organizations (id, name, allow_non_eu, spend) \
                 VALUES ('o1', 'Org 1', 0, 0.0), ('o2', 'Org 2', 0, 1.0)",
                "INSERT INTO teams (id, org_id, name, spend) \
                 VALUES ('t1', 'o1', 'Team 1', 0.0), ('t2', 'o2', 'Team 2', 2.0)",
                "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, \
                 name, allowed_models, spend, allow_non_eu, revoked) \
                 VALUES ('k1', 't1', 'u', 'h1', 'ein_', 'n1', '[]', 0.0, 0, 0), \
                        ('k2', 't1', 'u', 'h2', 'ein_', 'n2', '[]', 0.5, 0, 0), \
                        ('k3', 't2', 'u', 'h3', 'ein_', 'n3', '[]', 0.0, 0, 0)",
            ),
            Db::Postgres(_) => (
                "INSERT INTO organizations (id, name, allow_non_eu, spend) \
                 VALUES ('o1', 'Org 1', false, 0.0), ('o2', 'Org 2', false, 1.0)",
                "INSERT INTO teams (id, org_id, name, spend) \
                 VALUES ('t1', 'o1', 'Team 1', 0.0), ('t2', 'o2', 'Team 2', 2.0)",
                "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, \
                 name, allowed_models, spend, allow_non_eu, revoked) \
                 VALUES ('k1', 't1', 'u', 'h1', 'ein_', 'n1', '[]', 0.0, false, false), \
                        ('k2', 't1', 'u', 'h2', 'ein_', 'n2', '[]', 0.5, false, false), \
                        ('k3', 't2', 'u', 'h3', 'ein_', 'n3', '[]', 0.0, false, false)",
            ),
        };
        let mut tx = crate::dbx::begin(db).await.expect("begin");
        tx.execute(seed_orgs, &[]).await.expect("orgs");
        tx.execute(seed_teams, &[]).await.expect("teams");
        tx.execute(seed_keys, &[]).await.expect("keys");
        tx.commit().await.expect("commit");

        // More usage rows and outcomes than one statement carries.
        let n = MAX_BINDS_PER_INSERT / USAGE_COLUMN_COUNT + 40;
        let per_event = 3;
        assert!(n * per_event > MAX_BINDS_PER_INSERT / OUTCOME_COLUMN_COUNT);
        let now = chrono::Utc::now();
        let mut expected_k = [0.0, 0.5, 0.0];
        let mut expected_t = [0.0, 2.0];
        let mut expected_o = [0.0, 1.0];
        let events: Vec<UsageEvent> = (0..n)
            .map(|i| {
                let mut e = turn(now, i as i64);
                let (key, team, org, ki, ti) = match i % 3 {
                    0 => ("k3", "t2", "o2", 2, 1),
                    1 => ("k1", "t1", "o1", 0, 0),
                    _ => ("k2", "t1", "o1", 1, 0),
                };
                e.key_id = key.to_owned();
                e.team_id = team.to_owned();
                e.org_id = Some(org.to_owned());
                e.request_id = format!("r{i:05}");
                e.cost = 0.5;
                e.price_input = Some(1.25);
                e.price_output = Some(7.5);
                e.price_cached_input = None;
                e.price_cache_write = (i % 2 == 0).then_some(2.0);
                expected_k[ki] += 0.5;
                expected_t[ti] += 0.5;
                expected_o[ti] += 0.5;
                e.tool_calls = vec!["a".to_owned(), "b".to_owned(), "a".to_owned()];
                e.tool_results = (0..per_event)
                    .map(|j| outcome(&format!("t{j}"), j == 1, per_event as i64))
                    .collect();
                e
            })
            .collect();
        write_batch(db, &events, "big-1").await.expect("write");

        let rows =
            |sql: &'static str| async move { crate::dbx::all_rows(db, sql).await.expect(sql) };
        type UsageRow = (
            String,
            i64,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            Option<f64>,
        );
        let usage: Vec<UsageRow> = rows(
            "SELECT request_id, latency_ms, price_input, price_output, \
             price_cached_input, price_cache_write FROM usage_logs ORDER BY id",
        )
        .await
        .iter()
        .map(|r| {
            (
                r.string_("request_id"),
                r.opt_i64("latency_ms").unwrap_or(-1),
                r.opt_f64("price_input"),
                r.opt_f64("price_output"),
                r.opt_f64("price_cached_input"),
                r.opt_f64("price_cache_write"),
            )
        })
        .collect();
        let want: Vec<UsageRow> = events
            .iter()
            .map(|e| {
                (
                    e.request_id.clone(),
                    e.latency_ms,
                    e.price_input,
                    e.price_output,
                    e.price_cached_input,
                    e.price_cache_write,
                )
            })
            .collect();
        assert_eq!(usage, want);

        let outcomes: Vec<(String, String, bool)> =
            rows("SELECT request_id, tool_name, is_error FROM tool_results ORDER BY id")
                .await
                .iter()
                .map(|r| {
                    (
                        r.string_("request_id"),
                        r.string_("tool_name"),
                        r.bool_("is_error"),
                    )
                })
                .collect();
        let want: Vec<(String, String, bool)> = events
            .iter()
            .flat_map(|e| {
                (0..per_event).map(move |j| (e.request_id.clone(), format!("t{j}"), j == 1))
            })
            .collect();
        assert_eq!(outcomes, want);

        let calls: Vec<(String, String, i64)> =
            rows("SELECT request_id, tool_name, count FROM tool_call_logs ORDER BY id")
                .await
                .iter()
                .map(|r| {
                    (
                        r.string_("request_id"),
                        r.string_("tool_name"),
                        r.opt_i64("count").unwrap_or(-1),
                    )
                })
                .collect();
        let want: Vec<(String, String, i64)> = events
            .iter()
            .flat_map(|e| {
                [
                    (e.request_id.clone(), "a".to_owned(), 2),
                    (e.request_id.clone(), "b".to_owned(), 1),
                ]
            })
            .collect();
        assert_eq!(calls, want);

        fold_spend_deltas_all(db).await.expect("fold");

        let key_spends: Vec<(String, Option<f64>)> =
            rows("SELECT id, spend FROM api_keys ORDER BY id")
                .await
                .iter()
                .map(|r| (r.string_("id"), r.opt_f64("spend")))
                .collect();
        assert_eq!(
            key_spends,
            vec![
                ("k1".to_owned(), Some(expected_k[0])),
                ("k2".to_owned(), Some(expected_k[1])),
                ("k3".to_owned(), Some(expected_k[2])),
            ]
        );
        let team_spends: Vec<(String, Option<f64>)> =
            rows("SELECT id, spend FROM teams ORDER BY id")
                .await
                .iter()
                .map(|r| (r.string_("id"), r.opt_f64("spend")))
                .collect();
        assert_eq!(
            team_spends,
            vec![
                ("t1".to_owned(), Some(expected_t[0])),
                ("t2".to_owned(), Some(expected_t[1])),
            ]
        );
        let org_spends: Vec<(String, Option<f64>)> =
            rows("SELECT id, spend FROM organizations ORDER BY id")
                .await
                .iter()
                .map(|r| (r.string_("id"), r.opt_f64("spend")))
                .collect();
        assert_eq!(
            org_spends,
            vec![
                ("o1".to_owned(), Some(expected_o[0])),
                ("o2".to_owned(), Some(expected_o[1])),
            ]
        );
    }

    #[tokio::test]
    async fn a_batch_larger_than_one_statement_writes_every_row_in_order() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        a_batch_larger_than_one_statement_round_trips(&db).await;
    }

    /// A migrated Postgres database of the test's own, named after `prefix`;
    /// hand the returned admin pool and name to `drop_postgres` when done.
    async fn fresh_postgres(prefix: &str) -> (sqlx::PgPool, String, sqlx::PgPool) {
        let url = std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set");
        let name = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
        let admin = sqlx::PgPool::connect(&url).await.expect("connect");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin)
            .await
            .expect("create database");
        let mut own = url::Url::parse(&url).expect("POSTGRES_URL is a URL");
        assert!(
            !own.query_pairs().any(|(k, _)| k == "dbname"),
            "this test names its database in the URL path"
        );
        own.set_path(&format!("/{name}"));
        let pool = sqlx::PgPool::connect(own.as_str()).await.expect("connect");
        crate::schema::migrate(&Db::Postgres(pool.clone()))
            .await
            .expect("schema");
        (admin, name, pool)
    }

    async fn drop_postgres(admin: sqlx::PgPool, name: String, pool: sqlx::PgPool) {
        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
        )))
        .execute(&admin)
        .await;
    }

    /// The same on Postgres, in a database of its own that is dropped after.
    #[tokio::test]
    #[ignore = "needs POSTGRES_URL"]
    async fn a_batch_larger_than_one_statement_writes_every_row_in_order_on_postgres() {
        let (admin, name, pool) = fresh_postgres("metering_bulk").await;
        let db = Db::Postgres(pool.clone());
        a_batch_larger_than_one_statement_round_trips(&db).await;
        drop_postgres(admin, name, pool).await;
    }

    /// `record` strips the one byte Postgres is known to refuse; whatever else
    /// it may refuse costs its own row only. Flushed directly, past `record`.
    #[tokio::test]
    #[ignore = "needs POSTGRES_URL"]
    async fn a_refused_row_is_split_out_of_its_batch_on_postgres() {
        let (admin, name, pool) = fresh_postgres("metering_split").await;
        let db = Db::Postgres(pool.clone());
        let meter = Meter::detached();
        let mut batch: Vec<UsageEvent> = (0..9)
            .map(|i| {
                let mut event = turn(chrono::Utc::now(), i);
                event.request_id = format!("r{i}");
                event.team_id = "t".to_owned();
                event.status = "success";
                event.usage_row = true;
                if i == 4 {
                    event.finish_reason = Some("a\0b".to_owned());
                }
                event
            })
            .collect();
        flush(&db, &meter, &mut batch, &mut Vec::new()).await;
        let stored: Vec<String> =
            sqlx::query_scalar("SELECT request_id FROM usage_logs ORDER BY request_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(stored, ["r0", "r1", "r2", "r3", "r5", "r6", "r7", "r8"]);
        assert_eq!(meter.sink_stats().1, 1, "the refused row is counted");
        drop_postgres(admin, name, pool).await;
    }

    #[test]
    fn a_recorded_event_carries_no_nul() {
        let (meter, mut rx) = Meter::queued();
        let mut event = turn(chrono::Utc::now(), 0);
        event.session_id = Some("a\0b".to_owned());
        event.finish_reason = Some("st\0op".to_owned());
        event.tool_calls = vec!["re\0ad".to_owned()];
        let mut result = outcome("re\0ad", false, 1);
        result.call_id = Some("c\0".to_owned());
        event.tool_results = vec![result];
        meter.record(event);
        let Ok(MeterMsg::Event(event)) = rx.try_recv() else {
            panic!("an event is queued");
        };
        assert_eq!(event.session_id.as_deref(), Some("ab"));
        assert_eq!(event.finish_reason.as_deref(), Some("stop"));
        assert_eq!(event.tool_calls, ["read"]);
        assert_eq!(event.tool_results[0].name, "read");
        assert_eq!(event.tool_results[0].call_id.as_deref(), Some("c"));
    }

    /// The claim the bulk spend statements exist for: flushes from several
    /// replicas over the same keys, teams and orgs, each arriving in its own
    /// order, all commit (no `40P01`) and add up exactly. Half the writers go
    /// through `write_batch`; the other half bind the key statement's arrays
    /// in reversed or rotated order, so the lock order is proven to come from
    /// the SQL and not from the caller's sorting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "needs POSTGRES_URL"]
    async fn concurrent_flushes_over_shared_rows_neither_deadlock_nor_lose_spend_on_postgres() {
        const KEYS: usize = 200;
        const WRITERS: usize = 8;
        const ROUNDS: usize = 10;
        let (admin, name, pool) = fresh_postgres("metering_concurrent").await;
        let db = Arc::new(Db::Postgres(pool.clone()));
        sqlx::query(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) \
             VALUES ('o1', 'Org 1', false, 0.0), ('o2', 'Org 2', false, 0.0)",
        )
        .execute(&pool)
        .await
        .expect("orgs");
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend) \
             VALUES ('t1', 'o1', 'Team 1', 0.0), ('t2', 'o2', 'Team 2', 0.0)",
        )
        .execute(&pool)
        .await
        .expect("teams");
        let key_ids: Vec<String> = (0..KEYS).map(|i| format!("k{i:03}")).collect();
        for (i, id) in key_ids.iter().enumerate() {
            sqlx::query(
                "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, \
                 name, allowed_models, spend, allow_non_eu, revoked) \
                 VALUES ($1, $2, 'u', $1, 'ein_', $1, '[]', 0.0, false, false)",
            )
            .bind(id)
            .bind(if i % 2 == 0 { "t1" } else { "t2" })
            .execute(&pool)
            .await
            .expect("key");
        }

        let now = chrono::Utc::now();
        let mut tasks = Vec::new();
        for writer in 0..WRITERS {
            let db = db.clone();
            let key_ids = key_ids.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..ROUNDS {
                    // Every writer starts the batch at a different key.
                    let mut order = key_ids.clone();
                    order.rotate_left((writer * 37 + round * 11) % KEYS);
                    if writer % 2 == 0 {
                        let events: Vec<UsageEvent> = order
                            .iter()
                            .enumerate()
                            .map(|(j, key)| {
                                let mut e = turn(now, j as i64);
                                let odd = key[1..].parse::<usize>().unwrap() % 2 == 1;
                                e.key_id = key.clone();
                                e.team_id = if odd { "t2" } else { "t1" }.to_owned();
                                e.org_id = Some(if odd { "o2" } else { "o1" }.to_owned());
                                e.request_id = format!("w{writer}r{round}e{j}");
                                e.cost = 1.0;
                                e
                            })
                            .collect();
                        let batch_id = uuid::Uuid::new_v4().to_string();
                        write_batch(&db, &events, &batch_id).await?;
                    } else {
                        if round % 2 == 1 {
                            order.reverse();
                        }
                        let Db::Postgres(pool) = &*db else {
                            unreachable!()
                        };
                        let amounts = vec![1.0f64; order.len()];
                        let mut tx = pool.begin().await?;
                        sqlx::query(PG_UPDATE_API_KEY_SPEND)
                            .bind(&order)
                            .bind(&amounts)
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                    }
                }
                Ok::<(), sqlx::Error>(())
            }));
        }
        for task in tasks {
            task.await
                .expect("writer task")
                .expect("no writer may fail (a 40P01 here is the deadlock)");
        }
        fold_spend_deltas_all(&db).await.expect("fold");
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spend_deltas")
            .fetch_one(&pool)
            .await
            .expect("remaining");
        assert_eq!(remaining, 0, "every staged delta must have folded");

        let spends: Vec<f64> = sqlx::query_scalar("SELECT spend FROM api_keys ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("keys");
        let per_key = (WRITERS * ROUNDS) as f64;
        assert!(spends.iter().all(|s| *s == per_key), "{spends:?}");
        // Only the write_batch half moves teams and orgs.
        let batches = (WRITERS / 2 * ROUNDS) as f64;
        let half = (KEYS / 2) as f64;
        for table in ["teams", "organizations"] {
            let spends: Vec<f64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT spend FROM {table} ORDER BY id"
            )))
            .fetch_all(&pool)
            .await
            .expect("scope spend");
            assert_eq!(spends, vec![batches * half, batches * half], "{table}");
        }
        drop(db);
        drop_postgres(admin, name, pool).await;
    }

    /// The receipt survives the write: the prices, their currency and config
    /// version, and the fallback chain read back exactly what the event
    /// carried, so a stored amount can be recomputed from its own row.
    #[tokio::test]
    async fn the_cost_receipt_round_trips_through_usage_logs() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k', 't', 'u', 'h', 'ein_', 'n', '[]', 0.0, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");

        let mut event = UsageEvent::blank();
        event.key_id = "k".to_owned();
        event.team_id = "t".to_owned();
        event.model = "eu-small".to_owned();
        event.tokens_in = 1000;
        event.tokens_out = 500;
        event.cached_tokens = 200;
        event.cost = compute_cost(plain(Some(3.0), Some(15.0), 0.1), tokens(1000, 500, 200));
        event.price_input = Some(3.0);
        event.price_output = Some(15.0);
        event.price_cache_ratio = Some(0.1);
        event.price_cache_write = Some(3.75);
        event.currency = Some("EUR".to_owned());
        event.config_hash = Some("h".repeat(64));
        event.tried = vec![TriedTarget {
            provider_id: "down".to_owned(),
            upstream_model: "m-down".to_owned(),
            status: 503,
        }];

        write_batch(&db, &[event], "receipt-1")
            .await
            .expect("write");
        let row = sqlx::query(
            "SELECT cost, price_input, price_output, price_cache_ratio, currency, \
             config_hash, tried_targets, price_cached_input, price_cache_write, \
             price_reasoning_output FROM usage_logs WHERE api_key_id = 'k'",
        )
        .fetch_one(&pool)
        .await
        .expect("row");
        let expected = 800.0 / 1e6 * 3.0 + 200.0 / 1e6 * 3.0 * 0.1 + 500.0 / 1e6 * 15.0;
        assert!((row.get::<f64, _>("cost") - expected).abs() < 1e-12);
        assert_eq!(row.get::<f64, _>("price_input"), 3.0);
        assert_eq!(row.get::<f64, _>("price_output"), 15.0);
        assert_eq!(row.get::<f64, _>("price_cache_ratio"), 0.1);
        assert_eq!(row.get::<Option<f64>, _>("price_cached_input"), None);
        assert_eq!(row.get::<Option<f64>, _>("price_cache_write"), Some(3.75));
        assert_eq!(row.get::<Option<f64>, _>("price_reasoning_output"), None);
        assert_eq!(row.get::<String, _>("currency"), "EUR");
        assert_eq!(row.get::<String, _>("config_hash"), "h".repeat(64));
        assert_eq!(
            row.get::<String, _>("tried_targets"),
            r#"[{"provider_id":"down","upstream_model":"m-down","status":503}]"#
        );
    }

    #[tokio::test]
    async fn retained_reading_reconciles_intervening_flush_on_admit_and_reserve() {
        let meter = Meter::detached();
        let cache = Arc::new(crate::limits::cost::SpendCache::new(Duration::from_secs(
            60,
        )));
        meter.set_spend_cache(cache.clone());
        let p = budgeted();
        let team = BudgetScope::Team(p.team_id.clone());
        let now = chrono::Utc::now();
        let day_since =
            crate::limits::cost::window_start(now, Some(crate::limits::cost::Period::Day));

        // Cache holds 90.0; a retained reading captured at commit_seq 0 sees 90.0.
        cache.record(&team, crate::limits::cost::Period::Day, day_since, 90.0);
        let retained = BudgetReading {
            scopes: vec![crate::limits::cost::ScopeReading {
                scope: team.clone(),
                windows: vec![crate::limits::cost::WindowReading {
                    window: crate::limits::cost::Window {
                        limit: 100.0,
                        period: crate::limits::cost::Period::Day,
                    },
                    spent: Some(90.0),
                    commit_seq: cache.commit_seq(),
                    ambiguous_flush_id: None,
                }],
                read_at: now,
            }],
        };

        // Before the flush, 90.0 < 100.0 admits.
        assert!(meter.admit(&retained).is_ok());

        // An intervening flush commits +10.0 to SpendCache (now 100.0) and
        // clears pending (0.0) while `retained` still carries spent = 90.0.
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[crate::limits::cost::CommittedDelta {
                scope: team.clone(),
                ts: now,
                cost: 10.0,
            }],
        );
        drop(flush);

        // Both admit and reserve must reconcile the retained reading against
        // SpendCache and refuse (100.0 + 0.0 >= 100.0).
        assert_eq!(
            meter.admit(&retained).map_err(|d| d.scope),
            Err("team"),
            "admit must reconcile retained reading after intervening flush"
        );
        assert_eq!(
            meter
                .reserve(&p.key_id, caller_scopes(&p, ""), &retained, 1.0, 300.0)
                .map(|_| ())
                .map_err(|d| d.scope),
            Err("team"),
            "reserve must reconcile retained reading after intervening flush"
        );
    }

    #[test]
    fn spend_deltas_aggregates_and_orders_by_id() {
        let make = |k: &str, t: &str, o: Option<&str>, cost: f64| {
            let mut e = UsageEvent::blank();
            e.key_id = k.to_owned();
            e.team_id = t.to_owned();
            e.org_id = o.map(str::to_owned);
            e.cost = cost;
            e
        };
        let events = vec![
            make("k3", "t2", Some("o2"), 1.0),
            make("k1", "t1", Some("o1"), 2.0),
            make("k2", "t1", Some("o1"), 0.5),
            make("k1", "t1", Some("o1"), 0.25),
            make("k0", "t0", Some("o0"), 0.0),
        ];
        let (keys, teams, orgs) = spend_deltas(&events);
        assert_eq!(
            keys.into_iter().collect::<Vec<_>>(),
            vec![("k1", 2.25), ("k2", 0.5), ("k3", 1.0)]
        );
        assert_eq!(
            teams.into_iter().collect::<Vec<_>>(),
            vec![("t1", 2.75), ("t2", 1.0)]
        );
        assert_eq!(
            orgs.into_iter().collect::<Vec<_>>(),
            vec![("o1", 2.75), ("o2", 1.0)]
        );
    }

    #[tokio::test]
    async fn prune_flush_markers_removes_only_expired_markers() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        let now = chrono::Utc::now();
        let expired = now - chrono::Duration::hours(2);
        let fresh = now - chrono::Duration::minutes(10);
        for (id, ts) in [
            ("old-1", expired),
            ("old-kept", expired),
            ("fresh-1", fresh),
        ] {
            sqlx::query("INSERT INTO usage_flushes (id, ts) VALUES (?1, ?2)")
                .bind(id)
                .bind(ts.format("%Y-%m-%d %H:%M:%S%.6f").to_string())
                .execute(&pool)
                .await
                .expect("seed marker");
        }

        // A marker this process still has to reconcile survives its expiry.
        prune_flush_markers(&db, &["old-kept".to_owned()])
            .await
            .expect("prune");

        let remaining: Vec<String> = sqlx::query_scalar("SELECT id FROM usage_flushes ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("select");
        assert_eq!(remaining, vec!["fresh-1".to_owned(), "old-kept".to_owned()]);

        prune_flush_markers(&db, &[]).await.expect("prune");
        let remaining: Vec<String> = sqlx::query_scalar("SELECT id FROM usage_flushes ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("select");
        assert_eq!(remaining, vec!["fresh-1".to_owned()]);
    }

    /// A database error carrying only an SQLSTATE, for the classifier.
    #[derive(Debug)]
    struct Sqlstate(&'static str);

    impl std::fmt::Display for Sqlstate {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "sqlstate {}", self.0)
        }
    }

    impl std::error::Error for Sqlstate {}

    impl sqlx::error::DatabaseError for Sqlstate {
        fn message(&self) -> &str {
            self.0
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    #[test]
    fn only_deadlock_and_serialization_failures_are_contention() {
        let db = |code| sqlx::Error::Database(Box::new(Sqlstate(code)));
        assert!(is_pg_retryable_contention(&db("40P01")));
        assert!(is_pg_retryable_contention(&db("40001")));
        assert!(is_pg_retryable_contention(&db("55P03")));
        // A unique violation is what a redo of a landed batch hits on its
        // marker: never a contention retry.
        assert!(!is_pg_retryable_contention(&db("23505")));
        assert!(!is_pg_retryable_contention(&db("08006")));
    }

    #[test]
    fn contention_backoff_is_bounded_and_non_contention_is_not_classified() {
        assert!(!is_pg_retryable_contention(&sqlx::Error::Io(
            std::io::ErrorKind::ConnectionReset.into()
        )));
        for attempt in 0..CONTENTION_RETRIES {
            let scale = ((attempt as u64) + 1).min(CONTENTION_BACKOFF_MAX_SCALE);
            for _ in 0..32 {
                let d = contention_retry_backoff(attempt);
                assert!(d >= Duration::from_millis(CONTENTION_BACKOFF_MIN_MS * scale));
                assert!(d <= Duration::from_millis(CONTENTION_BACKOFF_MAX_MS * scale));
            }
        }
    }

    #[tokio::test]
    async fn spend_deltas_stage_visible_to_lifetime_budgets_and_fold_idempotently() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.expect("schema");
        sqlx::query(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) \
             VALUES ('o1', 'Org', 0, 1.0)",
        )
        .execute(&pool)
        .await
        .expect("org");
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend) \
             VALUES ('t1', 'o1', 'Team', 2.0)",
        )
        .execute(&pool)
        .await
        .expect("team");
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked) \
             VALUES ('k1', 't1', 'u1', 'h', 'ein_', 'n', '[]', 0.5, 0, 0)",
        )
        .execute(&pool)
        .await
        .expect("key");

        let mut e = UsageEvent::blank();
        e.key_id = "k1".into();
        e.team_id = "t1".into();
        e.org_id = Some("o1".into());
        e.user_id = "u1".into();
        e.model = "m".into();
        e.request_id = "r1".into();
        e.cost = 0.75;

        write_batch(&db, &[e], "b1").await.expect("write_batch");

        // Before folding: base counter rows are untouched, deltas are staged,
        // and lifetime budget reads already include the staged delta (zero lag).
        let team_raw: f64 = sqlx::query_scalar("SELECT spend FROM teams WHERE id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(team_raw, 2.0);
        let staged: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spend_deltas")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(staged, 3);

        let spend_cache = crate::limits::cost::SpendCache::new(Duration::ZERO);
        let now = chrono::Utc::now();
        let team_reading = crate::limits::cost::read_scope(
            &db,
            &spend_cache,
            BudgetScope::Team("t1".into()),
            &[crate::limits::cost::Window {
                limit: 10.0,
                period: crate::limits::cost::Period::Lifetime,
            }],
            now,
        )
        .await;
        assert_eq!(team_reading.windows[0].spent, Some(2.75));
        let org_reading = crate::limits::cost::read_scope(
            &db,
            &spend_cache,
            BudgetScope::Org("o1".into()),
            &[crate::limits::cost::Window {
                limit: 10.0,
                period: crate::limits::cost::Period::Lifetime,
            }],
            now,
        )
        .await;
        assert_eq!(org_reading.windows[0].spent, Some(1.75));

        // First fold drains all 3 rows and bumps the base counters.
        let folded = fold_spend_deltas(&db).await.expect("fold");
        assert_eq!(folded, FoldOutcome::Folded(3));
        let team_folded: f64 = sqlx::query_scalar("SELECT spend FROM teams WHERE id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let org_folded: f64 = sqlx::query_scalar("SELECT spend FROM organizations WHERE id = 'o1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let key_folded: f64 = sqlx::query_scalar("SELECT spend FROM api_keys WHERE id = 'k1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(team_folded, 2.75);
        assert_eq!(org_folded, 1.75);
        assert_eq!(key_folded, 1.25);

        // Second fold is a no-op and does not double-count.
        assert_eq!(
            fold_spend_deltas(&db).await.expect("second fold"),
            FoldOutcome::Folded(0)
        );
        let team_after: f64 = sqlx::query_scalar("SELECT spend FROM teams WHERE id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(team_after, 2.75);

        // Draining a scope on delete claims its pending deltas without
        // touching other scopes, so tombstones record exact spend and an
        // ID-reused replacement starts at 0.
        let mut e2 = UsageEvent::blank();
        e2.key_id = "k1".into();
        e2.team_id = "t1".into();
        e2.org_id = Some("o1".into());
        e2.user_id = "u1".into();
        e2.model = "m".into();
        e2.request_id = "r2".into();
        e2.cost = 0.40;
        write_batch(&db, &[e2], "b2").await.expect("write_batch b2");

        let mut tx = crate::dbx::begin(&db).await.expect("begin");
        let drained = drain_scope_spend_deltas(&mut tx, "team", "t1")
            .await
            .expect("drain team");
        tx.commit().await.expect("commit");
        assert!((drained - 0.40).abs() < 1e-12);
        // Only the key and org deltas remain to fold; team's delta is gone.
        assert_eq!(
            fold_spend_deltas(&db).await.expect("fold rest"),
            FoldOutcome::Folded(2)
        );
        let team_unchanged: f64 = sqlx::query_scalar("SELECT spend FROM teams WHERE id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(team_unchanged, 2.75);
    }
}
