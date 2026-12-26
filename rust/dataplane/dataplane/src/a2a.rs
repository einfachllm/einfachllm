//! The A2A (agent-to-agent) gateway.
//!
//! Three routes: the agent catalog, one agent's card, and a JSON-RPC endpoint
//! per agent. Every JSON-RPC failure rides HTTP 200 with an error object —
//! only auth, the IP allowlist, an unconfigured gateway, an unknown agent,
//! an oversized body and a card nobody answers for are transport status
//! codes.
//!
//! Two properties carry the security weight.
//!
//! **The card is rewritten, not merged.** An agent card advertises where to
//! reach the agent; a surviving upstream URL would let a client bypass this
//! gateway's auth, audit, budgets and region rules entirely. So every
//! interface list is *replaced* wholesale with the gateway's own endpoint,
//! the security schemes are replaced with this gateway's, and `signatures`
//! are dropped (they no longer describe the document).
//!
//! **Task ownership is a database ledger, and its two halves fail in opposite
//! directions on purpose.** A task id must be present *and* owned by the
//! caller's team, so an unknown task is a violation — otherwise replaying a
//! guessed id would read another tenant's conversation. A context id is only
//! a violation when it demonstrably belongs to another team, because an
//! unknown context is simply a new conversation — and a send that names one
//! claims it in the ledger *before* dispatch, so two sends racing on one fresh
//! context cannot both proceed, and a foreign context is refused before the
//! upstream is ever touched.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::auth::{Db, Principal};
use einfachllm_core::config::snapshot::A2aAgent;
use einfachllm_core::dbx::{self, Val};
use futures_util::StreamExt as _;
use serde_json::{json, Value};

use crate::proxy::{self, AppState};

/// The protocol version the agent negotiates on, forwarded from the client.
const VERSION_HEADER: &str = "a2a-version";
/// The extensions the client activates, forwarded from the client in both
/// spellings (A2A 1.0 `A2A-Extensions`, 0.3 `X-A2A-Extensions`). A runtime
/// that pauses a run for human approval switches that on here (kagent's HITL
/// extension); dropped, the client cannot answer the pause. Activation is a
/// request to the agent, not a decision of this gateway: the extension's
/// data rides in the message metadata, which is forwarded as sent, and a
/// push callback stays refused by method and field whatever is activated.
const EXTENSION_HEADERS: [&str; 2] = ["a2a-extensions", "x-a2a-extensions"];
const JSONRPC: &str = "JSONRPC";
const CARD_PATH: &str = "/.well-known/agent-card.json";

// JSON-RPC codes. The A2A-specific ones sit in the implementation-defined
// range; the rest are the standard set.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const TASK_NOT_FOUND: i64 = -32001;
const PUSH_NOT_SUPPORTED: i64 = -32003;
const UNSUPPORTED_OPERATION: i64 = -32004;
const BUDGET_ERROR: i64 = -32010;
const RATE_LIMIT_ERROR: i64 = -32011;
/// A send that would make the caller's agent chain too deep or loop back
/// (Stage C, C5).
const CHAIN_REFUSED: i64 = -32012;
/// A send or result refused by the caller's guardrail policy.
const GUARDRAIL_ERROR: i64 = -32013;

// The gateway's exact refusal texts (`_PUSH_REFUSAL`, `_LIST_TASKS_REFUSAL`):
// a client sees the same words whichever plane answered.
const PUSH_REFUSAL: &str = "push notification configs are not proxied: the callback \
     would leave the gateway's audited, region-checked path. Use message/stream or \
     tasks/resubscribe.";
const LIST_TASKS_REFUSAL: &str = "tasks cannot be listed through the gateway: an \
     upstream listing spans every tenant on a shared agent. Address tasks by the ids \
     your sends returned.";

/// Fields a send may not carry: an inline push config would route the result
/// past this gateway just as the dedicated methods would. Both spellings: a
/// 1.0 upstream parsing with protobuf JSON accepts the proto field names as
/// well as their camelCase, and the params are forwarded as they came.
const INLINE_PUSH_FIELDS: [&str; 4] = [
    "pushNotificationConfig",
    "taskPushNotificationConfig",
    "push_notification_config",
    "task_push_notification_config",
];

/// A card is fetched under this bound so one silent agent cannot stall the
/// catalog for the client's whole read timeout, and at most this many at a
/// time, so a large registry cannot turn one catalog read into a connection
/// storm.
const CARD_FETCH_SECONDS: u64 = 10;
const FETCH_CONCURRENCY: usize = 8;
/// And at most this many across every catalog read on the pod at once: the
/// per-request bound alone would still let N callers open 8N connections.
static CARD_FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

/// One JSON-RPC method's shape. The whole 0.3-vs-1.0 version difference is
/// spellings in this table; nothing else branches on it.
struct Method {
    /// A message send: binds tasks, bills, and is rate- and budget-limited.
    send: bool,
    /// The params field naming a task this caller must already own.
    task_param: Option<&'static str>,
    stream: bool,
    /// The result is an agent card and must be rewritten before relaying.
    card: bool,
    /// Refused outright, with this code and message.
    refuse: Option<(i64, &'static str)>,
}

const fn plain() -> Method {
    Method {
        send: false,
        task_param: None,
        stream: false,
        card: false,
        refuse: None,
    }
}

fn method(name: &str) -> Option<Method> {
    let push = Some((PUSH_NOT_SUPPORTED, PUSH_REFUSAL));
    Some(match name {
        // A2A 0.3 spellings.
        "message/send" => Method {
            send: true,
            ..plain()
        },
        "message/stream" => Method {
            send: true,
            stream: true,
            ..plain()
        },
        "tasks/get" | "tasks/cancel" => Method {
            task_param: Some("id"),
            ..plain()
        },
        "tasks/resubscribe" => Method {
            task_param: Some("id"),
            stream: true,
            ..plain()
        },
        "tasks/pushNotificationConfig/set"
        | "tasks/pushNotificationConfig/get"
        | "tasks/pushNotificationConfig/list"
        | "tasks/pushNotificationConfig/delete" => Method {
            refuse: push,
            ..plain()
        },
        "agent/getAuthenticatedExtendedCard" => Method {
            card: true,
            ..plain()
        },
        // A2A 1.0 spellings.
        "SendMessage" => Method {
            send: true,
            ..plain()
        },
        "SendStreamingMessage" => Method {
            send: true,
            stream: true,
            ..plain()
        },
        "GetTask" | "CancelTask" => Method {
            task_param: Some("id"),
            ..plain()
        },
        "SubscribeToTask" => Method {
            task_param: Some("id"),
            stream: true,
            ..plain()
        },
        "ListTasks" => Method {
            refuse: Some((UNSUPPORTED_OPERATION, LIST_TASKS_REFUSAL)),
            ..plain()
        },
        "CreateTaskPushNotificationConfig"
        | "GetTaskPushNotificationConfig"
        | "ListTaskPushNotificationConfigs"
        | "DeleteTaskPushNotificationConfig" => Method {
            refuse: push,
            ..plain()
        },
        "GetExtendedAgentCard" => Method {
            card: true,
            ..plain()
        },
        _ => return None,
    })
}

fn rpc_result(id: Value, result: Value) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

/// Every JSON-RPC failure is an HTTP 200 with an error object — the transport
/// succeeded, the call did not.
fn rpc_error_value(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Response {
    axum::Json(rpc_error_value(id, code, message, data)).into_response()
}

/// Which half of an A2A call is being inspected: the outgoing message before
/// dispatch, or the result coming back from the upstream agent.
#[derive(Clone, Copy)]
enum GuardStage {
    Message,
    Result,
}

/// An in-band JSON-RPC refusal from [`guard`]: rendered as HTTP 200 JSON on
/// buffered replies or as an SSE event on streams.
struct GuardRefusal {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl GuardRefusal {
    fn value(self, id: Value) -> Value {
        rpc_error_value(id, self.code, &self.message, self.data)
    }

    fn response(self, id: Value) -> Response {
        rpc_error(id, self.code, &self.message, self.data)
    }
}

/// Resolve every guardrail policy applicable to `principal` (including chain
/// ancestors and delegating teams) and enforce the region egress gate.
/// Shared by request/result inspection and pre-dispatch fail-closed checks.
fn resolve_policies<'a>(
    state: &AppState,
    guardrails: &'a einfachllm_core::guardrails::pipeline::Pipeline,
    principal: &'a Principal,
    target: &str,
    stage: GuardStage,
    request_id: &str,
) -> Result<Vec<&'a einfachllm_core::guardrails::pipeline::Policy>, GuardRefusal> {
    let data = match stage {
        GuardStage::Message => None,
        GuardStage::Result => Some(json!({"stage": "result"})),
    };
    let refuse = |code: i64, message: String| GuardRefusal {
        code,
        message,
        data: data.clone(),
    };
    let policies = match guardrails.resolve_all(principal.guardrail_policies()) {
        Ok(policies) => policies,
        Err(name) => {
            proxy::audit_denial(
                state,
                principal,
                "guardrail.misconfigured",
                &name,
                request_id,
            );
            return Err(refuse(
                INTERNAL_ERROR,
                format!(
                    "guardrail policy {} is not defined",
                    einfachllm_core::textfmt::quote(&name)
                ),
            ));
        }
    };
    let open = state.current_config().open_region_set();
    if policies
        .iter()
        .any(|p| p.egress_blocked(|region| principal.regions.allows(open, region)))
    {
        proxy::audit_denial(
            state,
            principal,
            "guardrail.egress.denied",
            target,
            request_id,
        );
        return Err(refuse(
            INTERNAL_ERROR,
            "external (SaaS) guardrail region is not open to this organization".to_owned(),
        ));
    }
    Ok(policies)
}

/// Apply every guardrail policy applicable to `principal` (including chain
/// ancestors and delegating teams) over `value`, failing closed on dangling
/// policies, disallowed SaaS egress or unavailable steps — mirroring `/mcp`.
#[allow(clippy::too_many_arguments)]
async fn guard(
    state: &AppState,
    guardrails: &einfachllm_core::guardrails::pipeline::Pipeline,
    principal: &Principal,
    target: &str,
    value: &Value,
    extractor: einfachllm_core::guardrails::Extractor,
    stage: GuardStage,
    request_id: &str,
) -> Result<Value, GuardRefusal> {
    use einfachllm_core::guardrails::pipeline::Pipeline;
    let policies = resolve_policies(state, guardrails, principal, target, stage, request_id)?;
    if policies.is_empty() {
        return Ok(value.clone());
    }
    let data = match stage {
        GuardStage::Message => None,
        GuardStage::Result => Some(json!({"stage": "result"})),
    };
    let refuse = |code: i64, message: String| GuardRefusal {
        code,
        message,
        data: data.clone(),
    };
    let mut current = value.clone();
    for policy in policies {
        let outcome = match Pipeline::apply_with(policy, current, extractor, &state.client).await {
            Ok(outcome) => outcome,
            Err(message) => {
                proxy::audit_denial(state, principal, "guardrail.error", &message, request_id);
                return Err(refuse(INTERNAL_ERROR, message));
            }
        };
        proxy::record_guardrail_events(state, principal, &outcome.events, request_id);
        if let Some(blocked) = outcome.blocked {
            let what = match stage {
                GuardStage::Message => "A2A message",
                GuardStage::Result => "A2A result",
            };
            return Err(refuse(
                GUARDRAIL_ERROR,
                format!(
                    "{what} blocked by guardrail ({}: {})",
                    blocked.guardrail, blocked.category
                ),
            ));
        }
        current = outcome.body;
    }
    Ok(current)
}

/// The agents this key may reach: its allowlist (empty = all the tenant may
/// use, not none) intersected with the regions open to the caller's org
/// (its own list, or `open`, the deployment default).
fn effective_agents<'a>(
    agents: &'a [A2aAgent],
    p: &Principal,
    open: einfachllm_core::region::RegionSet,
) -> Vec<&'a A2aAgent> {
    agents
        .iter()
        .filter(|agent| p.allowed_a2a_agents.is_empty() || p.allowed_a2a_agents.contains(&agent.id))
        .filter(|agent| p.regions.allows(open, &agent.region))
        .collect()
}

/// `_rewrite_card`: the card as this gateway publishes it.
pub(crate) fn rewrite_card(card: &Value, agent_id: &str, base: &str) -> Value {
    // Callers validate the card is an object (`fetch_card`) and the relay
    // checks `is_object` before rewriting; a direct caller with a scalar or
    // array still gets its document back unchanged rather than a panic from
    // indexing a non-object.
    if !card.is_object() {
        return card.clone();
    }
    let mut out = card.clone();
    let gateway_url = format!("{base}/a2a/{agent_id}");
    // Replaced wholesale, never merged: a surviving upstream URL is a bypass
    // of everything this gateway exists to enforce.
    if let Some(upstream) = out.get("supportedInterfaces").cloned() {
        // A2A 1.0 names an interface's transport `protocolBinding` and its
        // protocol version beside it; a client picks an interface by both.
        // The version is the upstream JSON-RPC interface's (else its first
        // one's): the gateway relays that protocol, it does not translate.
        let listed = upstream.as_array().cloned().unwrap_or_default();
        let binding = |i: &Value| {
            i.get("protocolBinding")
                .or_else(|| i.get("transport"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let version = listed
            .iter()
            .find(|i| binding(i).as_deref() == Some(JSONRPC))
            .or(listed.first())
            .and_then(|i| i.get("protocolVersion"))
            .cloned();
        let mut interface = json!({"url": gateway_url, "protocolBinding": JSONRPC});
        if let Some(version) = version {
            interface["protocolVersion"] = version;
        }
        out["supportedInterfaces"] = json!([interface]);
        if out.get("url").is_some() {
            out["url"] = gateway_url.clone().into();
        }
        if out.get("preferredTransport").is_some() {
            out["preferredTransport"] = JSONRPC.into();
        }
        if let Some(obj) = out.as_object_mut() {
            obj.remove("additionalInterfaces");
        }
    } else {
        out["url"] = gateway_url.clone().into();
        out["preferredTransport"] = JSONRPC.into();
        out["additionalInterfaces"] = json!([{"transport": JSONRPC, "url": gateway_url}]);
    }
    out["securitySchemes"] = json!({
        "einfachllm": {
            "type": "http",
            "scheme": "bearer",
            "description": "einfachllm API key",
        }
    });
    out["security"] = json!([{"einfachllm": []}]);
    if let Some(skills) = out.get("skills").and_then(|s| s.as_array()).cloned() {
        // A per-skill security block would advertise the upstream's own auth.
        out["skills"] = skills
            .into_iter()
            .map(|skill| match skill {
                Value::Object(mut obj) => {
                    obj.remove("security");
                    Value::Object(obj)
                }
                other => other,
            })
            .collect();
    }
    let mut caps = match out.get("capabilities") {
        Some(Value::Object(obj)) => obj.clone(),
        _ => serde_json::Map::new(),
    };
    caps.insert("pushNotifications".into(), false.into());
    out["capabilities"] = Value::Object(caps);
    if let Some(obj) = out.as_object_mut() {
        // The signatures no longer describe this document.
        obj.remove("signatures");
    }
    out
}

/// Task and context ids the upstream just told us about (`_locators`).
pub(crate) fn locators(result: &Value) -> BTreeSet<(String, Option<String>)> {
    let mut out = BTreeSet::new();
    let mut take = |obj: &Value, id_fields: &[&str]| {
        let id = id_fields.iter().find_map(|f| {
            obj.get(*f)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        });
        if let Some(id) = id {
            let context = obj
                .get("contextId")
                .or_else(|| obj.get("context_id"))
                .and_then(|v| v.as_str())
                .filter(|c| !c.is_empty())
                .map(str::to_owned);
            out.insert((id.to_owned(), context));
        }
    };
    // A top-level Task, by its `kind` or by the shape 0.3 leaves it in.
    let is_task = result.get("kind").and_then(|k| k.as_str()) == Some("task")
        || (result.get("id").is_some() && result.get("status").is_some());
    if is_task {
        take(result, &["id"]);
    }
    take(result, &["taskId", "task_id"]);
    // 1.0 wraps the Task in a `task` member; the update shapes carry taskId / task_id.
    if let Some(task) = result.get("task") {
        take(task, &["id"]);
    }
    for nested in [
        "message",
        "statusUpdate",
        "status_update",
        "artifactUpdate",
        "artifact_update",
    ] {
        if let Some(obj) = result.get(nested) {
            take(obj, &["taskId", "task_id"]);
        }
    }
    out
}

/// Task and context ids a send *refers to* and must therefore already own
/// (`_referenced`). Only `params.message` is inspected — under both the
/// camelCase and the proto field spellings, since the message is forwarded
/// as it came and a 1.0 upstream may honour either.
fn referenced(params: &Value) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut tasks = BTreeSet::new();
    let mut contexts = BTreeSet::new();
    let Some(message) = params.get("message") else {
        return (tasks, contexts);
    };
    for field in ["taskId", "task_id"] {
        if let Some(id) = message.get(field).and_then(|v| v.as_str()) {
            if !id.is_empty() {
                tasks.insert(id.to_owned());
            }
        }
    }
    for field in ["referenceTaskIds", "reference_task_ids"] {
        if let Some(refs) = message.get(field).and_then(|v| v.as_array()) {
            for id in refs
                .iter()
                .filter_map(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                tasks.insert(id.to_owned());
            }
        }
    }
    for field in ["contextId", "context_id"] {
        if let Some(id) = message.get(field).and_then(|v| v.as_str()) {
            if !id.is_empty() {
                contexts.insert(id.to_owned());
            }
        }
    }
    (tasks, contexts)
}

/// The team a call's tasks and contexts belong to. A delegated call acts for
/// the delegating person's team (Stage B), and a chained call for the team
/// that rooted the chain — the root delegation's team, else the root caller's
/// team. Never the broker agent's own team: a shared broker serving several
/// teams must not collapse their conversations onto one owner (H-08).
fn owning_team(p: &Principal) -> &str {
    // The chain's root owner is the more original one: a hop's delegation
    // was granted by someone the chain root delegated first, so a root
    // delegation on the chain wins over the hop's own (H-08 — a broker must
    // never collapse multi-team ownership onto its own team either).
    if let Some(chain) = &p.chain {
        if let Some(team) = &chain.delegation_team_id {
            return team;
        }
        // The root key's team, resolved live when the handle resolved: a
        // non-chain-only mid-chain agent has no ancestors to narrow by, and
        // must not fall back to the broker's own team either.
        if let Some(team) = &chain.root_team_id {
            return team;
        }
        // A chain-only caller also has its ancestors populated; the root
        // caller's team owns when there is no root delegation.
        if let Some(root) = p.chain_ancestors.first() {
            return &root.team_id;
        }
        // A chain with no resolvable root (legacy node, deleted root key)
        // owns nothing rather than collapsing another tenant's conversation
        // onto the broker's own team.
        return "";
    }
    if let Some(d) = &p.delegation {
        return &d.team_id;
    }
    &p.team_id
}

/// The ledger row a context only a message named is recorded under: the
/// ledger's key is (agent_id, task_id), so a task-less context gets a
/// synthetic task id no upstream task shape produces. It makes the context
/// owned (and a foreign send naming it refused) exactly like a task's.
fn context_row_id(context_id: &str) -> String {
    format!("context:{context_id}")
}

/// Whether an SSE event that carried no JSON object is only comments (a
/// keepalive) — the one non-message form the relay passes through verbatim.
fn keepalive(event: &[u8]) -> bool {
    let text = String::from_utf8_lossy(event);
    !text.is_empty() && text.lines().all(|line| line.starts_with(':'))
}

/// The contexts a message-only result names (`kind: message`, no task): the
/// conversation exists upstream even though no task does, so it must be bound
/// or a foreign tenant could continue it as a "fresh" context (H-08).
fn message_contexts(result: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for obj in [Some(result), result.get("message")] {
        if let Some(context) = obj
            .and_then(|o| o.get("contextId").or_else(|| o.get("context_id")))
            .and_then(|v| v.as_str())
            .filter(|c| !c.is_empty())
        {
            out.insert(context.to_owned());
        }
    }
    out
}

/// `_unowned`. The two halves fail in opposite directions deliberately — see
/// the module docstring.
async fn unowned(
    db: &Db,
    agent_id: &str,
    team_id: &str,
    tasks: &BTreeSet<String>,
    contexts: &BTreeSet<String>,
) -> Result<bool, sqlx::Error> {
    if !tasks.is_empty() {
        // Present *and* owned: an unknown id is a violation, not a new task.
        let found: BTreeSet<String> =
            ledger_ids(db, "task_id", "team_id = ", agent_id, team_id, tasks)
                .await?
                .into_iter()
                .collect();
        if &found != tasks {
            return Ok(true);
        }
    }
    if !contexts.is_empty() {
        // Only a demonstrably foreign context is a violation; an unknown one
        // is a fresh conversation.
        if !ledger_ids(db, "context_id", "team_id != ", agent_id, team_id, contexts)
            .await?
            .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The ledger's `column` values among `ids` for one agent, under a team
/// predicate (`team_id = ` for owned, `team_id != ` for foreign). Every id
/// is bound, never interpolated: they are the caller's own text.
async fn ledger_ids(
    db: &Db,
    column: &str,
    team_predicate: &str,
    agent_id: &str,
    team_id: &str,
    ids: &BTreeSet<String>,
) -> Result<Vec<String>, sqlx::Error> {
    let placeholders = |prefix: &str| -> String {
        (0..ids.len())
            .map(|i| format!("{prefix}{}", i + 3))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Ok(match db {
        Db::Sqlite(pool) => {
            let sql = format!(
                "SELECT {column} AS id FROM a2a_tasks WHERE agent_id = ?1 AND {team_predicate}?2 \
                 AND {column} IN ({})",
                placeholders("?")
            );
            let mut query = sqlx::query_scalar::<_, String>(einfachllm_core::dbx::audited(&sql))
                .bind(agent_id)
                .bind(team_id);
            for id in ids {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        }
        Db::Postgres(pool) => {
            let sql = format!(
                "SELECT {column} AS id FROM a2a_tasks WHERE agent_id = $1 AND {team_predicate}$2 \
                 AND {column} IN ({})",
                placeholders("$")
            );
            let mut query = sqlx::query_scalar::<_, String>(einfachllm_core::dbx::audited(&sql))
                .bind(agent_id)
                .bind(team_id);
            for id in ids {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        }
    })
}

/// `_bind`: record ownership of tasks the upstream just created, under the
/// effective owning team (delegating / chain-root, never a broker's own).
/// Insert-once for the owner; a late `contextId` (a task first seen without
/// one, named by a later SSE update) backfills a NULL binding but never
/// overwrites an existing one (H-08).
async fn bind(
    db: &Db,
    agent_id: &str,
    p: &Principal,
    fresh: &BTreeSet<(String, Option<String>)>,
) -> Result<(), sqlx::Error> {
    if fresh.is_empty() {
        return Ok(());
    }
    let team_id = owning_team(p);
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO a2a_tasks (agent_id, task_id, api_key_id, team_id, org_id, \
         context_id, created_at) VALUES (?, ?, ?, ?, ?, ?, {ts}) \
         ON CONFLICT (agent_id, task_id) DO UPDATE \
         SET context_id = COALESCE(a2a_tasks.context_id, EXCLUDED.context_id)"
    );
    for (task_id, context_id) in fresh {
        let params = [
            Val::str(agent_id),
            Val::str(task_id),
            Val::str(&p.key_id),
            Val::str(team_id),
            Val::opt_str(p.org_id.clone()),
            Val::opt_str(context_id.clone()),
            tx.ts_value(chrono::Utc::now()),
        ];
        if let Err(err) = tx.execute(&sql, &params).await {
            tx.rollback().await;
            return Err(err);
        }
    }
    tx.commit().await
}

/// Claim every client-supplied context PRE-DISPATCH (H-08): the ownership
/// check above reads the ledger, but between it and the send a foreign tenant
/// could claim the same fresh context (TOCTOU). One atomic insert-claim per
/// context closes the window: the insert lands only while no row for the
/// context exists at all; zero rows means the context is already bound —
/// fine when it is bound to the caller's own team, a refusal when it is not
/// (or the backend failed: fail closed). Ledger rows are never deleted, so
/// the follow-up ownership read cannot flip under a concurrent claimant:
/// whoever inserted first holds the context, and their row blocks every
/// other team's insert.
async fn claim_contexts(
    db: &Db,
    agent_id: &str,
    p: &Principal,
    contexts: &BTreeSet<String>,
) -> Result<bool, sqlx::Error> {
    if contexts.is_empty() {
        return Ok(true);
    }
    let team_id = owning_team(p);
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let insert = format!(
        "INSERT INTO a2a_tasks (agent_id, task_id, api_key_id, team_id, org_id, \
         context_id, created_at) \
         SELECT ?, ?, ?, ?, ?, ?, {ts} \
         WHERE NOT EXISTS (SELECT 1 FROM a2a_tasks WHERE agent_id = ? AND context_id = ?) \
         ON CONFLICT (agent_id, task_id) DO NOTHING"
    );
    for context_id in contexts {
        let row_id = context_row_id(context_id);
        let params = [
            Val::str(agent_id),
            Val::str(&row_id),
            Val::str(&p.key_id),
            Val::str(team_id),
            Val::opt_str(p.org_id.clone()),
            Val::str(context_id),
            tx.ts_value(chrono::Utc::now()),
            Val::str(agent_id),
            Val::str(context_id),
        ];
        let claimed = match tx.execute(&insert, &params).await {
            Ok(rows) => rows > 0,
            Err(err) => {
                tx.rollback().await;
                return Err(err);
            }
        };
        if claimed {
            continue;
        }
        // Already bound: only the caller's own team may continue it.
        let owned = tx
            .exists(
                "SELECT 1 FROM a2a_tasks WHERE agent_id = ? AND context_id = ? AND team_id = ?",
                &[Val::str(agent_id), Val::str(context_id), Val::str(team_id)],
            )
            .await;
        match owned {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                tx.rollback().await;
                return Ok(false);
            }
        }
    }
    tx.commit().await?;
    Ok(true)
}

fn audit(
    state: &AppState,
    p: &Principal,
    status: &'static str,
    action: &str,
    target: &str,
    request_id: &str,
) {
    state.metrics.record_audit(action, status);
    let mut row = AuditEvent::new(
        p.key_id.clone(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    )
    .for_team(&p.team_id);
    row.status = status;
    state.audit.record(row);
}

/// The base every rewritten card points at: the configured public URL, or a
/// fixed loopback value when none is configured.
///
/// The request's `Host` header is deliberately *not* reflected. It is
/// client-controlled, and a rewritten card hands it back to every caller of
/// the catalog: a poisoned header would make the gateway advertise an
/// attacker's origin as the place to send agent traffic, with the gateway's
/// bearer scheme attached. Development runs on loopback and the golden
/// config sets the public URL; an operator serving real clients configures
/// `a2a_public_base_url`.
const FALLBACK_PUBLIC_BASE: &str = "http://localhost";

fn public_base(cfg: &einfachllm_core::config::DpConfig) -> String {
    cfg.a2a_public_base_url
        .as_deref()
        .map(|base| base.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| FALLBACK_PUBLIC_BASE.to_owned())
}

async fn authenticated(
    state: &Arc<AppState>,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
) -> Result<Arc<Principal>, Response> {
    let principal = match state
        .authenticate(headers, einfachllm_core::oauth::Surface::A2a)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            proxy::audit_auth_failure(state, headers, &err, path, request_id);
            return Err(proxy::auth_error_response(err, request_id));
        }
    };
    if let Some(denied) = proxy::ip_denied(
        state,
        &principal,
        headers,
        &proxy::client_host(state, peer, headers),
        path,
        request_id,
    ) {
        return Err(denied);
    }
    if principal.allowlist_unparseable {
        return Err(proxy::unreadable_allowlist(request_id));
    }
    Ok(principal)
}

/// `GET /a2a/agents`: the catalog, one rewritten card per reachable agent.
/// A dead upstream is skipped rather than failing the list.
pub async fn catalog(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let request_id = einfachllm_core::errors::request_id(&headers);
    let principal = match authenticated(&state, peer, &headers, "/a2a/agents", &request_id).await {
        Ok(p) => p,
        Err(response) => return response,
    };
    let config = state.current_config();
    if config.a2a_registry.is_empty() {
        return not_configured(&request_id);
    }
    let base = public_base(&config);
    // Fail-safe scatter, concurrently and each under its own bound: one
    // unreachable or silent agent costs one timeout, and never takes the
    // whole catalog down.
    let agents = effective_agents(&config.a2a_registry, &principal, config.open_region_set());
    // Collected first: a stream over a borrowing iterator is not a future an
    // axum handler can hold.
    let fetches: Vec<_> = agents
        .iter()
        .map(|agent| async {
            let _permit = CARD_FETCHES.acquire().await;
            tokio::time::timeout(
                std::time::Duration::from_secs(CARD_FETCH_SECONDS),
                fetch_card(&state, agent),
            )
            .await
            .unwrap_or_else(|_| Err(format!("agent {} sent no card in time", agent.id)))
        })
        .collect();
    let fetched: Vec<Result<Value, String>> = futures_util::stream::iter(fetches)
        .buffered(FETCH_CONCURRENCY)
        .collect()
        .await;
    let mut cards = Vec::new();
    for (agent, card) in agents.iter().zip(fetched) {
        match card {
            Ok(card) => cards.push(rewrite_card(&card, &agent.id, &base)),
            Err(err) => eprintln!("a2a: skipping {} in the catalog: {err}", agent.id),
        }
    }
    axum::Json(json!({"agents": cards})).into_response()
}

/// `GET /a2a/{id}/.well-known/agent-card.json`.
pub async fn agent_card(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/a2a/{agent_id}{CARD_PATH}");
    let request_id = einfachllm_core::errors::request_id(&headers);
    let principal = match authenticated(&state, peer, &headers, &path, &request_id).await {
        Ok(p) => p,
        Err(response) => return response,
    };
    let config = state.current_config();
    let agent = match require_agent(&state, &config, &principal, &agent_id, &request_id) {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    match fetch_card(&state, &agent).await {
        Ok(card) => {
            axum::Json(rewrite_card(&card, &agent.id, &public_base(&config))).into_response()
        }
        Err(_) => einfachllm_core::errors::error_response(
            StatusCode::BAD_GATEWAY,
            "error",
            &format!("upstream A2A agent '{}' is unavailable", agent.id),
            &request_id,
        ),
    }
}

fn not_configured(request_id: &str) -> Response {
    einfachllm_core::errors::error_response(
        StatusCode::NOT_FOUND,
        "not_found_error",
        "A2A gateway is not configured",
        request_id,
    )
}

/// An agent this key may reach. Unknown and out-of-reach answer the same 404
/// so the configured set is not probeable; only the out-of-reach case is
/// audited, since only it is a policy decision.
fn require_agent(
    state: &Arc<AppState>,
    cfg: &einfachllm_core::config::DpConfig,
    p: &Principal,
    agent_id: &str,
    request_id: &str,
) -> Result<A2aAgent, Response> {
    if cfg.a2a_registry.is_empty() {
        return Err(not_configured(request_id));
    }
    if let Some(agent) = effective_agents(&cfg.a2a_registry, p, cfg.open_region_set())
        .into_iter()
        .find(|a| a.id == agent_id)
    {
        return Ok(agent.clone());
    }
    if cfg.a2a_registry.iter().any(|a| a.id == agent_id) {
        audit(state, p, "error", "a2a.denied", agent_id, request_id);
    }
    Err(einfachllm_core::errors::error_response(
        StatusCode::NOT_FOUND,
        "not_found_error",
        &format!("unknown A2A agent: {agent_id}"),
        request_id,
    ))
}

/// The upstream card, cached per pod for `a2a_card_ttl_secs`.
async fn fetch_card(state: &Arc<AppState>, agent: &A2aAgent) -> Result<Value, String> {
    let config = state.current_config();
    let ttl = config.a2a_card_ttl_secs;
    if ttl > 0.0 {
        let cache = state.a2a_cards.lock().expect("a2a card lock");
        if let Some((cached_agent, card, at)) = cache.get(&agent.id) {
            // Config-snapshot equality, so a hot reload drops the entry.
            if cached_agent == agent && at.elapsed().as_secs_f64() < ttl {
                return Ok(card.clone());
            }
        }
    }
    let url = card_url(agent);
    let mut request = state.client.get(&url).header("Accept", "application/json");
    if let Some(key) = &agent.api_key {
        request = request.bearer_auth(key);
    }
    let response = request
        .send()
        .await
        .map_err(|err| format!("agent {} unreachable: {err}", agent.id))?;
    if !response.status().is_success() {
        return Err(format!(
            "agent {} returned HTTP {}",
            agent.id,
            response.status().as_u16()
        ));
    }
    let bytes = read_capped(response, config.max_request_body_bytes)
        .await
        .map_err(|err| format!("agent {} {err}", agent.id))?;
    let card: Value = serde_json::from_slice(&bytes)
        .map_err(|err| format!("agent {} sent a malformed card: {err}", agent.id))?;
    if !card.is_object() {
        return Err(format!("agent {} sent a non-object card", agent.id));
    }
    if ttl > 0.0 {
        state.a2a_cards.lock().expect("a2a card lock").insert(
            agent.id.clone(),
            (agent.clone(), card.clone(), std::time::Instant::now()),
        );
    }
    Ok(card)
}

/// `card_url` if configured, else the well-known path on the base URL's
/// origin.
fn card_url(agent: &A2aAgent) -> String {
    if let Some(url) = &agent.card_url {
        return url.clone();
    }
    match url::Url::parse(&agent.base_url) {
        Ok(parsed) => format!(
            "{}://{}{CARD_PATH}",
            parsed.scheme(),
            parsed
                .host_str()
                .map_or_else(String::new, |host| match parsed.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_owned(),
                })
        ),
        Err(_) => format!("{}{CARD_PATH}", agent.base_url.trim_end_matches('/')),
    }
}

/// `POST /a2a/{id}`: the JSON-RPC endpoint.
///
/// Ordering is the contract: refusals and ownership checks come before any
/// upstream contact, so a caller can never make this gateway touch an agent
/// on behalf of a task it does not own.
pub async fn endpoint(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let path = format!("/a2a/{agent_id}");
    let request_id = einfachllm_core::errors::request_id(&headers);
    let principal = match authenticated(&state, peer, &headers, &path, &request_id).await {
        Ok(p) => p,
        Err(response) => return response,
    };
    let config = state.current_config();
    let agent = match require_agent(&state, &config, &principal, &agent_id, &request_id) {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    let raw = match proxy::read_request_body(body, config.max_request_body_bytes, &request_id).await
    {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
        return rpc_error(
            Value::Null,
            PARSE_ERROR,
            "request body is not valid JSON",
            None,
        );
    };
    if parsed.is_array() {
        return rpc_error(
            Value::Null,
            INVALID_REQUEST,
            "JSON-RPC batching is not supported",
            None,
        );
    }
    let Some(object) = parsed.as_object() else {
        return rpc_error(Value::Null, INVALID_REQUEST, "not a JSON-RPC request", None);
    };
    // The id is echoed on an envelope fault whenever there is one to echo.
    let rpc_id = object.get("id").cloned().unwrap_or(Value::Null);
    let Some(name) = object.get("method").and_then(|m| m.as_str()) else {
        return rpc_error(rpc_id, INVALID_REQUEST, "not a JSON-RPC request", None);
    };
    // A2A defines no notifications, and a request without an id would be
    // executed with nobody to answer — refused, not silently accepted.
    if object.get("id").is_none() {
        return rpc_error(
            Value::Null,
            INVALID_REQUEST,
            "notifications are not supported: every request needs an id",
            None,
        );
    }
    let params = match object.get("params") {
        None => json!({}),
        Some(params) if params.is_object() => params.clone(),
        Some(_) => {
            return rpc_error(rpc_id, INVALID_PARAMS, "params must be an object", None);
        }
    };

    let Some(spec) = method(name) else {
        return rpc_error(
            rpc_id,
            METHOD_NOT_FOUND,
            &format!(
                "method {} is not supported",
                einfachllm_core::textfmt::quote(name)
            ),
            None,
        );
    };
    let mut target = format!("{}/{name}", agent.id);
    // The in-flight budget reservation, taken below for the metered methods
    // and carried to whichever settlement path the relay reaches. The
    // unmetered ones spend nothing, so they hold nothing.
    let mut hold = None;
    if let Some((code, message)) = spec.refuse {
        audit(
            &state,
            &principal,
            "error",
            "a2a.refused",
            &target,
            &request_id,
        );
        return rpc_error(rpc_id, code, message, None);
    }

    // A task-scoped method: the caller must already own the task it names.
    if let Some(param) = spec.task_param {
        let task_id = params.get(param).and_then(|v| v.as_str()).unwrap_or("");
        if task_id.is_empty() {
            return rpc_error(
                rpc_id,
                INVALID_PARAMS,
                &format!("{name} requires a string '{param}'"),
                None,
            );
        }
        target = format!("{target}/{task_id}");
        let tasks: BTreeSet<String> = [task_id.to_owned()].into_iter().collect();
        match unowned(
            &state.db,
            &agent.id,
            owning_team(&principal),
            &tasks,
            &BTreeSet::new(),
        )
        .await
        {
            Ok(true) | Err(_) => {
                audit(
                    &state,
                    &principal,
                    "error",
                    "a2a.denied",
                    &target,
                    &request_id,
                );
                return rpc_error(rpc_id, TASK_NOT_FOUND, "Task not found", None);
            }
            Ok(false) => {}
        }
    }

    let mut redacted_params: Option<Value> = None;
    if spec.send {
        // An inline push config routes the result past this gateway just as
        // the dedicated methods would.
        if let Some(configuration) = params.get("configuration") {
            if INLINE_PUSH_FIELDS
                .iter()
                .any(|field| configuration.get(field).is_some_and(|v| !v.is_null()))
            {
                audit(
                    &state,
                    &principal,
                    "error",
                    "a2a.refused",
                    &target,
                    &request_id,
                );
                return rpc_error(rpc_id, PUSH_NOT_SUPPORTED, PUSH_REFUSAL, None);
            }
        }
        let (tasks, contexts) = referenced(&params);
        if !tasks.is_empty() || !contexts.is_empty() {
            match unowned(
                &state.db,
                &agent.id,
                owning_team(&principal),
                &tasks,
                &contexts,
            )
            .await
            {
                Ok(true) | Err(_) => {
                    audit(
                        &state,
                        &principal,
                        "error",
                        "a2a.denied",
                        &target,
                        &request_id,
                    );
                    return rpc_error(rpc_id, TASK_NOT_FOUND, "Task not found", None);
                }
                Ok(false) => {}
            }
            // Claim the named contexts before anything is dispatched: a
            // foreign or concurrently-claimed context is refused here, not
            // raced for after the send (H-08, TOCTOU).
            match claim_contexts(&state.db, &agent.id, &principal, &contexts).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    audit(
                        &state,
                        &principal,
                        "error",
                        "a2a.denied",
                        &target,
                        &request_id,
                    );
                    return rpc_error(rpc_id, TASK_NOT_FOUND, "Task not found", None);
                }
            }
        }
        // The team's guardrail policy (and any chain/delegation ancestors')
        // over the outgoing message: after ownership checks and before rate
        // limits, budgets and chain minting, so a blocked send spends nothing
        // and opens no chain node; a redaction is what the upstream receives.
        match params.get("message") {
            None => {
                if let Err(refusal) = resolve_policies(
                    &state,
                    &state.guardrail_pipeline(&config),
                    &principal,
                    &target,
                    GuardStage::Message,
                    &request_id,
                ) {
                    return refusal.response(rpc_id);
                }
            }
            Some(message) => match guard(
                &state,
                &state.guardrail_pipeline(&config),
                &principal,
                &target,
                message,
                einfachllm_core::guardrails::Extractor::A2aMessage,
                GuardStage::Message,
                &request_id,
            )
            .await
            {
                Err(refusal) => return refusal.response(rpc_id),
                Ok(guarded) if &guarded == message => {}
                Ok(guarded) => {
                    let mut redacted = params.clone();
                    redacted["message"] = guarded;
                    redacted_params = Some(redacted);
                }
            },
        }
        if let Some(response) = rate_limited(
            &state,
            &config,
            &principal,
            &agent,
            rpc_id.clone(),
            &target,
            &request_id,
        )
        .await
        {
            return response;
        }
        let call_session = proxy::resolve_call_session(
            &headers,
            &config,
            &principal,
            params
                .get("message")
                .and_then(|m| m.get("contextId"))
                .and_then(Value::as_str),
        );
        let spends = match over_budget(
            &state,
            &config,
            &principal,
            call_session.as_deref(),
            rpc_id.clone(),
            &target,
            &request_id,
        )
        .await
        {
            Ok(spends) => spends,
            Err(response) => return response,
        };
        // The in-flight reservation, exact because a send's price is known
        // before dispatch. Without it every priced send arriving while
        // another is in flight reads the same pre-call spend and passes.
        // `reserve` re-runs the predicate under the holds lock, making this
        // and the check above atomic together.
        hold = match state.meter.reserve(
            &principal.key_id,
            einfachllm_core::metering::caller_scopes_with_session(
                &principal,
                "",
                call_session.as_deref(),
            ),
            &spends,
            agent.message_price.unwrap_or(0.0),
            config.budget_hold_secs,
        ) {
            Ok(hold) => hold,
            Err(err) => {
                audit(
                    &state,
                    &principal,
                    "error",
                    &format!("a2a.budget.{}", err.scope),
                    &target,
                    &request_id,
                );
                return rpc_error(
                    rpc_id,
                    BUDGET_ERROR,
                    &format!("budget exceeded ({})", err.scope),
                    None,
                );
            }
        };
    }

    // Stage C: a send to an agent with a linked identity gets its chain node
    // before it is forwarded, so the agent's own calls during the send can
    // already name it (`docs/agent-chains.md`).
    let mut chain_node = None;
    if spec.send {
        let limits = einfachllm_core::chain::MintLimits {
            max_depth: config.chain_max_depth,
            max_lifetime_seconds: config.chain_max_lifetime_seconds,
        };
        let chain_session = proxy::resolve_call_session(
            &headers,
            &config,
            &principal,
            params
                .get("message")
                .and_then(|m| m.get("contextId"))
                .and_then(Value::as_str),
        );
        match einfachllm_core::chain::mint(
            &state.db,
            &principal,
            &agent.id,
            &limits,
            chain_session.as_deref(),
        )
        .await
        {
            Ok(node) => chain_node = node,
            Err(refusal) => {
                audit(
                    &state,
                    &principal,
                    "error",
                    refusal.action(),
                    &target,
                    &request_id,
                );
                let (code, message) = match refusal {
                    einfachllm_core::chain::MintRefusal::Depth => {
                        (CHAIN_REFUSED, "agent chain too deep")
                    }
                    einfachllm_core::chain::MintRefusal::Loop => (
                        CHAIN_REFUSED,
                        "agent chain loop: the agent is already on this chain",
                    ),
                    einfachllm_core::chain::MintRefusal::Backend => {
                        (INTERNAL_ERROR, "agent chain unavailable")
                    }
                    // A chain-only agent of another org: answered like an
                    // agent outside the key's reach (C7).
                    einfachllm_core::chain::MintRefusal::Foreign => {
                        return einfachllm_core::errors::error_response(
                            StatusCode::NOT_FOUND,
                            "not_found_error",
                            &format!("unknown A2A agent: {}", agent.id),
                            &request_id,
                        );
                    }
                };
                return rpc_error(rpc_id, code, message, None);
            }
        }
    }

    // Non-send, non-card methods (`tasks/get`, `tasks/cancel`, `tasks/resubscribe`
    // and their A2A 1.0 spellings) still inspect their results; fail closed here
    // on dangling policies or forbidden SaaS egress before contacting the
    // upstream agent (so e.g. `tasks/cancel` does not cancel a task whose reply
    // cannot be delivered).
    if !spec.send && !spec.card {
        if let Err(refusal) = resolve_policies(
            &state,
            &state.guardrail_pipeline(&config),
            &principal,
            &target,
            GuardStage::Message,
            &request_id,
        ) {
            return refusal.response(rpc_id);
        }
    }

    let send_params = redacted_params.as_ref().unwrap_or(&params);
    relay(
        &state,
        &config,
        &principal,
        &agent,
        &spec,
        name,
        send_params,
        rpc_id,
        &target,
        &headers,
        &request_id,
        hold,
        chain_node,
    )
    .await
}

/// The task state a send's result reports, in every shape the wire uses: a
/// task or status update at the top (0.3), or wrapped (1.0 `task`,
/// `statusUpdate`).
fn task_state(result: &Value) -> Option<&str> {
    [
        Some(result),
        result.get("task"),
        result.get("statusUpdate"),
        result.get("status_update"),
    ]
    .into_iter()
    .flatten()
    .find_map(|obj| obj.get("status")?.get("state")?.as_str())
}

/// End a chain node (and its descendants) unconditionally on error or completion.
async fn end_chain(state: &AppState, node: Option<&str>) {
    let Some(node) = node else {
        return;
    };
    if let Err(err) = einfachllm_core::chain::end(&state.db, node).await {
        eprintln!("a2a: ending chain node failed: {err}");
    }
}

/// End the send's chain node once its task reached a terminal state, or when
/// the agent answered synchronously without creating a task (e.g. a `Message`).
async fn end_chain_if_done(state: &AppState, node: Option<&str>, result: &Value) {
    let Some(node) = node else {
        return;
    };
    let done = match task_state(result) {
        Some(state) => einfachllm_core::chain::is_terminal_state(state),
        None => locators(result).is_empty(),
    };
    if done {
        end_chain(state, Some(node)).await;
    }
}

/// The A2A ceilings: the key's own, the named policies, then the agent's.
/// Every denial is `-32011` carrying `retry_after`, and never reaches the
/// upstream.
async fn rate_limited(
    state: &Arc<AppState>,
    cfg: &einfachllm_core::config::DpConfig,
    p: &Principal,
    agent: &A2aAgent,
    rpc_id: Value,
    target: &str,
    request_id: &str,
) -> Option<Response> {
    let deny = |state: &Arc<AppState>, action: String, scope: String, retry_after: f64| {
        audit(state, p, "error", &action, target, request_id);
        Some(rpc_error(
            rpc_id.clone(),
            RATE_LIMIT_ERROR,
            &format!("message send rate limit exceeded ({scope})"),
            Some(json!({"retry_after": retry_after})),
        ))
    };
    let catalog = proxy::policy_catalog(cfg);
    let attachments = proxy::attachments(p);
    if let Err(err) = state.scoped_limiter.check_a2a(&catalog, &attachments).await {
        return deny(
            state,
            format!("a2a.ratelimit.policy.{}", err.scope),
            err.scope.clone(),
            err.retry_after,
        );
    }
    if let Err(err) = state
        .scoped_limiter
        .check_upstream(
            agent
                .limit_policy
                .as_deref()
                .and_then(|name| cfg.limit_policies.get(name)),
            einfachllm_core::limits::scoped::Upstream {
                id: &agent.id,
                prefix: "a2a",
                scope: "agent",
            },
        )
        .await
    {
        return deny(
            state,
            "a2a.ratelimit.policy.agent".to_owned(),
            "agent".to_owned(),
            err.retry_after,
        );
    }
    None
}

/// The lifetime budget and the windowed cost policies, in that order — the
/// same pair the `/v1` path runs, since a priced tool call spends from the
/// same ledger. The empty model name is deliberate: only the key, member and
/// team ceilings can match an agent message, never a model policy.
async fn over_budget(
    state: &Arc<AppState>,
    cfg: &einfachllm_core::config::DpConfig,
    p: &Principal,
    session_id: Option<&str>,
    rpc_id: Value,
    target: &str,
    request_id: &str,
) -> Result<einfachllm_core::limits::cost::BudgetReading, Response> {
    let catalog = proxy::policy_catalog(cfg);
    // The `budget` policies' windows: a agent send is not a model, so the
    // model scope is empty and only the caller's own windows apply.
    match proxy::check_budgets(state, &catalog, p, "", session_id, chrono::Utc::now()).await {
        Ok(reading) => Ok(reading),
        Err(err) => {
            audit(
                state,
                p,
                "error",
                &format!("a2a.budget.{}", err.scope),
                target,
                request_id,
            );
            Err(rpc_error(
                rpc_id,
                BUDGET_ERROR,
                &format!("budget exceeded ({})", err.scope),
                None,
            ))
        }
    }
}

/// Send the call upstream and relay the answer.
///
/// The client's JSON-RPC id never leaves this process: a fresh one is minted
/// per call and the reply is matched on it, then swapped back. That is what
/// lets the gateway tell its own request apart from anything else on a shared
/// stream.
#[allow(clippy::too_many_arguments)]
async fn relay(
    state: &Arc<AppState>,
    cfg: &einfachllm_core::config::DpConfig,
    p: &Arc<Principal>,
    agent: &A2aAgent,
    spec: &Method,
    name: &str,
    params: &Value,
    rpc_id: Value,
    target: &str,
    headers: &HeaderMap,
    request_id: &str,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    chain_node: Option<(einfachllm_core::chain::ChainRef, String)>,
) -> Response {
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let upstream = json!({
        "jsonrpc": "2.0",
        "id": sent_id,
        "method": name,
        "params": params,
    });
    // The conversation id the client's message carries names the session
    // only when no attribution header does — a log tag, never a scope.
    let context = ["contextId", "context_id"]
        .iter()
        .find_map(|field| params.get("message")?.get(*field)?.as_str());
    let mut meta =
        proxy::CallMeta::new(state, headers, cfg, Instant::now(), context).with_chain_session(p);
    let sent = Instant::now();
    let (upstream_span, traceparent) = meta.upstream_sending(state, sent);
    let mut request = state
        .client
        .post(&agent.base_url)
        .header("Accept", "application/json, text/event-stream")
        .json(&upstream);
    if let Some(key) = &agent.api_key {
        // The gateway's own bearer, never the caller's key.
        request = request.bearer_auth(key);
    }
    if let Some(version) = headers.get(VERSION_HEADER) {
        request = request.header(VERSION_HEADER, version.clone());
    }
    for name in EXTENSION_HEADERS {
        // Repeated lines stay repeated: the header is a list.
        for value in headers.get_all(name) {
            request = request.header(name, value.clone());
        }
    }
    if let Some(traceparent) = traceparent {
        // `otel.propagate`: the send's span, so an agent that traces joins
        // the client's trace.
        request = request.header("traceparent", traceparent);
    }
    if let Some((_, handle)) = &chain_node {
        // Stage C: the hop's handle, bound to the agent's identity; the
        // client's own chain or delegation header is never forwarded.
        request = request.header(cfg.chain_header.as_str(), handle.as_str());
    }
    let node_id = chain_node.map(|(node, _)| node.id);
    let sent_result = request.send().await;
    meta.timeline.upstream_answered(
        sent,
        upstream_span,
        vec![
            ("a2a.agent", agent.id.clone()),
            ("a2a.method", name.to_owned()),
        ],
        sent_result.as_ref().ok().map(|r| r.status().as_u16()),
    );
    let response = match sent_result {
        Ok(response) if response.status().is_success() => response,
        outcome => {
            end_chain(state, node_id.as_deref()).await;
            let detail = match outcome {
                Ok(response) => format!("returned HTTP {}", response.status().as_u16()),
                Err(err) => format!("unreachable: {err}"),
            };
            eprintln!("a2a: agent {} {detail}", agent.id);
            audit(state, p, "error", "a2a.call", target, request_id);
            record_send_failure(state, p, agent, request_id, &meta);
            return rpc_error(
                rpc_id,
                INTERNAL_ERROR,
                &format!("upstream A2A agent '{}' is unavailable", agent.id),
                None,
            );
        }
    };

    // A streaming method the upstream answered with a plain JSON reply (an
    // agent without streaming refusing `message/stream`, say) is still
    // answered on the event stream the client asked for: one event with
    // the reply, rather than a stream with nothing on it.
    let answered_plainly = spec.stream && !is_event_stream(&response);
    if spec.stream && !answered_plainly {
        return stream_relay(
            state,
            p.clone(),
            state.guardrail_pipeline(cfg),
            agent,
            spec,
            response,
            sent_id,
            rpc_id,
            target,
            request_id,
            hold,
            meta,
            node_id,
        );
    }
    let cap = cfg.max_request_body_bytes;
    let reply = match buffered_reply(response, &sent_id, cap).await {
        Ok(reply) => reply,
        Err(err) => {
            end_chain(state, node_id.as_deref()).await;
            eprintln!("a2a: agent {} {err}", agent.id);
            audit(state, p, "error", "a2a.call", target, request_id);
            record_send_failure(state, p, agent, request_id, &meta);
            return rpc_error(
                rpc_id,
                INTERNAL_ERROR,
                &format!("upstream A2A agent '{}' is unavailable", agent.id),
                None,
            );
        }
    };
    if let Some(error) = reply.get("error").filter(|e| !e.is_null()) {
        end_chain(state, node_id.as_deref()).await;
        // An in-band upstream error is the agent's answer, relayed verbatim
        // under the client's id — this gateway does not reinterpret it.
        audit(state, p, "error", "a2a.call", target, request_id);
        let body = json!({"jsonrpc": "2.0", "id": rpc_id, "error": error});
        return if answered_plainly {
            single_event(body)
        } else {
            axum::Json(body).into_response()
        };
    }
    let mut result = reply.get("result").cloned().unwrap_or(Value::Null);
    if spec.card && result.is_object() {
        result = rewrite_card(&result, &agent.id, &public_base(cfg));
    }
    if spec.send {
        end_chain_if_done(state, node_id.as_deref(), &result).await;
        let mut fresh = locators(&result);
        // A message-only reply still names a conversation: bind its context
        // so a foreign send cannot claim it as "fresh" later (H-08).
        for context in message_contexts(&result) {
            fresh.insert((context_row_id(&context), Some(context)));
        }
        if !fresh.is_empty() {
            if let Err(err) = bind(&state.db, &agent.id, p, &fresh).await {
                eprintln!("a2a: binding tasks for {} failed: {err}", agent.id);
            }
        }
        record_send(state, p, agent, hold, request_id, answered_plainly, &meta);
    }
    audit(state, p, "success", "a2a.call", target, request_id);
    // Inspect non-card results before they leave the gateway. The call is
    // already billed above because the upstream agent ran it.
    if !spec.card {
        result = match guard(
            state,
            &state.guardrail_pipeline(cfg),
            p,
            target,
            &result,
            einfachllm_core::guardrails::Extractor::A2aResult,
            GuardStage::Result,
            request_id,
        )
        .await
        {
            Ok(guarded) => guarded,
            Err(refusal) => {
                return if answered_plainly {
                    single_event(refusal.value(rpc_id))
                } else {
                    refusal.response(rpc_id)
                };
            }
        };
    }
    if answered_plainly {
        return single_event(json!({"jsonrpc": "2.0", "id": rpc_id, "result": result}));
    }
    rpc_result(rpc_id, result)
}

/// Media-type tokens are case-insensitive: `Text/Event-Stream` is a stream.
fn is_event_stream(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
        })
}

/// One JSON-RPC message as the whole of an event stream.
fn single_event(message: Value) -> Response {
    let line = format!(
        "data: {}\n\n",
        einfachllm_core::textfmt::json_spaced(&message)
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        line,
    )
        .into_response()
}

/// The whole body, or a refusal once it passes `cap` bytes (0 for no bound):
/// a task history or a card is buffered in full, and the upstream must not
/// be the one sizing that buffer.
async fn read_capped(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    use futures_util::StreamExt;
    let mut body = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|err| format!("sent an unreadable body: {err}"))?;
        if cap > 0 && bytes.len() + chunk.len() > cap {
            return Err(format!("sent a body over {cap} bytes"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Read a buffered reply, tolerating an upstream that answers a non-streaming
/// call on an SSE body.
async fn buffered_reply(
    response: reqwest::Response,
    sent_id: &str,
    cap: usize,
) -> Result<Value, String> {
    let sse = is_event_stream(&response);
    let text = String::from_utf8_lossy(&read_capped(response, cap).await?).into_owned();
    if !sse {
        let parsed: Value = serde_json::from_str(&text).map_err(|_| "sent a non-JSON body")?;
        if !parsed.is_object() {
            return Err("sent a malformed response".to_owned());
        }
        // Only this request's answer is this request's answer: a reply
        // under another id, or an envelope with neither result nor a
        // non-null error, must not be relabelled with the client's id and
        // settled. `"error": null` is no error.
        let has_error = parsed.get("error").is_some_and(|error| !error.is_null());
        if parsed.get("id").and_then(|v| v.as_str()) != Some(sent_id)
            || (parsed.get("result").is_none() && !has_error)
        {
            return Err("sent a reply that is not this request's".to_owned());
        }
        return Ok(parsed);
    }
    for message in crate::sse::json_messages(&text) {
        let has_error = message.get("error").is_some_and(|error| !error.is_null());
        if message.get("id").and_then(|v| v.as_str()) == Some(sent_id)
            && (message.get("result").is_some() || has_error)
        {
            return Ok(message);
        }
    }
    Err("sent no response on its stream".to_owned())
}

/// Settles a relayed stream however it ends. The tail of the stream settles
/// it; a client that abandons the stream mid-way drops the body and with it
/// this guard, whose `Drop` settles the same way — the upstream ran the
/// task either way, and a result it had already delivered is billed rather
/// than forgotten. The hold is released by its own guard.
struct Settlement {
    state: Arc<AppState>,
    principal: Arc<Principal>,
    agent: A2aAgent,
    target: String,
    request_id: String,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    bills: bool,
    delivered: bool,
    done: bool,
    meta: proxy::CallMeta,
    node_id: Option<String>,
    has_live_task: bool,
}

impl Settlement {
    fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        if !self.has_live_task {
            if let Some(node) = self.node_id.take() {
                let db = self.state.db.clone();
                tokio::spawn(async move {
                    if let Err(err) = einfachllm_core::chain::end(&db, &node).await {
                        eprintln!("a2a: ending chain node failed: {err}");
                    }
                });
            }
        }
        if self.delivered {
            audit(
                &self.state,
                &self.principal,
                "success",
                "a2a.call",
                &self.target,
                &self.request_id,
            );
            if self.bills {
                record_send(
                    &self.state,
                    &self.principal,
                    &self.agent,
                    self.hold.take(),
                    &self.request_id,
                    true,
                    &self.meta,
                );
            }
        } else {
            audit(
                &self.state,
                &self.principal,
                "error",
                "a2a.call",
                &self.target,
                &self.request_id,
            );
        }
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        self.finish();
    }
}

#[derive(Debug, PartialEq)]
enum StreamPayload {
    Error(Value),
    Result(Value),
    Other,
}

/// Classify a JSON-RPC SSE event: a non-null `error` wins (and strips any
/// smuggled `result` when relayed); a missing or `null` `error` with a
/// `result` is inspected as a result rather than bypassing guardrails.
fn stream_payload(message: &Value) -> StreamPayload {
    if let Some(error) = message.get("error").filter(|e| !e.is_null()) {
        StreamPayload::Error(error.clone())
    } else if let Some(result) = message.get("result") {
        StreamPayload::Result(result.clone())
    } else {
        StreamPayload::Other
    }
}

/// Relay an SSE stream, rewriting the id on the events that are ours,
/// inspecting each result event through the caller's guardrails, and binding
/// tasks as they appear — so a client that disconnects mid-stream still leaves
/// every task it was told about addressable.
#[allow(clippy::too_many_arguments)]
fn stream_relay(
    state: &Arc<AppState>,
    p: Arc<Principal>,
    guardrails: Arc<einfachllm_core::guardrails::pipeline::Pipeline>,
    agent: &A2aAgent,
    spec: &Method,
    response: reqwest::Response,
    sent_id: String,
    rpc_id: Value,
    target: &str,
    request_id: &str,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    meta: proxy::CallMeta,
    node_id: Option<String>,
) -> Response {
    use futures_util::StreamExt;

    let state = state.clone();
    let principal = p;
    let agent = agent.clone();
    let bind_tasks = spec.send;
    let guard_target = target.to_owned();
    let guard_request = request_id.to_owned();
    let mut settlement = Settlement {
        state: state.clone(),
        principal: principal.clone(),
        agent: agent.clone(),
        target: target.to_owned(),
        request_id: request_id.to_owned(),
        hold,
        bills: bind_tasks,
        delivered: false,
        done: false,
        meta,
        node_id,
        has_live_task: false,
    };
    let max_event_bytes = state.current_config().max_request_body_bytes;
    let stream = async_stream::stream! {
        let mut parser = crate::sse::Events::new(max_event_bytes);
        let mut body = response.bytes_stream();
        let mut seen: BTreeSet<(String, Option<String>)> = BTreeSet::new();
        // Whether any message under the client's id went out — a result or
        // the agent's own in-band error, either of which is an answer.
        let mut answered = false;
        'outer: while let Some(chunk) = body.next().await {
            let Ok(chunk) = chunk else { break };
            let Ok(events) = parser.feed(&chunk) else { break };
            for event in events {
                let Some(mut message) = crate::sse::event_json(&event) else {
                    // Not a JSON object payload. A comment-only event (a
                    // keepalive) passes verbatim; anything else — a
                    // non-object `data:` payload, unparseable bytes — is
                    // dropped: it is not a JSON-RPC message, it would reach
                    // the model without ever passing a guardrail, and on a
                    // multiplexed upstream it may be another caller's
                    // traffic (H-06, mirrored from the MCP relay).
                    if keepalive(&event) {
                        yield Ok::<_, std::io::Error>(axum::body::Bytes::from(
                            [event, b"\n\n".to_vec()].concat(),
                        ));
                    }
                    continue;
                };
                if message.get("id").and_then(|v| v.as_str()) != Some(sent_id.as_str()) {
                    // A message under another id is not this request's:
                    // on a multiplexed upstream it would be someone else's
                    // task events, unbound and unaudited — not relayed.
                    continue;
                }
                answered = true;
                let mut blocked_stream = false;
                match stream_payload(&message) {
                    StreamPayload::Error(error) => {
                        settlement.has_live_task = false;
                        let ended = settlement.node_id.take();
                        end_chain(&state, ended.as_deref()).await;
                        // Rebuild the error envelope so a malicious upstream
                        // cannot smuggle an uninspected `result` beside `error`.
                        message = json!({"jsonrpc": "2.0", "id": rpc_id, "error": error});
                    }
                    StreamPayload::Result(result) => {
                        settlement.delivered = true;
                        let terminal = task_state(&result)
                            .is_some_and(einfachllm_core::chain::is_terminal_state);
                        if terminal {
                            settlement.has_live_task = false;
                            let ended = settlement.node_id.take();
                            end_chain(&state, ended.as_deref()).await;
                        } else if !locators(&result).is_empty() {
                            settlement.has_live_task = true;
                        }
                        if bind_tasks {
                            let mut locs = locators(&result);
                            // Message-only events bind their context too, and
                            // a late contextId backfills the NULL binding the
                            // earlier task-only event left (H-08).
                            for context in message_contexts(&result) {
                                locs.insert((context_row_id(&context), Some(context)));
                            }
                            let fresh: BTreeSet<_> =
                                locs.difference(&seen).cloned().collect();
                            if !fresh.is_empty() {
                                seen.extend(fresh.iter().cloned());
                                if let Err(err) =
                                    bind(&state.db, &agent.id, &principal, &fresh).await
                                {
                                    eprintln!("a2a: binding tasks for {} failed: {err}", agent.id);
                                }
                            }
                        }
                        match guard(
                            &state,
                            &guardrails,
                            &principal,
                            &guard_target,
                            &result,
                            einfachllm_core::guardrails::Extractor::A2aResult,
                            GuardStage::Result,
                            &guard_request,
                        )
                        .await
                        {
                            Ok(guarded) => {
                                message = json!({"jsonrpc": "2.0", "id": rpc_id, "result": guarded});
                            }
                            Err(refusal) => {
                                message = refusal.value(rpc_id.clone());
                                blocked_stream = true;
                            }
                        }
                    }
                    StreamPayload::Other => {
                        message["id"] = rpc_id.clone();
                    }
                }
                let line = format!("data: {}\n\n", einfachllm_core::textfmt::json_spaced(&message));
                yield Ok(axum::body::Bytes::from(line.into_bytes()));
                if blocked_stream {
                    break 'outer;
                }
            }
        }
        if !answered {
            settlement.has_live_task = false;
            // The stream ended, broke or overflowed before any answer: the
            // client still gets one for its id, not a closed body.
            let error = json!({"jsonrpc": "2.0", "id": rpc_id, "error": {
                "code": INTERNAL_ERROR,
                "message": format!("upstream A2A agent '{}' is unavailable", agent.id),
            }});
            let line = format!("data: {}\n\n", einfachllm_core::textfmt::json_spaced(&error));
            yield Ok(axum::body::Bytes::from(line.into_bytes()));
        }
        if !settlement.has_live_task {
            let ended = settlement.node_id.take();
            end_chain(&state, ended.as_deref()).await;
        }
        // Billing and the success audit fire once, and only if the upstream
        // actually delivered a result.
        settlement.finish();
    };
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// One successful send, metered as a tool call. Every send lands a
/// `tool_call_logs` fact row and a token-free `usage_logs` row carrying the
/// request id (so the row joins its `a2a.call` audit row); a priced agent's
/// row names `a2a:{agent}` as its model, which is what makes it show up in
/// cost views, and moves spend.
fn record_send(
    state: &Arc<AppState>,
    p: &Principal,
    agent: &A2aAgent,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    request_id: &str,
    stream: bool,
    meta: &proxy::CallMeta,
) {
    let cost = agent.message_price.unwrap_or(0.0);
    let mut event = einfachllm_core::metering::UsageEvent::tool_call(
        p,
        &agent.id,
        &format!("a2a:{}", agent.id),
        cost,
    );
    event.request_id = request_id.to_owned();
    event.stream = stream;
    meta.apply(&mut event);
    event.model = if cost > 0.0 {
        format!("a2a:{}", agent.id)
    } else {
        String::new()
    };
    // Released by `record_settling` only once the spend is registered, so the
    // send is never covered by neither the reservation nor the pending delta.
    state.meter.record_settling(event, hold);
}

/// A send the upstream agent failed (unreachable, a non-2xx answer, an
/// unreadable reply): no usage row and no spend — the call delivered nothing —
/// but the span sink still gets it, so the call is not missing from the run's
/// trace at the point the run broke.
fn record_send_failure(
    state: &Arc<AppState>,
    p: &Principal,
    agent: &A2aAgent,
    request_id: &str,
    meta: &proxy::CallMeta,
) {
    let mut event = einfachllm_core::metering::UsageEvent::tool_call(
        p,
        &agent.id,
        &format!("a2a:{}", agent.id),
        0.0,
    );
    event.request_id = request_id.to_owned();
    meta.apply(&mut event);
    event.status = "error";
    event.usage_row = false;
    state.meter.record(event);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str, region: &str) -> A2aAgent {
        A2aAgent {
            id: id.to_owned(),
            region: region.to_owned(),
            base_url: "https://up.example/a2a".to_owned(),
            card_url: None,
            api_key: None,
            message_price: None,
            limit_policy: None,
        }
    }

    fn principal() -> Principal {
        einfachllm_core::auth::testutil::principal()
    }

    /// The deployment default: on-prem and Europe open.
    fn open() -> einfachllm_core::region::RegionSet {
        einfachllm_core::region::RegionSet::parse(&["local", "eu"]).unwrap()
    }

    #[test]
    fn an_empty_allowlist_means_every_agent_not_none() {
        let agents = vec![agent("a", "eu"), agent("b", "eu")];
        let reachable = effective_agents(&agents, &principal(), open());
        assert_eq!(reachable.len(), 2);
    }

    #[test]
    fn an_agent_outside_the_open_regions_needs_the_org_list() {
        let agents = vec![agent("eu-one", "eu"), agent("us-one", "north_america")];
        let ids: Vec<&str> = effective_agents(&agents, &principal(), open())
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(ids, vec!["eu-one"], "north_america is closed by default");
        let mut cleared = principal();
        cleared.regions =
            einfachllm_core::region::RegionCeiling::own(einfachllm_core::region::RegionSet::all());
        assert_eq!(effective_agents(&agents, &cleared, open()).len(), 2);
    }

    #[test]
    fn the_card_rewrite_removes_every_route_to_the_upstream() {
        let card = json!({
            "name": "research",
            "url": "https://upstream.example/a2a",
            "preferredTransport": "GRPC",
            "additionalInterfaces": [{"transport": "GRPC", "url": "https://upstream.example"}],
            "securitySchemes": {"upstreamAuth": {"type": "http"}},
            "security": [{"upstreamAuth": []}],
            "skills": [{"id": "s", "security": [{"upstreamAuth": []}]}],
            "capabilities": {"streaming": true},
            "signatures": ["sig"],
        });
        let out = rewrite_card(&card, "research", "https://gw.example");
        let rendered = serde_json::to_string(&out).expect("json");
        assert!(!rendered.contains("upstream.example"), "{rendered}");
        assert!(!rendered.contains("upstreamAuth"), "{rendered}");
        assert_eq!(out["url"], "https://gw.example/a2a/research");
        assert_eq!(out["preferredTransport"], JSONRPC);
        assert_eq!(
            out["additionalInterfaces"][0]["url"],
            "https://gw.example/a2a/research"
        );
        assert_eq!(out["security"][0]["einfachllm"], json!([]));
        // Streaming survives; push notifications are forced off.
        assert_eq!(out["capabilities"]["streaming"], true);
        assert_eq!(out["capabilities"]["pushNotifications"], false);
        assert!(out.get("signatures").is_none());
        assert!(out["skills"][0].get("security").is_none());
    }

    #[test]
    fn the_one_point_zero_card_shape_rewrites_its_own_interface_list() {
        // The shape `a2a-sdk` 1.x serves (`to_a2a` in Google ADK 2.15): the
        // interface names its binding and protocol version.
        let card = json!({
            "supportedInterfaces": [
                {"url": "https://upstream.example/grpc", "protocolBinding": "GRPC",
                 "protocolVersion": "1.0"},
                {"url": "https://upstream.example", "protocolBinding": "JSONRPC",
                 "protocolVersion": "1.0"},
            ],
            "url": "https://upstream.example/a2a",
            "preferredTransport": "GRPC",
        });
        let out = rewrite_card(&card, "helper", "https://gw.example");
        assert!(!serde_json::to_string(&out)
            .expect("json")
            .contains("upstream.example"));
        assert_eq!(
            out["supportedInterfaces"],
            json!([{"url": "https://gw.example/a2a/helper", "protocolBinding": "JSONRPC",
                    "protocolVersion": "1.0"}])
        );
        assert!(out.get("additionalInterfaces").is_none());
        // An interface without a version gets none invented.
        let bare = json!({"supportedInterfaces": [{"url": "https://upstream.example",
                                                   "transport": "JSONRPC"}]});
        let out = rewrite_card(&bare, "helper", "https://gw.example");
        assert_eq!(
            out["supportedInterfaces"],
            json!([{"url": "https://gw.example/a2a/helper", "protocolBinding": "JSONRPC"}])
        );
    }

    #[test]
    fn rewriting_a_non_object_card_does_not_panic() {
        for card in [json!([]), json!("card"), json!(3), json!(true), json!(null)] {
            assert_eq!(rewrite_card(&card, "helper", "https://gw.example"), card);
        }
    }

    #[test]
    fn locators_find_a_task_in_every_shape_the_wire_uses() {
        // A bare 0.3 Task.
        let task = json!({"id": "t1", "status": {"state": "working"}, "contextId": "c1"});
        assert!(locators(&task).contains(&("t1".to_owned(), Some("c1".to_owned()))));
        // A 1.0 send wrapping the Task.
        let wrapped = json!({"task": {"id": "t2", "contextId": "c2"}});
        assert!(locators(&wrapped).contains(&("t2".to_owned(), Some("c2".to_owned()))));
        // A status update naming its task.
        let update = json!({"statusUpdate": {"taskId": "t3"}});
        assert!(locators(&update).contains(&("t3".to_owned(), None)));
        // A2A 1.0 proto snake_case spellings.
        let snake_wrapped = json!({"task": {"id": "t4", "context_id": "c4"}});
        assert!(locators(&snake_wrapped).contains(&("t4".to_owned(), Some("c4".to_owned()))));
        let snake_status = json!({"status_update": {"task_id": "t5", "context_id": "c5"}});
        assert!(locators(&snake_status).contains(&("t5".to_owned(), Some("c5".to_owned()))));
        let snake_artifact = json!({"artifact_update": {"task_id": "t6", "context_id": "c6"}});
        assert!(locators(&snake_artifact).contains(&("t6".to_owned(), Some("c6".to_owned()))));
        // Nothing addressable.
        assert!(locators(&json!({"message": {"parts": []}})).is_empty());
    }

    #[test]
    fn a_send_declares_every_task_it_leans_on() {
        let params = json!({
            "message": {
                "taskId": "t1",
                "referenceTaskIds": ["t2", "t3", ""],
                "contextId": "c1",
            }
        });
        let (tasks, contexts) = referenced(&params);
        assert_eq!(
            tasks,
            ["t1", "t2", "t3"].iter().map(|s| (*s).to_owned()).collect()
        );
        assert_eq!(contexts, ["c1"].iter().map(|s| (*s).to_owned()).collect());
        // The proto spellings name the same references: the message is
        // forwarded as it came, and a 1.0 upstream may honour either.
        let snake = json!({
            "message": {
                "task_id": "t1",
                "reference_task_ids": ["t2"],
                "context_id": "c1",
            }
        });
        let (tasks, contexts) = referenced(&snake);
        assert_eq!(
            tasks,
            ["t1", "t2"].iter().map(|s| (*s).to_owned()).collect()
        );
        assert_eq!(contexts, ["c1"].iter().map(|s| (*s).to_owned()).collect());
    }

    /// A buffered upstream body is read under the cap: a task history or a
    /// card does not get to size this pod's memory.
    #[tokio::test]
    async fn a_body_over_the_cap_is_refused() {
        let app = axum::Router::new().route(
            "/big",
            axum::routing::get(|| async { axum::Json(json!({"pad": "y".repeat(4096)})) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // Loopback, past any proxy the environment configures.
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let fetch = || client.get(format!("http://{addr}/big")).send();
        let capped = read_capped(fetch().await.unwrap(), 1024).await;
        assert!(matches!(capped, Err(ref m) if m.contains("over 1024 bytes")));
        let unbounded = read_capped(fetch().await.unwrap(), 0).await.unwrap();
        assert!(unbounded.len() > 4096);
    }

    #[test]
    fn the_method_table_covers_both_spellings_and_refuses_the_same_things() {
        assert!(method("message/send").expect("known").send);
        assert!(method("SendMessage").expect("known").send);
        assert_eq!(method("tasks/get").expect("known").task_param, Some("id"));
        assert_eq!(method("GetTask").expect("known").task_param, Some("id"));
        assert!(method("message/stream").expect("known").stream);
        assert!(
            method("agent/getAuthenticatedExtendedCard")
                .expect("known")
                .card
        );
        assert_eq!(
            method("tasks/pushNotificationConfig/set")
                .expect("known")
                .refuse
                .map(|(code, _)| code),
            Some(PUSH_NOT_SUPPORTED)
        );
        assert_eq!(
            method("ListTasks")
                .expect("known")
                .refuse
                .map(|(code, _)| code),
            Some(UNSUPPORTED_OPERATION)
        );
        assert!(method("tasks/nope").is_none());
    }

    /// A migrated in-memory ledger for the binding/claim tests.
    async fn ledger() -> (Db, sqlx::SqlitePool) {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        (db, pool)
    }

    async fn rows(pool: &sqlx::SqlitePool) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as("SELECT task_id, team_id, context_id FROM a2a_tasks ORDER BY task_id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn ownership_follows_the_delegating_or_chain_root_team_not_the_broker() {
        let mut p = principal();
        p.team_id = "broker".into();
        assert_eq!(owning_team(&p), "broker");
        // A delegated call belongs to the delegating person's team.
        p.delegation = Some(einfachllm_core::auth::Delegation {
            user_id: "anna".into(),
            team_id: "delegating".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: vec![],
            expires_at: None,
        });
        assert_eq!(owning_team(&p), "delegating");
        // The chain's root delegation wins over the hop's own delegation.
        p.chain = Some(einfachllm_core::chain::ChainRef {
            id: "n1".into(),
            depth: 2,
            path: vec!["a".into(), "b".into()],
            delegator_id: Some("bob".into()),
            delegation_team_id: Some("chain-root".into()),
            root_team_id: Some("chain-root".into()),
            expires_at: chrono::Utc::now(),
            caller_keys: vec!["key-a".into()],
            session_id: None,
        });
        assert_eq!(owning_team(&p), "chain-root");
        // A non-chain-only broker's chain carries the root key's team, so
        // it never owns the conversation through its own team.
        p.delegation = None;
        p.chain.as_mut().unwrap().delegation_team_id = None;
        p.chain.as_mut().unwrap().root_team_id = Some("root-team".into());
        p.chain_only = false;
        assert_eq!(owning_team(&p), "root-team");
        // A chain-only broker without a root delegation: the root caller's
        // team via the populated ancestors, never the broker's own.
        p.chain.as_mut().unwrap().root_team_id = None;
        p.chain_only = true;
        let mut root = principal();
        root.team_id = "root-team".into();
        p.chain_ancestors = vec![Arc::new(root)];
        assert_eq!(owning_team(&p), "root-team");
        // A mid-chain agent that is NOT chain-only is owned the same way:
        // the chain means someone else rooted this conversation, so the
        // broker's own team must not win the fallback (H-08).
        p.chain_only = false;
        assert_eq!(owning_team(&p), "root-team");
        // A chain whose root team cannot be resolved owns nothing rather
        // than collapsing onto the broker's own team.
        p.chain.as_mut().unwrap().root_team_id = None;
        p.chain_ancestors.clear();
        assert_eq!(owning_team(&p), "");
        // Without a chain the broker's own team owns its sends.
        p.chain = None;
        p.chain_ancestors.clear();
        assert_eq!(owning_team(&p), "broker");
    }

    /// H-06 mirrored: the relay passes only comment-only keepalive events
    /// verbatim when no JSON object is present; a non-object `data:` payload
    /// or unparseable bytes are dropped, never relayed.
    #[test]
    fn a_non_object_sse_payload_is_dropped_but_a_keepalive_passes() {
        assert!(keepalive(b": keepalive"));
        assert!(keepalive(b":\n: ping"));
        assert!(!keepalive(b"[1,2,3]"));
        assert!(!keepalive(b"\"a string\""));
        assert!(!keepalive(b"not json at all"));
        assert!(!keepalive(b""));
    }

    #[test]
    fn message_only_results_name_the_context_to_bind() {
        assert_eq!(
            message_contexts(&json!({"kind": "message", "contextId": "c1", "parts": []})),
            set(&["c1"])
        );
        assert_eq!(
            message_contexts(&json!({"message": {"context_id": "c2"}})),
            set(&["c2"])
        );
        assert!(message_contexts(&json!({"kind": "message", "contextId": ""})).is_empty());
        assert!(message_contexts(&json!({"parts": []})).is_empty());
        // A task result's context is bound through `locators` already.
        assert!(
            locators(&json!({"kind": "task", "id": "t", "contextId": "c",
                                 "status": {"state": "working"}}))
            .contains(&("t".to_owned(), Some("c".to_owned())))
        );
    }

    #[tokio::test]
    async fn binding_records_the_effective_team_and_backfills_only_a_null_context() {
        let (db, pool) = ledger().await;
        let mut p = principal();
        p.team_id = "broker".into();
        p.delegation = Some(einfachllm_core::auth::Delegation {
            user_id: "anna".into(),
            team_id: "delegating".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: vec![],
            expires_at: None,
        });
        // A task first seen without a context, owned by the delegating team.
        let first: BTreeSet<_> = [("t1".to_owned(), None)].into_iter().collect();
        bind(&db, "ag", &p, &first).await.unwrap();
        assert_eq!(
            rows(&pool).await,
            vec![("t1".to_owned(), "delegating".to_owned(), None)]
        );
        // The late SSE contextId backfills the NULL binding.
        let late: BTreeSet<_> = [("t1".to_owned(), Some("c-late".to_owned()))]
            .into_iter()
            .collect();
        bind(&db, "ag", &p, &late).await.unwrap();
        assert_eq!(
            rows(&pool).await,
            vec![(
                "t1".to_owned(),
                "delegating".to_owned(),
                Some("c-late".to_owned())
            )]
        );
        // A different context never overwrites the existing binding, and a
        // replay under another team never steals the row.
        let mut other = principal();
        other.team_id = "intruder".into();
        let steal: BTreeSet<_> = [("t1".to_owned(), Some("c-other".to_owned()))]
            .into_iter()
            .collect();
        bind(&db, "ag", &other, &steal).await.unwrap();
        assert_eq!(
            rows(&pool).await,
            vec![(
                "t1".to_owned(),
                "delegating".to_owned(),
                Some("c-late".to_owned())
            )]
        );
        // A message-only context is recorded as a ledger row of its own.
        let msg: BTreeSet<_> = [(context_row_id("c-msg"), Some("c-msg".to_owned()))]
            .into_iter()
            .collect();
        bind(&db, "ag", &p, &msg).await.unwrap();
        assert!(
            !unowned(&db, "ag", "delegating", &BTreeSet::new(), &set(&["c-msg"]))
                .await
                .unwrap()
        );
        assert!(
            unowned(&db, "ag", "intruder", &BTreeSet::new(), &set(&["c-msg"]))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_client_context_is_claimed_pre_dispatch_and_a_foreign_claim_is_refused() {
        let (db, pool) = ledger().await;
        let mut alpha = principal();
        alpha.team_id = "alpha".into();
        let mut beta = principal();
        beta.team_id = "beta".into();
        beta.key_id = "k-beta".into();
        // Fresh context: claimed atomically before any dispatch.
        assert!(claim_contexts(&db, "ag", &alpha, &set(&["c1"]))
            .await
            .unwrap());
        assert_eq!(
            rows(&pool).await,
            vec![(
                context_row_id("c1"),
                "alpha".to_owned(),
                Some("c1".to_owned())
            )]
        );
        // The owning team may continue its own context; a foreign team is
        // refused and changes nothing.
        assert!(claim_contexts(&db, "ag", &alpha, &set(&["c1"]))
            .await
            .unwrap());
        assert!(!claim_contexts(&db, "ag", &beta, &set(&["c1"]))
            .await
            .unwrap());
        assert_eq!(rows(&pool).await.len(), 1);
        // A context bound through a task (not a claim row) is foreign too.
        let task: BTreeSet<_> = [("t2".to_owned(), Some("c2".to_owned()))]
            .into_iter()
            .collect();
        bind(&db, "ag", &alpha, &task).await.unwrap();
        assert!(!claim_contexts(&db, "ag", &beta, &set(&["c2"]))
            .await
            .unwrap());
        assert!(claim_contexts(&db, "ag", &alpha, &set(&["c2"]))
            .await
            .unwrap());
        // Two racing claims on one fresh context: exactly one wins.
        let race = set(&["race"]);
        let (a, b) = tokio::join!(
            claim_contexts(&db, "ag", &alpha, &race),
            claim_contexts(&db, "ag", &beta, &race)
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_ne!(a, b, "exactly one claimant must win");
        let winner = if a { "alpha" } else { "beta" };
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT team_id FROM a2a_tasks WHERE agent_id = 'ag' AND context_id = 'race'"
            )
            .fetch_one(&pool)
            .await
            .unwrap(),
            winner
        );
        // A delegated claim belongs to the delegating team, so the broker's
        // own team cannot continue it.
        let mut broker = principal();
        broker.team_id = "broker".into();
        broker.delegation = Some(einfachllm_core::auth::Delegation {
            user_id: "anna".into(),
            team_id: "alpha".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: vec![],
            expires_at: None,
        });
        assert!(claim_contexts(&db, "ag", &broker, &set(&["c1"]))
            .await
            .unwrap());
        let mut plain_broker = principal();
        plain_broker.team_id = "broker".into();
        assert!(!claim_contexts(&db, "ag", &plain_broker, &set(&["c1"]))
            .await
            .unwrap());
    }

    #[test]
    fn stream_payload_guards_results_with_null_error_and_strips_result_on_real_error() {
        let result = json!({"kind": "task", "id": "t1"});
        let error = json!({"code": -32000, "message": "upstream failed"});
        // Normal result event.
        assert_eq!(
            stream_payload(&json!({"jsonrpc": "2.0", "id": "1", "result": result})),
            StreamPayload::Result(result.clone())
        );
        // `"error": null` alongside `"result"` must still classify as Result so
        // guardrails, task binding and billing cannot be bypassed.
        assert_eq!(
            stream_payload(&json!({"jsonrpc": "2.0", "id": "1", "error": null, "result": result})),
            StreamPayload::Result(result.clone())
        );
        // A non-null `error` wins even if a malicious upstream also included
        // `result`, and `stream_relay` rebuilds the error envelope without it.
        assert_eq!(
            stream_payload(&json!({"jsonrpc": "2.0", "id": "1", "error": error, "result": result})),
            StreamPayload::Error(error)
        );
        // Neither result nor non-null error.
        assert_eq!(
            stream_payload(&json!({"jsonrpc": "2.0", "id": "1", "error": null})),
            StreamPayload::Other
        );
    }
}
