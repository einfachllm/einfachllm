//! The three streaming exports.
//!
//! An export is an archive an operator verifies with
//! `head -n -1 file | sha256sum`, so its *bytes* are the contract, not just
//! its rows: JSONL rows are UTF-8 while the trailer escapes non-ASCII, CSV is
//! RFC 4180 (CRLF, minimal quoting), and every timestamp carries `+00:00`,
//! not the `Z` the JSON read routes render.
//! `einfachllm_core::export` holds that serialization; this module holds the
//! keyset walk, the scoping and the audit trail.
//!
//! Rows are walked keyset-style in bounded batches so an export of millions
//! of rows never loads the table, and each export writes its own audit row —
//! extraction is the disclosure, so it leaves a trail whether or not anyone
//! reads the bytes.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use einfachllm_core::audit::AuditEvent;
use einfachllm_core::auth::{Db, RowLike};
use einfachllm_core::dbx::all_rows;
use einfachllm_core::export::{csv_row, JsonlExport};
use einfachllm_core::rbac::Permission;
use einfachllm_core::stats::{self, windows};

use crate::admin_api::{db_unavailable, require, ts_column, AdminCtx};
use crate::keys_api::bad_request;
use crate::proxy::AppState;

const BATCH_SIZE: i64 = 1000;

#[derive(serde::Deserialize, Default)]
pub struct ExportQuery {
    since: Option<String>,
    until: Option<String>,
    format: Option<String>,
}

/// A UTC timestamp with `+00:00` and the microsecond fraction only when
/// nonzero. Deliberately *not* the `Z` form the JSON reads use: the export
/// file format predates it and archives must stay comparable.
fn iso_utc(raw: Option<String>) -> Value {
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return Value::Null;
    };
    let rendered = crate::admin_api::api_datetime(&raw);
    let rendered = rendered.strip_suffix('Z').unwrap_or(&rendered).to_owned();
    Value::String(if rendered.contains('+') {
        rendered
    } else {
        format!("{rendered}+00:00")
    })
}

/// A JSON value as a CSV field: null is the empty field, a bool
/// `true`/`false`, a string itself (formula-neutralized), anything else its
/// JSON text.
///
/// Only the string arm is neutralized: those are the free-text columns, some
/// of them client-controlled (`end_user`, `agent`, `session_id`, from the
/// request's attribution headers). Numbers and booleans render through the
/// other arms untouched, so a cost of `-1.5` stays a parseable number.
pub(crate) fn csv_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(true) => "true".to_owned(),
        Value::Bool(false) => "false".to_owned(),
        Value::String(s) => neutralize_formula(s),
        other => einfachllm_core::textfmt::json_spaced(other),
    }
}

/// Defang a spreadsheet formula trigger in a CSV text field (CWE-1236). A
/// value a client placed in an attribution header — `=cmd|…`, `+`, `-`, `@`,
/// or a leading tab/CR — is executed as a formula when the export is opened
/// in Excel or LibreOffice; `csv_row`'s quoting guards the delimiter, not
/// this. A single leading apostrophe is the OWASP-recommended fix: the cell
/// shows the literal text and the formula never runs.
fn neutralize_formula(s: &str) -> String {
    match s.as_bytes().first() {
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r') => format!("'{s}"),
        _ => s.to_owned(),
    }
}

/// What one export streams: the table, its columns, and how a row becomes a
/// record.
struct Export {
    table: &'static str,
    select: String,
    fields: &'static [&'static str],
    filters: Vec<String>,
    record: fn(&dyn RowLike) -> Value,
}

/// The keyset walk and serialization, shared by all three exports.
///
/// The whole body is built before responding rather than streamed row by row.
/// The batching still bounds what one query loads, which is what keeps a
/// large export off the connection — but a truly unbounded archive should
/// stream, and that is worth revisiting if these tables grow past memory.
async fn stream_export(
    state: &Arc<AppState>,
    ctx: &AdminCtx,
    export: Export,
    csv: bool,
    filename: &str,
) -> Response {
    let mut body: Vec<u8> = Vec::new();
    let mut jsonl = JsonlExport::new();
    if csv {
        let header: Vec<String> = export.fields.iter().map(|f| (*f).to_owned()).collect();
        body.extend_from_slice(csv_row(&header).as_bytes());
    }
    let mut last_id: i64 = 0;
    loop {
        let mut filters = vec![format!("{}.id > {last_id}", export.table)];
        filters.extend(export.filters.iter().cloned());
        let sql = format!(
            "{} WHERE {} ORDER BY {}.id LIMIT {BATCH_SIZE}",
            export.select,
            filters.join(" AND "),
            export.table,
        );
        let rows = match all_rows(&state.db, &sql).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        if rows.is_empty() {
            break;
        }
        last_id = rows
            .last()
            .and_then(|row| row.opt_i64("id"))
            .unwrap_or(last_id);
        let records: Vec<Value> = rows
            .iter()
            .map(|row| (export.record)(row.as_ref()))
            .collect();
        if csv {
            for record in &records {
                let values: Vec<String> = export
                    .fields
                    .iter()
                    .map(|field| csv_value(&record[*field]))
                    .collect();
                body.extend_from_slice(csv_row(&values).as_bytes());
            }
        } else {
            body.extend_from_slice(&jsonl.rows(&records));
        }
    }
    if !csv {
        body.extend_from_slice(&jsonl.trailer());
    }
    let media = if csv {
        "text/csv; charset=utf-8"
    } else {
        "application/x-ndjson"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, media.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (
                header::HeaderName::from_static("x-request-id"),
                ctx.request_id.clone(),
            ),
        ],
        Body::from(body),
    )
        .into_response()
}

/// The window bounds an export was asked for, and the `since=… until=…`
/// fragment its audit row records (`-` for an open bound).
fn export_window(db: &Db, q: &ExportQuery, column: &str) -> Result<(Vec<String>, String), String> {
    let since = crate::stats_api::parse_dt(q.since.as_ref())?;
    let until = crate::stats_api::parse_dt(q.until.as_ref())?;
    if let (Some(s), Some(u)) = (since, until) {
        if u <= s {
            return Err("until must be after since".to_owned());
        }
    }
    let mut filters = Vec::new();
    if let Some(since) = since {
        filters.push(format!(
            "{column} >= {}",
            stats::lit(&windows::sql_instant(db, since))
        ));
    }
    if let Some(until) = until {
        filters.push(format!(
            "{column} < {}",
            stats::lit(&windows::sql_instant(db, until))
        ));
    }
    Ok((
        filters,
        format!("since={} until={}", range_bound(since), range_bound(until)),
    ))
}

/// A bound of the exported range for the audit target; `-` when open.
fn range_bound(at: Option<DateTime<Utc>>) -> String {
    at.map_or_else(|| "-".to_owned(), einfachllm_core::textfmt::utc_timestamp)
}

fn wants_csv(q: &ExportQuery) -> Option<bool> {
    match q.format.as_deref() {
        None | Some("") | Some("jsonl") => Some(false),
        Some("csv") => Some(true),
        // Anything else is a 422.
        _ => None,
    }
}

/// The audit export's projection. Shared with the periodic archive so a
/// download and an archive of the same rows cannot drift apart.
fn audit_select(db: &Db) -> String {
    format!(
        "SELECT audit_logs.id, {}, audit_logs.actor, audit_logs.action, audit_logs.target, \
         audit_logs.team_id, audit_logs.request_id, audit_logs.prev_hash, audit_logs.row_hash, \
         audit_logs.client_ip, audit_logs.detail \
         FROM audit_logs",
        ts_column(db, "audit_logs.ts", "ts"),
    )
}

fn usage_select(db: &Db) -> String {
    format!(
        "SELECT usage_logs.id, {}, usage_logs.api_key_id, usage_logs.team_id, \
         usage_logs.org_id, usage_logs.user_id, usage_logs.model, usage_logs.provider_id, \
         usage_logs.upstream_model, usage_logs.protocol, usage_logs.provider_type, \
         usage_logs.status, usage_logs.stream, usage_logs.tokens_in, \
         usage_logs.tokens_out, usage_logs.cached_tokens, usage_logs.cache_write_tokens, \
         usage_logs.reasoning_tokens, usage_logs.cost, usage_logs.reference_cost, \
         usage_logs.latency_ms, usage_logs.ttft_ms, usage_logs.finish_reason, \
         usage_logs.tool_call_count, usage_logs.end_user, usage_logs.agent, \
         usage_logs.session_id, usage_logs.risk_class, usage_logs.use_case, \
         usage_logs.request_id, usage_logs.estimated, usage_logs.price_input, \
         usage_logs.price_output, usage_logs.price_cache_ratio, usage_logs.currency, \
         usage_logs.config_hash, usage_logs.tried_targets, usage_logs.price_cached_input, \
         usage_logs.price_cache_write, usage_logs.price_reasoning_output, \
         usage_logs.gateway_overhead_ms, usage_logs.upstream_ttfb_ms FROM usage_logs",
        ts_column(db, "usage_logs.ts", "ts"),
    )
}

/// What the periodic S3 archive needs to serialize one table. It is
/// deliberately the *same* field list, select and record mapper the on-demand
/// admin export uses: an archive and a download of the same rows must not be
/// able to disagree.
pub(crate) struct ArchiveSpec {
    pub table: &'static str,
    /// Dialect-dependent, so a function rather than a string.
    pub select: fn(&Db) -> String,
    pub fields: &'static [&'static str],
    pub record: fn(&dyn RowLike) -> Value,
    /// The `rollup_watermarks.name` this archive advances.
    pub watermark_name: &'static str,
    /// The salt in `s3_export:<name>` for the advisory lock.
    pub lock_name: &'static str,
    /// The object name stem.
    pub basename: &'static str,
}

pub(crate) static USAGE_ARCHIVE: ArchiveSpec = ArchiveSpec {
    table: "usage_logs",
    select: usage_select,
    fields: USAGE_FIELDS,
    record: usage_record,
    watermark_name: "s3_export",
    lock_name: "usage",
    basename: "usage",
};

pub(crate) static AUDIT_ARCHIVE: ArchiveSpec = ArchiveSpec {
    table: "audit_logs",
    select: audit_select,
    fields: AUDIT_FIELDS,
    record: audit_record,
    watermark_name: "s3_audit_archive",
    lock_name: "audit",
    basename: "audit",
};

const AUDIT_FIELDS: &[&str] = &[
    "id",
    "ts",
    "actor",
    "action",
    "target",
    "team_id",
    "prev_hash",
    "row_hash",
    // Appended, not inserted, so positional readers of existing archives keep
    // working. The v2 audit hash chain covers `request_id`, so an export must
    // carry it for offline verification (`stored_row_hash`).
    "request_id",
    // A v3 hash covers these two as well. `detail` is the stored text, because
    // the hash is over its bytes.
    "client_ip",
    "detail",
];

fn audit_record(row: &dyn RowLike) -> Value {
    json!({
        "id": row.opt_i64("id").unwrap_or(0),
        "ts": iso_utc(row.opt_string("ts")),
        "actor": row.string_("actor"),
        "action": row.string_("action"),
        "target": row.string_("target"),
        "team_id": row.opt_string("team_id"),
        // The chain hashes travel too: an archive stays verifiable against
        // the table's own construction, not only against its sha256 trailer.
        "prev_hash": row.opt_string("prev_hash"),
        "row_hash": row.opt_string("row_hash"),
        "request_id": row.opt_string("request_id"),
        "client_ip": row.opt_string("client_ip"),
        "detail": row.opt_string("detail"),
    })
}

fn team_audit_record(row: &dyn RowLike) -> Value {
    let mut record = audit_record(row);
    record["client_ip"] = Value::Null;
    record
}

/// `GET /admin/api/audit/export`.
pub async fn export_audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/audit/export",
        Permission::AuditRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(csv) = wants_csv(&q) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let (mut filters, window) = match export_window(&state.db, &q, "audit_logs.ts") {
        Ok(pair) => pair,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let reach = ctx.principal.reach(Permission::AuditRead);
    if !reach.everything {
        let teams: Vec<String> = reach.teams.iter().cloned().collect();
        filters.push(stats::in_list("audit_logs.team_id", &teams));
    }
    let format = if csv { "csv" } else { "jsonl" };
    state.audit.record(AuditEvent::new(
        ctx.principal.actor(),
        "audit.export".to_owned(),
        format!("format={format} {window}"),
        ctx.request_id.clone(),
    ));
    let select = audit_select(&state.db);
    let export = Export {
        table: "audit_logs",
        select,
        fields: AUDIT_FIELDS,
        filters,
        // The same rule as the list: a team's own view has no addresses.
        record: if reach.everything {
            audit_record
        } else {
            team_audit_record
        },
    };
    let filename = format!("audit-export.{format}");
    stream_export(&state, &ctx, export, csv, &filename).await
}

const INFERENCE_FIELDS: &[&str] = &[
    "id",
    "ts",
    "api_key_id",
    "team_id",
    "org_id",
    "risk_class",
    "use_case",
    "model",
    "upstream_model",
    "protocol",
    "prompt",
    "response",
    "finish_reason",
    "tokens_in",
    "tokens_out",
];

fn inference_record(row: &dyn RowLike) -> Value {
    json!({
        "id": row.opt_i64("id").unwrap_or(0),
        "ts": iso_utc(row.opt_string("ts")),
        "api_key_id": row.string_("api_key_id"),
        "team_id": row.opt_string("team_id"),
        "org_id": row.opt_string("org_id"),
        "risk_class": row.opt_string("risk_class"),
        "use_case": row.opt_string("use_case"),
        "model": row.opt_string("model"),
        "upstream_model": row.opt_string("upstream_model"),
        "protocol": row.opt_string("protocol"),
        "prompt": row.opt_string("prompt"),
        "response": row.opt_string("response"),
        "finish_reason": row.opt_string("finish_reason"),
        "tokens_in": row.opt_i64("tokens_in"),
        "tokens_out": row.opt_i64("tokens_out"),
    })
}

/// `GET /admin/api/audit/inference/export` — the opt-in content log.
///
/// Unlike the audit log, this is **not** available to a team-scoped grant:
/// the rows carry prompt and response content, so disclosing them is a
/// compliance action for an org-wide auditor, not something a team lead does
/// for their own team.
pub async fn export_inference_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/audit/inference/export",
        Permission::AuditRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::AuditRead).everything {
        return einfachllm_core::errors::detail_response(
            StatusCode::FORBIDDEN,
            "the inference-content export requires org-wide audit:read",
            &ctx.request_id,
        );
    }
    let Some(csv) = wants_csv(&q) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let (filters, window) = match export_window(&state.db, &q, "inference_audit.ts") {
        Ok(pair) => pair,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let format = if csv { "csv" } else { "jsonl" };
    state.audit.record(AuditEvent::new(
        ctx.principal.actor(),
        "inference_audit.export".to_owned(),
        format!("format={format} {window}"),
        ctx.request_id.clone(),
    ));
    let select = format!(
        "SELECT inference_audit.id, {}, inference_audit.api_key_id, inference_audit.team_id, \
         inference_audit.org_id, inference_audit.risk_class, inference_audit.use_case, \
         inference_audit.model, inference_audit.upstream_model, inference_audit.protocol, \
         inference_audit.prompt, inference_audit.response, inference_audit.finish_reason, \
         inference_audit.tokens_in, inference_audit.tokens_out FROM inference_audit",
        ts_column(&state.db, "inference_audit.ts", "ts"),
    );
    let export = Export {
        table: "inference_audit",
        select,
        fields: INFERENCE_FIELDS,
        filters,
        record: inference_record,
    };
    let filename = format!("inference-audit-export.{format}");
    stream_export(&state, &ctx, export, csv, &filename).await
}

const USAGE_FIELDS: &[&str] = &[
    "id",
    "ts",
    "api_key_id",
    "team_id",
    "org_id",
    "user_id",
    "model",
    "provider_id",
    "upstream_model",
    "protocol",
    "provider_type",
    "status",
    "stream",
    "tokens_in",
    "tokens_out",
    "cached_tokens",
    "cache_write_tokens",
    "reasoning_tokens",
    "cost",
    "reference_cost",
    "latency_ms",
    "ttft_ms",
    "finish_reason",
    "tool_call_count",
    "end_user",
    "agent",
    "session_id",
    "risk_class",
    "use_case",
    // Appended, not inserted: appending keeps positional readers of existing
    // archives working.
    "request_id",
    "estimated",
    // The cost receipt, appended for the same reason. `tried_targets`
    // exports as the stored JSON string.
    "price_input",
    "price_output",
    "price_cache_ratio",
    "currency",
    "config_hash",
    "tried_targets",
    // The per-token-kind prices, appended last for the same reason.
    "price_cached_input",
    "price_cache_write",
    "price_reasoning_output",
    // The latency split, appended last for the same reason.
    "gateway_overhead_ms",
    "upstream_ttfb_ms",
];

fn usage_record(row: &dyn RowLike) -> Value {
    let mut record = json!({
        "id": row.opt_i64("id").unwrap_or(0),
        "ts": iso_utc(row.opt_string("ts")),
        "api_key_id": row.string_("api_key_id"),
        "team_id": row.opt_string("team_id"),
        "org_id": row.opt_string("org_id"),
        "user_id": row.opt_string("user_id"),
        "model": row.string_("model"),
        "provider_id": row.opt_string("provider_id"),
        "upstream_model": row.opt_string("upstream_model"),
        "protocol": row.opt_string("protocol"),
        "provider_type": row.opt_string("provider_type"),
        "status": row.string_("status"),
        "stream": row.bool_("stream"),
        "tokens_in": row.opt_i64("tokens_in").unwrap_or(0),
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": row.opt_i64("cached_tokens").unwrap_or(0),
        "cache_write_tokens": row.opt_i64("cache_write_tokens").unwrap_or(0),
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        // Whether those figures are the upstream's or the gateway's estimate;
        // null for rows written before the column existed.
        "estimated": row.opt_bool("estimated"),
        "reference_cost": row.opt_f64("reference_cost"),
        "latency_ms": row.opt_i64("latency_ms").unwrap_or(0),
        "ttft_ms": row.opt_i64("ttft_ms"),
        "finish_reason": row.opt_string("finish_reason"),
        "tool_call_count": row.opt_i64("tool_call_count").unwrap_or(0),
        "end_user": row.opt_string("end_user"),
        "agent": row.opt_string("agent"),
        "session_id": row.opt_string("session_id"),
        "risk_class": row.opt_string("risk_class"),
        "use_case": row.opt_string("use_case"),
        "request_id": row.opt_string("request_id"),
        // The cost receipt: the price rule behind the amount. The
        // fallback chain stays the stored JSON string in archives, so a CSV
        // and a JSONL row of the same export cannot disagree.
        "price_input": row.opt_f64("price_input"),
        "price_output": row.opt_f64("price_output"),
        "price_cache_ratio": row.opt_f64("price_cache_ratio"),
        "currency": row.opt_string("currency"),
        "config_hash": row.opt_string("config_hash"),
        "tried_targets": row.opt_string("tried_targets"),
        "price_cached_input": row.opt_f64("price_cached_input"),
        "price_cache_write": row.opt_f64("price_cache_write"),
        "price_reasoning_output": row.opt_f64("price_reasoning_output"),
    });
    // The latency split, set apart because the literal above is at the
    // macro's recursion limit. Null when not measured: nothing dispatched,
    // or an older row.
    record["gateway_overhead_ms"] = json!(row.opt_i64("gateway_overhead_ms"));
    record["upstream_ttfb_ms"] = json!(row.opt_i64("upstream_ttfb_ms"));
    record
}

/// `GET /admin/api/usage/export` — the chargeback archive. No prompt or
/// response content exists on `usage_logs`, so this one stays
/// sovereignty-clean and is scoped exactly like the other cost views.
pub async fn usage_export(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/export",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(csv) = wants_csv(&q) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let (mut filters, window) = match export_window(&state.db, &q, "usage_logs.ts") {
        Ok(pair) => pair,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let sf = match crate::costs_api::scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    filters.extend(sf.visibility());
    // Legacy `shadow` rows were mirrored by the removed alias experiment:
    // never a client request, never charged, so never chargeback.
    filters.push(stats::is_served(&state.db).to_owned());
    let format = if csv { "csv" } else { "jsonl" };
    state.audit.record(AuditEvent::new(
        ctx.principal.actor(),
        "usage.export".to_owned(),
        format!("scope={} format={format} {window}", sf.scope),
        ctx.request_id.clone(),
    ));
    let select = usage_select(&state.db);
    let export = Export {
        table: "usage_logs",
        select,
        fields: USAGE_FIELDS,
        filters,
        record: usage_record,
    };
    let filename = format!("usage-export.{format}");
    stream_export(&state, &ctx, export, csv, &filename).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn csv_value_neutralizes_formula_triggers() {
        // A client-controlled attribution field beginning with a spreadsheet
        // formula trigger is defanged with a leading apostrophe.
        assert_eq!(csv_value(&json!("=2+5+cmd|calc")), "'=2+5+cmd|calc");
        assert_eq!(csv_value(&json!("+1")), "'+1");
        assert_eq!(csv_value(&json!("-1+1")), "'-1+1");
        assert_eq!(csv_value(&json!("@SUM(A1)")), "'@SUM(A1)");
        assert_eq!(csv_value(&json!("\tTAB")), "'\tTAB");
        assert_eq!(csv_value(&json!("\rCR")), "'\rCR");
        // Ordinary text is untouched.
        assert_eq!(csv_value(&json!("alice@example.com")), "alice@example.com");
        assert_eq!(csv_value(&json!("normal value")), "normal value");
        assert_eq!(csv_value(&json!("")), "");
        // Numbers render through the other arm and stay parseable — a negative
        // cost must not gain an apostrophe.
        assert_eq!(csv_value(&json!(-1.5)), "-1.5");
        assert_eq!(csv_value(&json!(42)), "42");
        assert_eq!(csv_value(&Value::Null), "");
        assert_eq!(csv_value(&json!(true)), "true");
    }
}
