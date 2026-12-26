//! Developer CLI (`einfachllm status`, `models`, `usage`).
//!
//! These commands talk to the gateway's own data-plane endpoints with a
//! static API key (`--api-key` / `EINFACHLLM_API_KEY`) or the auto-refreshing
//! OAuth token store populated by `einfachllm login`:
//!
//! - `status` reads `GET /v1/me`
//! - `models` reads `GET /v1/models`
//! - `usage` reads `GET /v1/me?window=…`
//!
//! `--json` prints the API response unchanged; otherwise the output is a
//! compact human-readable summary.

use std::time::Duration;

use serde_json::Value;

use einfachllm_core::textfmt::json_indent;

use crate::cli::{ModelsArgs, StatusArgs, UsageArgs};
use crate::login_cli;

const USAGE_WINDOWS: &[&str] = &["1h", "24h", "7d", "30d", "all"];

fn base_url(raw: &str) -> Result<String, String> {
    let base = login_cli::normalize_url(raw.trim());
    if base.is_empty() || !(base.starts_with("http://") || base.starts_with("https://")) {
        return Err(format!(
            "gateway URL must start with http:// or https:// (got {raw:?})"
        ));
    }
    Ok(base)
}

/// One GET against the gateway with the resolved credential. With the OAuth
/// store, one 401 forces a refresh and retries once.
fn get_json(base: &str, api_key: Option<&str>, path: &str) -> Result<Value, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("cannot build HTTP client: {e}"))?;
    let explicit = api_key.map(str::trim).filter(|k| !k.is_empty());
    let oauth = explicit.is_none();
    let mut token = match explicit {
        Some(key) => key.to_owned(),
        None => login_cli::resolve_access_token(base)?,
    };
    let mut refreshed = false;
    loop {
        let resp = client
            .get(format!("{base}{path}"))
            .bearer_auth(&token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .map_err(|e| format!("failed to contact {base}: {e}"))?;
        let status = resp.status();
        if status.as_u16() == 401 && oauth && !refreshed {
            token = login_cli::force_refresh_access_token(base)?;
            refreshed = true;
            continue;
        }
        let text = resp
            .text()
            .map_err(|e| format!("failed to read the response from {base}: {e}"))?;
        if !status.is_success() {
            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let error = parsed.get("error");
            let message = error
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| text.trim());
            let request_id = error
                .and_then(|e| e.get("request_id"))
                .and_then(Value::as_str);
            return Err(match request_id {
                Some(id) => format!("{status}: {message} (request id {id})"),
                None => format!("{status}: {message}"),
            });
        }
        return serde_json::from_str(&text).map_err(|e| format!("invalid JSON from {path}: {e}"));
    }
}

fn group_digits(value: i64) -> String {
    let negative = value < 0;
    let digits = value.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    if negative {
        out.insert(0, '-');
    }
    out
}

fn number(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_u64().map(|n| n as i64))
}

fn fmt_count(value: Option<i64>) -> String {
    value.map_or_else(|| "—".to_owned(), group_digits)
}

/// Trim trailing zeros so prices read as `1.8`, not `1.800000`.
fn fmt_decimal(value: f64) -> String {
    if !value.is_finite() {
        return "—".to_owned();
    }
    let mut text = format!("{value:.6}");
    if text.contains('.') {
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
    }
    if text == "-0" {
        text = "0".to_owned();
    }
    text
}

fn fmt_money(currency: &str, value: Option<f64>) -> String {
    match value {
        Some(value) => {
            if currency.is_empty() {
                format!("{value:.2}")
            } else {
                format!("{currency} {value:.2}")
            }
        }
        None => "—".to_owned(),
    }
}

fn fmt_price(currency: &str, value: Option<f64>) -> String {
    match value {
        Some(value) => {
            if currency.is_empty() {
                fmt_decimal(value)
            } else {
                format!("{currency} {}", fmt_decimal(value))
            }
        }
        None => "—".to_owned(),
    }
}

fn fmt_instant(value: &Value) -> String {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("—")
        .to_owned()
}

fn credential_description(credential: &Value) -> String {
    let kind = credential["kind"].as_str().unwrap_or("credential");
    let mut label = match kind {
        "oauth" => {
            let client = credential["client_id"].as_str().unwrap_or("?");
            match credential["scope"].as_str() {
                Some(scope) => format!("oauth token (client {client}, scope {scope})"),
                None => format!("oauth token (client {client})"),
            }
        }
        "workload_key" => {
            let workload = &credential["workload"];
            format!(
                "workload key ({} / {})",
                workload["issuer"].as_str().unwrap_or("?"),
                workload["subject"].as_str().unwrap_or("?")
            )
        }
        _ => {
            let name = credential["name"].as_str().unwrap_or("unnamed");
            match credential["prefix"].as_str() {
                Some(prefix) => format!("API key \"{name}\" ({prefix}…)"),
                None => format!("API key \"{name}\""),
            }
        }
    };
    if let Some(expires) = credential["expires_at"].as_str().filter(|s| !s.is_empty()) {
        label.push_str(&format!(", expires {expires}"));
    }
    label
}

fn rate_limit_line(limits: &Value) -> String {
    let binding = &limits["binding"];
    let mut parts = Vec::new();
    for (key, label) in [
        ("rpm", "requests/min"),
        ("tpm", "tokens/min"),
        ("successful_rpm", "successful/min"),
    ] {
        let entry = &binding[key];
        let Some(scope) = entry["scope"].as_str() else {
            continue;
        };
        let Some(value) = number(&entry["value"]) else {
            continue;
        };
        parts.push(format!("{} {} ({scope})", group_digits(value), label));
    }
    if parts.is_empty() {
        "no rate limit".to_owned()
    } else {
        parts.join(", ")
    }
}

fn budget_binding_line(limits: &Value, currency: &str) -> String {
    let binding = &limits["binding"]["budget"];
    let Some(scope) = binding["scope"].as_str() else {
        return "no budget".to_owned();
    };
    format!(
        "{} left of {} ({scope}, {})",
        fmt_money(currency, binding["remaining"].as_f64()),
        fmt_money(currency, binding["amount"].as_f64()),
        binding["period"].as_str().unwrap_or("?")
    )
}

fn status_lines(value: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let mut push = |label: &str, text: String| {
        lines.push(format!("{label:<14}{text}"));
    };
    push(
        "Gateway:",
        value["gateway"].as_str().unwrap_or("").to_owned(),
    );
    push("Credential:", credential_description(&value["credential"]));
    let user = &value["user"];
    let user_label = match user["email"].as_str().filter(|s| !s.is_empty()) {
        Some(email) => format!("{email} ({})", user["id"].as_str().unwrap_or("?")),
        None => user["id"].as_str().unwrap_or("?").to_owned(),
    };
    push("User:", user_label);
    let team = &value["team"];
    push(
        "Team:",
        format!(
            "{} ({})",
            team["name"]
                .as_str()
                .unwrap_or(team["id"].as_str().unwrap_or("?")),
            team["id"].as_str().unwrap_or("?")
        ),
    );
    let org = &value["org"];
    if let Some(id) = org["id"].as_str().filter(|s| !s.is_empty()) {
        push(
            "Organization:",
            format!("{} ({id})", org["name"].as_str().unwrap_or(id)),
        );
    }
    let limits = &value["limits"];
    let currency = value["currency"].as_str().unwrap_or("");
    push("Rate limits:", rate_limit_line(limits));
    push("Budget:", budget_binding_line(limits, currency));
    let usage = &value["usage"];
    let requests = number(&usage["requests"]);
    let tokens = number(&usage["tokens"]);
    let cost = fmt_money(currency, usage["cost"].as_f64());
    push(
        "Usage:",
        format!(
            "{}: {} requests, {} tokens, {cost}",
            value["window"].as_str().unwrap_or("window"),
            fmt_count(requests),
            fmt_count(tokens)
        ),
    );
    lines
}

pub fn run_status(args: &StatusArgs) -> Result<(), String> {
    let base = base_url(&args.url)?;
    let mut value = get_json(&base, args.api_key.as_deref(), "/v1/me")?;
    if args.json {
        println!("{}", json_indent(&value));
        return Ok(());
    }
    // The endpoint does not echo the gateway URL; show the one actually used.
    if let Some(object) = value.as_object_mut() {
        object.insert("gateway".to_owned(), Value::String(base));
    }
    for line in status_lines(&value) {
        println!("{line}");
    }
    Ok(())
}

fn budget_rows(limits: &Value, currency: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for scope in ["member", "team", "org"] {
        let entry = &limits[scope];
        let budget = &entry["budget"];
        let source = budget["source"].as_str().unwrap_or("none");
        let policy = match budget["name"].as_str().filter(|s| !s.is_empty()) {
            Some(name) => format!("{name} ({source})"),
            None => source.to_owned(),
        };
        for window in budget["windows"].as_array().into_iter().flatten() {
            rows.push(vec![
                scope.to_owned(),
                window["period"].as_str().unwrap_or("?").to_owned(),
                policy.clone(),
                fmt_money(currency, window["spend"].as_f64()),
                fmt_money(currency, window["amount"].as_f64()),
                fmt_money(currency, window["remaining"].as_f64()),
                fmt_instant(&window["resets_at"]),
            ]);
        }
    }
    rows
}

fn usage_lines(value: &Value) -> Vec<String> {
    let currency = value["currency"].as_str().unwrap_or("");
    let usage = &value["usage"];
    let requests = number(&usage["requests"]);
    let errors = number(&usage["errors"]).unwrap_or(0);
    let tokens_in = number(&usage["tokens_in"]);
    let tokens_out = number(&usage["tokens_out"]);
    let tokens = number(&usage["tokens"]);
    let cost = fmt_money(currency, usage["cost"].as_f64());
    let team = &value["team"];
    let mut lines = vec![
        format!(
            "{} / {} — window {}",
            value["user"]["id"].as_str().unwrap_or("?"),
            team["name"]
                .as_str()
                .unwrap_or(team["id"].as_str().unwrap_or("?")),
            value["window"].as_str().unwrap_or("?")
        ),
        format!(
            "Requests: {} ({} errors)   Tokens: {} in / {} out / {} total   Cost: {cost}",
            fmt_count(requests),
            group_digits(errors),
            fmt_count(tokens_in),
            fmt_count(tokens_out),
            fmt_count(tokens)
        ),
        format!("Rate limits: {}", rate_limit_line(&value["limits"])),
    ];
    let rows = budget_rows(&value["limits"], currency);
    if rows.is_empty() {
        lines.push("Budgets: none apply".to_owned());
        return lines;
    }
    lines.push("Budgets:".to_owned());
    let headers = [
        "SCOPE",
        "PERIOD",
        "POLICY",
        "SPENT",
        "LIMIT",
        "REMAINING",
        "RESETS",
    ];
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if index + 1 < cells.len() {
                line.extend(std::iter::repeat_n(
                    ' ',
                    widths[index].saturating_sub(cell.chars().count()),
                ));
            }
        }
        line.trim_end().to_owned()
    };
    lines.push(render(
        &headers.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>(),
    ));
    for row in rows {
        lines.push(render(&row));
    }
    lines
}

pub fn run_usage(args: &UsageArgs) -> Result<(), String> {
    if !USAGE_WINDOWS.contains(&args.window.as_str()) {
        return Err(format!(
            "unknown window {:?}; use one of {}",
            args.window,
            USAGE_WINDOWS.join(", ")
        ));
    }
    let base = base_url(&args.url)?;
    let value = get_json(
        &base,
        args.api_key.as_deref(),
        &format!("/v1/me?window={}", args.window),
    )?;
    if args.json {
        println!("{}", json_indent(&value));
        return Ok(());
    }
    for line in usage_lines(&value) {
        println!("{line}");
    }
    Ok(())
}

fn model_rows(models: &Value) -> (Vec<Vec<String>>, Vec<Option<String>>) {
    let mut rows = Vec::new();
    let mut descriptions = Vec::new();
    for card in models["data"].as_array().into_iter().flatten() {
        let currency = card["currency"].as_str().unwrap_or("");
        let capabilities = card["capabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        rows.push(vec![
            card["id"].as_str().unwrap_or("?").to_owned(),
            card["kind"].as_str().unwrap_or("?").to_owned(),
            fmt_count(number(&card["context_length"])),
            fmt_count(number(&card["max_output_tokens"])),
            card["region"].as_str().unwrap_or("—").to_owned(),
            fmt_price(currency, card["input_price"].as_f64()),
            fmt_price(currency, card["output_price"].as_f64()),
            if capabilities.is_empty() {
                "—".to_owned()
            } else {
                capabilities
            },
        ]);
        descriptions.push(
            card["description"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        );
    }
    (rows, descriptions)
}

pub fn run_models(args: &ModelsArgs) -> Result<(), String> {
    let base = base_url(&args.url)?;
    let value = get_json(&base, args.api_key.as_deref(), "/v1/models")?;
    if args.json {
        println!("{}", json_indent(&value));
        return Ok(());
    }
    let (rows, descriptions) = model_rows(&value);
    if rows.is_empty() {
        println!("No models are available to this credential.");
        return Ok(());
    }
    let headers = [
        "MODEL",
        "KIND",
        "CONTEXT",
        "MAX OUT",
        "REGION",
        "IN/1M",
        "OUT/1M",
        "CAPABILITIES",
    ];
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if index + 1 < cells.len() {
                line.extend(std::iter::repeat_n(
                    ' ',
                    widths[index].saturating_sub(cell.chars().count()),
                ));
            }
        }
        line.trim_end().to_owned()
    };
    println!(
        "{}",
        render(&headers.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>())
    );
    for (row, description) in rows.iter().zip(descriptions.iter()) {
        println!("{}", render(row));
        if let Some(description) = description {
            println!("  {description}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digits_group_by_thousands() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(1000), "1,000");
        assert_eq!(group_digits(1234567), "1,234,567");
        assert_eq!(group_digits(-1234), "-1,234");
    }

    #[test]
    fn prices_trim_trailing_zeros() {
        assert_eq!(fmt_decimal(1.8), "1.8");
        assert_eq!(fmt_decimal(2.0), "2");
        assert_eq!(fmt_decimal(0.000125), "0.000125");
    }

    #[test]
    fn status_shows_identity_limits_budget_and_usage() {
        let value = json!({
            "gateway": "https://gw.example",
            "credential": {"kind": "api_key", "name": "laptop", "prefix": "ein_abc"},
            "user": {"id": "u1", "email": "ada@example.com"},
            "team": {"id": "t1", "name": "Platform"},
            "org": {"id": "o1", "name": "Example"},
            "currency": "EUR",
            "window": "24h",
            "usage": {"requests": 12, "tokens": 3456, "cost": 0.12},
            "limits": {
                "binding": {
                    "rpm": {"scope": "member", "value": 60},
                    "tpm": {"scope": "team", "value": 1000},
                    "successful_rpm": null,
                    "budget": {"scope": "team", "period": "calendar_month", "amount": 10.0, "remaining": 4.2}
                }
            }
        });
        let text = status_lines(&value).join("\n");
        assert!(text.contains("API key \"laptop\" (ein_abc…)"));
        assert!(text.contains("ada@example.com (u1)"));
        assert!(text.contains("Platform (t1)"));
        assert!(text.contains("60 requests/min (member), 1,000 tokens/min (team)"));
        assert!(text.contains("EUR 4.20 left of EUR 10.00 (team, calendar_month)"));
        assert!(text.contains("24h: 12 requests, 3,456 tokens, EUR 0.12"));
    }

    #[test]
    fn budget_rows_skip_scopes_without_windows() {
        let value = json!({
            "member": {"budget": {"source": "none", "name": null, "windows": []}},
            "team": {"budget": {"source": "attached", "name": "team-month", "windows": [
                {"period": "calendar_month", "amount": 10.0, "spend": 5.8, "remaining": 4.2, "resets_at": "2027-01-01T00:00:00Z"}
            ]}},
            "org": {"budget": {"source": "none", "name": null, "windows": []}}
        });
        let rows = budget_rows(&value, "EUR");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "team");
        assert_eq!(rows[0][2], "team-month (attached)");
        assert_eq!(rows[0][5], "EUR 4.20");
        assert_eq!(rows[0][6], "2027-01-01T00:00:00Z");
    }
}
