//! The MCP argument-rule test surface: the SPA editor's draft-rule panel.
//!
//! `POST …/arg-rules/test` runs the enforcement matcher — the very
//! `mcp_arg::evaluate_indexed` loop `tools/call` uses — over the DRAFT rules
//! the editor sends, and answers with the matched rule's index and action
//! (or no match). The browser's RegExp flavour differs from fancy-regex, so
//! only the server can say truthfully what a pattern will do; that is the
//! whole point of this endpoint.
//!
//! The sample arguments are never stored, audited or logged: the handler
//! reads them, matches, and answers with the index and action alone — the
//! same no-content rule the enforcement path keeps. Draft rules are judged
//! by the publish's own checks (a bad regex is a 422 here, and will fail the
//! publish with the same compile error), but nothing is written: testing a
//! draft changes no state.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::config::schema::argument_path_ok;
use einfachllm_core::mcp_arg::{self, ArgAction, ArgRule};
use einfachllm_core::rbac::Permission;

use crate::admin_write::{invalid_body, open};
use crate::proxy::AppState;

/// One draft rule — the editor's row. `action` defaults to `block`, exactly
/// as the config validator defaults it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRule {
    tool: String,
    argument: String,
    pattern: String,
    #[serde(default = "default_action")]
    action: String,
}

fn default_action() -> String {
    "block".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestBody {
    rules: Vec<DraftRule>,
    tool: String,
    arguments: Value,
}

/// The publish's per-rule checks, applied to a draft: the same field bounds
/// and the same `compile_check`, so a draft that passes here passes the
/// metadata validation too. The message names the row, the way the editor
/// renders it (0-based, like the returned `rule_index`).
fn validate_draft(rule: &DraftRule, index: usize) -> Result<ArgRule, String> {
    if rule.tool.is_empty() {
        return Err(format!("rules[{index}].tool must not be empty"));
    }
    if rule.argument.is_empty() || !argument_path_ok(&rule.argument) {
        return Err(format!(
            "rules[{index}].argument must be a dotted path of non-empty segments \
             (letters, digits, '_', '-')"
        ));
    }
    if let Err(err) = mcp_arg::compile_check(&rule.pattern) {
        return Err(format!("rules[{index}].pattern does not compile: {err}"));
    }
    let Some(action) = ArgAction::parse(&rule.action) else {
        return Err(format!("rules[{index}].action must be one of: block, log"));
    };
    Ok(ArgRule {
        tool: rule.tool.clone(),
        argument: rule.argument.clone(),
        pattern: rule.pattern.clone(),
        action,
    })
}

/// `POST /admin/api/mcp-servers/{id}/arg-rules/test` — `{rules, tool,
/// arguments}`. `config:write` (global-only) is the reach gate, checked
/// before the body is parsed; the body is bounded like every admin write.
pub async fn test_arg_rules(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(_server) = config.mcp_registry.iter().find(|s| s.id == id) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("MCP server '{id}' not found"),
        );
    };
    let Ok(body) = ctx.parse::<TestBody>() else {
        return invalid_body(&ctx);
    };
    let mut rules = Vec::with_capacity(body.rules.len());
    for (index, draft) in body.rules.iter().enumerate() {
        match validate_draft(draft, index) {
            Ok(rule) => rules.push(rule),
            Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
        }
    }
    // The enforcement matcher itself — block precedence over log, engine
    // errors fail closed — over the draft list. No audit row, no trace of the sample:
    // the answer carries the index and action only.
    match mcp_arg::evaluate_indexed(&rules, &body.tool, Some(&body.arguments)) {
        Some((index, action)) => ctx.json(json!({
            "matched": true,
            "rule_index": index,
            "action": action.value(),
        })),
        None => ctx.json(json!({
            "matched": false,
            "rule_index": Value::Null,
            "action": Value::Null,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(tool: &str, argument: &str, pattern: &str, action: &str) -> DraftRule {
        DraftRule {
            tool: tool.to_owned(),
            argument: argument.to_owned(),
            pattern: pattern.to_owned(),
            action: action.to_owned(),
        }
    }

    #[test]
    fn drafts_are_judged_by_the_publish_checks() {
        assert!(validate_draft(&draft("run_*", "command", r"rm\s+-rf", "block"), 0).is_ok());
        // The action defaults to block, like the config validator.
        let mut defaulted = draft("t", "a", ".", "");
        defaulted.action = default_action();
        assert_eq!(
            validate_draft(&defaulted, 0).unwrap().action,
            ArgAction::Block
        );
        assert!(validate_draft(&draft("", "a", ".", "block"), 0).is_err());
        assert!(validate_draft(&draft("t", "", ".", "block"), 1).is_err());
        assert!(validate_draft(&draft("t", "a..b", ".", "block"), 1).is_err());
        assert!(validate_draft(&draft("t", "list.0", ".", "block"), 1).is_err());
        assert!(validate_draft(&draft("t", "a", "(", "block"), 2).is_err());
        assert!(validate_draft(&draft("t", "a", ".", "deny"), 3).is_err());
        // The message names the row and the field.
        let err = validate_draft(&draft("t", "a", "(", "block"), 2).unwrap_err();
        assert!(
            err.starts_with("rules[2].pattern does not compile:"),
            "{err}"
        );
    }

    #[test]
    fn the_test_matcher_is_the_enforcement_matcher() {
        // The endpoint answers through evaluate_indexed; this pins the
        // draft -> ArgRule -> answer chain the handler runs, including
        // block precedence over an ordered draft (H-07) and the no-match
        // answer.
        let drafts = [
            draft("search", "q", "audit", "log"),
            draft("*", "q", ".*", "block"),
        ];
        let rules: Vec<ArgRule> = drafts
            .iter()
            .enumerate()
            .map(|(i, d)| validate_draft(d, i).unwrap())
            .collect();
        let args = json!({"q": "audit-1"});
        // Both rules match `search`: the later block takes the call, and
        // the answer names ITS index — the earlier log never shadows it.
        assert_eq!(
            mcp_arg::evaluate_indexed(&rules, "search", Some(&args)),
            Some((1, ArgAction::Block))
        );
        // Log-only draft: logged, not blocked.
        let log_only: Vec<ArgRule> = vec![validate_draft(&drafts[0], 0).unwrap()];
        assert_eq!(
            mcp_arg::evaluate_indexed(&log_only, "search", Some(&args)),
            Some((0, ArgAction::Log))
        );
        assert_eq!(
            mcp_arg::evaluate_indexed(&rules, "other", Some(&args)),
            Some((1, ArgAction::Block))
        );
        assert_eq!(
            mcp_arg::evaluate_indexed(&rules, "other", Some(&json!({}))),
            None
        );
    }
}
