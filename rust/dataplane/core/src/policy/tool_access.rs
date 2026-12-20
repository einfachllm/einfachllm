//! Tool access policies: who may use which approved MCP tools.
//!
//! A `tool_access` policy is a named, versioned database record like a limit
//! policy ([`super`]), attached by name to an organization, a team, a user
//! and an API key. Its body is two pattern sections — servers and tools —
//! each with an allow and a deny list of fnmatch patterns
//! ([`crate::fnmatch`], the same dialect the key allowlists and the argument
//! policy speak): server patterns over the server id, tool patterns over the
//! namespaced `server__tool`.
//!
//! Three rules decide a call:
//!
//! - **Deny wins** within a section: a name matching any deny pattern is
//!   refused whatever the allow list says.
//! - **Absent is unrestricted, empty is nothing.** A section that is not in
//!   the body does not restrict that dimension; a section that is present
//!   with an empty `allow` permits nothing. Explicit `["*"]` is how to say
//!   "all" — the empty-means-everything trap of the legacy allowlists is
//!   gone without making a missing section dangerous.
//! - **Ceilings conjoin, personal resolves.** The org and team attachments
//!   are ceilings: every applicable one must permit the call. The personal
//!   layer is the FIRST of key → user → scope default; exactly one applies,
//!   and the reserved name `unlimited` opts out of the default (explicit
//!   beats default, as for limit policies).
//!
//! Evaluation is pure and in-memory: the validated pattern strings live in
//! the serving snapshot (interpreted by `fnmatch` per call, bounded by the
//! write-time validation) and the resolved names ride on the authenticated
//! principal, so a call never reads the database.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::fnmatch::fnmatch;
use crate::mcp_arg::{self, ArgAction, ArgRuleLike};

/// The reserved opt-out, shared with the limit policies.
pub const UNLIMITED_POLICY: &str = "unlimited";

/// One dimension's pattern lists. Present with an empty `allow` = nothing
/// permitted; the deny list refuses names the allow list would admit.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternSection {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// How `/v1` request-side `llm_tools` gating behaves when a request declares a
/// disallowed tool: `"filter"` strips disallowed tool definitions before
/// dispatch (default), `"reject"` refuses the request with 403 immediately.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmToolMode {
    #[default]
    Filter,
    Reject,
}

/// Which tool surface a policy-level argument rule applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgRuleScope {
    #[default]
    Any,
    LlmTool,
    McpTool,
}

impl ArgRuleScope {
    pub fn matches(self, target: Self) -> bool {
        self == Self::Any || target == Self::Any || self == target
    }
}

/// One argument rule attached to a `tool_access` policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolArgRule {
    #[serde(default)]
    pub scope: ArgRuleScope,
    pub tool: String,
    pub argument: String,
    pub pattern: String,
    pub action: String,
}

impl ArgRuleLike for ToolArgRule {
    fn rule_tool(&self) -> &str {
        &self.tool
    }
    fn rule_argument(&self) -> &str {
        &self.argument
    }
    fn rule_pattern(&self) -> &str {
        &self.pattern
    }
    fn rule_action(&self) -> Option<ArgAction> {
        ArgAction::parse(&self.action)
    }
}

/// The versioned half of a `tool_access` policy. An absent section does not
/// restrict that dimension.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAccessBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<PatternSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<PatternSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_tools: Option<PatternSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<PatternSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_tool_mode: Option<LlmToolMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_rules: Vec<ToolArgRule>,
}

/// The most patterns one list carries, and the most characters one pattern
/// has: evaluation runs per tool on the request path, so a body cannot size
/// the work without bound. Far above any real governance rule.
pub const MAX_PATTERNS: usize = 256;
pub const MAX_PATTERN_CHARS: usize = 256;
pub const MAX_ARG_RULES: usize = 128;

/// Built-in cross-agent tool-group aliases so one rule governs common tool
/// families across coding agents (Claude Code, Codex, OpenCode, Cursor, etc.).
pub fn expand_tool_group(alias: &str) -> Option<&'static [&'static str]> {
    match alias {
        "@shell" => Some(&[
            "bash",
            "Bash",
            "shell",
            "run_command",
            "execute_command",
            "terminal",
            "run_terminal_cmd",
            "exec",
            "local_shell",
        ]),
        "@file_write" => Some(&[
            "edit_file",
            "Edit",
            "write_file",
            "Write",
            "apply_patch",
            "multi_edit",
            "MultiEdit",
            "create_file",
            "replace_file_content",
            "write_to_file",
            "NotebookEdit",
        ]),
        "@file_read" => Some(&[
            "read_file",
            "Read",
            "view_file",
            "cat",
            "grep",
            "Grep",
            "glob",
            "Glob",
            "find_by_name",
            "list_dir",
        ]),
        "@web" => Some(&[
            "web_fetch",
            "WebFetch",
            "web_search",
            "WebSearch",
            "search_web",
            "http_request",
            "fetch",
        ]),
        "@git" => Some(&["git_*", "github__*"]),
        _ => None,
    }
}

/// Match a pattern against a tool/skill name, expanding built-in `@group`
/// aliases when present.
pub fn matches_pattern(pattern: &str, name: &str) -> bool {
    if let Some(members) = expand_tool_group(pattern) {
        return members.iter().any(|m| fnmatch(m, name));
    }
    fnmatch(pattern, name)
}

impl PatternSection {
    /// Deny wins; an empty allow permits nothing. Expands built-in `@group`
    /// tool aliases.
    pub fn permits(&self, name: &str) -> bool {
        if self
            .deny
            .iter()
            .any(|pattern| matches_pattern(pattern, name))
        {
            return false;
        }
        self.allow
            .iter()
            .any(|pattern| matches_pattern(pattern, name))
    }

    /// Deny wins; an empty allow permits nothing. Plain fnmatch only (no
    /// `@group` tool alias expansion — used for server and skill IDs).
    pub fn permits_fnmatch(&self, name: &str) -> bool {
        if self.deny.iter().any(|pattern| fnmatch(pattern, name)) {
            return false;
        }
        self.allow.iter().any(|pattern| fnmatch(pattern, name))
    }

    fn validate(&self, dimension: &str) -> Result<(), String> {
        for (list, patterns) in [("allow", &self.allow), ("deny", &self.deny)] {
            if patterns.len() > MAX_PATTERNS {
                return Err(format!(
                    "{dimension}.{list} carries more than {MAX_PATTERNS} patterns"
                ));
            }
            for pattern in patterns {
                if pattern.is_empty() {
                    return Err(format!("{dimension}.{list} contains an empty pattern"));
                }
                if pattern.chars().count() > MAX_PATTERN_CHARS {
                    return Err(format!(
                        "{dimension}.{list} pattern is longer than {MAX_PATTERN_CHARS} characters"
                    ));
                }
                if pattern.chars().any(char::is_whitespace) {
                    return Err(format!(
                        "{dimension}.{list} pattern {} contains whitespace",
                        crate::textfmt::quote(pattern)
                    ));
                }
            }
        }
        Ok(())
    }
}

impl ToolAccessBody {
    /// Whether the policy permits one namespaced tool on one server. Pure:
    /// the catalog, the server ceiling and the legacy key allowlists are
    /// separate conjuncts the gateway checks around this.
    pub fn permits(&self, server: &str, namespaced_tool: &str) -> bool {
        if let Some(section) = &self.servers {
            if !section.permits_fnmatch(server) {
                return false;
            }
        }
        if let Some(section) = &self.tools {
            if !section.permits(namespaced_tool) {
                return false;
            }
        }
        true
    }

    /// Whether the policy's `servers` section admits a server at all — the
    /// gate for every MCP method that reaches a server without naming a tool
    /// (`resources/*`, `prompts/*`, the notification stream). An absent
    /// section does not restrict.
    pub fn permits_server(&self, server: &str) -> bool {
        self.servers
            .as_ref()
            .is_none_or(|section| section.permits_fnmatch(server))
    }

    /// Whether the policy permits one `/v1` or local LLM tool name.
    pub fn permits_llm_tool(&self, tool: &str) -> bool {
        self.llm_tools
            .as_ref()
            .is_none_or(|section| section.permits(tool))
    }

    /// Whether the policy permits one skill identifier.
    pub fn permits_skill(&self, skill: &str) -> bool {
        self.skills
            .as_ref()
            .is_none_or(|section| section.permits_fnmatch(skill))
    }

    /// Reject a version before it can be stored. fnmatch patterns always
    /// compile (an unterminated `[` is a literal), so the checks are the
    /// sanity bounds: non-empty, bounded, whitespace-free patterns, plus
    /// regex compile checks for `arg_rules`.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(section) = &self.servers {
            section.validate("servers")?;
        }
        if let Some(section) = &self.tools {
            section.validate("tools")?;
        }
        if let Some(section) = &self.llm_tools {
            section.validate("llm_tools")?;
        }
        if let Some(section) = &self.skills {
            section.validate("skills")?;
        }
        if self.arg_rules.len() > MAX_ARG_RULES {
            return Err(format!("arg_rules carries more than {MAX_ARG_RULES} rules"));
        }
        for (i, rule) in self.arg_rules.iter().enumerate() {
            if rule.tool.is_empty() || rule.tool.chars().any(char::is_whitespace) {
                return Err(format!("arg_rules[{i}].tool must be a non-empty pattern"));
            }
            if rule.argument.is_empty() || rule.argument.chars().any(char::is_whitespace) {
                return Err(format!("arg_rules[{i}].argument must be a non-empty path"));
            }
            if ArgAction::parse(&rule.action).is_none() {
                return Err(format!(
                    "arg_rules[{i}].action must be \"block\" or \"log\""
                ));
            }
            mcp_arg::compile_check(&rule.pattern)
                .map_err(|err| format!("arg_rules[{i}].pattern is not a valid regex: {err}"))?;
        }
        Ok(())
    }
}

/// The canonical hash of a version body: what an activation diff and the
/// audit trail compare. The struct's field order is the serialization order,
/// so two bodies that differ only in JSON key order hash the same.
pub fn body_hash(body: &ToolAccessBody) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(body).expect("a ToolAccessBody always serializes");
    hex::encode(Sha256::digest(bytes))
}

/// Which layer refused a call, for the audit reason and the effective-access
/// view. The org and team ceilings share the `policy_ceiling` audit reason;
/// the view tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialLayer {
    Org,
    Team,
    Personal,
}

impl DenialLayer {
    /// The `mcp.denied.<reason>` slug the gateway audits.
    pub fn reason(self) -> &'static str {
        match self {
            DenialLayer::Org | DenialLayer::Team => "policy_ceiling",
            DenialLayer::Personal => "policy_personal",
        }
    }
}

/// A ceiling attachment: an explicit name wins, `unlimited` and a dangling
/// name (no active version) enforce nothing. Ceilings have no default.
pub fn ceiling<'a>(
    attached: Option<&str>,
    policies: &'a HashMap<String, ToolAccessBody>,
) -> Option<&'a ToolAccessBody> {
    attached
        .filter(|name| *name != UNLIMITED_POLICY)
        .and_then(|name| policies.get(name))
}

/// Which attachment won the personal ladder — the provenance the
/// effective-access view shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonalSource {
    Key,
    User,
    Default,
    /// An explicit `unlimited` on the key or the user: no policy, and the
    /// default is suppressed.
    Unlimited,
    /// No attachment anywhere and no default.
    None,
}

impl PersonalSource {
    pub fn as_str(self) -> &'static str {
        match self {
            PersonalSource::Key => "key",
            PersonalSource::User => "user",
            PersonalSource::Default => "default",
            PersonalSource::Unlimited => "unlimited",
            PersonalSource::None => "none",
        }
    }
}

/// The personal layer: the FIRST of key → user → scope default. Exactly one
/// applies; an explicit `unlimited` opts out (of the default too), and a
/// dangling name resolves to no policy without falling through — the same
/// ladder the limit policies use.
pub fn personal<'a>(
    key: Option<&str>,
    user: Option<&str>,
    default: Option<&str>,
    policies: &'a HashMap<String, ToolAccessBody>,
) -> (PersonalSource, Option<&'a ToolAccessBody>) {
    let (source, name) = match key {
        Some(UNLIMITED_POLICY) => return (PersonalSource::Unlimited, None),
        Some(name) => (PersonalSource::Key, name),
        None => match user {
            Some(UNLIMITED_POLICY) => return (PersonalSource::Unlimited, None),
            Some(name) => (PersonalSource::User, name),
            None => match default {
                Some(name) => (PersonalSource::Default, name),
                None => return (PersonalSource::None, None),
            },
        },
    };
    (source, policies.get(name))
}

/// The whole policy gate for one namespaced tool: every applicable ceiling
/// must permit it, then the personal layer. `Ok(())` = the policies permit
/// the call (the catalog and the legacy allowlists are separate conjuncts).
pub fn evaluate(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
    server: &str,
    namespaced_tool: &str,
) -> Result<(), DenialLayer> {
    if let Some(body) = org {
        if !body.permits(server, namespaced_tool) {
            return Err(DenialLayer::Org);
        }
    }
    if let Some(body) = team {
        if !body.permits(server, namespaced_tool) {
            return Err(DenialLayer::Team);
        }
    }
    if let Some(body) = personal {
        if !body.permits(server, namespaced_tool) {
            return Err(DenialLayer::Personal);
        }
    }
    Ok(())
}

/// Evaluate `/v1` or local LLM tool access across org ceiling, team ceiling,
/// and personal policy.
pub fn evaluate_llm_tool(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
    tool: &str,
) -> Result<(), DenialLayer> {
    if let Some(body) = org {
        if !body.permits_llm_tool(tool) {
            return Err(DenialLayer::Org);
        }
    }
    if let Some(body) = team {
        if !body.permits_llm_tool(tool) {
            return Err(DenialLayer::Team);
        }
    }
    if let Some(body) = personal {
        if !body.permits_llm_tool(tool) {
            return Err(DenialLayer::Personal);
        }
    }
    Ok(())
}

/// Evaluate skill access across org ceiling, team ceiling, and personal policy.
pub fn evaluate_skill(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
    skill: &str,
) -> Result<(), DenialLayer> {
    if let Some(body) = org {
        if !body.permits_skill(skill) {
            return Err(DenialLayer::Org);
        }
    }
    if let Some(body) = team {
        if !body.permits_skill(skill) {
            return Err(DenialLayer::Team);
        }
    }
    if let Some(body) = personal {
        if !body.permits_skill(skill) {
            return Err(DenialLayer::Personal);
        }
    }
    Ok(())
}

/// Effective `/v1` request-side tool gating mode across all active layers:
/// `Reject` (tighter) wins over `Filter`.
pub fn effective_llm_tool_mode(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
) -> LlmToolMode {
    for body in [org, team, personal].into_iter().flatten() {
        if body.llm_tool_mode == Some(LlmToolMode::Reject) {
            return LlmToolMode::Reject;
        }
    }
    LlmToolMode::Filter
}

/// Whether any active layer declares `llm_tools` or `llm_tool`-scoped `arg_rules`.
pub fn has_llm_tool_controls(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
) -> bool {
    [org, team, personal].into_iter().flatten().any(|body| {
        body.llm_tools.is_some()
            || body
                .arg_rules
                .iter()
                .any(|r| r.scope.matches(ArgRuleScope::LlmTool))
    })
}

/// Whether any active layer declares a `skills` restriction.
pub fn has_skill_controls(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
) -> bool {
    [org, team, personal]
        .into_iter()
        .flatten()
        .any(|body| body.skills.is_some())
}

/// Evaluate policy-level argument rules across org, team, and personal layers.
/// Block takes precedence over log across all layers; if `arguments` is missing
/// or not a JSON object and a `block` rule targets `tool`, fails closed (`Block`).
pub fn evaluate_arg_rules(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
    scope: ArgRuleScope,
    tool: &str,
    arguments: Option<&serde_json::Value>,
) -> Option<(DenialLayer, ArgAction)> {
    let mut first_log = None;
    for (layer, body) in [
        (DenialLayer::Org, org),
        (DenialLayer::Team, team),
        (DenialLayer::Personal, personal),
    ] {
        let Some(body) = body else { continue };
        let matching: Vec<&ToolArgRule> = body
            .arg_rules
            .iter()
            .filter(|r| r.scope.matches(scope) && matches_pattern(&r.tool, tool))
            .collect();
        if matching.is_empty() {
            continue;
        }
        // Fail closed when arguments are unparseable/non-object and a block
        // rule targets this tool.
        let Some(args) = arguments.filter(|v| v.is_object()) else {
            if matching
                .iter()
                .any(|r| ArgAction::parse(&r.action) == Some(ArgAction::Block))
            {
                return Some((layer, ArgAction::Block));
            }
            continue;
        };
        let owned: Vec<ToolArgRule> = matching.into_iter().cloned().collect();
        match mcp_arg::evaluate_preselected(&owned, Some(args)) {
            Some((_, ArgAction::Block)) => return Some((layer, ArgAction::Block)),
            Some((_, ArgAction::Log)) if first_log.is_none() => {
                first_log = Some((layer, ArgAction::Log))
            }
            _ => {}
        }
    }
    first_log
}

/// The server half of [`evaluate`]: every applicable ceiling, then the
/// personal layer, must admit the server by its `servers` section. A server
/// refused here is outside the caller's reach for every MCP method, not only
/// `tools/*`.
pub fn evaluate_server(
    org: Option<&ToolAccessBody>,
    team: Option<&ToolAccessBody>,
    personal: Option<&ToolAccessBody>,
    server: &str,
) -> Result<(), DenialLayer> {
    if org.is_some_and(|body| !body.permits_server(server)) {
        return Err(DenialLayer::Org);
    }
    if team.is_some_and(|body| !body.permits_server(server)) {
        return Err(DenialLayer::Team);
    }
    if personal.is_some_and(|body| !body.permits_server(server)) {
        return Err(DenialLayer::Personal);
    }
    Ok(())
}

/// The write-time warnings: patterns that match no known catalog entry.
/// Servers can be added later, so an unmatched pattern is a warning in the
/// response, never an error. `servers` names the configured server ids,
/// `catalog` the known `(server id, bare tool name)` pairs.
pub fn unmatched_patterns(
    body: &ToolAccessBody,
    servers: &[String],
    catalog: &[(String, String)],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(section) = &body.servers {
        for pattern in section.allow.iter().chain(&section.deny) {
            if !servers.iter().any(|id| fnmatch(pattern, id)) {
                warnings.push(format!(
                    "servers pattern {} matches no known server",
                    crate::textfmt::quote(pattern)
                ));
            }
        }
    }
    if let Some(section) = &body.tools {
        for pattern in section.allow.iter().chain(&section.deny) {
            let matched = catalog
                .iter()
                .any(|(server, name)| matches_pattern(pattern, &format!("{server}__{name}")));
            if !matched {
                warnings.push(format!(
                    "tools pattern {} matches no known catalog tool",
                    crate::textfmt::quote(pattern)
                ));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(allow: &[&str], deny: &[&str]) -> PatternSection {
        PatternSection {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn body(servers: Option<PatternSection>, tools: Option<PatternSection>) -> ToolAccessBody {
        ToolAccessBody {
            servers,
            tools,
            ..Default::default()
        }
    }

    fn policies(entries: &[(&str, ToolAccessBody)]) -> HashMap<String, ToolAccessBody> {
        entries
            .iter()
            .map(|(name, body)| ((*name).to_owned(), body.clone()))
            .collect()
    }

    /// The truth table: deny-over-allow, absent vs empty section, and the
    /// explicit `["*"]` spelling of "all".
    #[test]
    fn deny_wins_and_absent_is_not_empty() {
        // Absent sections restrict nothing.
        let open = body(None, None);
        assert!(open.permits("github", "github__delete_repo"));

        // A present section with an empty allow permits nothing.
        let closed = body(None, Some(section(&[], &[])));
        assert!(!closed.permits("github", "github__read"));

        // Explicit ["*"] is "all".
        let all = body(None, Some(section(&["*"], &[])));
        assert!(all.permits("github", "github__read"));

        // Deny wins over allow, in both sections.
        let deny = body(
            Some(section(&["*"], &["filesystem"])),
            Some(section(
                &["github__*"],
                &["github__delete_*", "github__*_admin"],
            )),
        );
        assert!(deny.permits("github", "github__read"));
        assert!(!deny.permits("github", "github__delete_repo"));
        assert!(!deny.permits("github", "github__repo_admin"));
        assert!(!deny.permits("filesystem", "filesystem__read"));
        assert!(
            deny.permits("github", "github__read_admin_panel"),
            "*_admin is a suffix"
        );
        assert!(!deny.permits("github", "github__x_admin"));

        // The server section alone gates every tool of a denied server.
        let servers_only = body(Some(section(&["github"], &[])), None);
        assert!(servers_only.permits("github", "github__anything"));
        assert!(!servers_only.permits("gitlab", "gitlab__anything"));
        // ... and the server alone, for methods that name no tool. A
        // tools-only body never restricts the server dimension.
        assert!(servers_only.permits_server("github"));
        assert!(!servers_only.permits_server("gitlab"));
        let tools_only = body(None, Some(section(&["github__read"], &[])));
        assert!(tools_only.permits_server("gitlab"));
        let deny_server = body(Some(section(&["*"], &["gitlab"])), None);
        assert!(!deny_server.permits_server("gitlab"));
        assert_eq!(
            evaluate_server(None, Some(&deny_server), None, "gitlab"),
            Err(DenialLayer::Team)
        );
        assert_eq!(
            evaluate_server(None, None, Some(&deny_server), "gitlab"),
            Err(DenialLayer::Personal)
        );
        assert_eq!(
            evaluate_server(Some(&tools_only), None, None, "gitlab"),
            Ok(())
        );

        // fnmatch dialect: ? and classes, case-sensitive.
        let classes = body(None, Some(section(&["gh__[r?]ead"], &[])));
        assert!(classes.permits("gh", "gh__read"));
        assert!(classes.permits("gh", "gh__?ead"));
        assert!(!classes.permits("gh", "gh__xead"));
        assert!(!classes.permits("GH", "GH__read"));
    }

    /// Ceilings conjoin; the personal layer resolves key → user → default,
    /// exactly one applies, and `unlimited` opts out of the default.
    #[test]
    fn ceiling_intersection_and_the_personal_ladder() {
        let org = body(None, Some(section(&["*"], &["github__delete_*"])));
        let team = body(None, Some(section(&["github__*"], &[])));
        let personal_body = body(None, Some(section(&["github__*"], &[])));
        let map = policies(&[
            ("org", org.clone()),
            ("team", team.clone()),
            ("p", personal_body.clone()),
        ]);

        // Both ceilings and the personal policy must permit.
        assert!(evaluate(
            map.get("org"),
            map.get("team"),
            map.get("p"),
            "github",
            "github__read"
        )
        .is_ok());
        // The org ceiling denies delete even though team and personal allow.
        assert_eq!(
            evaluate(
                map.get("org"),
                map.get("team"),
                map.get("p"),
                "github",
                "github__delete_repo"
            ),
            Err(DenialLayer::Org)
        );
        // The team ceiling bounds a personal policy that would allow more.
        let wider = body(None, Some(section(&["*"], &[])));
        assert_eq!(
            evaluate(
                map.get("org"),
                map.get("team"),
                Some(&wider),
                "gitlab",
                "gitlab__read"
            ),
            Err(DenialLayer::Team)
        );
        // The personal layer denies what the ceilings allow.
        let strict = body(None, Some(section(&["github__read"], &[])));
        assert_eq!(
            evaluate(
                map.get("org"),
                map.get("team"),
                Some(&strict),
                "github",
                "github__write"
            ),
            Err(DenialLayer::Personal)
        );
        // No policies at all: everything passes this gate.
        assert!(evaluate(None, None, None, "github", "github__delete_repo").is_ok());

        // The ladder: key beats user beats default; unlimited opts out.
        let default = body(None, Some(section(&["github__read"], &[])));
        let map = policies(&[
            ("key-pol", personal_body.clone()),
            ("user-pol", wider.clone()),
            ("default", default.clone()),
        ]);
        let (source, resolved) = personal(Some("key-pol"), Some("user-pol"), Some("default"), &map);
        assert_eq!(source, PersonalSource::Key);
        assert_eq!(resolved, map.get("key-pol"));
        let (source, resolved) = personal(None, Some("user-pol"), Some("default"), &map);
        assert_eq!(source, PersonalSource::User);
        assert_eq!(resolved, map.get("user-pol"));
        let (source, resolved) = personal(None, None, Some("default"), &map);
        assert_eq!(source, PersonalSource::Default);
        assert_eq!(resolved, map.get("default"));
        let (source, resolved) = personal(Some("unlimited"), None, Some("default"), &map);
        assert_eq!(source, PersonalSource::Unlimited);
        assert!(resolved.is_none());
        let (source, resolved) = personal(None, Some("unlimited"), Some("default"), &map);
        assert_eq!(source, PersonalSource::Unlimited);
        assert!(resolved.is_none());
        let (source, resolved) = personal(None, None, None, &map);
        assert_eq!(source, PersonalSource::None);
        assert!(resolved.is_none());
        // A dangling name enforces nothing and does not fall through.
        let (source, resolved) = personal(Some("ghost"), Some("user-pol"), Some("default"), &map);
        assert_eq!(source, PersonalSource::Key);
        assert!(resolved.is_none());
        // A ceiling's unlimited and dangling names enforce nothing too.
        assert!(ceiling(Some("unlimited"), &map).is_none());
        assert!(ceiling(Some("ghost"), &map).is_none());
        assert!(ceiling(None, &map).is_none());
    }

    /// The design's worked example: the team ceiling allows github__*, the
    /// scope default denies github__delete_*, and two maintainers' user
    /// records attach github-maintainer which does not deny. The maintainers
    /// can call delete tools, everyone else cannot, and the ceiling still
    /// bounds the maintainers.
    #[test]
    fn the_maintainer_worked_example() {
        let team_ceiling = body(None, Some(section(&["github__*"], &[])));
        let default = body(
            Some(section(&["github"], &[])),
            Some(section(&["github__*"], &["github__delete_*"])),
        );
        let maintainer = body(
            Some(section(&["github"], &[])),
            Some(section(&["github__*"], &[])),
        );
        let map = policies(&[
            ("team-ceiling", team_ceiling),
            ("default", default),
            ("github-maintainer", maintainer),
        ]);

        // A maintainer: the user attachment wins over the default.
        let (_, resolved) = personal(None, Some("github-maintainer"), Some("default"), &map);
        assert!(evaluate(
            None,
            map.get("team-ceiling"),
            resolved,
            "github",
            "github__delete_repo"
        )
        .is_ok());
        assert!(evaluate(
            None,
            map.get("team-ceiling"),
            resolved,
            "github",
            "github__read"
        )
        .is_ok());

        // Everyone else: the default denies delete.
        let (_, resolved) = personal(None, None, Some("default"), &map);
        assert_eq!(
            evaluate(
                None,
                map.get("team-ceiling"),
                resolved,
                "github",
                "github__delete_repo"
            ),
            Err(DenialLayer::Personal)
        );
        assert!(evaluate(
            None,
            map.get("team-ceiling"),
            resolved,
            "github",
            "github__read"
        )
        .is_ok());

        // The ceiling still bounds the maintainer: a tool outside github__*
        // is refused even though their personal policy allows everything.
        let (_, resolved) = personal(None, Some("github-maintainer"), Some("default"), &map);
        assert_eq!(
            evaluate(
                None,
                map.get("team-ceiling"),
                resolved,
                "gitlab",
                "gitlab__read"
            ),
            Err(DenialLayer::Team)
        );
    }

    #[test]
    fn validation_bounds_the_patterns() {
        assert!(body(None, None).validate().is_ok());
        assert!(body(None, Some(section(&["github__*"], &[])))
            .validate()
            .is_ok());
        let empty = body(None, Some(section(&[""], &[])));
        assert!(empty.validate().unwrap_err().contains("empty pattern"));
        let long = body(
            None,
            Some(section(&["x".repeat(MAX_PATTERN_CHARS + 1).as_str()], &[])),
        );
        assert!(long.validate().unwrap_err().contains("longer than"));
        let spaced = body(None, Some(section(&["github__ read"], &[])));
        assert!(spaced.validate().unwrap_err().contains("whitespace"));
        let many: Vec<String> = (0..=MAX_PATTERNS).map(|i| format!("p{i}")).collect();
        let too_many = body(
            None,
            Some(PatternSection {
                allow: many,
                deny: vec![],
            }),
        );
        assert!(too_many.validate().unwrap_err().contains("more than"));
        // The body rejects unknown fields: a typo is a 422, not a silent
        // no-op section.
        assert!(serde_json::from_str::<ToolAccessBody>(r#"{"toolz": {"allow": []}}"#).is_err());
        assert!(serde_json::from_str::<ToolAccessBody>(r#"{"tools": {"alow": []}}"#).is_err());
    }

    #[test]
    fn the_body_hash_is_stable_across_key_order() {
        let left = body(
            Some(section(&["github"], &[])),
            Some(section(&["github__*"], &["github__delete_*"])),
        );
        let right: ToolAccessBody = serde_json::from_str(
            r#"{"tools":{"deny":["github__delete_*"],"allow":["github__*"]},"servers":{"allow":["github"],"deny":[]}}"#,
        )
        .unwrap();
        assert_eq!(body_hash(&left), body_hash(&right));
        assert_ne!(body_hash(&left), body_hash(&body(None, None)));
        // Absent and empty sections are different bodies.
        assert_ne!(
            body_hash(&body(None, None)),
            body_hash(&body(None, Some(section(&[], &[]))))
        );
    }

    #[test]
    fn unmatched_patterns_warn_but_do_not_fail() {
        let b = body(
            Some(section(&["github", "ghost-server"], &[])),
            Some(section(
                &["github__read*", "github__ghost_*"],
                &["gitlab__*"],
            )),
        );
        let servers = vec!["github".to_owned(), "gitlab".to_owned()];
        let catalog = vec![
            ("github".to_owned(), "read".to_owned()),
            ("github".to_owned(), "write".to_owned()),
        ];
        let warnings = unmatched_patterns(&b, &servers, &catalog);
        assert_eq!(warnings.len(), 3);
        assert!(warnings.iter().any(|w| w.contains("ghost-server")));
        assert!(warnings.iter().any(|w| w.contains("github__ghost_*")));
        assert!(warnings.iter().any(|w| w.contains("gitlab__*")));
        // Everything matched: no warnings.
        let matched = body(
            Some(section(&["github"], &[])),
            Some(section(&["github__read"], &[])),
        );
        assert!(unmatched_patterns(&matched, &servers, &catalog).is_empty());
    }

    #[test]
    fn tool_groups_and_llm_tool_and_skill_policies_evaluate_correctly() {
        let org = ToolAccessBody {
            llm_tools: Some(section(&["*"], &["@shell"])),
            skills: Some(section(&["*"], &["deploy-*"])),
            llm_tool_mode: Some(LlmToolMode::Reject),
            arg_rules: vec![ToolArgRule {
                scope: ArgRuleScope::LlmTool,
                tool: "@file_write".into(),
                argument: "path".into(),
                pattern: r"^/etc/".into(),
                action: "block".into(),
            }],
            ..Default::default()
        };
        assert!(org.validate().is_ok());
        // @shell blocks bash, Bash, shell, run_command across coding agents.
        for shell_tool in [
            "bash",
            "Bash",
            "shell",
            "run_command",
            "execute_command",
            "local_shell",
        ] {
            assert_eq!(
                evaluate_llm_tool(Some(&org), None, None, shell_tool),
                Err(DenialLayer::Org),
                "{shell_tool}"
            );
        }
        assert!(evaluate_llm_tool(Some(&org), None, None, "read_file").is_ok());
        assert_eq!(
            evaluate_skill(Some(&org), None, None, "deploy-prod"),
            Err(DenialLayer::Org)
        );
        assert!(evaluate_skill(Some(&org), None, None, "code-review").is_ok());
        assert_eq!(
            effective_llm_tool_mode(Some(&org), None, None),
            LlmToolMode::Reject
        );
        // @file_write arg rule blocks /etc/passwd on Edit and write_file.
        let bad = serde_json::json!({ "path": "/etc/passwd" });
        let ok = serde_json::json!({ "path": "src/main.rs" });
        assert_eq!(
            evaluate_arg_rules(
                Some(&org),
                None,
                None,
                ArgRuleScope::LlmTool,
                "Edit",
                Some(&bad)
            ),
            Some((DenialLayer::Org, ArgAction::Block))
        );
        assert_eq!(
            evaluate_arg_rules(
                Some(&org),
                None,
                None,
                ArgRuleScope::LlmTool,
                "write_file",
                Some(&ok)
            ),
            None
        );
        // Missing/non-object arguments fail closed when a block rule targets the tool.
        assert_eq!(
            evaluate_arg_rules(Some(&org), None, None, ArgRuleScope::LlmTool, "Edit", None),
            Some((DenialLayer::Org, ArgAction::Block))
        );
        // Tool names with glob metacharacters (like `[`) must not bypass arg_rules.
        let wild = ToolAccessBody {
            arg_rules: vec![ToolArgRule {
                scope: ArgRuleScope::LlmTool,
                tool: "*".to_owned(),
                argument: "cmd".to_owned(),
                pattern: "rm".to_owned(),
                action: "block".to_owned(),
            }],
            ..Default::default()
        };
        assert_eq!(
            evaluate_arg_rules(
                Some(&wild),
                None,
                None,
                ArgRuleScope::LlmTool,
                "tool[0]",
                Some(&serde_json::json!({"cmd": "rm -rf /"}))
            ),
            Some((DenialLayer::Org, ArgAction::Block))
        );
    }

    #[test]
    fn server_patterns_do_not_expand_tool_group_aliases_and_tool_warnings_do() {
        let body = ToolAccessBody {
            servers: Some(section(&["*"], &["@shell"])),
            tools: Some(section(&["@git"], &[])),
            ..Default::default()
        };
        assert!(body.permits_server("bash"));
        let warnings = unmatched_patterns(
            &body,
            &["github".to_owned()],
            &[("github".to_owned(), "read".to_owned())],
        );
        assert!(
            !warnings.iter().any(|w| w.contains("@git")),
            "expected @git to match github__read without warning, got {warnings:?}"
        );
    }
}
