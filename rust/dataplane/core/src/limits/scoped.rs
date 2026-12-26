//! Limit policies on the request path.
//!
//! A policy is a database record ([`crate::policy`]) attached by name to a
//! key, a team, a team's members, a model, a provider, an MCP server or an
//! A2A agent. A request
//! must pass **every** applicable scope — a conjunction, not a precedence
//! rule — and, as everywhere else, the store returns the first failing check
//! in list order, so the caller's ordering decides which scope a client is
//! told about.
//!
//! Resolution per scope is explicit name → scope default → nothing, with two
//! traps that both mean "no policy" *and* suppress the default: the reserved
//! `unlimited` sentinel (the deliberate opt-out) and a name with no active
//! version (a draft-only or deactivated policy, which enforces nothing).

use std::collections::HashMap;

use super::store::{AsyncBucketStore, Check, Debit};

/// The reserved name that opts a scope out, including out of its default.
pub const UNLIMITED_POLICY: &str = "unlimited";

/// One policy's active version. Only the per-minute dimensions are read
/// here; `cost` and `period` belong to the windowed cost budgets.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct LimitPolicy {
    #[serde(default)]
    pub rpm: Option<i64>,
    #[serde(default)]
    pub tpm: Option<i64>,
    /// A soft per-minute ceiling on *successful* requests: verified against
    /// the debt earlier settlements left, consumed only when a response was
    /// relayed to its end ([`ScopedLimiter::record_success`]). A failed
    /// request costs nothing — the migration of the config
    /// `governance.model_rate_limits` `successful` cap, which this dimension
    /// replaces at every scope.
    #[serde(default)]
    pub successful_rpm: Option<i64>,
}

impl LimitPolicy {
    /// Whether any per-minute dimension this limiter enforces is set.
    fn has_rate(&self) -> bool {
        self.rpm.is_some() || self.tpm.is_some() || self.successful_rpm.is_some()
    }
}

/// A refusal: which scope's policy refused, on which dimension.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedLimitExceeded {
    /// `"member"` | `"team"` | `"org"` | `"model"` | `"provider"`, or the
    /// MCP/A2A scope the denial tag names.
    pub scope: String,
    /// `"rpm"` | `"tpm"` | `"successful_rpm"`.
    pub kind: String,
    pub retry_after: f64,
    /// The ceiling of the bucket that refused, for the response headers.
    pub limit: i64,
}

/// The tightest applicable bucket for one dimension, as a client sees it in
/// the `x-ratelimit-*` headers: the smallest remaining allowance, its ceiling
/// and the seconds until it refills to full.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Headroom {
    pub limit: i64,
    pub remaining: i64,
    pub reset_secs: u64,
    /// `"member"` | `"team"` | `"org"` | `"model"` — provenance, not sent as
    /// a header.
    pub scope: &'static str,
}

/// The request and token headroom for one caller across the scopes a `/v1`
/// request meets before dispatch.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RateHeadroom {
    pub requests: Option<Headroom>,
    pub tokens: Option<Headroom>,
}

/// What the caller attaches, lifted off the authenticated principal and the
/// dispatched model — never off client input.
#[derive(Debug, Clone, Default)]
pub struct Attachments<'a> {
    pub user_id: &'a str,
    pub team_id: &'a str,
    /// The key's org (`organizations.id`), empty when its team has none. The
    /// org bucket is `org:{id}`; an empty id is never a real org, so the
    /// scope resolves to no policy and the bucket is never touched.
    pub org_id: &'a str,
    pub team_policy: Option<&'a str>,
    pub member_policy: Option<&'a str>,
    /// The org scope (the outermost tenant ceiling). `None` when the key's
    /// team has no org, or the org names no policy.
    pub org_policy: Option<&'a str>,
}

/// The active policies, what each model and provider attaches, and the two
/// scope defaults — all read off the live snapshot.
#[derive(Debug, Default)]
pub struct PolicyCatalog {
    pub policies: HashMap<String, LimitPolicy>,
    pub by_model: HashMap<String, String>,
    pub by_provider: HashMap<String, String>,
    pub default_member: Option<String>,
    /// The active `budget` policies by name: the money windows a scope
    /// enforces. A budget policy is a template, so every naming entity gets
    /// these same windows over its own spend.
    pub budgets: HashMap<String, crate::policy::budget::BudgetBody>,
    /// Which model/alias and provider attaches which budget policy.
    pub budget_by_model: HashMap<String, String>,
    pub budget_by_provider: HashMap<String, String>,
    /// The global member-budget default (D9: defaults stay global).
    pub default_member_budget: Option<String>,
}

impl PolicyCatalog {
    /// The budget policy a team or org names, or `None`. These scopes have
    /// no default: only an explicit attachment applies.
    pub fn budget(&self, name: Option<&str>) -> Option<&crate::policy::budget::BudgetBody> {
        name.filter(|name| *name != UNLIMITED_POLICY)
            .and_then(|name| self.budgets.get(name))
    }

    /// A team member's budget: the team's member policy, else the global
    /// member-budget default, else nothing. `unlimited` on the team opts its
    /// members out of the default, and a name without an active version
    /// enforces nothing and does not fall back — the rate ladder's rules.
    pub fn member_budget(
        &self,
        team_names: Option<&str>,
    ) -> Option<&crate::policy::budget::BudgetBody> {
        match team_names {
            None => self
                .default_member_budget
                .as_deref()
                .and_then(|name| self.budgets.get(name)),
            Some(UNLIMITED_POLICY) => None,
            Some(name) => self.budgets.get(name),
        }
    }

    pub fn budget_for_model(&self, model: &str) -> Option<&crate::policy::budget::BudgetBody> {
        self.budget_by_model
            .get(model)
            .and_then(|name| self.budgets.get(name))
    }

    pub fn budget_for_provider(
        &self,
        provider_id: &str,
    ) -> Option<&crate::policy::budget::BudgetBody> {
        self.budget_by_provider
            .get(provider_id)
            .and_then(|name| self.budgets.get(name))
    }
}

impl PolicyCatalog {
    /// `_resolve`: an explicit name wins, `None` inherits the scope default,
    /// and both `unlimited` and a dangling name mean no policy at all.
    fn resolve(&self, name: Option<&str>, default: Option<&str>) -> Option<&LimitPolicy> {
        match name {
            None => default.and_then(|d| self.policies.get(d)),
            Some(UNLIMITED_POLICY) => None,
            Some(name) => self.policies.get(name),
        }
    }

    fn member_policy(&self, attached: Option<&str>) -> Option<&LimitPolicy> {
        self.resolve(attached, self.default_member.as_deref())
    }

    /// The org scope has no default either: a deployment-wide default would
    /// have to be per-org to be meaningful, and there is none yet. `None`
    /// when the caller's team has no org: an empty id would mint one `org:`
    /// bucket shared by every org-less team.
    fn org_policy(&self, org_id: &str, attached: Option<&str>) -> Option<&LimitPolicy> {
        if org_id.is_empty() {
            return None;
        }
        attached
            .filter(|name| *name != UNLIMITED_POLICY)
            .and_then(|name| self.policies.get(name))
    }

    /// The team scope has no default: a team with no attachment is
    /// unrestricted, and a dangling name resolves to nothing.
    fn team_policy(&self, attached: Option<&str>) -> Option<&LimitPolicy> {
        attached
            .filter(|name| *name != UNLIMITED_POLICY)
            .and_then(|name| self.policies.get(name))
    }

    fn model_policy(&self, model: &str) -> Option<&LimitPolicy> {
        self.by_model
            .get(model)
            .and_then(|name| self.policies.get(name))
    }

    fn provider_policy(&self, provider_id: &str) -> Option<&LimitPolicy> {
        self.by_provider
            .get(provider_id)
            .and_then(|name| self.policies.get(name))
    }
}

pub struct ScopedLimiter {
    store: Box<dyn AsyncBucketStore>,
}

/// One scope's checks: TPM before RPM, the gateway's order within a scope.
/// `reserve` is the request's token estimate, taken out of the TPM bucket now
/// and corrected at settlement.
fn policy_checks(
    scope: &str,
    sid: &str,
    policy: &LimitPolicy,
    reserve: i64,
    checks: &mut Vec<Check>,
) {
    if let Some(tpm) = policy.tpm {
        checks.push(Check::reserving(
            format!("{sid}:tpm"),
            tpm,
            format!("{scope}:tpm"),
            reserve,
        ));
    }
    if let Some(rpm) = policy.rpm {
        checks.push(Check::hard(
            format!("{sid}:rpm"),
            rpm,
            format!("{scope}:rpm"),
        ));
    }
    // Soft, like the model `successful` ceiling it migrated from: verified
    // against the debt earlier settlements left, consumed on a 2xx only. The
    // hard `rpm` above keeps denial precedence over it, as `total` had over
    // `successful` in the config ceilings.
    if let Some(successful) = policy.successful_rpm {
        checks.push(Check::soft(
            format!("{sid}:successful_rpm"),
            successful,
            format!("{scope}:successful_rpm"),
        ));
    }
}

/// What `check_upstream` needs to know about the routed target: its id and
/// the tag prefix (`"mcp"` / `"a2a"`) plus the denial's scope label. The
/// dimension is always `rpm`: a cap on one MCP server or A2A agent is a rate
/// policy, and `rpm` there means "calls to this upstream, across every
/// caller".
pub struct Upstream<'a> {
    pub id: &'a str,
    pub prefix: &'a str,
    pub scope: &'a str,
}

impl ScopedLimiter {
    pub fn new(store: Box<dyn AsyncBucketStore>) -> Self {
        Self { store }
    }

    /// The named-policy A2A ceilings: the member, the team and the org, in one atomic batch — the *same* `rpm` buckets a `/v1`
    /// request spends, because one counter counts every metered request.
    /// `check_upstream` is the per-agent cap, applied after routing so it
    /// counts calls to that agent across every key.
    pub async fn check_a2a(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
    ) -> Result<(), ScopedLimitExceeded> {
        self.check_call(catalog, attached).await
    }

    pub async fn check_mcp(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
    ) -> Result<(), ScopedLimitExceeded> {
        self.check_call(catalog, attached).await
    }

    /// One upstream's own ceiling, shared by every key that reaches it: the
    /// policy the server/agent attaches, read as `rpm` ("calls to this
    /// upstream, across all callers").
    pub async fn check_upstream(
        &self,
        policy: Option<&LimitPolicy>,
        upstream: Upstream<'_>,
    ) -> Result<(), ScopedLimitExceeded> {
        let Upstream { id, prefix, scope } = upstream;
        let mut checks = Vec::new();
        if let Some(limit) = policy.and_then(|policy| policy.rpm) {
            checks.push(Check::hard(
                format!("{prefix}:{id}:rpm"),
                limit,
                format!("{scope}:rpm"),
            ));
        }
        self.admit_calls(checks).await
    }

    /// The tool-call and agent-send half: the same `rpm` bucket and tag a
    /// `/v1` request spends, so MCP and A2A cannot dig into capacity the
    /// request path would have to share anyway.
    async fn check_call(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
    ) -> Result<(), ScopedLimitExceeded> {
        let mut checks = Vec::new();
        for (scope, bucket, policy) in [
            (
                "member",
                format!("member:{}:{}", attached.user_id, attached.team_id),
                catalog.member_policy(attached.member_policy),
            ),
            (
                "team",
                format!("team:{}", attached.team_id),
                catalog.team_policy(attached.team_policy),
            ),
            (
                "org",
                format!("org:{}", attached.org_id),
                catalog.org_policy(attached.org_id, attached.org_policy),
            ),
        ] {
            if let Some(limit) = policy.and_then(|policy| policy.rpm) {
                checks.push(Check::hard(
                    format!("{bucket}:rpm"),
                    limit,
                    format!("{scope}:rpm"),
                ));
            }
        }
        self.admit_calls(checks).await
    }

    /// Hard `rpm` check for `/v1/messages/count_tokens`: enforces member,
    /// team, org and model RPM ceilings without consuming TPM tokens.
    pub async fn check_count_tokens(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
        model: &str,
    ) -> Result<(), ScopedLimitExceeded> {
        let mut checks = Vec::new();
        for (scope, bucket, policy) in [
            (
                "member",
                format!("member:{}:{}", attached.user_id, attached.team_id),
                catalog.member_policy(attached.member_policy),
            ),
            (
                "team",
                format!("team:{}", attached.team_id),
                catalog.team_policy(attached.team_policy),
            ),
            (
                "org",
                format!("org:{}", attached.org_id),
                catalog.org_policy(attached.org_id, attached.org_policy),
            ),
            (
                "model",
                format!("model:{model}"),
                catalog.model_policy(model),
            ),
        ] {
            if let Some(limit) = policy.and_then(|policy| policy.rpm) {
                checks.push(Check::hard(
                    format!("{bucket}:rpm"),
                    limit,
                    format!("{scope}:rpm"),
                ));
            }
        }
        self.admit_calls(checks).await
    }

    /// Hard `rpm` check for a provider target without consuming TPM tokens
    /// (used by `/v1/messages/count_tokens` before forwarding upstream).
    pub async fn check_provider_rpm(
        &self,
        catalog: &PolicyCatalog,
        provider_id: &str,
    ) -> Result<(), ScopedLimitExceeded> {
        let mut checks = Vec::new();
        if let Some(limit) = catalog
            .provider_policy(provider_id)
            .and_then(|policy| policy.rpm)
        {
            checks.push(Check::hard(
                format!("provider:{provider_id}:rpm"),
                limit,
                "provider:rpm".to_owned(),
            ));
        }
        self.admit_calls(checks).await
    }

    async fn admit_calls(&self, checks: Vec<Check>) -> Result<(), ScopedLimitExceeded> {
        if checks.is_empty() {
            return Ok(());
        }
        self.admit(&checks).await
    }

    /// The pre-dispatch check across the member, team, org and model scopes,
    /// in that order. A key carries no limits of its own (D4).
    pub async fn check(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
        model: &str,
        reserve: i64,
    ) -> Result<(), ScopedLimitExceeded> {
        let member = catalog.member_policy(attached.member_policy);
        let team = catalog.team_policy(attached.team_policy);
        let org = catalog.org_policy(attached.org_id, attached.org_policy);
        let model_policy = catalog.model_policy(model);
        if [member, team, org, model_policy]
            .iter()
            .all(|p| p.is_none_or(|policy| !policy.has_rate()))
        {
            return Ok(());
        }

        let mut checks = Vec::new();
        if let Some(policy) = member {
            // Per (user, team): a member's allowance is theirs, however many
            // keys they mint.
            let sid = format!("member:{}:{}", attached.user_id, attached.team_id);
            policy_checks("member", &sid, policy, reserve, &mut checks);
        }
        if let Some(policy) = team {
            policy_checks(
                "team",
                &format!("team:{}", attached.team_id),
                policy,
                reserve,
                &mut checks,
            );
        }
        if let Some(policy) = org {
            policy_checks(
                "org",
                &format!("org:{}", attached.org_id),
                policy,
                reserve,
                &mut checks,
            );
        }
        if let Some(policy) = model_policy {
            policy_checks(
                "model",
                &format!("model:{model}"),
                policy,
                reserve,
                &mut checks,
            );
        }
        self.admit(&checks).await
    }

    /// The provider scope, checked inside the dispatch loop once a candidate
    /// is chosen (the gateway's `check_provider`).
    pub async fn check_provider(
        &self,
        catalog: &PolicyCatalog,
        provider_id: &str,
        reserve: i64,
    ) -> Result<(), ScopedLimitExceeded> {
        let Some(policy) = catalog.provider_policy(provider_id) else {
            return Ok(());
        };
        if !policy.has_rate() {
            return Ok(());
        }
        let mut checks = Vec::new();
        policy_checks(
            "provider",
            &format!("provider:{provider_id}"),
            policy,
            reserve,
            &mut checks,
        );
        self.admit(&checks).await
    }

    async fn admit(&self, checks: &[Check]) -> Result<(), ScopedLimitExceeded> {
        match self.store.admit(checks).await {
            None => Ok(()),
            Some(denial) => {
                let (scope, kind) = denial
                    .tag
                    .split_once(':')
                    .map(|(s, k)| (s.to_owned(), k.to_owned()))
                    .unwrap_or((denial.tag.clone(), String::new()));
                Err(ScopedLimitExceeded {
                    scope,
                    kind,
                    retry_after: denial.retry_after,
                    limit: denial.limit,
                })
            }
        }
    }

    /// The refilled allowance right now for the member, team, org and model
    /// scopes, without consuming. `None` when no rate policy applies or the
    /// store cannot answer — response headers are best-effort.
    pub async fn headroom(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
        model: &str,
    ) -> Option<RateHeadroom> {
        let mut buckets: Vec<(String, i64)> = Vec::new();
        let mut specs: Vec<(&'static str, &'static str, usize)> = Vec::new();
        let mut push = |scope: &'static str, sid: String, policy: Option<&LimitPolicy>| {
            let Some(policy) = policy else { return };
            if let Some(rpm) = policy.rpm {
                buckets.push((format!("{sid}:rpm"), rpm));
                specs.push(("requests", scope, buckets.len() - 1));
            }
            if let Some(tpm) = policy.tpm {
                buckets.push((format!("{sid}:tpm"), tpm));
                specs.push(("tokens", scope, buckets.len() - 1));
            }
        };
        push(
            "member",
            format!("member:{}:{}", attached.user_id, attached.team_id),
            catalog.member_policy(attached.member_policy),
        );
        push(
            "team",
            format!("team:{}", attached.team_id),
            catalog.team_policy(attached.team_policy),
        );
        push(
            "org",
            format!("org:{}", attached.org_id),
            catalog.org_policy(attached.org_id, attached.org_policy),
        );
        push(
            "model",
            format!("model:{model}"),
            catalog.model_policy(model),
        );
        if buckets.is_empty() {
            return None;
        }
        let levels = self.store.peek(&buckets).await.ok()?;
        let choose = |dimension: &str| -> Option<Headroom> {
            let mut best: Option<(&'static str, i64, f64)> = None;
            for (dim, scope, index) in &specs {
                if *dim != dimension {
                    continue;
                }
                let limit = buckets[*index].1;
                let level = levels.get(*index).copied().unwrap_or(0.0);
                if best.is_none_or(|(_, _, tightest)| level < tightest) {
                    best = Some((scope, limit, level));
                }
            }
            best.map(|(scope, limit, level)| {
                let remaining = if limit <= 0 {
                    0
                } else {
                    level.max(0.0).floor().min(limit as f64) as i64
                };
                // Continuous refill: from debt at the clamp (-limit) to full
                // takes at most two minutes.
                let reset = if limit <= 0 {
                    60.0
                } else {
                    ((limit as f64 - level).max(0.0) * 60.0 / limit as f64).min(120.0)
                };
                Headroom {
                    limit,
                    remaining,
                    reset_secs: reset.ceil() as u64,
                    scope,
                }
            })
        };
        Some(RateHeadroom {
            requests: choose("requests"),
            tokens: choose("tokens"),
        })
    }

    /// Settle every scope's TPM after the response with the correction to
    /// what admission reserved (`(actual - reserve).max(0)`: a generous
    /// estimate is not refunded; the caller computes it). Order: member,
    /// team, org, provider, model — a key carries no limits of its own, and
    /// the provider scope, checked apart in `check_provider`, settles here.
    pub async fn record_tokens(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
        model: &str,
        provider_id: Option<&str>,
        tokens: i64,
    ) {
        if tokens == 0 {
            return;
        }
        let mut debits = Vec::new();
        let mut push = |policy: Option<&LimitPolicy>, sid: String| {
            if let Some(tpm) = policy.and_then(|p| p.tpm) {
                debits.push(Debit {
                    scope_id: format!("{sid}:tpm"),
                    limit: tpm,
                    amount: tokens as f64,
                });
            }
        };
        push(
            catalog.member_policy(attached.member_policy),
            format!("member:{}:{}", attached.user_id, attached.team_id),
        );
        push(
            catalog.team_policy(attached.team_policy),
            format!("team:{}", attached.team_id),
        );
        push(
            catalog.org_policy(attached.org_id, attached.org_policy),
            format!("org:{}", attached.org_id),
        );
        if let Some(provider_id) = provider_id {
            push(
                catalog.provider_policy(provider_id),
                format!("provider:{provider_id}"),
            );
        }
        push(catalog.model_policy(model), format!("model:{model}"));
        if !debits.is_empty() {
            // Fire and forget, like the key/team settlement above.
            let _ = self.store.spend(&debits).await;
        }
    }

    /// Settle every scope's `successful_rpm` after a response was relayed to
    /// its end, one request each. A soft ceiling is check-only at admission,
    /// so this is where the debt is taken; the same fire-and-forget as the
    /// token settlement. Order is `record_tokens`'s: member, team, org,
    /// provider, model.
    pub async fn record_success(
        &self,
        catalog: &PolicyCatalog,
        attached: &Attachments<'_>,
        model: &str,
        provider_id: Option<&str>,
    ) {
        let mut debits = Vec::new();
        let mut push = |policy: Option<&LimitPolicy>, sid: String| {
            if let Some(successful) = policy.and_then(|p| p.successful_rpm) {
                debits.push(Debit {
                    scope_id: format!("{sid}:successful_rpm"),
                    limit: successful,
                    amount: 1.0,
                });
            }
        };
        push(
            catalog.member_policy(attached.member_policy),
            format!("member:{}:{}", attached.user_id, attached.team_id),
        );
        push(
            catalog.team_policy(attached.team_policy),
            format!("team:{}", attached.team_id),
        );
        push(
            catalog.org_policy(attached.org_id, attached.org_policy),
            format!("org:{}", attached.org_id),
        );
        if let Some(provider_id) = provider_id {
            push(
                catalog.provider_policy(provider_id),
                format!("provider:{provider_id}"),
            );
        }
        push(catalog.model_policy(model), format!("model:{model}"));
        if !debits.is_empty() {
            let _ = self.store.spend(&debits).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::store::MemoryBucketStore;

    fn catalog(policy: LimitPolicy) -> PolicyCatalog {
        PolicyCatalog {
            policies: HashMap::from([("provider-policy".to_owned(), policy)]),
            by_provider: HashMap::from([
                ("provider-a".to_owned(), "provider-policy".to_owned()),
                ("provider-b".to_owned(), "provider-policy".to_owned()),
            ]),
            ..PolicyCatalog::default()
        }
    }

    fn limiter() -> ScopedLimiter {
        ScopedLimiter::new(Box::new(MemoryBucketStore::new()))
    }

    #[tokio::test]
    async fn headroom_reports_the_tightest_request_and_token_scopes() {
        let catalog = PolicyCatalog {
            policies: HashMap::from([
                (
                    "member-policy".to_owned(),
                    LimitPolicy {
                        rpm: Some(10),
                        tpm: Some(100),
                        ..LimitPolicy::default()
                    },
                ),
                (
                    "team-policy".to_owned(),
                    LimitPolicy {
                        rpm: Some(100),
                        tpm: Some(20),
                        ..LimitPolicy::default()
                    },
                ),
            ]),
            ..PolicyCatalog::default()
        };
        let limiter = limiter();
        let attached = Attachments {
            user_id: "u",
            team_id: "t",
            member_policy: Some("member-policy"),
            team_policy: Some("team-policy"),
            ..Attachments::default()
        };
        limiter
            .check(&catalog, &attached, "m", 5)
            .await
            .expect("first request is admitted");
        let headroom = limiter
            .headroom(&catalog, &attached, "m")
            .await
            .expect("rate headroom");
        let requests = headroom.requests.expect("requests headroom");
        assert_eq!(requests.scope, "member");
        assert_eq!(requests.limit, 10);
        assert_eq!(requests.remaining, 9);
        let tokens = headroom.tokens.expect("tokens headroom");
        assert_eq!(tokens.scope, "team");
        assert_eq!(tokens.limit, 20);
        assert_eq!(tokens.remaining, 15);
        assert!(tokens.reset_secs > 0);
    }

    #[tokio::test]
    async fn provider_rpm_is_scoped_by_provider_id() {
        let catalog = catalog(LimitPolicy {
            rpm: Some(1),
            ..LimitPolicy::default()
        });
        let limiter = limiter();

        assert_eq!(
            limiter.check_provider(&catalog, "provider-a", 0).await,
            Ok(())
        );
        let denial = limiter
            .check_provider(&catalog, "provider-a", 0)
            .await
            .expect_err("the second request must exhaust provider-a");
        assert_eq!(denial.scope, "provider");
        assert_eq!(denial.kind, "rpm");
        assert!(denial.retry_after > 59.0);
        assert_eq!(
            limiter.check_provider(&catalog, "provider-b", 0).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn provider_tpm_is_settled_only_for_the_selected_provider() {
        let catalog = catalog(LimitPolicy {
            tpm: Some(100),
            ..LimitPolicy::default()
        });
        let limiter = limiter();
        let attached = Attachments::default();

        limiter
            .record_tokens(&catalog, &attached, "model", Some("provider-b"), 150)
            .await;

        assert_eq!(
            limiter.check_provider(&catalog, "provider-a", 0).await,
            Ok(())
        );
        let denial = limiter
            .check_provider(&catalog, "provider-b", 0)
            .await
            .expect_err("selected provider must carry the token debt");
        assert_eq!(denial.scope, "provider");
        assert_eq!(denial.kind, "tpm");
        assert!(denial.retry_after > 0.0);
    }

    #[tokio::test]
    async fn a_dimensionless_provider_policy_does_not_touch_rate_buckets() {
        let catalog = catalog(LimitPolicy::default());
        let limiter = limiter();

        assert_eq!(
            limiter.check_provider(&catalog, "provider-a", 0).await,
            Ok(())
        );
        assert_eq!(
            limiter.check_provider(&catalog, "provider-a", 0).await,
            Ok(())
        );
    }

    fn model_catalog(policy: LimitPolicy) -> PolicyCatalog {
        PolicyCatalog {
            policies: HashMap::from([("m-policy".to_owned(), policy)]),
            by_model: HashMap::from([("m".to_owned(), "m-policy".to_owned())]),
            ..PolicyCatalog::default()
        }
    }

    /// The successful ceiling is check-only at admission and settles one debt
    /// per relayed 2xx — the `model_rate_limits` `successful` semantics,
    /// carried over unchanged.
    #[tokio::test]
    async fn a_successful_ceiling_settles_on_a_2xx_and_not_on_a_failure() {
        let catalog = model_catalog(LimitPolicy {
            successful_rpm: Some(1),
            ..LimitPolicy::default()
        });
        let limiter = limiter();
        let attached = Attachments::default();

        limiter
            .check(&catalog, &attached, "m", 0)
            .await
            .expect("entry is free");
        limiter
            .check(&catalog, &attached, "m", 0)
            .await
            .expect("still free: nothing settled a debt yet");

        limiter.record_success(&catalog, &attached, "m", None).await;
        let denial = limiter
            .check(&catalog, &attached, "m", 0)
            .await
            .expect_err("the settled debt exceeds the ceiling");
        assert_eq!(denial.scope, "model");
        assert_eq!(denial.kind, "successful_rpm");
    }

    /// The org scope is one more conjunction member: its own bucket, its own
    /// scope tag, and it gates MCP/A2A traffic like every request scope.
    #[tokio::test]
    async fn the_org_scope_is_enforced_and_bucketed_per_org() {
        let catalog = PolicyCatalog {
            policies: HashMap::from([(
                "org-policy".to_owned(),
                LimitPolicy {
                    rpm: Some(1),
                    ..LimitPolicy::default()
                },
            )]),
            ..PolicyCatalog::default()
        };
        let limiter = limiter();
        let attached = |org: &'static str| Attachments {
            org_id: org,
            org_policy: Some("org-policy"),
            ..Attachments::default()
        };

        // A `/v1` request spends the org's rpm bucket...
        limiter
            .check(&catalog, &attached("org-a"), "m", 0)
            .await
            .expect("first request is free");
        let denial = limiter
            .check(&catalog, &attached("org-a"), "m", 0)
            .await
            .expect_err("the second request exhausts the org ceiling");
        assert_eq!(denial.scope, "org");
        assert_eq!(denial.kind, "rpm");
        // ...and is per org: another org has its own bucket.
        limiter
            .check(&catalog, &attached("org-b"), "m", 0)
            .await
            .expect("another org has its own capacity");

        // An MCP tool call checks the same scope through `mcp_rpm`, with the
        // MCP scope tag, so a tool-heavy caller cannot bypass the org.
        let call = limiter.check_mcp(&catalog, &attached("org-c")).await;
        assert_eq!(call, Ok(()));
        let denial = limiter
            .check_mcp(&catalog, &attached("org-c"))
            .await
            .expect_err("the org rpm ceiling applies to tool calls too");
        assert_eq!(denial.scope, "org");
        // One counter: a tool call is an rpm, not a separate dimension.
        assert_eq!(denial.kind, "rpm");
    }

    /// Without an org (a team with no `org_id`) the scope resolves to nothing,
    /// even if an org policy name is somehow attached: the empty id must never
    /// mint an `org:` bucket shared by every org-less team.
    #[tokio::test]
    async fn an_orgless_caller_has_no_org_ceiling() {
        let catalog = PolicyCatalog {
            policies: HashMap::from([(
                "org-policy".to_owned(),
                LimitPolicy {
                    rpm: Some(0),
                    ..LimitPolicy::default()
                },
            )]),
            ..PolicyCatalog::default()
        };
        let limiter = limiter();
        let attached = Attachments {
            org_id: "",
            org_policy: Some("org-policy"),
            ..Attachments::default()
        };
        for _ in 0..3 {
            limiter
                .check(&catalog, &attached, "m", 0)
                .await
                .expect("an org-less caller is not capped by an org policy");
        }
    }

    /// The hard `rpm` keeps denial precedence over the soft successful
    /// ceiling, as `total` had over `successful` in the config ceilings.
    #[tokio::test]
    async fn a_hard_rpm_denial_shadows_the_successful_ceiling() {
        let catalog = model_catalog(LimitPolicy {
            rpm: Some(1),
            successful_rpm: Some(1),
            ..LimitPolicy::default()
        });
        let limiter = limiter();
        let attached = Attachments::default();

        limiter
            .check(&catalog, &attached, "m", 0)
            .await
            .expect("first");
        limiter.record_success(&catalog, &attached, "m", None).await;
        let denial = limiter
            .check(&catalog, &attached, "m", 0)
            .await
            .expect_err("both are exhausted");
        assert_eq!(denial.kind, "rpm");
    }
}
