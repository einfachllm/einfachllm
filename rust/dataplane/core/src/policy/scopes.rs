//! Which dimensions of a rate policy a scope actually enforces.
//!
//! One policy kind serves eight attachment scopes, but not every scope reads
//! every dimension. Proven against the enforcement code
//! ([`crate::limits::scoped::ScopedLimiter`]):
//!
//! - **key, team member, team, org, model, provider** read `rpm`, `tpm` and
//!   `successful_rpm`. Since the rate unify `rpm` counts every metered
//!   request — `/v1`, MCP `tools/call` and A2A sends share one counter.
//! - **MCP server, A2A agent** read only `rpm`: calls to *that upstream*,
//!   across every caller. Tokens and successful requests describe LLM
//!   traffic, which an upstream never serves.
//!
//! Money is not a rate dimension any more: it lives in `budget` policies
//! ([`super::budget`]), so a rate policy cannot carry a ceiling a scope
//! silently ignores. What is left to refuse is a `tpm`- or
//! `successful_rpm`-only policy on an upstream, which enforces nothing there:
//! [`check_attachment`] refuses it and names what the scope reads.

use crate::textfmt::quote;

use super::LimitBody;

/// An entity a rate policy can be attached to.
///
/// The order is the order the impact view and the docs list them in; it is
/// not an enforcement order (there is none: every applicable scope must
/// pass, and the tightest wins).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttachScope {
    Key,
    Member,
    Team,
    Org,
    Model,
    Provider,
    McpServer,
    A2aAgent,
}

impl AttachScope {
    /// Every scope, in the order [`check_attachment`] messages and the
    /// documentation list them.
    pub const ALL: [AttachScope; 8] = [
        AttachScope::Key,
        AttachScope::Member,
        AttachScope::Team,
        AttachScope::Org,
        AttachScope::Model,
        AttachScope::Provider,
        AttachScope::McpServer,
        AttachScope::A2aAgent,
    ];

    /// The label a message uses: "an MCP server", not "a entity".
    pub fn label(self) -> &'static str {
        match self {
            AttachScope::Key => "a key",
            AttachScope::Member => "a team member",
            AttachScope::Team => "a team",
            AttachScope::Org => "an organization",
            AttachScope::Model => "a model",
            AttachScope::Provider => "a provider",
            AttachScope::McpServer => "an MCP server",
            AttachScope::A2aAgent => "an A2A agent",
        }
    }

    /// The dimensions this scope enforces, in `validate_body`'s order.
    ///
    /// Since the rate unify there is **one counter**: `rpm` counts every
    /// metered request — `/v1`, MCP `tools/call` and A2A sends — so every
    /// request scope reads the same three dimensions, and an MCP server or
    /// A2A agent reads `rpm` too (there it means "calls to this upstream,
    /// across all callers"). `tpm` and `successful_rpm` describe LLM traffic
    /// only, so the two upstream scopes ignore them.
    pub fn dimensions(self) -> &'static [&'static str] {
        match self {
            AttachScope::Key
            | AttachScope::Member
            | AttachScope::Team
            | AttachScope::Org
            | AttachScope::Model
            | AttachScope::Provider => &["rpm", "tpm", "successful_rpm"],
            AttachScope::McpServer | AttachScope::A2aAgent => &["rpm"],
        }
    }

    /// The scope an impact row names (`policy_impact`), so a warning about an
    /// existing attachment and a refusal at attach time speak the same
    /// vocabulary. An `alias` is a model scope; an unknown label yields
    /// `None` and the caller warns nothing about it.
    pub fn from_impact_scope(scope: &str) -> Option<AttachScope> {
        match scope {
            "key" => Some(AttachScope::Key),
            "member" => Some(AttachScope::Member),
            "team" => Some(AttachScope::Team),
            "org" => Some(AttachScope::Org),
            "model" | "alias" => Some(AttachScope::Model),
            "provider" => Some(AttachScope::Provider),
            "mcp_server" => Some(AttachScope::McpServer),
            "a2a_agent" => Some(AttachScope::A2aAgent),
            _ => None,
        }
    }
}

impl LimitBody {
    /// Every dimension the body sets, in `validate_body`'s order. `period`
    /// travels with `cost` and is not reported on its own.
    pub fn set_dimensions(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (name, set) in [
            ("rpm", self.rpm.is_some()),
            ("tpm", self.tpm.is_some()),
            ("successful_rpm", self.successful_rpm.is_some()),
        ] {
            if set {
                out.push(name);
            }
        }
        out
    }
}

/// A body in terms of one attachment scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fit {
    /// Every dimension the body sets.
    pub set: Vec<&'static str>,
    /// The dimensions this scope enforces.
    pub enforced: Vec<&'static str>,
    /// The dimensions the body sets that this scope never reads.
    pub ignored: Vec<&'static str>,
}

impl Fit {
    /// Whether the attachment enforces anything at all.
    pub fn enforces_anything(&self) -> bool {
        !self.enforced.is_empty()
    }
}

/// Split a body into the dimensions `scope` enforces and those it ignores.
pub fn fit(body: &LimitBody, scope: AttachScope) -> Fit {
    let set = body.set_dimensions();
    let supported = scope.dimensions();
    let (enforced, ignored) = set
        .iter()
        .partition::<Vec<_>, _>(|dimension| supported.contains(dimension));
    Fit {
        enforced: enforced.into_iter().copied().collect(),
        ignored: ignored.into_iter().copied().collect(),
        set,
    }
}

/// Whether a rate policy may be attached at `scope`, and what it ignores
/// there.
///
/// `Ok(warnings)` admits the attachment; the warnings name every dimension
/// the scope does not read, so the admin learns that part of the policy is
/// inert instead of assuming it bounds something. `Err(message)` refuses an
/// attachment that would enforce nothing — today's silent no-op.
///
/// The caller passes the policy name for the message only; a body with no
/// dimension at all never reaches here ([`super::validate_body`] refuses it
/// first).
pub fn check_attachment(
    policy: &str,
    body: &LimitBody,
    scope: AttachScope,
) -> Result<Vec<String>, String> {
    let fit = fit(body, scope);
    if !fit.enforces_anything() {
        let sets = fit.set.join(", ");
        let reads = scope.dimensions().join(", ");
        // Only an upstream can be inert now, and only for the LLM-only
        // dimensions: the fix is always a request scope, or `rpm`.
        let alternative = "attach it to a team member, a team, an org, a model or a provider, \
             or set rpm for a cap on this upstream";
        return Err(format!(
            "limit policy {} sets {sets}, none of which {} enforces: {} reads {reads} — {alternative}",
            quote(policy),
            scope.label(),
            scope.label(),
        ));
    }
    Ok(fit
        .ignored
        .iter()
        .map(|dimension| {
            format!(
                "limit policy {}: {dimension} is ignored on {} ({} reads {})",
                quote(policy),
                scope.label(),
                scope.label(),
                scope.dimensions().join(", ")
            )
        })
        .collect())
}

/// The warnings for one already-attached entity, keyed by the impact view's
/// scope label (`key`, `member`, `team`, `model`, `alias`, `provider`,
/// `mcp_server`, `a2a_agent`).
///
/// [`check_attachment`] decides whether a *new* attachment is admissible;
/// this reports the ones that already exist, for the impact/publish views an
/// admin reads when auditing a policy. An attachment that enforces nothing
/// there gets one warning naming that, rather than one per inert dimension.
pub fn warnings_for_attachment(policy: &str, body: &LimitBody, impact_scope: &str) -> Vec<String> {
    let Some(scope) = AttachScope::from_impact_scope(impact_scope) else {
        return Vec::new();
    };
    let fit = fit(body, scope);
    if fit.set.is_empty() || fit.enforces_anything() {
        return check_attachment(policy, body, scope).unwrap_or_default();
    }
    vec![format!(
        "limit policy {} enforces nothing on {}: it sets {}, and {} reads {}",
        quote(policy),
        scope.label(),
        fit.set.join(", "),
        scope.label(),
        scope.dimensions().join(", ")
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpm() -> LimitBody {
        LimitBody {
            rpm: Some(5),
            ..LimitBody::default()
        }
    }

    #[test]
    fn each_scope_reads_the_dimensions_the_limiter_reads() {
        // Since the rate unify there is one counter: every request scope
        // reads the same four dimensions, and an MCP server or A2A agent
        // reads `rpm` alone (calls to that upstream, across all callers).
        for scope in [
            AttachScope::Key,
            AttachScope::Member,
            AttachScope::Team,
            AttachScope::Org,
            AttachScope::Model,
            AttachScope::Provider,
        ] {
            assert_eq!(scope.dimensions(), &["rpm", "tpm", "successful_rpm"]);
        }
        for scope in [AttachScope::McpServer, AttachScope::A2aAgent] {
            assert_eq!(scope.dimensions(), &["rpm"]);
        }
    }

    #[test]
    fn a_fully_applicable_policy_is_clean() {
        // `rpm` is the one dimension every scope reads (a tool upstream's
        // "calls to me"), so an rpm-only policy attaches anywhere.
        for scope in AttachScope::ALL {
            assert_eq!(
                check_attachment("p", &rpm(), scope),
                Ok(Vec::new()),
                "{scope:?}"
            );
        }
        // A request scope reads the LLM-only dimensions as well.
        let all = LimitBody {
            rpm: Some(5),
            tpm: Some(10),
            successful_rpm: Some(3),
            ..LimitBody::default()
        };
        for scope in [
            AttachScope::Key,
            AttachScope::Member,
            AttachScope::Team,
            AttachScope::Org,
            AttachScope::Model,
            AttachScope::Provider,
        ] {
            assert_eq!(
                check_attachment("p", &all, scope),
                Ok(Vec::new()),
                "{scope:?}"
            );
        }
    }

    #[test]
    fn an_inert_attachment_is_refused() {
        // And `tpm` on an MCP server: a server serves neither requests nor
        // tokens, so it reads only `rpm`.
        let body = LimitBody {
            tpm: Some(10),
            ..LimitBody::default()
        };
        let err = check_attachment("p", &body, AttachScope::McpServer).unwrap_err();
        assert!(err.contains("an MCP server"), "{err}");
        assert!(err.contains("reads rpm"), "{err}");
        let err = check_attachment("p", &body, AttachScope::A2aAgent).unwrap_err();
        assert!(err.contains("an A2A agent"), "{err}");
    }

    #[test]
    fn a_partly_applicable_policy_warns_about_each_ignored_dimension() {
        // An MCP server reads `rpm` alone, so the request-only dimensions are
        // inert there while the attachment itself is admitted.
        let body = LimitBody {
            rpm: Some(5),
            tpm: Some(10),
            successful_rpm: Some(1),
            ..LimitBody::default()
        };
        let warnings = check_attachment("p", &body, AttachScope::McpServer).unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("tpm")));
        assert!(warnings.iter().any(|w| w.contains("successful_rpm")));
        // The warning names the scope and what it does read.
        assert!(warnings[0].contains("an MCP server"), "{}", warnings[0]);
        // A key reads all of it: no warning there.
        assert_eq!(
            check_attachment("p", &body, AttachScope::Key),
            Ok(Vec::new())
        );
    }

    #[test]
    fn fit_reports_set_enforced_and_ignored_in_body_order() {
        let body = LimitBody {
            successful_rpm: Some(1),
            rpm: Some(2),
            ..LimitBody::default()
        };
        let fit = fit(&body, AttachScope::McpServer);
        assert_eq!(fit.set, ["rpm", "successful_rpm"]);
        assert_eq!(fit.enforced, ["rpm"]);
        assert_eq!(fit.ignored, ["successful_rpm"]);
        assert!(fit.enforces_anything());
    }
}
