//! The route table: every path this binary serves, its handlers, and the
//! access class each one is required to enforce.
//!
//! Auth is enforced inside each handler (`require` / `require_permission` on
//! the request's own headers), never by a path-matching layer that could
//! diverge from the router — see AGENTS.md. That keeps the decision next to
//! the code it protects, but it makes "every route is gated" a property of
//! hundreds of handlers that nothing structural guaranteed: a new handler
//! that forgot its `require` would be an open endpoint and still compile.
//!
//! This table closes that gap without moving the decision out of the
//! handler. A route can only be mounted through it, and only with an
//! [`Access`] class; a public route has to say why. The class is a claim,
//! and `tests/route_access.rs` proves it against the real binary: it reads
//! the table (`einfachllm routes`), boots a gateway and sends every route ×
//! method a request without credentials and one from a signed-in principal
//! holding no permission at all, and fails on any route whose answer does
//! not match its class. The unit test below fails when a route is mounted
//! anywhere but here.

use std::sync::Arc;

use axum::routing::MethodRouter;
use axum::Router;

use crate::proxy::AppState;
use crate::{
    a2a, admin_api, admin_write, agents_api, audit_api, cache_policy_api, config_api, costs_api,
    docs_site, export_api, gemini, hardware_api, invite_api, keys_api, mcp, mcp_arg_api, mcp_oauth,
    mcp_tools_api, me_api, messages, oauth_api, policies_api, proxy, scim_api, session_api,
    sessions_api, setup_api, skills_api, spa, sso_api, stats_api, tenancy_write, tool_gate,
    tool_policy_api,
};

/// What a route requires, as `tests/route_access.rs` checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Reachable without a credential, deliberately. The reason is the
    /// review record: adding a public route means writing one.
    Public(&'static str),
    /// An admin route behind a permission (`require_permission`, or the
    /// master key alone): no credential is a 401, a signed-in principal
    /// without the permission a 403.
    Permission,
    /// An admin route any signed-in principal may use (its own password,
    /// second factors, the console meta): no credential is a 401.
    Session,
    /// The data plane (`/v1`, `/mcp`, `/a2a`): a gateway API key. No
    /// credential — and an admin session is not one — is a 401.
    ApiKey,
    /// The SCIM provisioning token: 401 without it (404 when SCIM is off).
    Scim,
    /// The Prometheus scrape token: 401 without it when
    /// `require_auth` is on (404 when the exporter is off).
    Metrics,
}

impl Access {
    /// The class as `einfachllm routes` prints it.
    pub fn name(self) -> &'static str {
        match self {
            Access::Public(_) => "public",
            Access::Permission => "permission",
            Access::Session => "session",
            Access::ApiKey => "api_key",
            Access::Scim => "scim",
            Access::Metrics => "metrics",
        }
    }
}

/// One mounted path.
///
/// Fields are private so `methods` and `router` can only be populated together
/// — via `route!` for built-in routes or [`Route::get`] / [`Route::post`] /
/// [`Route::put`] / [`Route::patch`] / [`Route::delete`] and their `and_*`
/// combinators for extensions — and can never disagree.
pub struct Route {
    path: &'static str,
    access: Access,
    /// Lowercase method names, paired 1-to-1 with the handlers in `router`.
    methods: Vec<&'static str>,
    router: MethodRouter<Arc<AppState>>,
}

impl Route {
    pub fn path(&self) -> &'static str {
        self.path
    }

    pub fn access(&self) -> Access {
        self.access
    }

    pub fn methods(&self) -> &[&'static str] {
        &self.methods
    }

    pub fn get<H, T>(path: &'static str, access: Access, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        Self {
            path,
            access,
            methods: vec!["get"],
            router: axum::routing::get(handler),
        }
    }

    pub fn post<H, T>(path: &'static str, access: Access, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        Self {
            path,
            access,
            methods: vec!["post"],
            router: axum::routing::post(handler),
        }
    }

    pub fn put<H, T>(path: &'static str, access: Access, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        Self {
            path,
            access,
            methods: vec!["put"],
            router: axum::routing::put(handler),
        }
    }

    pub fn patch<H, T>(path: &'static str, access: Access, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        Self {
            path,
            access,
            methods: vec!["patch"],
            router: axum::routing::patch(handler),
        }
    }

    pub fn delete<H, T>(path: &'static str, access: Access, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        Self {
            path,
            access,
            methods: vec!["delete"],
            router: axum::routing::delete(handler),
        }
    }

    pub fn and_get<H, T>(mut self, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        self.methods.push("get");
        self.router = self.router.get(handler);
        self
    }

    pub fn and_post<H, T>(mut self, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        self.methods.push("post");
        self.router = self.router.post(handler);
        self
    }

    pub fn and_put<H, T>(mut self, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        self.methods.push("put");
        self.router = self.router.put(handler);
        self
    }

    pub fn and_patch<H, T>(mut self, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        self.methods.push("patch");
        self.router = self.router.patch(handler);
        self
    }

    pub fn and_delete<H, T>(mut self, handler: H) -> Self
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        self.methods.push("delete");
        self.router = self.router.delete(handler);
        self
    }
}

/// `route!(path, access, get => handler, post => handler, ...)`: the method
/// list and the method router come from one list of tokens.
macro_rules! route {
    ($path:literal, $access:expr, $m0:ident => $h0:path $(, $m:ident => $h:path)* $(,)?) => {
        Route {
            path: $path,
            access: $access,
            methods: vec![stringify!($m0) $(, stringify!($m))*],
            router: axum::routing::$m0($h0)$(.$m($h))*,
        }
    };
}

/// Every route, in the order the router was historically assembled.
pub fn table() -> Vec<Route> {
    vec![
        route!("/health", Access::Public("liveness probe: version only"), get => proxy::health),
        route!("/metrics", Access::Metrics, get => proxy::metrics),
        route!("/v1/models", Access::ApiKey, get => proxy::list_models),
        route!("/v1/me", Access::ApiKey, get => me_api::me),
        route!("/v1/policy/authorize-tool", Access::ApiKey, post => tool_gate::authorize_tool),
        route!("/mcp", Access::ApiKey, post => mcp::endpoint, get => mcp::stream),
        route!("/admin/mcp/{server_id}/oauth/authorize", Access::Permission, get => mcp_oauth::authorize),
        route!("/admin/mcp/{server_id}/oauth/user/authorize", Access::Permission, get => mcp_oauth::authorize_user),
        route!("/admin/mcp/{server_id}/oauth/user/token", Access::Permission, delete => mcp_oauth::disconnect_user),
        route!("/admin/mcp/{server_id}/oauth/callback", Access::Public("OAuth callback: authenticated by the signed state cookie"), get => mcp_oauth::callback),
        route!("/admin/mcp/{server_id}/oauth/token", Access::Permission, delete => mcp_oauth::disconnect),
        route!("/a2a/agents", Access::ApiKey, get => a2a::catalog),
        route!("/a2a/{agent_id}/.well-known/agent-card.json", Access::ApiKey, get => a2a::agent_card),
        route!("/a2a/{agent_id}", Access::ApiKey, post => a2a::endpoint),
        route!("/v1/models/{*model}", Access::ApiKey, get => proxy::retrieve_model),
        route!("/v1/chat/completions", Access::ApiKey, post => proxy::chat_completions),
        route!("/v1/embeddings", Access::ApiKey, post => proxy::embeddings),
        route!("/v1/rerank", Access::ApiKey, post => proxy::rerank),
        route!("/v1/responses", Access::ApiKey, post => proxy::responses),
        route!("/v1/audio/transcriptions", Access::ApiKey, post => proxy::transcriptions),
        route!("/v1/audio/speech", Access::ApiKey, post => proxy::speech),
        route!("/v1/images/generations", Access::ApiKey, post => proxy::images),
        route!("/v1/messages", Access::ApiKey, post => messages::messages),
        route!("/v1/messages/count_tokens", Access::ApiKey, post => messages::count_tokens),
        route!("/v1beta/models", Access::ApiKey, get => gemini::list_models),
        route!("/v1beta/models/{*model}", Access::ApiKey, get => gemini::get_model, post => gemini::model_action),
        route!("/claude_code_gateway/v1/models", Access::ApiKey, get => proxy::list_models),
        route!("/claude_code_gateway/v1/messages", Access::ApiKey, post => messages::messages),
        route!("/claude_code_gateway/v1/messages/count_tokens", Access::ApiKey, post => messages::count_tokens),
        route!("/.well-known/oauth-protected-resource", Access::Public("RFC 9728 OAuth 2.1 protected resource metadata (404 when access.oauth.enabled is false)"), get => oauth_api::protected_resource_metadata),
        route!("/.well-known/oauth-authorization-server", Access::Public("RFC 8414 OAuth 2.1 authorization server metadata (404 when access.oauth.enabled is false)"), get => oauth_api::authorization_server_metadata),
        route!("/claude_code_gateway/.well-known/oauth-authorization-server", Access::Public("Claude Code gateway OAuth discovery metadata (404 when access.oauth.enabled is false)"), get => oauth_api::authorization_server_metadata),
        route!("/oauth/register", Access::Public("RFC 7591 dynamic client registration for MCP clients (404 when OAuth disabled)"), post => oauth_api::register_client),
        route!("/oauth/device/authorize", Access::Public("RFC 8628 device authorization initiation (404 when OAuth disabled)"), post => oauth_api::device_authorize),
        route!("/oauth/device", Access::Public("RFC 8628 verification URI; hands the browser over to /admin/oauth/device (404 when OAuth disabled)"), get => oauth_api::device_handover),
        route!("/oauth/authorize", Access::Public("OAuth 2.1 authorization endpoint; hands the browser over to /admin/oauth/authorize (404 when OAuth disabled)"), get => oauth_api::authorize_handover),
        route!("/admin/oauth/device", Access::Public("device consent page: a signed-in session approves, anyone else is sent to sign in; the POST requires the session and a CSRF token (404 when OAuth disabled)"), get => oauth_api::device_verify_page, post => oauth_api::device_verify_submit),
        route!("/admin/oauth/authorize", Access::Public("OAuth consent page: a signed-in session approves, anyone else is sent to sign in; the POST requires the session and a CSRF token (404 when OAuth disabled)"), get => oauth_api::authorize_page, post => oauth_api::authorize_submit),
        route!("/oauth/token", Access::Public("OAuth 2.1 / RFC 8628 token exchange and refresh endpoint (404 when OAuth disabled)"), post => oauth_api::token),
        route!("/oauth/revoke", Access::Public("RFC 7009 token revocation endpoint (404 when OAuth disabled)"), post => oauth_api::revoke),
        route!("/admin/api/oauth-tokens", Access::Permission, get => oauth_api::admin_list_tokens),
        route!("/admin/api/oauth-tokens/{token_id}/revoke", Access::Permission, post => oauth_api::admin_revoke_token),
        route!("/admin/login", Access::Public("the login itself; throttled per client IP and per account"), post => session_api::login),
        route!("/admin/logout", Access::Public("ends the caller's own session; without one it changes nothing"), post => session_api::logout),
        route!("/admin/session", Access::Public("reports whether the caller is signed in; unauthenticated callers get that answer"), get => session_api::session),
        route!("/admin/security", Access::Session, get => session_api::security_status),
        route!("/admin/security/password", Access::Session, post => session_api::set_own_password),
        route!("/admin/users/{user_id}/password", Access::Permission, post => session_api::set_user_password),
        route!("/admin/invite/check", Access::Public("the invite token in the body is the credential"), post => invite_api::check_invite),
        route!("/admin/invite/accept", Access::Public("the invite token in the body is the credential"), post => invite_api::accept_invite),
        route!("/admin/security/totp/setup", Access::Session, post => session_api::totp_setup),
        route!("/admin/security/totp/confirm", Access::Session, post => session_api::totp_confirm),
        route!("/admin/security/totp", Access::Session, delete => session_api::totp_disable),
        route!("/admin/security/webauthn/register/options", Access::Session, post => session_api::webauthn_register_options),
        route!("/admin/security/webauthn/register", Access::Session, post => session_api::webauthn_register),
        route!("/admin/security/webauthn/{credential_id}", Access::Session, delete => session_api::webauthn_delete),
        route!("/admin/login/webauthn/options", Access::Public("passkey login ceremony: the challenge is the first step of signing in"), post => session_api::webauthn_login_options),
        route!("/admin/login/webauthn", Access::Public("passkey login ceremony: the signed assertion is the credential"), post => session_api::webauthn_login),
        route!("/admin/sso/login", Access::Public("starts the OIDC authorization-code flow"), get => sso_api::login),
        route!("/admin/sso/callback", Access::Public("OIDC callback: authenticated by the signed state, PKCE and the ID token"), get => sso_api::callback),
        route!("/admin/sso/logout", Access::Public("ends the SSO session at the IdP"), post => sso_api::logout),
        route!("/scim/v2/ServiceProviderConfig", Access::Scim, get => scim_api::service_provider_config),
        route!("/scim/v2/ResourceTypes", Access::Scim, get => scim_api::resource_types),
        route!("/scim/v2/Schemas", Access::Scim, get => scim_api::schemas),
        route!("/scim/v2/Users", Access::Scim, get => scim_api::list_users, post => scim_api::create_user),
        route!("/scim/v2/Users/{user_id}", Access::Scim, get => scim_api::get_user, put => scim_api::replace_user, patch => scim_api::patch_user, delete => scim_api::delete_user),
        route!("/scim/v2/Groups", Access::Scim, get => scim_api::list_groups, post => scim_api::create_group),
        route!("/scim/v2/Groups/{display_name}", Access::Scim, get => scim_api::get_group, patch => scim_api::patch_group, delete => scim_api::delete_group),
        route!("/admin/api/orgs", Access::Permission, get => admin_api::list_orgs, post => tenancy_write::create_org),
        route!("/admin/api/teams", Access::Permission, get => admin_api::list_teams, post => tenancy_write::create_team),
        route!("/admin/api/users", Access::Permission, get => admin_api::list_users),
        route!("/admin/api/keys", Access::Permission, get => admin_api::list_keys),
        route!("/admin/api/providers", Access::Permission, get => admin_api::list_providers),
        route!("/admin/api/hardware", Access::Permission, get => hardware_api::overview),
        route!("/admin/api/hardware/reconcile", Access::Permission, get => hardware_api::reconcile),
        route!("/admin/api/hardware/servers", Access::Permission, post => hardware_api::create_server),
        route!("/admin/api/hardware/servers/{id}", Access::Permission, put => hardware_api::replace_server, delete => hardware_api::delete_server),
        route!("/admin/api/hardware/deployments/{provider_id}", Access::Permission, put => hardware_api::put_deployment, delete => hardware_api::delete_deployment),
        route!("/admin/api/meta", Access::Session, get => admin_api::meta),
        route!("/admin/api/catalog", Access::Permission, get => admin_api::catalog),
        route!("/admin/api/mcp-catalog", Access::Permission, get => admin_api::mcp_catalog),
        route!("/admin/api/a2a-catalog", Access::Permission, get => admin_api::a2a_catalog),
        route!("/admin/api/model-catalog", Access::Permission, get => admin_api::model_catalog),
        route!("/admin/api/audit", Access::Permission, get => audit_api::list_audit),
        route!("/admin/api/audit/deleted", Access::Permission, get => audit_api::list_deleted),
        route!("/admin/api/audit/verify", Access::Permission, get => audit_api::verify_chain),
        route!("/admin/api/alerts", Access::Permission, get => admin_api::list_alerts),
        route!("/llms.txt", Access::Public("static documentation index"), get => admin_api::llms_txt),
        route!("/docs", Access::Public("documentation site"), get => docs_site::root),
        route!("/docs/", Access::Public("documentation site"), get => docs_site::root),
        route!("/docs/{*path}", Access::Public("documentation site"), get => docs_site::file),
        route!("/admin/app", Access::Public("admin SPA shell: static files, every API call it makes is gated"), get => spa::shell),
        route!("/admin/app/", Access::Public("admin SPA shell: static files, every API call it makes is gated"), get => spa::shell),
        route!("/admin/app/assets/{file}", Access::Public("admin SPA build assets"), get => spa::assets),
        route!("/admin/app/{*path}", Access::Public("admin SPA shell: static files, every API call it makes is gated"), get => spa::shell),
        route!("/admin/setup-status", Access::Public("login-page bootstrap flags: which sign-in methods are on"), get => setup_api::setup_status),
        route!("/admin/public/models", Access::Public("login-page model catalog, off unless settings.login_model_catalog; provider ids only with settings.login_show_providers"), get => setup_api::public_models),
        route!("/admin/api/setup", Access::Permission, get => setup_api::setup_checks),
        route!("/admin/api/setup/provider", Access::Permission, post => config_api::setup_provider),
        route!("/admin/ui", Access::Public("legacy redirect to the SPA"), get => admin_api::admin_ui_redirect),
        route!("/admin/ui/{*path}", Access::Public("legacy redirect to the SPA"), get => admin_api::admin_ui_redirect),
        route!("/health/ready", Access::Public("readiness probe: reports whether the database answers, nothing else"), get => admin_api::health_ready),
        route!("/admin/api/config/files", Access::Permission, get => config_api::files_get),
        route!("/admin/api/config/export", Access::Permission, get => config_api::export),
        route!("/admin/api/config/files/{name}", Access::Permission, put => config_api::files_put),
        route!("/admin/api/config/items/{section}", Access::Permission, get => config_api::items_get, post => config_api::items_create),
        route!("/admin/api/config/items/{section}/bulk", Access::Permission, post => config_api::items_bulk_create),
        route!("/admin/api/config/items/{section}/{*key}", Access::Permission, patch => config_api::items_update, delete => config_api::items_delete),
        route!("/admin/api/config/values", Access::Permission, get => config_api::values_get, patch => config_api::values_patch),
        route!("/admin/reload", Access::Permission, post => config_api::reload),
        route!("/admin/keys", Access::Permission, post => admin_write::create_key),
        route!("/admin/api/key-options", Access::Permission, get => admin_write::key_options),
        route!("/admin/keys/{key_id}", Access::Permission, patch => admin_write::update_key, delete => admin_write::delete_key),
        route!("/admin/keys/{key_id}/revoke", Access::Permission, post => admin_write::revoke_key),
        route!("/admin/keys/{key_id}/rotate", Access::Permission, post => admin_write::rotate_key),
        route!("/admin/users/{user_id}/disable", Access::Permission, post => admin_write::disable_user),
        route!("/admin/users/{user_id}/enable", Access::Permission, post => admin_write::enable_user),
        route!("/admin/operator-tokens", Access::Permission, post => admin_write::mint_operator_token, get => admin_write::list_operator_tokens),
        route!("/admin/operator-tokens/{token_id}", Access::Permission, delete => admin_write::revoke_operator_token),
        route!("/admin/api/orgs/{org_id}", Access::Permission, get => admin_api::get_org, patch => tenancy_write::patch_org, delete => tenancy_write::delete_org),
        route!("/admin/api/teams/{team_id}", Access::Permission, get => admin_api::get_team, patch => tenancy_write::patch_team, delete => tenancy_write::delete_team),
        route!("/admin/api/orgs/{org_id}/suspend", Access::Permission, post => tenancy_write::suspend_org),
        route!("/admin/api/orgs/{org_id}/resume", Access::Permission, post => tenancy_write::resume_org),
        route!("/admin/api/teams/{team_id}/suspend", Access::Permission, post => tenancy_write::suspend_team),
        route!("/admin/api/teams/{team_id}/resume", Access::Permission, post => tenancy_write::resume_team),
        route!("/admin/api/usage/export", Access::Permission, get => export_api::usage_export),
        route!("/admin/api/audit/export", Access::Permission, get => export_api::export_audit_log),
        route!("/admin/api/audit/inference/export", Access::Permission, get => export_api::export_inference_audit),
        route!("/admin/api/usage/summary", Access::Permission, get => costs_api::usage_summary),
        route!("/admin/api/usage/timeseries", Access::Permission, get => costs_api::usage_timeseries),
        route!("/admin/api/usage/models", Access::Permission, get => costs_api::usage_models),
        route!("/admin/api/usage/sessions", Access::Permission, get => costs_api::usage_sessions),
        route!("/admin/api/sessions", Access::Permission, get => sessions_api::sessions),
        route!("/admin/api/sessions/detail", Access::Permission, get => sessions_api::session_detail),
        route!("/admin/api/sessions/agents", Access::Permission, get => sessions_api::agents),
        route!("/admin/api/sessions/tools", Access::Permission, get => sessions_api::tools),
        route!("/admin/api/usage/logs", Access::Permission, get => costs_api::request_logs),
        route!("/admin/api/usage/logs/{request_id}", Access::Permission, get => costs_api::request_log_detail),
        route!("/admin/api/stats/summary", Access::Permission, get => stats_api::summary),
        route!("/admin/api/stats/timeseries", Access::Permission, get => stats_api::timeseries),
        route!("/admin/api/stats/series", Access::Permission, get => stats_api::series),
        route!("/admin/api/stats/denials", Access::Permission, get => stats_api::denials),
        route!("/admin/api/stats/performance", Access::Permission, get => stats_api::performance),
        route!("/admin/api/stats/top/{dimension}", Access::Permission, get => stats_api::top),
        route!("/admin/api/policies", Access::Permission, get => policies_api::get_policies, post => policies_api::create_policy),
        route!("/admin/api/policies/{id}", Access::Permission, get => policies_api::get_authored_policy, delete => policies_api::delete_policy),
        route!("/admin/api/policies/{id}/draft", Access::Permission, put => policies_api::save_draft),
        route!("/admin/api/policies/{id}/activate", Access::Permission, post => policies_api::activate_policy),
        route!("/admin/api/policies/{id}/deactivate", Access::Permission, post => policies_api::deactivate_policy),
        route!("/admin/api/policies/{id}/impact", Access::Permission, get => policies_api::policy_impact),
        route!("/admin/api/policies/defaults", Access::Permission, put => policies_api::set_defaults),
        route!("/admin/api/policies/budget-custom", Access::Permission, post => policies_api::create_custom_budget),
        route!("/admin/api/policies/tool-access-default", Access::Permission, put => policies_api::set_tool_access_default),
        route!("/admin/api/mcp-servers", Access::Permission, get => policies_api::list_mcp_servers),
        route!("/admin/api/mcp-servers/{id}/tools", Access::Permission, get => mcp_tools_api::list_tools),
        route!("/admin/api/mcp-servers/{id}/tools/bulk", Access::Permission, post => mcp_tools_api::bulk_tools),
        route!("/admin/api/mcp-servers/{id}/tools/refresh", Access::Permission, post => mcp_tools_api::refresh_tools),
        route!("/admin/api/mcp-servers/{id}/tools/{name}", Access::Permission, patch => mcp_tools_api::patch_tool),
        route!("/admin/api/skills", Access::Permission, get => skills_api::list_skills),
        route!("/admin/api/skills/{id}", Access::Permission, put => skills_api::put_skill, delete => skills_api::delete_skill),
        route!("/admin/api/skills/{id}/decision", Access::Permission, patch => skills_api::decide_skill),
        route!("/admin/api/mcp-servers/{id}/arg-rules/test", Access::Permission, post => mcp_arg_api::test_arg_rules),
        route!("/admin/api/providers/health", Access::Permission, get => policies_api::providers_health),
        route!("/admin/api/providers/{id}/models", Access::Permission, get => policies_api::provider_models),
        route!("/admin/api/keys/{key_id}", Access::Permission, get => keys_api::get_key),
        route!("/admin/api/keys/{key_id}/effective-limits", Access::Permission, get => keys_api::get_key_effective_limits),
        route!("/admin/api/users/{user_id}/teams/{team_id}/effective-limits", Access::Permission, get => keys_api::get_membership_effective_limits),
        route!("/admin/api/teams/{team_id}/member-limits", Access::Permission, get => keys_api::get_team_member_limits),
        route!("/admin/api/keys/{key_id}/mcp-access", Access::Permission, get => tool_policy_api::get_key_mcp_access),
        route!("/admin/api/keys/{key_id}/tool-policy", Access::Permission, put => tool_policy_api::attach_key_tool_policy),
        route!("/admin/api/orgs/{org_id}/tool-policy", Access::Permission, put => tool_policy_api::attach_org_tool_policy),
        route!("/admin/api/teams/{team_id}/tool-policy", Access::Permission, put => tool_policy_api::attach_team_tool_policy),
        route!("/admin/api/users/{user_id}/tool-policy", Access::Permission, put => tool_policy_api::attach_user_tool_policy),
        route!("/admin/api/teams/{team_id}/cache-policy", Access::Permission, put => cache_policy_api::attach_team_cache_policy),
        route!("/admin/api/keys/{key_id}/cache-policy", Access::Permission, put => cache_policy_api::attach_key_cache_policy),
        route!("/admin/api/teams/{team_id}/response-cache", Access::Permission, delete => cache_policy_api::purge_team_cache),
        route!("/admin/api/keys/{key_id}/response-cache", Access::Permission, delete => cache_policy_api::purge_key_cache),
        route!("/admin/api/keys/{key_id}/timeseries", Access::Permission, get => keys_api::get_key_timeseries),
        route!("/admin/api/users", Access::Permission, post => tenancy_write::create_user),
        route!("/admin/api/agents/{agent_id}", Access::Permission, put => agents_api::put_agent),
        route!("/admin/api/users/{user_id}/membership-options", Access::Permission, get => tenancy_write::membership_options),
        route!("/admin/api/users/{user_id}/invite", Access::Permission, post => invite_api::create_invite),
        route!("/admin/api/users/{user_id}", Access::Permission, get => admin_api::get_user, patch => tenancy_write::patch_user, delete => tenancy_write::delete_user),
        route!("/admin/api/users/{user_id}/sso-identity", Access::Permission, delete => tenancy_write::release_sso_identity),
        route!("/admin/api/users/{user_id}/teams", Access::Permission, put => tenancy_write::put_memberships),
        route!("/admin/api/users/{user_id}/teams/{team_id}", Access::Permission, post => tenancy_write::add_membership, patch => tenancy_write::patch_membership, delete => tenancy_write::remove_membership),
    ]
}

/// Validate every route's structural invariants: leading slash, non-empty
/// public reason, unique `(path, method)` pairs across all routes, and no
/// extension route colliding with a built-in path or another extension path.
fn validate_routes(built_in: &[Route], extension_routes: &[Route]) {
    let mut seen_methods = std::collections::HashSet::new();
    let mut built_in_paths = std::collections::HashSet::new();
    for route in built_in {
        validate_route_fields(route, &mut seen_methods);
        built_in_paths.insert(route.path);
    }
    let mut extension_paths = std::collections::HashSet::new();
    for route in extension_routes {
        assert!(
            !built_in_paths.contains(route.path),
            "{}: extension route path collides with built-in route",
            route.path
        );
        assert!(
            extension_paths.insert(route.path),
            "{}: extension route path is mounted more than once",
            route.path
        );
        validate_route_fields(route, &mut seen_methods);
    }
}

fn validate_route_fields(
    route: &Route,
    seen_methods: &mut std::collections::HashSet<(&'static str, &'static str)>,
) {
    assert!(
        route.path.starts_with('/'),
        "route path {:?} must start with '/'",
        route.path
    );
    assert!(
        !route.methods.is_empty(),
        "{}: route must register at least one HTTP method",
        route.path
    );
    if let Access::Public(reason) = route.access {
        assert!(
            !reason.trim().is_empty(),
            "{}: a public route needs a reason",
            route.path
        );
    }
    for method in &route.methods {
        assert!(
            seen_methods.insert((route.path, *method)),
            "{} {method} is mounted twice",
            route.path
        );
    }
}

/// Every built-in route plus any routes contributed by registered extensions.
pub fn table_with(extensions: &crate::extension::Extensions) -> Vec<Route> {
    let mut routes = table();
    let ext_routes = extensions.routes();
    validate_routes(&routes, &ext_routes);
    routes.extend(ext_routes);
    routes
}

/// The router: the built-in table folded into one `Router`. The fallbacks and
/// layers are the caller's (`lib.rs`).
pub fn router() -> Router<Arc<AppState>> {
    router_with(&crate::extension::Extensions::new())
}

/// The router: the built-in table plus registered extension routes folded into
/// one `Router`.
pub fn router_with(extensions: &crate::extension::Extensions) -> Router<Arc<AppState>> {
    table_with(extensions)
        .into_iter()
        .fold(Router::new(), |router, route| {
            router.route(route.path, route.router)
        })
}

/// The built-in route table as `einfachllm routes` prints it: one JSON object
/// per path, sorted by path, for review and for `tests/route_access.rs`.
pub fn inventory() -> serde_json::Value {
    inventory_with(&crate::extension::Extensions::new())
}

/// The route table (built-in + extensions) as `einfachllm routes` prints it.
pub fn inventory_with(extensions: &crate::extension::Extensions) -> serde_json::Value {
    let mut rows: Vec<serde_json::Value> = table_with(extensions)
        .iter()
        .map(|route| {
            let mut row = serde_json::json!({
                "path": route.path,
                "methods": route.methods,
                "access": route.access.name(),
            });
            if let Access::Public(reason) = route.access {
                row["reason"] = reason.into();
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    serde_json::Value::Array(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table is the only place a route is mounted. Any `.route(`,
    /// `.nest(` or `.merge(` on a router in production code elsewhere would
    /// serve a path the access test never sees.
    #[test]
    fn routes_are_mounted_only_from_the_table() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("src dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|e| e != "rs")
                || path.file_name().is_some_and(|n| n == "routes.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read");
            // Test modules spin up routers of their own (fake upstreams).
            let production = text.split("#[cfg(test)]").next().unwrap_or_default();
            for (n, line) in production.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if [".route(", ".nest(", ".merge(", ".route_service("]
                    .iter()
                    .any(|call| code.contains(call))
                {
                    offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "mount routes through routes::table() so their access is declared and tested:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn every_public_route_says_why_and_no_path_repeats_a_method() {
        validate_routes(&table(), &[]);
    }
}
