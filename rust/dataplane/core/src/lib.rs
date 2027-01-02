//! Shared core of the einfachllm gateway.
//!
//! Everything that is not a specific served surface lives here:
//!
//! - [`auth`]: the database pool (`Db`), the bearer-key principal for `/v1`
//!   and its cache, and the cross-pod revocation listener
//! - [`config`]: the gateway's routing snapshot (`DpConfig`)
//! - [`dbx`]: one transaction API over both backends, for the write surfaces
//! - [`events`]: the cross-pod `LISTEN`/`NOTIFY` invalidation events
//! - [`keys`]: API key and operator token material (generate, hash, prefix)
//! - [`textfmt`]: message quoting and the JSON / timestamp renderings
//! - [`errors`]: request ids and the error envelopes
//! - [`admin_access`]: the client address of an admin request and its allowlist
//! - [`admin_alerts`]: notifications about admin actions
//! - [`audit`]: hash-chained denial audit rows (`audit_logs`)
//! - [`metering`]: the write-behind usage sink (`usage_logs`)
//! - [`metrics`]: the Prometheus registry
//! - [`mail`]: outbound email through the operator's SMTP relay
//!
//! Admin-surface principal resolution (RBAC, session cookies, operator
//! tokens) lives beside these modules.
//! The `einfachllm` binary is the only consumer.

pub mod admin_access;
pub mod admin_alerts;
pub mod adminauth;
pub mod alerts;
pub mod audit;
pub mod audit_outcome;
pub mod auth;
pub mod chain;
pub mod clientip;
pub mod command_label;
pub mod config;
pub mod dbx;
pub mod delegation;
pub mod egress;
pub mod errors;
pub mod events;
pub mod export;
pub mod fnmatch;
pub mod guardrails;
pub mod inference_audit;
pub mod keys;
pub mod langfuse;
pub mod limits;
pub mod login_throttle;
pub mod mail;
pub mod mcp_arg;
pub mod mcp_catalog;
pub mod mcp_state;
pub mod metering;
pub mod metrics;
pub mod net;
pub mod oauth;
pub mod oidc;
pub mod passwords;
pub mod policy;
pub mod rbac;
pub mod region;
pub mod rekey;
pub mod response_cache;
pub mod response_owner;
pub mod response_state;
pub mod retention;
pub mod schema;
pub mod server_keys;
pub mod session;
pub mod siem;
pub mod skills;
pub mod sso_groups;
pub mod stats;
pub mod textfmt;
pub mod timing;
pub mod tool_outcomes;
pub mod totp;
pub mod webauthn;
pub mod workload;
