//! The database schema this binary creates, and the versions it accepts.
//!
//! One *baseline* per dialect under `core/schema/` — the DDL of the whole
//! schema — stamped into `schema_version` with the id in `core/schema/HEAD`.
//! Migrations after the baseline are listed in `MIGRATIONS`, each applied in
//! its own transaction and recorded under its own id.
//!
//! - An empty database is created from the baseline and stamped.
//! - A database at a known version has every later migration applied.
//! - A database at an unknown version, or with tables but no `schema_version`
//!   row, is refused: a migration applied against the wrong base is the one
//!   mistake an operator cannot recover from, so this binary never guesses.

use crate::auth::Db;

const HEAD_FILE: &str = include_str!("../schema/HEAD");
const SQLITE_BASELINE: &str = include_str!("../schema/baseline_sqlite.sql");
const POSTGRES_BASELINE: &str = include_str!("../schema/baseline_postgres.sql");

/// The schema-creation advisory lock: two pods creating the schema at once
/// serialize on
/// it, so the second sees the first's tables instead of racing its DDL.
pub const SCHEMA_LOCK_KEY: i64 = 0x6569_6E66;

/// The schema version the baselines carry (`core/schema/HEAD`). This is the
/// *starting* revision, not the current one: it is what a fresh database is
/// stamped with before the migrations run, and what `MIGRATIONS` is ordered
/// from. To ask what schema this binary expects, use `revision`.
pub fn head() -> &'static str {
    HEAD_FILE.trim()
}

/// The revision a database managed by this binary ends at: the last
/// migration, or the baseline's own stamp while there are none. Anything
/// reporting whether a database is current compares against this — against
/// `head` it would call every correctly migrated database "behind".
pub fn revision() -> &'static str {
    MIGRATIONS.last().map_or(head(), |m| m.id)
}

/// One schema change this binary applies after the baseline. Both
/// dialects are spelled out: the two already differ at head (Postgres
/// dropped foreign keys SQLite never could), and nothing here reflects.
pub struct Migration {
    pub id: &'static str,
    pub sqlite: &'static str,
    pub postgres: &'static str,
}

/// In order. Each id is a twelve-hex label like the baseline's, and the two
/// dialects are written out rather than derived.
const MIGRATIONS: &[Migration] = &[
    Migration {
        // A usage row now says whether its figures came from the upstream or
        // from the gateway's own estimate, so a synthesized number is never
        // mistaken for a measured one downstream.
        //
        // Nullable, and deliberately not backfilled: rows written before this
        // column existed cannot answer the question. Some of them are estimates
        // already — the rerank path has always substituted one when an upstream
        // reported no usage — so defaulting them to `false` would assert
        // something untrue about figures nobody recorded the provenance of.
        // `null` reads as unknown; every row this binary writes says one or the
        // other.
        id: "b1d7f0a4c25e",
        sqlite: "ALTER TABLE usage_logs ADD COLUMN estimated BOOLEAN",
        postgres: "ALTER TABLE usage_logs ADD COLUMN estimated BOOLEAN",
    },
    Migration {
        // One row per usage-flush batch, written inside the batch's own
        // transaction. Its primary key is what makes a retry safe: a commit
        // whose acknowledgement was lost still left this row behind, so the
        // redo collides on it and the whole transaction aborts instead of
        // inserting every usage row a second time and adding every spend
        // delta twice.
        //
        // Only the retry window needs it — a few seconds — so the writer
        // prunes rows older than an hour as it goes.
        id: "c4a2e8f60b13",
        // `ts` is indexed because the writer prunes on it every batch: the
        // primary key answers the retry lookup, and without a second index
        // the prune would scan an hour of accumulated markers each time.
        sqlite: "CREATE TABLE usage_flushes (id VARCHAR NOT NULL PRIMARY KEY, \
                 ts DATETIME NOT NULL); \
                 CREATE INDEX ix_usage_flushes_ts ON usage_flushes (ts)",
        postgres: "CREATE TABLE usage_flushes (id VARCHAR NOT NULL PRIMARY KEY, \
                   ts timestamp with time zone NOT NULL); \
                   CREATE INDEX ix_usage_flushes_ts ON usage_flushes (ts)",
    },
    Migration {
        // Server-side session revocation: the admin-session cookie is
        // stateless (HMAC, 12h), so logout or a disable could not invalidate
        // it before. Each row now carries the instant its sessions were
        // revoked; a cookie issued at or before that instant no longer
        // authenticates. Nullable and not backfilled: pre-existing sessions
        // stay valid until they expire, only an explicit revoke (logout,
        // disable, SCIM deprovision) stamps the column.
        id: "e5f1a2b3c4d6",
        sqlite: "ALTER TABLE users ADD COLUMN session_revoked_at DATETIME; \
                 ALTER TABLE master_credential ADD COLUMN session_revoked_at DATETIME",
        postgres: "ALTER TABLE users ADD COLUMN session_revoked_at timestamp with time zone; \
                   ALTER TABLE master_credential ADD COLUMN session_revoked_at timestamp with time zone",
    },
    Migration {
        // The cost receipt: a usage row stored the computed cost but not
        // the rule that produced it, so once prices changed in the config no
        // amount could be reconstructed or audited. Each row now carries the
        // per-1M prices and cache ratio it was settled with, the accounting
        // currency, and the config hash that authored them (the price-version
        // anchor), plus the fallback chain — the candidates walked past before
        // the serving target, as a JSON array of
        // `{"provider_id","upstream_model","status"}`.
        //
        // Nullable, not backfilled: rows written before this migration have no
        // answer; NULL `tried_targets` on a new row means the first candidate
        // served. The writer emits the values, it does not re-derive them for
        // old rows.
        id: "d9b4c7e21a58",
        sqlite: "ALTER TABLE usage_logs ADD COLUMN price_input FLOAT; \
                 ALTER TABLE usage_logs ADD COLUMN price_output FLOAT; \
                 ALTER TABLE usage_logs ADD COLUMN price_cache_ratio FLOAT; \
                 ALTER TABLE usage_logs ADD COLUMN currency VARCHAR; \
                 ALTER TABLE usage_logs ADD COLUMN config_hash VARCHAR; \
                 ALTER TABLE usage_logs ADD COLUMN tried_targets VARCHAR",
        postgres: "ALTER TABLE usage_logs ADD COLUMN price_input DOUBLE PRECISION; \
                   ALTER TABLE usage_logs ADD COLUMN price_output DOUBLE PRECISION; \
                   ALTER TABLE usage_logs ADD COLUMN price_cache_ratio DOUBLE PRECISION; \
                   ALTER TABLE usage_logs ADD COLUMN currency VARCHAR; \
                   ALTER TABLE usage_logs ADD COLUMN config_hash VARCHAR; \
                   ALTER TABLE usage_logs ADD COLUMN tried_targets VARCHAR",
    },
    Migration {
        // The receipt's per-token-kind prices: a model entry may now price
        // cached prompt tokens, cache writes and reasoning tokens on their
        // own (`cached_input_price`, `cache_write_price`,
        // `reasoning_output_price`), and a row settled by one of them has to
        // carry it or its amount is no longer recomputable from the row.
        //
        // Nullable, not backfilled: NULL means the entry set none and the
        // ratio / the plain side price applied — which is also every row
        // written before these prices existed.
        id: "f2a9c3d5e017",
        sqlite: "ALTER TABLE usage_logs ADD COLUMN price_cached_input FLOAT; \
                 ALTER TABLE usage_logs ADD COLUMN price_cache_write FLOAT; \
                 ALTER TABLE usage_logs ADD COLUMN price_reasoning_output FLOAT",
        postgres: "ALTER TABLE usage_logs ADD COLUMN price_cached_input DOUBLE PRECISION; \
                   ALTER TABLE usage_logs ADD COLUMN price_cache_write DOUBLE PRECISION; \
                   ALTER TABLE usage_logs ADD COLUMN price_reasoning_output DOUBLE PRECISION",
    },
    Migration {
        // The public first-run probe must not scan a large history of failed,
        // shadow or tool-only requests. Exact predicate matches let it seek
        // these qualifying-only indexes even when no successful row exists.
        id: "a7e3c9d20f64",
        sqlite: "CREATE INDEX ix_usage_logs_setup_success ON usage_logs (status) \
                 WHERE status = 'success' AND NOT shadow AND protocol IS NOT NULL; \
                 CREATE INDEX ix_usage_rollup_hourly_setup_success ON usage_rollup_hourly (status) \
                 WHERE status = 'success' AND requests > 0 AND tokens_in + tokens_out > 0",
        postgres: "CREATE INDEX ix_usage_logs_setup_success ON usage_logs (status) \
                   WHERE status = 'success' AND NOT shadow AND protocol IS NOT NULL; \
                   CREATE INDEX ix_usage_rollup_hourly_setup_success ON usage_rollup_hourly (status) \
                   WHERE status = 'success' AND requests > 0 AND tokens_in + tokens_out > 0",
    },
    Migration {
        id: "d9e2f704b813",
        sqlite: r"CREATE TABLE metadata_state (id INTEGER PRIMARY KEY CHECK (id = 1), revision BIGINT NOT NULL, active_version BIGINT NOT NULL);
CREATE TABLE metadata_versions (version BIGINT PRIMARY KEY);
CREATE TABLE providers (version BIGINT NOT NULL REFERENCES metadata_versions(version), id TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, id));
CREATE TABLE models (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, provider_id TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name), FOREIGN KEY (version, provider_id) REFERENCES providers(version, id));
CREATE TABLE model_aliases (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name));
CREATE TABLE metadata_sections (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name))",
        postgres: r"CREATE TABLE metadata_state (id INTEGER PRIMARY KEY CHECK (id = 1), revision BIGINT NOT NULL, active_version BIGINT NOT NULL);
CREATE TABLE metadata_versions (version BIGINT PRIMARY KEY);
CREATE TABLE providers (version BIGINT NOT NULL REFERENCES metadata_versions(version), id TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, id));
CREATE TABLE models (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, provider_id TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name), FOREIGN KEY (version, provider_id) REFERENCES providers(version, id));
CREATE TABLE model_aliases (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, position BIGINT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name));
CREATE TABLE metadata_sections (version BIGINT NOT NULL REFERENCES metadata_versions(version), name TEXT NOT NULL, attributes TEXT NOT NULL, PRIMARY KEY (version, name))",
    },
    Migration {
        // Where a request's time went: the gateway's own share (arrival until
        // the first upstream request was sent — auth, admission, guardrails,
        // routing) and the serving provider's time to response headers, so a
        // slow request can be pinned on the gateway or the provider without
        // a tracing backend.
        //
        // Nullable, not backfilled: NULL means not measured — a request that
        // never reached a provider, or a row written before this migration.
        id: "b6c1e8f30a27",
        sqlite: "ALTER TABLE usage_logs ADD COLUMN gateway_overhead_ms INTEGER; \
                 ALTER TABLE usage_logs ADD COLUMN upstream_ttfb_ms INTEGER",
        postgres: "ALTER TABLE usage_logs ADD COLUMN gateway_overhead_ms INTEGER; \
                   ALTER TABLE usage_logs ADD COLUMN upstream_ttfb_ms INTEGER",
    },
    Migration {
        // The alias `shadow` experiment (traffic mirroring) is gone, and an
        // alias record is validated strictly: one stored with a `shadow`
        // block would fail every publish and reload. Strip it from every
        // metadata version, draft and history alike. `usage_logs.shadow`
        // stays: the rows it flags are still excluded from every aggregate.
        id: "bf83af5c9b29",
        sqlite: "UPDATE model_aliases SET attributes = json_remove(attributes, '$.shadow') \
                 WHERE json_type(attributes, '$.shadow') IS NOT NULL",
        postgres: "UPDATE model_aliases SET attributes = (attributes::jsonb - 'shadow')::text \
                   WHERE attributes::jsonb -> 'shadow' IS NOT NULL",
    },
    Migration {
        // Invite links: an admin mints one for a local human user, who opens
        // it and sets their own password. Only the SHA-256 of the link's
        // token is stored, like an API key. One open invite per user is the
        // primary key, so a new one replaces it even under concurrent mints;
        // deleted when redeemed. It belongs to its user row: a mint racing a
        // user delete either fails the reference or is cascaded away, so no
        // orphan survives to be redeemed by someone re-created under the id.
        // A redeem first marks it `claimed` and deletes it only with the
        // password write, so the reference holds until that write commits.
        id: "c3f8a91d2e07",
        sqlite: "CREATE TABLE user_invites (user_id VARCHAR NOT NULL \
                 REFERENCES users (id) ON DELETE CASCADE, token_hash VARCHAR NOT NULL, \
                 created_by VARCHAR NOT NULL, created_at DATETIME NOT NULL, \
                 expires_at DATETIME NOT NULL, claimed BOOLEAN DEFAULT 0 NOT NULL, \
                 PRIMARY KEY (user_id)); \
                 CREATE UNIQUE INDEX ix_user_invites_token_hash ON user_invites (token_hash)",
        postgres: "CREATE TABLE user_invites (user_id character varying NOT NULL \
                   REFERENCES users (id) ON DELETE CASCADE, \
                   token_hash character varying NOT NULL, created_by character varying NOT NULL, \
                   created_at timestamp with time zone NOT NULL, \
                   expires_at timestamp with time zone NOT NULL, \
                   claimed boolean DEFAULT false NOT NULL, PRIMARY KEY (user_id)); \
                   CREATE UNIQUE INDEX ix_user_invites_token_hash ON user_invites (token_hash)",
    },
    Migration {
        // Agent-session analytics. `tool_results` holds one row per tool
        // outcome: a result an agent sent back for the model's previous tool
        // call (`source = 'llm'`), or a `tools/call` the MCP gateway ran
        // itself (`source = 'mcp'`). Names, ids, the ok/error verdict and the
        // time it took — never arguments or results. `duration_ms` is the
        // client's time between the model's answer and this request for an
        // LLM tool, the upstream round trip for an MCP one; NULL when it was
        // not measured. `batch_size` is how many results that turn carried,
        // so a per-tool time can be read from single-tool turns only.
        //
        // `tool_call_logs.request_id` ties the requested tool names to their
        // response, so a session timeline can show them per turn; nullable,
        // not backfilled. The `usage_logs (session_id, ts)` index serves the
        // per-session reads, which filter on the session tag.
        id: "a7c5e3d91f20",
        sqlite: "CREATE TABLE tool_results (id INTEGER NOT NULL PRIMARY KEY, \
                 ts DATETIME NOT NULL, request_id VARCHAR NOT NULL, \
                 api_key_id VARCHAR NOT NULL, team_id VARCHAR, org_id VARCHAR, \
                 user_id VARCHAR, model VARCHAR, agent VARCHAR, session_id VARCHAR, \
                 source VARCHAR NOT NULL, tool_name VARCHAR NOT NULL, call_id VARCHAR, \
                 is_error BOOLEAN NOT NULL, duration_ms BIGINT, batch_size INTEGER NOT NULL); \
                 CREATE INDEX ix_tool_results_ts ON tool_results (ts); \
                 CREATE INDEX ix_tool_results_session_id_ts ON tool_results (session_id, ts); \
                 CREATE INDEX ix_tool_results_tool_name_ts ON tool_results (tool_name, ts); \
                 CREATE INDEX ix_tool_results_api_key_id ON tool_results (api_key_id); \
                 ALTER TABLE tool_call_logs ADD COLUMN request_id VARCHAR; \
                 CREATE INDEX ix_tool_call_logs_request_id ON tool_call_logs (request_id); \
                 CREATE INDEX ix_usage_logs_session_id_ts ON usage_logs (session_id, ts)",
        postgres: "CREATE TABLE tool_results (id BIGSERIAL PRIMARY KEY, \
                   ts timestamp with time zone NOT NULL, request_id VARCHAR NOT NULL, \
                   api_key_id VARCHAR NOT NULL, team_id VARCHAR, org_id VARCHAR, \
                   user_id VARCHAR, model VARCHAR, agent VARCHAR, session_id VARCHAR, \
                   source VARCHAR NOT NULL, tool_name VARCHAR NOT NULL, call_id VARCHAR, \
                   is_error boolean NOT NULL, duration_ms BIGINT, batch_size INTEGER NOT NULL); \
                   CREATE INDEX ix_tool_results_ts ON tool_results (ts); \
                   CREATE INDEX ix_tool_results_session_id_ts ON tool_results (session_id, ts); \
                   CREATE INDEX ix_tool_results_tool_name_ts ON tool_results (tool_name, ts); \
                   CREATE INDEX ix_tool_results_api_key_id ON tool_results (api_key_id); \
                   ALTER TABLE tool_call_logs ADD COLUMN request_id VARCHAR; \
                   CREATE INDEX ix_tool_call_logs_request_id ON tool_call_logs (request_id); \
                   CREATE INDEX ix_usage_logs_session_id_ts ON usage_logs (session_id, ts)",
    },
    Migration {
        // The on-prem hardware inventory (`/admin/api/hardware`): the servers
        // a customer runs local models on, and which GPUs of which server a
        // local provider (one inference-engine instance) occupies. Authored
        // by an admin; nothing on the request path reads it. A deployment is
        // keyed by its provider id — one engine instance runs on one server —
        // and `gpus` is a JSON list of GPU indices on that server.
        id: "e4b1c8d07a92",
        sqlite: "CREATE TABLE hardware_servers (id VARCHAR NOT NULL PRIMARY KEY, \
                 location VARCHAR, gpu_model VARCHAR NOT NULL, gpu_count INTEGER NOT NULL, \
                 gpu_memory_gb INTEGER NOT NULL, notes VARCHAR, \
                 created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL); \
                 CREATE TABLE hardware_deployments (provider_id VARCHAR NOT NULL PRIMARY KEY, \
                 server_id VARCHAR NOT NULL REFERENCES hardware_servers (id), \
                 gpus VARCHAR NOT NULL, memory_gb INTEGER, engine VARCHAR, notes VARCHAR, \
                 updated_at DATETIME NOT NULL); \
                 CREATE INDEX ix_hardware_deployments_server_id ON hardware_deployments (server_id)",
        postgres: "CREATE TABLE hardware_servers (id VARCHAR NOT NULL PRIMARY KEY, \
                   location VARCHAR, gpu_model VARCHAR NOT NULL, gpu_count INTEGER NOT NULL, \
                   gpu_memory_gb INTEGER NOT NULL, notes VARCHAR, \
                   created_at timestamp with time zone NOT NULL, \
                   updated_at timestamp with time zone NOT NULL); \
                   CREATE TABLE hardware_deployments (provider_id VARCHAR NOT NULL PRIMARY KEY, \
                   server_id VARCHAR NOT NULL REFERENCES hardware_servers (id), \
                   gpus VARCHAR NOT NULL, memory_gb INTEGER, engine VARCHAR, notes VARCHAR, \
                   updated_at timestamp with time zone NOT NULL); \
                   CREATE INDEX ix_hardware_deployments_server_id ON hardware_deployments (server_id)",
    },
    Migration {
        // SSO group → team mappings are tenancy records, not configuration:
        // they are authored with the team (create/patch/delete) and read on
        // every login and SCIM call. `group_name` is unique across teams,
        // which keeps the one-IdP-group-per-team rule the YAML validator had;
        // the FK removes the old "inert mapping" state a deleted team left.
        //
        // `config_imports` marks a one-time import of a pre-existing
        // deployment's `access.sso.group_mappings` into this table. The marker
        // is what keeps a restart from resurrecting a mapping an admin
        // deleted, so it is written even when the import copied nothing.
        id: "0a5b1554c31b",
        sqlite: "CREATE TABLE team_sso_groups (team_id VARCHAR NOT NULL, \
                 group_name VARCHAR NOT NULL, role VARCHAR, \
                 PRIMARY KEY (team_id, group_name), UNIQUE (group_name), \
                 FOREIGN KEY(team_id) REFERENCES teams (id)); \
                 CREATE TABLE config_imports (name VARCHAR NOT NULL PRIMARY KEY)",
        postgres: "CREATE TABLE team_sso_groups (team_id VARCHAR NOT NULL \
                   REFERENCES teams (id), group_name VARCHAR NOT NULL, role VARCHAR, \
                   PRIMARY KEY (team_id, group_name), UNIQUE (group_name)); \
                   CREATE TABLE config_imports (name VARCHAR NOT NULL PRIMARY KEY)",
    },
    Migration {
        // Versioned rate policies, authored in the admin UI. `policies` is the
        // identity (a name and kind); every edit is an immutable
        // `policy_versions` row, and exactly one of them may be `active` (the
        // partial unique indexes enforce it in the database, not just in the
        // handler). `policy_state.revision` is bumped by every activation and
        // deactivation, so reloads on this and every peer pod notice a policy
        // change the metadata version does not carry.
        id: "f2d9c4a61b7e",
        sqlite: "CREATE TABLE policies (id VARCHAR NOT NULL PRIMARY KEY, \
                 kind VARCHAR NOT NULL, name VARCHAR NOT NULL, description VARCHAR, \
                 created_by VARCHAR NOT NULL, created_at DATETIME NOT NULL); \
                 CREATE UNIQUE INDEX ux_policies_name ON policies (name); \
                 CREATE TABLE policy_versions (policy_id VARCHAR NOT NULL \
                 REFERENCES policies (id), version INTEGER NOT NULL, status VARCHAR NOT NULL, \
                 body TEXT NOT NULL, hash VARCHAR NOT NULL, parent_version INTEGER, \
                 created_by VARCHAR NOT NULL, created_at DATETIME NOT NULL, \
                 activated_by VARCHAR, activated_at DATETIME, \
                 PRIMARY KEY (policy_id, version)); \
                 CREATE UNIQUE INDEX ux_policy_versions_active \
                 ON policy_versions (policy_id) WHERE status = 'active'; \
                 CREATE UNIQUE INDEX ux_policy_versions_draft \
                 ON policy_versions (policy_id) WHERE status = 'draft'; \
                 CREATE TABLE policy_state (id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1), \
                 revision BIGINT NOT NULL); \
                 INSERT INTO policy_state (id, revision) VALUES (1, 0)",
        postgres: "CREATE TABLE policies (id VARCHAR NOT NULL PRIMARY KEY, \
                   kind VARCHAR NOT NULL, name VARCHAR NOT NULL, description VARCHAR, \
                   created_by VARCHAR NOT NULL, \
                   created_at timestamp with time zone NOT NULL); \
                   CREATE UNIQUE INDEX ux_policies_name ON policies (name); \
                   CREATE TABLE policy_versions (policy_id VARCHAR NOT NULL \
                   REFERENCES policies (id), version INTEGER NOT NULL, \
                   status VARCHAR NOT NULL, body TEXT NOT NULL, hash VARCHAR NOT NULL, \
                   parent_version INTEGER, created_by VARCHAR NOT NULL, \
                   created_at timestamp with time zone NOT NULL, activated_by VARCHAR, \
                   activated_at timestamp with time zone, \
                   PRIMARY KEY (policy_id, version)); \
                   CREATE UNIQUE INDEX ux_policy_versions_active \
                   ON policy_versions (policy_id) WHERE status = 'active'; \
                   CREATE UNIQUE INDEX ux_policy_versions_draft \
                   ON policy_versions (policy_id) WHERE status = 'draft'; \
                   CREATE TABLE policy_state (id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1), \
                   revision BIGINT NOT NULL); \
                   INSERT INTO policy_state (id, revision) VALUES (1, 0)",    },
    Migration {
        // Limit policies are one kind of database record: the config's named
        // `governance.limit_policies` are imported into `policies` once (marker
        // `limit_policies` in `config_imports`), and `governance.defaults`
        // becomes these rows — the policy a key or member without its own
        // attachment inherits. A default names a policy; no row, no default.
        id: "7c3e91d0a4b2",
        sqlite: "CREATE TABLE policy_defaults (scope VARCHAR NOT NULL PRIMARY KEY, \
                 policy VARCHAR NOT NULL)",
        postgres: "CREATE TABLE policy_defaults (scope VARCHAR NOT NULL PRIMARY KEY, \
                   policy VARCHAR NOT NULL)",
    },
    Migration {
        // Per-user MCP OAuth tokens. `mcp_oauth_tokens` carries the
        // deployment-wide credential an admin connected once, so every key
        // works one shared upstream identity; this table carries each user's
        // own, connected from their admin session. The data plane resolves
        // the requesting key's user row first and falls back to the shared
        // one. `user_id` is indexed for offboarding purges.
        id: "b8e4f2d09c1a",
        sqlite: "CREATE TABLE mcp_user_oauth_tokens (server_id VARCHAR NOT NULL, \
                 user_id VARCHAR NOT NULL, access_token VARCHAR NOT NULL, \
                 refresh_token VARCHAR, expires_at DATETIME, updated_at DATETIME NOT NULL, \
                 PRIMARY KEY (server_id, user_id)); \
                 CREATE INDEX ix_mcp_user_oauth_tokens_user_id \
                 ON mcp_user_oauth_tokens (user_id)",
        postgres: "CREATE TABLE public.mcp_user_oauth_tokens (server_id VARCHAR NOT NULL, \
                   user_id VARCHAR NOT NULL, access_token VARCHAR NOT NULL, \
                   refresh_token VARCHAR, expires_at timestamp with time zone, \
                   updated_at timestamp with time zone NOT NULL, \
                   PRIMARY KEY (server_id, user_id)); \
                   CREATE INDEX ix_mcp_user_oauth_tokens_user_id \
                   ON public.mcp_user_oauth_tokens (user_id)",
    },
    Migration {
        // The MCP tool catalog: one row per (server, bare upstream tool name)
        // with its approval state. Only the fingerprint of the upstream's
        // description + inputSchema is stored, never the text itself — the
        // admin surface shows the live description from a fresh tools/list.
        // `approved_fingerprint` is the fingerprint at the last approval, so
        // a changed tool is detectable without keeping upstream-authored
        // content. `mcp_catalog_state.revision` is bumped by every status
        // change, so reloads on this and every peer pod notice a catalog
        // change the metadata version does not carry (like policy_state).
        id: "a3c8e5f17b42",
        sqlite: "CREATE TABLE mcp_tools (server_id VARCHAR NOT NULL, \
                 name VARCHAR NOT NULL, status VARCHAR NOT NULL, \
                 fingerprint VARCHAR NOT NULL, approved_fingerprint VARCHAR, \
                 first_seen_at DATETIME NOT NULL, last_seen_at DATETIME NOT NULL, \
                 decided_by VARCHAR, decided_at DATETIME, note VARCHAR, \
                 PRIMARY KEY (server_id, name)); \
                 CREATE TABLE mcp_catalog_state (id INTEGER PRIMARY KEY CHECK (id = 1), \
                 revision BIGINT NOT NULL); \
                 INSERT INTO mcp_catalog_state (id, revision) VALUES (1, 0)",
        postgres: "CREATE TABLE mcp_tools (server_id VARCHAR NOT NULL, \
                   name VARCHAR NOT NULL, status VARCHAR NOT NULL, \
                   fingerprint VARCHAR NOT NULL, approved_fingerprint VARCHAR, \
                   first_seen_at timestamp with time zone NOT NULL, \
                   last_seen_at timestamp with time zone NOT NULL, \
                   decided_by VARCHAR, decided_at timestamp with time zone, \
                   note VARCHAR, PRIMARY KEY (server_id, name)); \
                   CREATE TABLE mcp_catalog_state (id INTEGER PRIMARY KEY CHECK (id = 1), \
                   revision BIGINT NOT NULL); \
                   INSERT INTO mcp_catalog_state (id, revision) VALUES (1, 0)",
    },
    Migration {
        // Tool access policies attach by name, like limit policies: a
        // nullable `tool_policy` on each of the four scopes. The org and
        // team columns are ceilings (every applicable one must permit a
        // call); the key and user columns feed the personal ladder
        // (key → user → the `tool_access` scope default in policy_defaults).
        // NULL = no attachment of its own. The legacy key allowlist columns
        // stay enforced during the transition; a one-time import (marker
        // `mcp_key_allowlists`) copies each distinct non-empty pair into an
        // active `tool_access` policy and attaches it here.
        id: "e5b1d7f39a24",
        sqlite: "ALTER TABLE organizations ADD COLUMN tool_policy VARCHAR; \
                 ALTER TABLE teams ADD COLUMN tool_policy VARCHAR; \
                 ALTER TABLE users ADD COLUMN tool_policy VARCHAR; \
                 ALTER TABLE api_keys ADD COLUMN tool_policy VARCHAR",
        postgres: "ALTER TABLE organizations ADD COLUMN tool_policy VARCHAR; \
                   ALTER TABLE teams ADD COLUMN tool_policy VARCHAR; \
                   ALTER TABLE users ADD COLUMN tool_policy VARCHAR; \
                   ALTER TABLE api_keys ADD COLUMN tool_policy VARCHAR",
    },
    Migration {
        // The Langfuse content mirror's team grant: the content owner's
        // consent to export captured prompt/response to the observability
        // exporter. Team-only on purpose — capture is a key-OR-team opt-in,
        // but no single key may export content its team keeps local. Read at
        // delivery time, so a revoke takes effect before an already-queued
        // batch is sent.
        id: "c4e8a1d7f2b9",
        sqlite: "ALTER TABLE teams ADD COLUMN allow_content_export_langfuse \
                 INTEGER NOT NULL DEFAULT 0",
        postgres: "ALTER TABLE teams ADD COLUMN allow_content_export_langfuse \
                   BOOLEAN NOT NULL DEFAULT FALSE",
    },
    Migration {
        // The org's rate-policy attachment. Every other request scope (team,
        // team member, model, provider) could name a `rate` policy; the org
        // could only carry a lifetime `budget_limit` and a tool_policy
        // ceiling, so a deployment's outermost tenancy level had no per-minute
        // ceiling at all. NULL = no attachment, like the other scopes. A named
        // policy that is not found, or has no active version, enforces
        // nothing — the resolver's usual ladder.
        id: "f7a2c9e01b63",
        sqlite: "ALTER TABLE organizations ADD COLUMN limit_policy VARCHAR",
        postgres: "ALTER TABLE organizations ADD COLUMN limit_policy VARCHAR",
    },
    Migration {
        // The org scope's money windows sum `usage_logs` by org over a
        // window. Every other windowed scope had a `(<scope>, ts)` index; the
        // org had none, so a calendar-month org budget would scan the table
        // on each request. `usage_logs.org_id` already exists. `IF NOT
        // EXISTS`, so an operator can build it beforehand with `CREATE INDEX
        // CONCURRENTLY` instead of having the migration block writes to a
        // large `usage_logs` on Postgres.
        id: "9d1e4b7a2c85",
        sqlite: "CREATE INDEX IF NOT EXISTS ix_usage_logs_org_id_ts ON usage_logs (org_id, ts)",
        postgres: "CREATE INDEX IF NOT EXISTS ix_usage_logs_org_id_ts ON usage_logs (org_id, ts)",
    },
    Migration {
        // The money windows become `budget` policy records, attached by name
        // like the rate policies: a team carries one for itself and one for
        // its members, an org one for itself. A key carries neither (limits
        // belong to the team member). The inline money columns retire —
        // `api_keys.budget_limit`, `teams.budget_limit`,
        // `teams.member_budget`/`member_budget_period` and
        // `organizations.budget_limit` are moved into policies by the import
        // and then refused by the write paths with a 422 naming the
        // replacement. The columns stay for a later release's cleanup
        // migration, so a downgrade still reads its data.
        id: "3b7d1f0c9a46",
        sqlite: "ALTER TABLE teams ADD COLUMN budget_policy VARCHAR; \
                 ALTER TABLE teams ADD COLUMN member_budget_policy VARCHAR; \
                 ALTER TABLE organizations ADD COLUMN budget_policy VARCHAR",
        postgres: "ALTER TABLE teams ADD COLUMN budget_policy VARCHAR; \
                   ALTER TABLE teams ADD COLUMN member_budget_policy VARCHAR; \
                   ALTER TABLE organizations ADD COLUMN budget_policy VARCHAR",
    },
    Migration {
        // Where a policy came from: NULL for one an admin authored by name,
        // `import` for the content-addressed budget policies the one-time
        // import derived from the inline money ceilings, `custom` for the
        // ones the UI's "Custom amount…" found or created. The Budgets tab
        // collapses the last two under "Custom amounts", so a deployment with
        // hundreds of per-team amounts keeps its named policies readable.
        // The import already ran on an upgraded database: its rows are
        // recognised by their author and description.
        id: "6e0a3c5d8f21",
        sqlite: "ALTER TABLE policies ADD COLUMN origin VARCHAR; \
                 UPDATE policies SET origin = 'import' WHERE kind = 'budget' \
                 AND created_by = 'config-import' \
                 AND description = 'Imported from the inline money ceilings'",
        postgres: "ALTER TABLE policies ADD COLUMN origin VARCHAR; \
                   UPDATE policies SET origin = 'import' WHERE kind = 'budget' \
                   AND created_by = 'config-import' \
                   AND description = 'Imported from the inline money ceilings'",
    },
    Migration {
        // Alerts evaluate every budget *window* now, on the member, team and
        // org scopes, and a calendar-month window must alert again in its
        // next month. The dedup key gains the window it is about
        // (`window_start`: the month's first instant for a calendar month;
        // empty for a lifetime or rolling window, which has no reset instant
        // and re-arms when its spend falls back below the threshold).
        // Existing rows are lifetime alerts and carry the empty start.
        id: "5c8e2a91d7f4",
        sqlite: "DROP INDEX IF EXISTS uq_alert_state; \
                 CREATE TABLE alert_states_new ( \
                 id INTEGER NOT NULL PRIMARY KEY, scope VARCHAR NOT NULL, \
                 scope_id VARCHAR NOT NULL, threshold_pct INTEGER NOT NULL, \
                 period VARCHAR NOT NULL, window_start VARCHAR NOT NULL, \
                 limit_value FLOAT NOT NULL, spend_at_fire FLOAT NOT NULL, \
                 fired_at DATETIME NOT NULL); \
                 INSERT INTO alert_states_new (id, scope, scope_id, threshold_pct, period, \
                 window_start, limit_value, spend_at_fire, fired_at) \
                 SELECT id, scope, scope_id, threshold_pct, period, '', limit_value, \
                 spend_at_fire, fired_at FROM alert_states; \
                 DROP TABLE alert_states; \
                 ALTER TABLE alert_states_new RENAME TO alert_states; \
                 CREATE UNIQUE INDEX uq_alert_state ON alert_states \
                 (scope, scope_id, threshold_pct, period, window_start)",
        postgres: "ALTER TABLE alert_states DROP CONSTRAINT IF EXISTS uq_alert_state; \
                   ALTER TABLE alert_states ADD COLUMN window_start VARCHAR NOT NULL DEFAULT ''; \
                   ALTER TABLE alert_states ALTER COLUMN window_start DROP DEFAULT; \
                   ALTER TABLE alert_states ADD CONSTRAINT uq_alert_state UNIQUE \
                   (scope, scope_id, threshold_pct, period, window_start)",
    },
    Migration {
        // The retired inline limits go (phase 6 of the policies-and-budgets
        // plan). Keys carry no limits (D4): their money, rate and policy
        // columns are gone. A team's and an org's money ceilings are `budget`
        // policies, a team's per-minute ceilings rate policies, so the inline
        // columns are gone too. Their values are dropped with them, not
        // imported: the one-time imports that read them were removed in the
        // same change. A stored key scope default goes the same way.
        id: "8b2f6d0e4a17",
        sqlite: "ALTER TABLE api_keys DROP COLUMN budget_limit; \
                 ALTER TABLE api_keys DROP COLUMN rate_limit; \
                 ALTER TABLE api_keys DROP COLUMN tpm_limit; \
                 ALTER TABLE api_keys DROP COLUMN mcp_rate_limit; \
                 ALTER TABLE api_keys DROP COLUMN a2a_rate_limit; \
                 ALTER TABLE api_keys DROP COLUMN limit_policy; \
                 ALTER TABLE teams DROP COLUMN budget_limit; \
                 ALTER TABLE teams DROP COLUMN member_budget; \
                 ALTER TABLE teams DROP COLUMN member_budget_period; \
                 ALTER TABLE teams DROP COLUMN rpm_limit; \
                 ALTER TABLE teams DROP COLUMN tpm_limit; \
                 ALTER TABLE teams DROP COLUMN mcp_rpm_limit; \
                 ALTER TABLE organizations DROP COLUMN budget_limit; \
                 DELETE FROM policy_defaults WHERE scope = 'key'",
        postgres: "ALTER TABLE api_keys DROP COLUMN budget_limit; \
                   ALTER TABLE api_keys DROP COLUMN rate_limit; \
                   ALTER TABLE api_keys DROP COLUMN tpm_limit; \
                   ALTER TABLE api_keys DROP COLUMN mcp_rate_limit; \
                   ALTER TABLE api_keys DROP COLUMN a2a_rate_limit; \
                   ALTER TABLE api_keys DROP COLUMN limit_policy; \
                   ALTER TABLE teams DROP COLUMN budget_limit; \
                   ALTER TABLE teams DROP COLUMN member_budget; \
                   ALTER TABLE teams DROP COLUMN member_budget_period; \
                   ALTER TABLE teams DROP COLUMN rpm_limit; \
                   ALTER TABLE teams DROP COLUMN tpm_limit; \
                   ALTER TABLE teams DROP COLUMN mcp_rpm_limit; \
                   ALTER TABLE organizations DROP COLUMN budget_limit; \
                   DELETE FROM policy_defaults WHERE scope = 'key'",
    },
    Migration {
        // An agent is a service user marked as one, with an owner who
        // answers for it (agent identity, stage A). The owner is a human
        // user of the same org; while the owner is disabled the agent's keys
        // do not authenticate, and the owner cannot be deleted while it owns
        // agents. NULL owner on every non-agent row.
        id: "c4a7e19d2b50",
        sqlite: "ALTER TABLE users ADD COLUMN agent BOOLEAN DEFAULT 0 NOT NULL; \
                 ALTER TABLE users ADD COLUMN owner_id VARCHAR",
        postgres: "ALTER TABLE users ADD COLUMN agent BOOLEAN DEFAULT false NOT NULL; \
                   ALTER TABLE users ADD COLUMN owner_id VARCHAR",
    },
    Migration {
        // The A2A task ledger keeps who owns a task (the team) for as long
        // as the task exists, but not who created it: after
        // `usage_retention_days` the creating key is cleared, so the row no
        // longer leads to a person while the tenant check keeps working.
        // SQLite cannot drop a NOT NULL in place: the table is rebuilt with
        // its indexes.
        id: "e2b6f4a9c071",
        sqlite: "CREATE TABLE a2a_tasks_new ( \
                 agent_id VARCHAR NOT NULL, task_id VARCHAR NOT NULL, \
                 api_key_id VARCHAR, team_id VARCHAR NOT NULL, org_id VARCHAR, \
                 context_id VARCHAR, created_at DATETIME NOT NULL, \
                 PRIMARY KEY (agent_id, task_id)); \
                 INSERT INTO a2a_tasks_new (agent_id, task_id, api_key_id, team_id, org_id, \
                 context_id, created_at) SELECT agent_id, task_id, api_key_id, team_id, \
                 org_id, context_id, created_at FROM a2a_tasks; \
                 DROP TABLE a2a_tasks; \
                 ALTER TABLE a2a_tasks_new RENAME TO a2a_tasks; \
                 CREATE INDEX ix_a2a_tasks_agent_context ON a2a_tasks (agent_id, context_id); \
                 CREATE INDEX ix_a2a_tasks_team_id ON a2a_tasks (team_id)",
        postgres: "ALTER TABLE a2a_tasks ALTER COLUMN api_key_id DROP NOT NULL",
    },
    Migration {
        // The agent fields leave `users` for a table of their own, one row
        // per agent, keyed by its service user (agent identity, phase 1d).
        // The identity stays the service user, so usage rows and member
        // buckets do not change. A row's presence is the agent marker;
        // `owner_id` answers for it and cannot be deleted while it does;
        // `a2a_agent_id` names the A2A agent record the agent is reachable
        // as, at most one agent per record. Every marked user with an
        // existing owner moves over (the write paths never left one without).
        id: "7f3c0a5e9b12",
        sqlite: "CREATE TABLE agents ( \
                 user_id VARCHAR NOT NULL REFERENCES users (id) ON DELETE CASCADE, \
                 owner_id VARCHAR NOT NULL REFERENCES users (id), \
                 a2a_agent_id VARCHAR, description VARCHAR, \
                 PRIMARY KEY (user_id)); \
                 CREATE INDEX ix_agents_owner_id ON agents (owner_id); \
                 CREATE UNIQUE INDEX uq_agents_a2a_agent_id ON agents (a2a_agent_id); \
                 INSERT INTO agents (user_id, owner_id) SELECT id, owner_id FROM users \
                 WHERE agent AND owner_id IN (SELECT id FROM users); \
                 ALTER TABLE users DROP COLUMN agent; \
                 ALTER TABLE users DROP COLUMN owner_id",
        postgres: "CREATE TABLE agents ( \
                   user_id character varying NOT NULL REFERENCES users (id) ON DELETE CASCADE, \
                   owner_id character varying NOT NULL REFERENCES users (id), \
                   a2a_agent_id character varying, description character varying, \
                   PRIMARY KEY (user_id)); \
                   CREATE INDEX ix_agents_owner_id ON agents (owner_id); \
                   CREATE UNIQUE INDEX uq_agents_a2a_agent_id ON agents (a2a_agent_id); \
                   INSERT INTO agents (user_id, owner_id) SELECT id, owner_id FROM users \
                   WHERE agent AND owner_id IN (SELECT id FROM users); \
                   ALTER TABLE users DROP COLUMN agent; \
                   ALTER TABLE users DROP COLUMN owner_id",
    },
    Migration {
        // Workload keys (agent identity phase 3b): a key's credential is a
        // hashed secret (`secret`, every existing key) or a binding of a
        // workload issuer and subject (`workload`), whose `hashed_key` is
        // derived from the binding with a `wl:` prefix no bearer hashes to,
        // so the unique index holds one key per binding.
        id: "a5d0c3e7f914",
        sqlite: "ALTER TABLE api_keys ADD COLUMN credential VARCHAR DEFAULT 'secret' NOT NULL; \
                 ALTER TABLE api_keys ADD COLUMN workload_issuer VARCHAR; \
                 ALTER TABLE api_keys ADD COLUMN workload_subject VARCHAR",
        postgres: "ALTER TABLE api_keys ADD COLUMN credential character varying \
                   DEFAULT 'secret' NOT NULL; \
                   ALTER TABLE api_keys ADD COLUMN workload_issuer character varying; \
                   ALTER TABLE api_keys ADD COLUMN workload_subject character varying",
    },
    Migration {
        // An admin marks a catalog tool high risk: a hint the MCP gateway
        // passes on (`destructiveHint` in tools/list, a `_meta` mark on the
        // result), never an enforcement.
        id: "b8e1f4c2a637",
        sqlite: "ALTER TABLE mcp_tools ADD COLUMN high_risk BOOLEAN DEFAULT 0 NOT NULL",
        postgres: "ALTER TABLE mcp_tools ADD COLUMN high_risk BOOLEAN DEFAULT false NOT NULL",
    },
    Migration {
        // Stage B, acting on behalf of a human (`docs/delegation.md`):
        // a key's delegation binding (the delegation issuer's exact `iss` and
        // the agent's client id there, which a human's token must name as its
        // actor), the teams whose members may delegate to an agent (empty:
        // nobody), and the human on every usage row of a delegated call.
        id: "c2f7a9d4e815",
        sqlite: "ALTER TABLE api_keys ADD COLUMN delegation_issuer VARCHAR; \
                 ALTER TABLE api_keys ADD COLUMN delegation_client_id VARCHAR; \
                 ALTER TABLE agents ADD COLUMN delegation_teams JSON DEFAULT '[]' NOT NULL; \
                 ALTER TABLE usage_logs ADD COLUMN delegator_id VARCHAR",
        postgres: "ALTER TABLE api_keys ADD COLUMN delegation_issuer character varying; \
                   ALTER TABLE api_keys ADD COLUMN delegation_client_id character varying; \
                   ALTER TABLE agents ADD COLUMN delegation_teams json DEFAULT '[]'::json NOT NULL; \
                   ALTER TABLE usage_logs ADD COLUMN delegator_id character varying",
    },
    Migration {
        // Stage C (`docs/agent-chains.md`): one node per A2A send to
        // an agent with a linked identity, written before the send is
        // forwarded. The hop's handle is stored hashed only; `path` lists
        // the identities from the root caller to this hop (loop check);
        // `ts` is the creation time (retention deletes by it). Usage rows
        // name the node and its depth.
        id: "d4a8e2c6b190",
        sqlite: "CREATE TABLE a2a_chains ( \
                 id VARCHAR NOT NULL, handle_hash VARCHAR NOT NULL, parent_id VARCHAR, \
                 depth INTEGER NOT NULL, agent_user_id VARCHAR NOT NULL, \
                 a2a_agent_id VARCHAR NOT NULL, caller_key_id VARCHAR NOT NULL, \
                 path JSON NOT NULL, delegator_id VARCHAR, delegation_team_id VARCHAR, \
                 org_id VARCHAR NOT NULL, ts DATETIME NOT NULL, \
                 expires_at DATETIME NOT NULL, ended_at DATETIME, PRIMARY KEY (id)); \
                 CREATE UNIQUE INDEX uq_a2a_chains_handle_hash ON a2a_chains (handle_hash); \
                 CREATE INDEX ix_a2a_chains_ts ON a2a_chains (ts); \
                 ALTER TABLE usage_logs ADD COLUMN chain_id VARCHAR; \
                 ALTER TABLE usage_logs ADD COLUMN chain_depth INTEGER",
        postgres: "CREATE TABLE a2a_chains ( \
                   id character varying NOT NULL, handle_hash character varying NOT NULL, \
                   parent_id character varying, depth integer NOT NULL, \
                   agent_user_id character varying NOT NULL, \
                   a2a_agent_id character varying NOT NULL, \
                   caller_key_id character varying NOT NULL, path json NOT NULL, \
                   delegator_id character varying, delegation_team_id character varying, \
                   org_id character varying NOT NULL, ts timestamp with time zone NOT NULL, \
                   expires_at timestamp with time zone NOT NULL, \
                   ended_at timestamp with time zone, PRIMARY KEY (id)); \
                   CREATE UNIQUE INDEX uq_a2a_chains_handle_hash ON a2a_chains (handle_hash); \
                   CREATE INDEX ix_a2a_chains_ts ON a2a_chains (ts); \
                   ALTER TABLE usage_logs ADD COLUMN chain_id character varying; \
                   ALTER TABLE usage_logs ADD COLUMN chain_depth integer",
    },
    Migration {
        // Stage C, phase 6c: an agent that acts only within a chain (every
        // key of it must present a live handle, and its rights are narrowed
        // by the chain), and on each node the keys of every hop before it,
        // root first, so a call need not walk the parents to narrow.
        id: "e7b3d1f5a248",
        sqlite: "ALTER TABLE agents ADD COLUMN chain_only BOOLEAN DEFAULT 0 NOT NULL; \
                 ALTER TABLE a2a_chains ADD COLUMN caller_keys JSON DEFAULT '[]' NOT NULL",
        postgres: "ALTER TABLE agents ADD COLUMN chain_only boolean DEFAULT false NOT NULL; \
                   ALTER TABLE a2a_chains ADD COLUMN caller_keys json DEFAULT '[]'::json NOT NULL",
    },
    Migration {
        // Single-use WebAuthn challenges: registration and login challenges
        // travel in signed short-lived cookies, so a second presentation of
        // the same cookie+assertion (notably for sign_count == 0 passkeys)
        // would otherwise replay within the 5-minute window. Recording the
        // SHA-256 of each consumed challenge inside the ceremony's commit
        // transaction rejects any replay across pods; expired rows are pruned
        // by `expires_at`.
        id: "f1a9c4e28b06",
        sqlite: "CREATE TABLE webauthn_consumed_challenges (challenge_hash VARCHAR NOT NULL PRIMARY KEY, \
                 expires_at DATETIME NOT NULL); \
                 CREATE INDEX ix_webauthn_consumed_challenges_expires_at ON webauthn_consumed_challenges (expires_at)",
        postgres: "CREATE TABLE webauthn_consumed_challenges (challenge_hash character varying NOT NULL PRIMARY KEY, \
                   expires_at timestamp with time zone NOT NULL); \
                   CREATE INDEX ix_webauthn_consumed_challenges_expires_at ON webauthn_consumed_challenges (expires_at)",
    },
    Migration {
        // Response caching (`docs/response-cache.md`): a `cache` policy
        // attached to a team or a key (the key's attachment wins; `off` on a
        // key opts it out of its team's), and the stored answers. A row is
        // addressed by the hash of its scope, model and normalized request;
        // `body` holds only ciphertext bound to that hash. `scope_kind` /
        // `scope_id` is the sharing scope (the key's lineage or the team),
        // `team_id` the owning tenant every purge and scope check reads.
        // Instants are epoch seconds, compared as integers on both dialects.
        id: "a3c8e5f1d27b",
        sqlite: "ALTER TABLE teams ADD COLUMN cache_policy VARCHAR; \
                 ALTER TABLE api_keys ADD COLUMN cache_policy VARCHAR; \
                 CREATE TABLE response_cache (cache_key VARCHAR NOT NULL PRIMARY KEY, \
                 team_id VARCHAR NOT NULL, scope_kind VARCHAR NOT NULL, scope_id VARCHAR NOT NULL, \
                 model VARCHAR NOT NULL, policy VARCHAR NOT NULL, body TEXT NOT NULL, \
                 tokens_in BIGINT NOT NULL, tokens_out BIGINT NOT NULL, cost FLOAT NOT NULL, \
                 created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL); \
                 CREATE INDEX ix_response_cache_scope ON response_cache (scope_kind, scope_id, created_at); \
                 CREATE INDEX ix_response_cache_team_id ON response_cache (team_id); \
                 CREATE INDEX ix_response_cache_expires_at ON response_cache (expires_at)",
        postgres: "ALTER TABLE teams ADD COLUMN cache_policy character varying; \
                   ALTER TABLE api_keys ADD COLUMN cache_policy character varying; \
                   CREATE TABLE response_cache (cache_key character varying NOT NULL PRIMARY KEY, \
                   team_id character varying NOT NULL, scope_kind character varying NOT NULL, \
                   scope_id character varying NOT NULL, model character varying NOT NULL, \
                   policy character varying NOT NULL, body text NOT NULL, \
                   tokens_in bigint NOT NULL, tokens_out bigint NOT NULL, \
                   cost double precision NOT NULL, created_at bigint NOT NULL, \
                   expires_at bigint NOT NULL); \
                   CREATE INDEX ix_response_cache_scope ON response_cache (scope_kind, scope_id, created_at); \
                   CREATE INDEX ix_response_cache_team_id ON response_cache (team_id); \
                   CREATE INDEX ix_response_cache_expires_at ON response_cache (expires_at)",
    },
    Migration {
        // Response-cache hits as usage rows: a hit is a served request with
        // no provider, no tokens and no cost; it carries what the replayed
        // answer cost when it was first served, so the dashboard can show
        // what the cache saved. The rollup sums the same three figures.
        id: "b6d2f8a4c913",
        sqlite: "ALTER TABLE usage_logs ADD COLUMN response_cache_hit BOOLEAN DEFAULT 0 NOT NULL; \
                 ALTER TABLE usage_logs ADD COLUMN response_cache_saved_tokens BIGINT DEFAULT 0 NOT NULL; \
                 ALTER TABLE usage_logs ADD COLUMN response_cache_saved_cost FLOAT DEFAULT 0 NOT NULL; \
                 ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_hits INTEGER DEFAULT 0 NOT NULL; \
                 ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_saved_tokens BIGINT DEFAULT 0 NOT NULL; \
                 ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_saved_cost FLOAT DEFAULT 0 NOT NULL",
        postgres: "ALTER TABLE usage_logs ADD COLUMN response_cache_hit BOOLEAN DEFAULT false NOT NULL; \
                   ALTER TABLE usage_logs ADD COLUMN response_cache_saved_tokens bigint DEFAULT 0 NOT NULL; \
                   ALTER TABLE usage_logs ADD COLUMN response_cache_saved_cost double precision DEFAULT 0 NOT NULL; \
                   ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_hits bigint DEFAULT 0 NOT NULL; \
                   ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_saved_tokens bigint DEFAULT 0 NOT NULL; \
                   ALTER TABLE usage_rollup_hourly ADD COLUMN response_cache_saved_cost double precision DEFAULT 0 NOT NULL",
    },
    Migration {
        // Postgres `integer` is 32-bit. The rollup stores one hour's *sums*
        // per (team, model, provider, status), and a sum past 2^31 - 1 made
        // the aggregator's insert fail with "integer out of range" — the
        // watermark never advanced again, and raw rows aged out by retention
        // were lost unaggregated. A WebAuthn signCount is an unsigned 32-bit
        // value, so a counter past 2^31 - 1 failed the passkey's registration
        // or counter update. SQLite integers are already 64-bit.
        id: "22b13c7e1211",
        sqlite: "SELECT 1",
        postgres: "ALTER TABLE usage_rollup_hourly \
                   ALTER COLUMN requests TYPE bigint, \
                   ALTER COLUMN tokens_in TYPE bigint, \
                   ALTER COLUMN tokens_out TYPE bigint, \
                   ALTER COLUMN cached_tokens TYPE bigint, \
                   ALTER COLUMN cache_write_tokens TYPE bigint, \
                   ALTER COLUMN reasoning_tokens TYPE bigint, \
                   ALTER COLUMN tool_calls TYPE bigint, \
                   ALTER COLUMN ttft_count TYPE bigint, \
                   ALTER COLUMN tokens_local TYPE bigint, \
                   ALTER COLUMN tokens_cloud TYPE bigint; \
                   ALTER TABLE webauthn_credentials ALTER COLUMN sign_count TYPE bigint",
    },
    Migration {
        // Multi-pod usage flushes contended on the shared `teams.spend` /
        // `organizations.spend` / `api_keys.spend` rows. Stage per-batch spend
        // increments in an append-only `spend_deltas` table (zero write-write
        // row-lock contention) and fold them from a single advisory-locked
        // task. On Postgres, also lower `fillfactor` on the spend-counter
        // tables (metadata-only `reloptions` change, no rewrite) so folded
        // updates stay HOT.
        id: "7a4e91c3b208",
        sqlite: "CREATE TABLE spend_deltas ( \
                 id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, \
                 scope VARCHAR NOT NULL, \
                 scope_id VARCHAR NOT NULL, \
                 delta FLOAT NOT NULL); \
                 CREATE INDEX ix_spend_deltas_scope_id ON spend_deltas (scope, scope_id)",
        postgres: "CREATE TABLE spend_deltas ( \
                   id BIGSERIAL NOT NULL PRIMARY KEY, \
                   scope VARCHAR NOT NULL, \
                   scope_id VARCHAR NOT NULL, \
                   delta DOUBLE PRECISION NOT NULL); \
                   CREATE INDEX ix_spend_deltas_scope_id ON spend_deltas (scope, scope_id); \
                   ALTER TABLE teams SET (fillfactor = 70); \
                   ALTER TABLE organizations SET (fillfactor = 70); \
                   ALTER TABLE api_keys SET (fillfactor = 70)",
    },
    Migration {
        // Regions became continents (`crate::region`). An organization now
        // either follows the deployment's `open_regions` (NULL) or carries
        // its own list. An org that allowed non-EU egress before keeps
        // everything it could reach: every continent. The key's and the
        // org's `allow_non_eu` columns are no longer read. A stored provider,
        // MCP server or A2A agent in the old `other` region becomes
        // `unassigned`: unreachable until an admin names its continent (the
        // loader reads a leftover `other` the same way).
        id: "99ef670007a0",
        sqlite: "ALTER TABLE organizations ADD COLUMN allowed_regions TEXT; \
                 UPDATE organizations SET allowed_regions = '[\"local\",\"eu\",\"north_america\",\"south_america\",\"asia\",\"oceania\",\"africa\"]' \
                 WHERE allow_non_eu; \
                 UPDATE providers SET attributes = json_set(attributes, '$.region', 'unassigned') \
                 WHERE json_extract(attributes, '$.region') = 'other'; \
                 UPDATE metadata_sections SET attributes = json_set( \
                     attributes, \
                     '$.mcp.servers', \
                     json((SELECT json_group_array( \
                         CASE WHEN json_type(value) = 'object' AND json_extract(value, '$.region') = 'other' \
                              THEN json(json_set(value, '$.region', 'unassigned')) \
                              ELSE json(value) \
                         END \
                     ) FROM json_each(attributes, '$.mcp.servers'))) \
                 ) \
                 WHERE name = 'upstreams' AND json_type(attributes, '$.mcp.servers') = 'array'; \
                 UPDATE metadata_sections SET attributes = json_set( \
                     attributes, \
                     '$.a2a.agents', \
                     json((SELECT json_group_array( \
                         CASE WHEN json_type(value) = 'object' AND json_extract(value, '$.region') = 'other' \
                              THEN json(json_set(value, '$.region', 'unassigned')) \
                              ELSE json(value) \
                         END \
                     ) FROM json_each(attributes, '$.a2a.agents'))) \
                 ) \
                 WHERE name = 'upstreams' AND json_type(attributes, '$.a2a.agents') = 'array'",
        postgres: "ALTER TABLE organizations ADD COLUMN allowed_regions text; \
                   UPDATE organizations SET allowed_regions = '[\"local\",\"eu\",\"north_america\",\"south_america\",\"asia\",\"oceania\",\"africa\"]' \
                   WHERE allow_non_eu; \
                   UPDATE providers SET attributes = jsonb_set(attributes::jsonb, '{region}', '\"unassigned\"'::jsonb)::text \
                   WHERE attributes::jsonb ->> 'region' = 'other'; \
                   UPDATE metadata_sections SET attributes = jsonb_set( \
                       attributes::jsonb, \
                       '{mcp,servers}', \
                       COALESCE(( \
                           SELECT jsonb_agg( \
                               CASE WHEN jsonb_typeof(elem) = 'object' AND elem ->> 'region' = 'other' \
                                    THEN jsonb_set(elem, '{region}', '\"unassigned\"'::jsonb) \
                                    ELSE elem \
                               END \
                           ) FROM jsonb_array_elements(attributes::jsonb -> 'mcp' -> 'servers') AS elem \
                       ), '[]'::jsonb) \
                   )::text \
                   WHERE name = 'upstreams' AND jsonb_typeof(attributes::jsonb -> 'mcp' -> 'servers') = 'array'; \
                   UPDATE metadata_sections SET attributes = jsonb_set( \
                       attributes::jsonb, \
                       '{a2a,agents}', \
                       COALESCE(( \
                           SELECT jsonb_agg( \
                               CASE WHEN jsonb_typeof(elem) = 'object' AND elem ->> 'region' = 'other' \
                                    THEN jsonb_set(elem, '{region}', '\"unassigned\"'::jsonb) \
                                    ELSE elem \
                               END \
                           ) FROM jsonb_array_elements(attributes::jsonb -> 'a2a' -> 'agents') AS elem \
                       ), '[]'::jsonb) \
                   )::text \
                   WHERE name = 'upstreams' AND jsonb_typeof(attributes::jsonb -> 'a2a' -> 'agents') = 'array'",
    },
    Migration {
        // Exact session pricing & A2A chain session roll-up: carry the root
        // caller's session id on each `a2a_chains` node so sub-agent calls
        // inherit it automatically, and index `usage_logs(key_id, session_id)`
        // for fast per-session spend lookups and session budget enforcement.
        id: "4f8a2c9d1e07",
        sqlite: "ALTER TABLE a2a_chains ADD COLUMN session_id VARCHAR; \
                 CREATE INDEX ix_usage_logs_key_session ON usage_logs (api_key_id, session_id)",
        postgres: "ALTER TABLE a2a_chains ADD COLUMN session_id character varying; \
                   CREATE INDEX ix_usage_logs_key_session ON usage_logs (api_key_id, session_id)",
    },
    Migration {
        // Unified tool & skill governance: fingerprinted skill registry with
        // approval status (`pending` | `approved` | `blocked`) and optional
        // capability attenuation bounds (`allowed_servers`, `allowed_tools`,
        // `allowed_llm_tools`).
        id: "9c2e4b7a1f30",
        sqlite: "CREATE TABLE skills ( \
                 id VARCHAR NOT NULL PRIMARY KEY, \
                 kind VARCHAR NOT NULL DEFAULT 'agent_skill', \
                 version VARCHAR NOT NULL DEFAULT '1', \
                 status VARCHAR NOT NULL DEFAULT 'pending', \
                 content_hash VARCHAR NOT NULL, \
                 approved_hash VARCHAR, \
                 allowed_servers TEXT, \
                 allowed_tools TEXT, \
                 allowed_llm_tools TEXT, \
                 decided_by VARCHAR, \
                 decided_at DATETIME, \
                 note TEXT, \
                 created_at DATETIME NOT NULL, \
                 updated_at DATETIME NOT NULL)",
        postgres: "CREATE TABLE skills ( \
                   id character varying NOT NULL PRIMARY KEY, \
                   kind character varying NOT NULL DEFAULT 'agent_skill', \
                   version character varying NOT NULL DEFAULT '1', \
                   status character varying NOT NULL DEFAULT 'pending', \
                   content_hash character varying NOT NULL, \
                   approved_hash character varying, \
                   allowed_servers text, \
                   allowed_tools text, \
                   allowed_llm_tools text, \
                   decided_by character varying, \
                   decided_at timestamp with time zone, \
                   note text, \
                   created_at timestamp with time zone NOT NULL, \
                   updated_at timestamp with time zone NOT NULL)",
    },
    Migration {
        // Developer SSO Device Flow (RFC 8628) & client-facing MCP OAuth 2.1
        // (RFC 9728 / PKCE / RFC 7591 DCR): first-class short-lived OAuth
        // tokens bound to (user_id, team_id) without polluting `api_keys`.
        id: "7e3a91c4d208",
        sqlite: "CREATE TABLE oauth_clients ( \
                 client_id VARCHAR NOT NULL PRIMARY KEY, \
                 client_name VARCHAR NOT NULL, \
                 redirect_uris TEXT NOT NULL, \
                 grant_types TEXT NOT NULL, \
                 token_endpoint_auth_method VARCHAR NOT NULL DEFAULT 'none', \
                 created_at DATETIME NOT NULL); \
                 CREATE TABLE oauth_device_codes ( \
                 device_code_hash VARCHAR NOT NULL PRIMARY KEY, \
                 user_code VARCHAR NOT NULL UNIQUE, \
                 client_id VARCHAR NOT NULL, \
                 scope VARCHAR NOT NULL DEFAULT '', \
                 status VARCHAR NOT NULL DEFAULT 'pending', \
                 user_id VARCHAR, \
                 team_id VARCHAR, \
                 interval_secs INTEGER NOT NULL DEFAULT 5, \
                 last_polled_at DATETIME, \
                 expires_at DATETIME NOT NULL, \
                 created_at DATETIME NOT NULL); \
                 CREATE INDEX ix_oauth_device_codes_expires ON oauth_device_codes (expires_at); \
                 CREATE TABLE oauth_auth_codes ( \
                 code_hash VARCHAR NOT NULL PRIMARY KEY, \
                 client_id VARCHAR NOT NULL, \
                 redirect_uri TEXT NOT NULL, \
                 code_challenge VARCHAR NOT NULL, \
                 code_challenge_method VARCHAR NOT NULL DEFAULT 'S256', \
                 scope VARCHAR NOT NULL DEFAULT '', \
                 resource TEXT, \
                 user_id VARCHAR NOT NULL, \
                 team_id VARCHAR NOT NULL, \
                 expires_at DATETIME NOT NULL, \
                 consumed BOOLEAN NOT NULL DEFAULT 0, \
                 created_at DATETIME NOT NULL); \
                 CREATE INDEX ix_oauth_auth_codes_expires ON oauth_auth_codes (expires_at); \
                 CREATE TABLE oauth_tokens ( \
                 id VARCHAR NOT NULL PRIMARY KEY, \
                 grant_id VARCHAR NOT NULL, \
                 access_token_hash VARCHAR NOT NULL UNIQUE, \
                 refresh_token_hash VARCHAR UNIQUE, \
                 client_id VARCHAR NOT NULL, \
                 user_id VARCHAR NOT NULL, \
                 team_id VARCHAR NOT NULL, \
                 scope VARCHAR NOT NULL DEFAULT '', \
                 resource TEXT, \
                 expires_at DATETIME NOT NULL, \
                 refresh_expires_at DATETIME NOT NULL, \
                 revoked BOOLEAN NOT NULL DEFAULT 0, \
                 created_at DATETIME NOT NULL, \
                 last_used_at DATETIME); \
                 CREATE INDEX ix_oauth_tokens_user ON oauth_tokens (user_id); \
                 CREATE INDEX ix_oauth_tokens_team ON oauth_tokens (team_id); \
                 CREATE INDEX ix_oauth_tokens_expires ON oauth_tokens (expires_at); \
                 CREATE INDEX ix_oauth_tokens_grant ON oauth_tokens (grant_id)",
        postgres: "CREATE TABLE oauth_clients ( \
                   client_id character varying NOT NULL PRIMARY KEY, \
                   client_name character varying NOT NULL, \
                   redirect_uris text NOT NULL, \
                   grant_types text NOT NULL, \
                   token_endpoint_auth_method character varying NOT NULL DEFAULT 'none', \
                   created_at timestamp with time zone NOT NULL); \
                   CREATE TABLE oauth_device_codes ( \
                   device_code_hash character varying NOT NULL PRIMARY KEY, \
                   user_code character varying NOT NULL UNIQUE, \
                   client_id character varying NOT NULL, \
                   scope character varying NOT NULL DEFAULT '', \
                   status character varying NOT NULL DEFAULT 'pending', \
                   user_id character varying, \
                   team_id character varying, \
                   interval_secs integer NOT NULL DEFAULT 5, \
                   last_polled_at timestamp with time zone, \
                   expires_at timestamp with time zone NOT NULL, \
                   created_at timestamp with time zone NOT NULL); \
                   CREATE INDEX ix_oauth_device_codes_expires ON oauth_device_codes (expires_at); \
                   CREATE TABLE oauth_auth_codes ( \
                   code_hash character varying NOT NULL PRIMARY KEY, \
                   client_id character varying NOT NULL, \
                   redirect_uri text NOT NULL, \
                   code_challenge character varying NOT NULL, \
                   code_challenge_method character varying NOT NULL DEFAULT 'S256', \
                   scope character varying NOT NULL DEFAULT '', \
                   resource text, \
                   user_id character varying NOT NULL, \
                   team_id character varying NOT NULL, \
                   expires_at timestamp with time zone NOT NULL, \
                   consumed boolean NOT NULL DEFAULT false, \
                   created_at timestamp with time zone NOT NULL); \
                   CREATE INDEX ix_oauth_auth_codes_expires ON oauth_auth_codes (expires_at); \
                   CREATE TABLE oauth_tokens ( \
                   id character varying NOT NULL PRIMARY KEY, \
                   grant_id character varying NOT NULL, \
                   access_token_hash character varying NOT NULL UNIQUE, \
                   refresh_token_hash character varying UNIQUE, \
                   client_id character varying NOT NULL, \
                   user_id character varying NOT NULL, \
                   team_id character varying NOT NULL, \
                   scope character varying NOT NULL DEFAULT '', \
                   resource text, \
                   expires_at timestamp with time zone NOT NULL, \
                   refresh_expires_at timestamp with time zone NOT NULL, \
                   revoked boolean NOT NULL DEFAULT false, \
                   created_at timestamp with time zone NOT NULL, \
                   last_used_at timestamp with time zone); \
                   CREATE INDEX ix_oauth_tokens_user ON oauth_tokens (user_id); \
                   CREATE INDEX ix_oauth_tokens_team ON oauth_tokens (team_id); \
                   CREATE INDEX ix_oauth_tokens_expires ON oauth_tokens (expires_at); \
                   CREATE INDEX ix_oauth_tokens_grant ON oauth_tokens (grant_id)",
    },
    Migration {
        // Gateway-held `/v1/responses` transcript state (`previous_response_id`
        // for translated Chat-Completions targets): one encrypted transcript
        // snapshot per response id, owned by a key scope and expired by TTL
        // (plus a per-scope entry cap in `response_state.rs`). `body` holds
        // only ciphertext bound to the id and owner; instants are epoch
        // seconds, compared as integers on both dialects.
        id: "c7e4a9d2b615",
        sqlite: "CREATE TABLE response_state ( \
                 response_id VARCHAR NOT NULL PRIMARY KEY, team_id VARCHAR NOT NULL, \
                 scope_kind VARCHAR NOT NULL, scope_id VARCHAR NOT NULL, model VARCHAR NOT NULL, \
                 body TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL); \
                 CREATE INDEX ix_response_state_scope ON response_state (team_id, scope_kind, scope_id, created_at); \
                 CREATE INDEX ix_response_state_team_id ON response_state (team_id); \
                 CREATE INDEX ix_response_state_expires_at ON response_state (expires_at)",
        postgres: "CREATE TABLE response_state ( \
                   response_id character varying NOT NULL PRIMARY KEY, \
                   team_id character varying NOT NULL, scope_kind character varying NOT NULL, \
                   scope_id character varying NOT NULL, model character varying NOT NULL, \
                   body text NOT NULL, created_at bigint NOT NULL, expires_at bigint NOT NULL); \
                   CREATE INDEX ix_response_state_scope ON response_state (team_id, scope_kind, scope_id, created_at); \
                   CREATE INDEX ix_response_state_team_id ON response_state (team_id); \
                   CREATE INDEX ix_response_state_expires_at ON response_state (expires_at)",
    },
    Migration {
        // The second half of an MCP tool's fingerprint: title, annotations
        // and output schema. Separate columns, so approvals recorded before
        // it (and pods still running the previous release) keep comparing the
        // hash they know. NULL = not seen yet; the next observation anchors
        // it without a demotion.
        id: "b3f61d8e7a24",
        sqlite: "ALTER TABLE mcp_tools ADD COLUMN surface_fingerprint VARCHAR; \
                 ALTER TABLE mcp_tools ADD COLUMN approved_surface_fingerprint VARCHAR",
        postgres: "ALTER TABLE mcp_tools ADD COLUMN surface_fingerprint character varying; \
                   ALTER TABLE mcp_tools ADD COLUMN approved_surface_fingerprint character varying",
    },
    Migration {
        // The emergency stop: while set, every credential of the team, or of
        // the organization's teams, is refused at authentication.
        id: "d52a7c90e6f1",
        sqlite: "ALTER TABLE teams ADD COLUMN suspended BOOLEAN DEFAULT 0 NOT NULL; \
                 ALTER TABLE organizations ADD COLUMN suspended BOOLEAN DEFAULT 0 NOT NULL",
        postgres: "ALTER TABLE teams ADD COLUMN suspended boolean DEFAULT false NOT NULL; \
                   ALTER TABLE organizations ADD COLUMN suspended boolean DEFAULT false NOT NULL",
    },
    Migration {
        // What kind of action a tool call was, and how sure that label is.
        // `command` is content: written only for a key or team with
        // `audit_content`, and cleared on the inference retention window.
        id: "a7d3f0b85c19",
        sqlite: "ALTER TABLE tool_results ADD COLUMN actions VARCHAR; \
                 ALTER TABLE tool_results ADD COLUMN confidence VARCHAR; \
                 ALTER TABLE tool_results ADD COLUMN command VARCHAR",
        postgres: "ALTER TABLE tool_results ADD COLUMN actions character varying; \
                   ALTER TABLE tool_results ADD COLUMN confidence character varying; \
                   ALTER TABLE tool_results ADD COLUMN command character varying",
    },
    Migration {
        // Seven routing strategies became four, and an alias record is
        // validated strictly: one stored under a removed name would fail
        // every publish and reload. In every metadata version, draft and
        // history alike:
        //
        // - `least_busy` and `latency` become `balanced`.
        // - `round_robin`, which an absent `routing` used to mean, becomes
        //   `balanced` where it spread requests: with `fallback` (it rotated)
        //   or `session_affinity` (it hashed the session). Without either it
        //   served the first target, which is `priority`, the new default.
        // - `cost` becomes `priority` with the targets in the order it ranked
        //   them, by that version's prices: input + output, a missing side
        //   counting as 0; an unpriced local target is free, an unpriced
        //   cloud one goes last; ties keep their order.
        id: "c61e0d9a7f38",
        sqlite: r"UPDATE model_aliases SET attributes = json_set(attributes, '$.routing', 'balanced')
WHERE json_extract(attributes, '$.routing') IN ('least_busy', 'latency')
   OR (coalesce(json_extract(attributes, '$.routing'), 'round_robin') = 'round_robin'
       AND (lower(json_extract(attributes, '$.policy.fallback')) IN ('1', 'true', 't', 'yes', 'y', 'on')
            OR lower(json_extract(attributes, '$.policy.session_affinity')) IN ('1', 'true', 't', 'yes', 'y', 'on')));
UPDATE model_aliases SET attributes = json_set(attributes, '$.routing', 'priority')
WHERE json_extract(attributes, '$.routing') = 'round_robin';
UPDATE model_aliases SET attributes = json_set(attributes, '$.routing', 'priority', '$.targets', json((
    SELECT json_group_array(json(ranked.item)) FROM (
        SELECT CASE e.type WHEN 'object' THEN e.value ELSE json_quote(e.value) END AS item
        FROM json_each(model_aliases.attributes, '$.targets') e
        LEFT JOIN models m ON m.version = model_aliases.version
            AND m.name = CASE e.type WHEN 'object' THEN json_extract(e.value, '$.model') ELSE e.value END
        LEFT JOIN providers p ON p.version = m.version AND p.id = m.provider_id
        ORDER BY
            CASE WHEN coalesce(json_extract(m.attributes, '$.input_price'), json_extract(m.attributes, '$.output_price')) IS NULL
                      AND coalesce(json_extract(p.attributes, '$.type'), '') <> 'local' THEN 1 ELSE 0 END,
            CAST(coalesce(json_extract(m.attributes, '$.input_price'), 0) AS REAL)
                + CAST(coalesce(json_extract(m.attributes, '$.output_price'), 0) AS REAL),
            e.key
    ) ranked)))
WHERE json_extract(attributes, '$.routing') = 'cost'",
        postgres: r#"UPDATE model_aliases SET attributes = (attributes::jsonb || '{"routing":"balanced"}'::jsonb)::text
WHERE attributes::jsonb ->> 'routing' IN ('least_busy', 'latency')
   OR (coalesce(attributes::jsonb ->> 'routing', 'round_robin') = 'round_robin'
       AND (lower(attributes::jsonb #>> '{policy,fallback}') IN ('1', 'true', 't', 'yes', 'y', 'on')
            OR lower(attributes::jsonb #>> '{policy,session_affinity}') IN ('1', 'true', 't', 'yes', 'y', 'on')));
UPDATE model_aliases SET attributes = (attributes::jsonb || '{"routing":"priority"}'::jsonb)::text
WHERE attributes::jsonb ->> 'routing' = 'round_robin';
UPDATE model_aliases SET attributes = (attributes::jsonb || jsonb_build_object('routing', 'priority', 'targets', (
    SELECT jsonb_agg(e.item ORDER BY
        CASE WHEN coalesce(m.attributes::jsonb ->> 'input_price', m.attributes::jsonb ->> 'output_price') IS NULL
                  AND coalesce(p.attributes::jsonb ->> 'type', '') <> 'local' THEN 1 ELSE 0 END,
        coalesce((m.attributes::jsonb ->> 'input_price')::double precision, 0)
            + coalesce((m.attributes::jsonb ->> 'output_price')::double precision, 0),
        e.position)
    FROM jsonb_array_elements(model_aliases.attributes::jsonb -> 'targets') WITH ORDINALITY AS e(item, position)
    LEFT JOIN models m ON m.version = model_aliases.version
        AND m.name = CASE jsonb_typeof(e.item) WHEN 'object' THEN e.item ->> 'model' ELSE e.item #>> '{}' END
    LEFT JOIN providers p ON p.version = m.version AND p.id = m.provider_id)))::text
WHERE attributes::jsonb ->> 'routing' = 'cost'"#,
    },
    Migration {
        // The user who was shown the key's secret, when it was the key's own
        // user or another one; NULL when it was no user (the master key) or
        // is unknown. A key whose secret somebody else has seen must not use
        // its user's personal MCP connections.
        //
        // Backfilled from the audit log for keys their user minted; a rotated
        // key's row names only its predecessor, so it stays NULL and its user
        // rotates it once more to use their connection again.
        id: "7d2f94b8e0a6",
        sqlite: "ALTER TABLE api_keys ADD COLUMN secret_holder VARCHAR; \
                 UPDATE api_keys SET secret_holder = user_id \
                 WHERE (id, 'user:' || user_id) IN (SELECT target, actor FROM audit_logs \
                 WHERE action = 'key.mint')",
        postgres: "ALTER TABLE api_keys ADD COLUMN secret_holder character varying; \
                   UPDATE api_keys SET secret_holder = user_id \
                   WHERE (id, 'user:' || user_id) IN (SELECT target, actor FROM audit_logs \
                   WHERE action = 'key.mint')",
    },
    Migration {
        // The team a provider-held `/v1/responses` id was handed to
        // (`response_owner.rs`): the SHA-256 of the id, no content. An id may
        // have more than one owner; `expires_at` is epoch seconds.
        id: "e41b7c95d3a8",
        sqlite: "CREATE TABLE response_owners ( \
                 id_hash VARCHAR NOT NULL, team_id VARCHAR NOT NULL, expires_at BIGINT NOT NULL, \
                 PRIMARY KEY (id_hash, team_id)); \
                 CREATE INDEX ix_response_owners_team_id ON response_owners (team_id); \
                 CREATE INDEX ix_response_owners_expires_at ON response_owners (expires_at)",
        postgres: "CREATE TABLE response_owners ( \
                   id_hash character varying NOT NULL, team_id character varying NOT NULL, \
                   expires_at bigint NOT NULL, PRIMARY KEY (id_hash, team_id)); \
                   CREATE INDEX ix_response_owners_team_id ON response_owners (team_id); \
                   CREATE INDEX ix_response_owners_expires_at ON response_owners (expires_at)",
    },
    Migration {
        // Which account at which identity provider a user signs in with
        // (`<client id>@<issuer>` and the ID token's `sub`), so a username
        // the provider gives to somebody else does not open the old account.
        id: "b3f8d25c7a61",
        sqlite: "ALTER TABLE users ADD COLUMN sso_provider VARCHAR; \
                 ALTER TABLE users ADD COLUMN sso_subject VARCHAR",
        postgres: "ALTER TABLE users ADD COLUMN sso_provider character varying; \
                   ALTER TABLE users ADD COLUMN sso_subject character varying",
    },
    Migration {
        // Where an admin request came from, and what the action name of an
        // audit row leaves out. Text on both: the audit hash covers the stored
        // bytes, which a JSON column would rewrite.
        id: "5c0e7b3a9d42",
        sqlite: "ALTER TABLE audit_logs ADD COLUMN client_ip VARCHAR; \
                 ALTER TABLE audit_logs ADD COLUMN detail TEXT",
        postgres: "ALTER TABLE audit_logs ADD COLUMN client_ip character varying; \
                   ALTER TABLE audit_logs ADD COLUMN detail text",
    },
    Migration {
        // The teams an operator token is limited to, a JSON list of ids. NULL:
        // not limited, as every token was before.
        id: "5e9c1f7b3d42",
        sqlite: "ALTER TABLE operator_tokens ADD COLUMN team_ids VARCHAR",
        postgres: "ALTER TABLE operator_tokens ADD COLUMN team_ids character varying",
    },
];

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// An empty database, now at the head (and every migration after it).
    Created,
    /// Nothing to do.
    UpToDate,
    /// These migrations were applied, in order.
    Applied(Vec<&'static str>),
}

#[derive(Debug)]
pub enum SchemaError {
    Db(sqlx::Error),
    /// Tables exist but no version is recorded: nothing says which schema
    /// this database has.
    Unmanaged,
    /// A version this binary does not know.
    Unknown(String),
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemaError::Db(err) => write!(f, "database error: {err}"),
            SchemaError::Unmanaged => write!(
                f,
                "the database has tables but no recorded schema version; this binary manages \
                 only databases it created (start from an empty one)"
            ),
            SchemaError::Unknown(rev) => write!(
                f,
                "the database is at schema version {rev}, which this binary (schema {}) does \
                 not know: a newer einfachllm (or a development build) wrote it, and a schema is \
                 never downgraded; run that newer version, or start from an empty database",
                revision()
            ),
        }
    }
}

impl From<sqlx::Error> for SchemaError {
    fn from(err: sqlx::Error) -> Self {
        SchemaError::Db(err)
    }
}

/// Bring `db` to this binary's schema, or refuse — see the module doc.
pub async fn migrate(db: &Db) -> Result<Outcome, SchemaError> {
    let current = match current_revision(db).await? {
        Some(current) => current,
        None if has_tables(db).await? => return Err(SchemaError::Unmanaged),
        None => {
            if create_baseline(db).await? {
                apply_from(db, 0).await?;
                return Ok(Outcome::Created);
            }
            // A peer created it under the lock while this process waited;
            // continue from whatever it stamped.
            current_revision(db).await?.ok_or(SchemaError::Unmanaged)?
        }
    };
    let start = if current == head() {
        0
    } else {
        match MIGRATIONS.iter().position(|m| m.id == current) {
            Some(index) => index + 1,
            None => return Err(SchemaError::Unknown(current)),
        }
    };
    let applied = apply_from(db, start).await?;
    Ok(if applied.is_empty() {
        Outcome::UpToDate
    } else {
        Outcome::Applied(applied)
    })
}

/// `schema_version.version`, or `None` when the table is absent. An
/// existing table with no row reads as `Unmanaged`: nothing says which
/// schema it has, and this binary does not guess.
async fn current_revision(db: &Db) -> Result<Option<String>, SchemaError> {
    let exists: bool = match db {
        Db::Sqlite(pool) => sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'",
        )
        .fetch_one(pool)
        .await?
            > 0,
        Db::Postgres(pool) => {
            sqlx::query_scalar::<_, bool>("SELECT to_regclass('public.schema_version') IS NOT NULL")
                .fetch_one(pool)
                .await?
        }
    };
    if !exists {
        return Ok(None);
    }
    let row: Option<String> = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar("SELECT version FROM schema_version")
                .fetch_optional(pool)
                .await?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar("SELECT version FROM schema_version")
                .fetch_optional(pool)
                .await?
        }
    };
    row.map(Some).ok_or(SchemaError::Unmanaged)
}

async fn has_tables(db: &Db) -> Result<bool, SchemaError> {
    let count: i64 = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%' AND name != 'schema_version'",
            )
            .fetch_one(pool)
            .await?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar(
                "SELECT count(*) FROM information_schema.tables \
                 WHERE table_schema = 'public' AND table_type = 'BASE TABLE' \
                 AND table_name != 'schema_version'",
            )
            .fetch_one(pool)
            .await?
        }
    };
    Ok(count > 0)
}

/// The whole baseline plus the stamp, in one transaction — under the
/// gateway's advisory lock on Postgres, so two pods booting against an
/// empty database do not both create it. `false` means a peer got there
/// first and this process created nothing.
async fn create_baseline(db: &Db) -> Result<bool, SchemaError> {
    match db {
        Db::Sqlite(pool) => {
            // Write lock up front (`dbx::begin`): two processes migrating one
            // file wait on `busy_timeout` instead of one failing on the
            // lock upgrade. The waiter then has to re-check, exactly as the
            // Postgres arm does — the baselines are plain `CREATE TABLE`, so
            // re-running them after the winner commits fails the boot with
            // "table already exists".
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            let created: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type = 'table' AND name = 'schema_version')",
            )
            .fetch_one(&mut *tx)
            .await?;
            if !created {
                sqlx::raw_sql(SQLITE_BASELINE).execute(&mut *tx).await?;
                sqlx::query("INSERT INTO schema_version (version) VALUES (?)")
                    .bind(head())
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(!created)
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(SCHEMA_LOCK_KEY)
                .execute(&mut *tx)
                .await?;
            // A peer may have won the lock and created everything; re-check
            // inside it rather than fail on the first CREATE.
            let created: bool =
                sqlx::query_scalar("SELECT to_regclass('public.schema_version') IS NOT NULL")
                    .fetch_one(&mut *tx)
                    .await?;
            if !created {
                sqlx::raw_sql(POSTGRES_BASELINE).execute(&mut *tx).await?;
                sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
                    .bind(head())
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(!created)
        }
    }
}

/// Apply `MIGRATIONS[start..]`, each in its own transaction with the stamp
/// updated alongside, so a failure leaves the database at a revision that
/// is exactly what it says.
async fn apply_from(db: &Db, start: usize) -> Result<Vec<&'static str>, SchemaError> {
    let mut applied = Vec::new();
    for (index, migration) in MIGRATIONS.iter().enumerate().skip(start) {
        if apply_one(db, migration, index).await? {
            applied.push(migration.id);
        }
    }
    Ok(applied)
}

/// Where a revision sits in the sequence the baseline starts: `head` is 0
/// and `MIGRATIONS[i]` is `i + 1`.
fn position(revision: &str) -> Option<usize> {
    if revision == head() {
        return Some(0);
    }
    MIGRATIONS
        .iter()
        .position(|m| m.id == revision)
        .map(|i| i + 1)
}

/// Whether `MIGRATIONS[index]` is the migration this revision is waiting for.
///
/// Three answers, not two. Its own predecessor means apply it. A later
/// revision this binary knows means a peer applied it already. Anything else
/// is a revision this binary does not know, and that must refuse rather than
/// pass for "a peer did it" — during a mixed-version rollout an older process
/// can wait here while a newer one migrates past it, and reading that as
/// already-applied would let it boot on a schema it cannot describe. The
/// migrator refuses unknown versions everywhere else for the same reason.
fn due_now(current: &str, index: usize) -> Result<bool, SchemaError> {
    match position(current) {
        Some(at) if at == index => Ok(true),
        Some(at) if at > index => Ok(false),
        _ => Err(SchemaError::Unknown(current.to_owned())),
    }
}

/// Apply one migration, or report that a peer already did.
///
/// The revision is re-read inside the migration's own transaction, under the
/// same advisory lock the baseline takes, and the SQL runs only if the stamp
/// still names this migration's predecessor. Two pods booting against the
/// same database would otherwise both read the old stamp, both compute the
/// same starting index and both run the DDL, and the loser would fail its
/// boot on a duplicate column rather than come up. `gateway` and `serve`
/// migrate at boot, so that is an ordinary rolling deploy, not an edge case.
/// The baseline's lock does not cover this: `pg_advisory_xact_lock` is held
/// for its transaction, which commits before any migration runs.
async fn apply_one(db: &Db, migration: &Migration, index: usize) -> Result<bool, SchemaError> {
    match db {
        Db::Sqlite(pool) => {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            let current: String = sqlx::query_scalar("SELECT version FROM schema_version")
                .fetch_one(&mut *tx)
                .await?;
            if !due_now(&current, index)? {
                return Ok(false);
            }
            sqlx::raw_sql(migration.sqlite).execute(&mut *tx).await?;
            sqlx::query("UPDATE schema_version SET version = ?")
                .bind(migration.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(true)
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(SCHEMA_LOCK_KEY)
                .execute(&mut *tx)
                .await?;
            let current: String = sqlx::query_scalar("SELECT version FROM schema_version")
                .fetch_one(&mut *tx)
                .await?;
            if !due_now(&current, index)? {
                return Ok(false);
            }
            sqlx::raw_sql(migration.postgres).execute(&mut *tx).await?;
            sqlx::query("UPDATE schema_version SET version = $1")
                .bind(migration.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory() -> Db {
        Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap())
    }

    async fn tables(db: &Db) -> Vec<String> {
        let Db::Sqlite(pool) = db else { unreachable!() };
        sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_second_process_finds_the_baseline_already_created() {
        // Two processes booting against one SQLite file: the loser waits on
        // the write lock and must re-check rather than re-run the plain
        // `CREATE TABLE`s and fail its boot.
        let db = memory().await;
        assert!(create_baseline(&db).await.unwrap());
        assert!(!create_baseline(&db).await.unwrap());
        // The loser created nothing: one stamp, one set of tables.
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let stamps: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_version")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(stamps, 1);
        assert!(tables(&db).await.contains(&"api_keys".to_owned()));
    }

    #[test]
    fn the_head_is_a_twelve_hex_id() {
        assert_eq!(head().len(), 12, "{:?}", head());
        assert!(head().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn an_empty_database_is_created_at_the_head_and_then_up_to_date() {
        let db = memory().await;
        assert_eq!(migrate(&db).await.unwrap(), Outcome::Created);
        let names = tables(&db).await;
        for expected in [
            "api_keys",
            "usage_logs",
            "audit_logs",
            "schema_version",
            "a2a_tasks",
        ] {
            assert!(
                names.contains(&expected.to_owned()),
                "{expected} missing from {names:?}"
            );
        }
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let stamped: String = sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_one(pool)
            .await
            .unwrap();
        // The baseline is stamped at the head and every migration is applied
        // on top, so a fresh database ends at the last migration's id — the
        // head itself only while the list is empty.
        assert_eq!(stamped, revision());
        // The migrations really ran, not just their stamp: the column the
        // first one adds is queryable.
        sqlx::query_scalar::<_, i64>("SELECT count(estimated) FROM usage_logs")
            .fetch_one(pool)
            .await
            .expect("the estimated column exists");
        assert_eq!(migrate(&db).await.unwrap(), Outcome::UpToDate);
    }

    #[tokio::test]
    async fn a_migration_a_peer_already_applied_is_skipped_not_repeated() {
        // Two pods booting against one database both read the old stamp and
        // both compute the same starting index. Without the re-check inside
        // the transaction the second would run the DDL again and fail its
        // boot on a duplicate column.
        let db = memory().await;
        assert_eq!(migrate(&db).await.unwrap(), Outcome::Created);
        // A peer's second pass over the same, already-applied list.
        assert!(apply_from(&db, 0).await.unwrap().is_empty());
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let stamped: String = sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(stamped, revision());
    }

    #[tokio::test]
    async fn stored_alias_shadow_blocks_are_stripped() {
        // Every migration but the last, then a stored alias with the removed
        // `shadow` block next to one without, then the last migration.
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            if migration.id == "bf83af5c9b29" {
                let Db::Sqlite(pool) = &db else {
                    unreachable!()
                };
                sqlx::raw_sql(
                    r#"INSERT INTO metadata_versions (version) VALUES (0);
                    INSERT INTO model_aliases (version, name, position, attributes) VALUES
                    (0, 'mirrored', 0, '{"targets":["m"],"shadow":{"model":"s","sample_rate":0.5}}'),
                    (0, 'nulled', 1, '{"targets":["m"],"shadow":null}'),
                    (0, 'plain', 2, '{"targets":["m"],"routing":"priority"}')"#,
                )
                .execute(pool)
                .await
                .unwrap();
            }
            assert!(apply_one(&db, migration, index).await.unwrap());
        }
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT name, attributes FROM model_aliases ORDER BY position")
                .fetch_all(pool)
                .await
                .unwrap();
        assert_eq!(
            rows,
            vec![
                ("mirrored".into(), r#"{"targets":["m"]}"#.into()),
                ("nulled".into(), r#"{"targets":["m"]}"#.into()),
                (
                    "plain".into(),
                    r#"{"targets":["m"],"routing":"priority"}"#.into()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn stored_routing_strategies_become_the_four_that_remain() {
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            if migration.id == "c61e0d9a7f38" {
                sqlx::raw_sql(include_str!("../tests/support/routing_strategies.sql"))
                    .execute(pool)
                    .await
                    .unwrap();
            }
            assert!(apply_one(&db, migration, index).await.unwrap());
        }
        let expected: &[(i64, &str, Option<&str>, &str)] =
            include!("../tests/support/routing_strategies_expected.in");
        for (version, name, routing, targets) in expected {
            let attributes: String = sqlx::query_scalar(
                "SELECT attributes FROM model_aliases WHERE version = ? AND name = ?",
            )
            .bind(version)
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap();
            let stored: serde_json::Value = serde_json::from_str(&attributes).unwrap();
            let targets: serde_json::Value = serde_json::from_str(targets).unwrap();
            assert_eq!(stored["routing"].as_str(), *routing, "{version}/{name}");
            assert_eq!(stored["targets"], targets, "{version}/{name}");
        }
    }

    /// Only a key whose user minted it is known to be held by that user.
    #[tokio::test]
    async fn the_secret_holder_is_backfilled_from_the_users_own_mints() {
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            if migration.id == "7d2f94b8e0a6" {
                sqlx::raw_sql(include_str!("../tests/support/secret_holder.sql"))
                    .execute(pool)
                    .await
                    .unwrap();
            }
            assert!(apply_one(&db, migration, index).await.unwrap());
        }
        let held: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT id, secret_holder FROM api_keys ORDER BY id")
                .fetch_all(pool)
                .await
                .unwrap();
        let expected = [
            ("by-lead", None),
            ("by-master", None),
            ("by-self", Some("alice")),
            ("unaudited", None),
        ]
        .map(|(id, holder)| (id.to_owned(), holder.map(str::to_owned)));
        assert_eq!(held, expected);
    }

    /// Phase 1d: every agent marked on `users` moves into `agents` with its
    /// owner, the columns go, and from then on the owner is a reference: it
    /// cannot be deleted while it answers for an agent, while deleting the
    /// agent's own user takes its row along.
    #[tokio::test]
    async fn agent_marks_move_into_the_agents_table() {
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            if migration.id == "7f3c0a5e9b12" {
                let Db::Sqlite(pool) = &db else {
                    unreachable!()
                };
                sqlx::raw_sql(
                    "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0); \
                     INSERT INTO users (id, org_id, type, role) VALUES ('anna', 'o', 'human', 'member'); \
                     INSERT INTO users (id, org_id, type, role, agent, owner_id) \
                     VALUES ('bot', 'o', 'service', 'member', 1, 'anna'); \
                     INSERT INTO users (id, org_id, type, role) VALUES ('svc', 'o', 'service', 'member')",
                )
                .execute(pool)
                .await
                .unwrap();
            }
            assert!(apply_one(&db, migration, index).await.unwrap());
        }
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let rows: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT user_id, owner_id, a2a_agent_id FROM agents ORDER BY user_id")
                .fetch_all(pool)
                .await
                .unwrap();
        assert_eq!(rows, vec![("bot".into(), "anna".into(), None)]);
        assert!(
            sqlx::query("SELECT agent FROM users")
                .fetch_all(pool)
                .await
                .is_err(),
            "the marker column is gone"
        );
        assert!(
            sqlx::query("DELETE FROM users WHERE id = 'anna'")
                .execute(pool)
                .await
                .is_err(),
            "an owner cannot be deleted while it answers for an agent"
        );
        sqlx::query("DELETE FROM users WHERE id = 'bot'")
            .execute(pool)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(left, 0, "deleting the agent's user deletes its row");
    }

    /// An invite cannot outlive or predate its user: the reference that
    /// closes the mint-versus-delete race, enforced on SQLite too.
    #[tokio::test]
    async fn an_invite_belongs_to_its_user_row() {
        let db = memory().await;
        migrate(&db).await.unwrap();
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let invite = "INSERT INTO user_invites (user_id, token_hash, created_by, created_at, \
                      expires_at) VALUES (?, ?, 'master', '2026-01-01 00:00:00', \
                      '2026-01-02 00:00:00')";
        let orphan = sqlx::query(invite)
            .bind("ghost")
            .bind("h0")
            .execute(pool)
            .await;
        assert!(orphan.is_err(), "an invite for a missing user is refused");
        sqlx::raw_sql(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0); \
             INSERT INTO users (id, org_id, type, role) VALUES ('alice', 'o', 'human', 'member')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(invite)
            .bind("alice")
            .bind("h1")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = 'alice'")
            .execute(pool)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM user_invites")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(left, 0, "deleting the user deletes its invite");
        // A redeem marks the invite claimed and spends it only with the
        // password write. Deleting and re-creating the user in between
        // leaves that write nothing to spend, so it sets no password.
        sqlx::raw_sql(
            "INSERT INTO users (id, org_id, type, role) VALUES ('alice', 'o', 'human', 'member')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(invite)
            .bind("alice")
            .bind("h2")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("UPDATE user_invites SET claimed = 1 WHERE token_hash = 'h2'")
            .execute(pool)
            .await
            .unwrap();
        sqlx::raw_sql(
            "DELETE FROM users WHERE id = 'alice'; \
             INSERT INTO users (id, org_id, type, role) VALUES ('alice', 'o', 'human', 'member')",
        )
        .execute(pool)
        .await
        .unwrap();
        let spent = sqlx::query("DELETE FROM user_invites WHERE token_hash = 'h2' AND claimed = 1")
            .execute(pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(spent, 0, "the re-created user inherits no claimed invite");
    }

    #[test]
    fn a_revision_under_the_lock_is_classified_three_ways() {
        // Its own predecessor: due. A later revision this binary knows: a
        // peer got there first. Anything else: refuse, rather than let an
        // older process boot on a schema a newer one migrated it to.
        assert!(due_now(head(), 0).unwrap());
        if let Some(first) = MIGRATIONS.first() {
            assert!(!due_now(first.id, 0).unwrap());
        }
        assert!(matches!(
            due_now("ffffffffffff", 0),
            Err(SchemaError::Unknown(rev)) if rev == "ffffffffffff"
        ));
    }

    #[tokio::test]
    async fn an_older_or_unknown_revision_is_refused() {
        let db = memory().await;
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        sqlx::raw_sql(
            "CREATE TABLE schema_version (version VARCHAR(32) NOT NULL); \
             INSERT INTO schema_version VALUES ('7d2aa776e8b9'); \
             CREATE TABLE api_keys (id VARCHAR PRIMARY KEY)",
        )
        .execute(pool)
        .await
        .unwrap();
        match migrate(&db).await {
            Err(SchemaError::Unknown(rev)) => assert_eq!(rev, "7d2aa776e8b9"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        // Nothing was touched.
        assert_eq!(tables(&db).await, vec!["api_keys", "schema_version"]);
    }

    #[tokio::test]
    async fn a_create_all_database_is_refused_rather_than_stamped() {
        // Tables without a recorded version: nothing says which schema they
        // are, so this side must not guess.
        let db = memory().await;
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        sqlx::raw_sql("CREATE TABLE api_keys (id VARCHAR PRIMARY KEY)")
            .execute(pool)
            .await
            .unwrap();
        assert!(matches!(migrate(&db).await, Err(SchemaError::Unmanaged)));
    }

    #[tokio::test]
    async fn every_migration_id_is_a_twelve_hex_id_and_distinct() {
        let mut seen = vec![head()];
        for migration in MIGRATIONS {
            assert_eq!(migration.id.len(), 12, "{:?}", migration.id);
            assert!(migration.id.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(
                !seen.contains(&migration.id),
                "duplicate {:?}",
                migration.id
            );
            seen.push(migration.id);
        }
    }

    #[tokio::test]
    async fn the_baseline_reapplies_to_the_same_schema() {
        // What the baseline creates must be exactly what the dump says: a
        // dump that SQLite rewrites on the way in would drift silently. The
        // baseline alone, without the migrations — those are by definition
        // changes to it, and the next re-dump folds them in.
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT type, sql FROM sqlite_master WHERE sql IS NOT NULL \
             AND name NOT LIKE 'sqlite_%' \
             ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        let redumped: String = rows
            .iter()
            .map(|(_, sql)| format!("{};", sql.trim()))
            .collect::<Vec<_>>()
            .join("\n\n")
            + "\n";
        assert_eq!(redumped, SQLITE_BASELINE);
    }

    #[tokio::test]
    async fn webauthn_consumed_challenges_migration_enforces_single_use() {
        let db = memory().await;
        assert_eq!(migrate(&db).await.unwrap(), Outcome::Created);
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let first = sqlx::query(
            "INSERT INTO webauthn_consumed_challenges (challenge_hash, expires_at) \
             VALUES ('abc', '2026-11-24T00:05:00Z') ON CONFLICT (challenge_hash) DO NOTHING",
        )
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
        let replay = sqlx::query(
            "INSERT INTO webauthn_consumed_challenges (challenge_hash, expires_at) \
             VALUES ('abc', '2026-11-24T00:05:00Z') ON CONFLICT (challenge_hash) DO NOTHING",
        )
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(first, 1);
        assert_eq!(replay, 0);
    }

    #[tokio::test]
    async fn region_migration_preserves_nested_fields() {
        let db = memory().await;
        create_baseline(&db).await.unwrap();
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            if migration.id == "99ef670007a0" {
                let Db::Sqlite(pool) = &db else {
                    unreachable!()
                };
                sqlx::raw_sql(
                    "INSERT INTO metadata_versions (version) VALUES (1); \
                     INSERT INTO providers (version, id, position, attributes) VALUES \
                     (1, 'p1', 0, '{\"id\":\"p1\",\"region\":\"other\",\"note\":\"other\"}'), \
                     (1, 'p2', 1, '{\"id\":\"p2\",\"region\":\"eu\"}'); \
                     INSERT INTO metadata_sections (version, name, attributes) VALUES \
                     (1, 'upstreams', '{\"mcp\":{\"servers\":[\
                         {\"id\":\"s1\",\"region\":\"local\",\"env\":{\"region\":\"other\"}},\
                         {\"id\":\"s2\",\"region\":\"other\",\"env\":{\"region\":\"other\"}}\
                     ]},\"a2a\":{\"agents\":[\
                         {\"id\":\"a1\",\"region\":\"other\",\"meta\":{\"region\":\"other\"}},\
                         {\"id\":\"a2\",\"region\":\"eu\"}\
                     ]}}')",
                )
                .execute(pool)
                .await
                .unwrap();
            }
            assert!(apply_one(&db, migration, index).await.unwrap());
        }
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let p1: String =
            sqlx::query_scalar("SELECT attributes FROM providers WHERE version = 1 AND id = 'p1'")
                .fetch_one(pool)
                .await
                .unwrap();
        let p1_json: serde_json::Value = serde_json::from_str(&p1).unwrap();
        assert_eq!(p1_json["region"], "unassigned");
        assert_eq!(p1_json["note"], "other");

        let upstreams: String = sqlx::query_scalar(
            "SELECT attributes FROM metadata_sections WHERE version = 1 AND name = 'upstreams'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        let u: serde_json::Value = serde_json::from_str(&upstreams).unwrap();
        assert_eq!(u["mcp"]["servers"][0]["region"], "local");
        assert_eq!(
            u["mcp"]["servers"][0]["env"]["region"], "other",
            "nested env.region must not be rewritten"
        );
        assert_eq!(u["mcp"]["servers"][1]["region"], "unassigned");
        assert_eq!(
            u["mcp"]["servers"][1]["env"]["region"], "other",
            "nested env.region must not be rewritten even when server region is other"
        );
        assert_eq!(u["a2a"]["agents"][0]["region"], "unassigned");
        assert_eq!(u["a2a"]["agents"][0]["meta"]["region"], "other");
        assert_eq!(u["a2a"]["agents"][1]["region"], "eu");
    }
}
