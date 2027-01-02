//! Load published database metadata and atomically refresh the serving snapshot.
//! POST /admin/reload publishes the draft; peer notifications, polling and
//! SIGHUP adopt the published version without rereading bootstrap YAML.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};

use crate::proxy::AppState;
use einfachllm_core::config::schema::{Config, UNLIMITED_POLICY};
use einfachllm_core::config::validation::{tenancy_config_warnings, TeamRefs};
use einfachllm_core::config::DpConfig;
use einfachllm_core::dbx::{self, Val};

/// `DATABASE_URL` when unset: `einfachllm.db` in the working directory.
pub const DEFAULT_DATABASE_URL: &str = "sqlite://./einfachllm.db";

/// `DATABASE_URL`, as the snapshot carries it.
pub fn database_url() -> String {
    einfachllm_core::config::loader::runtime_env("DATABASE_URL")
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_DATABASE_URL.to_owned())
}

/// What [`apply`] swapped: the two configs the summary compares.
pub struct Applied {
    pub old: Arc<Config>,
    pub new: Arc<Config>,
    /// The snapshot's content hash changed (the new document was published).
    pub changed: bool,
    pub ttl_changed: bool,
    pub admin_ttl_changed: bool,
    pub spend_ttl_changed: bool,
}

/// Swap `new` in. The snapshot is built first, so a config the builder
/// cannot render leaves the running one untouched; then the source and the
/// snapshot are replaced, and the caches the gateway's reload clears are
/// cleared here too.
pub async fn apply(state: &AppState, new: Config) -> Result<Applied, String> {
    // `new` came through `store::load`, which folded the database policies in,
    // so the snapshot and its `config_hash` carry them.
    let snapshot = DpConfig::from_config(&new, &database_url())?;
    let new_spend_ttl = Duration::try_from_secs_f64(new.settings.budget_spend_cache_ttl_seconds)
        .map_err(|_| "budget_spend_cache_ttl_seconds must be a valid Duration".to_owned())?;
    let new = Arc::new(new);
    let old = std::mem::replace(
        &mut *state.source.write().expect("source lock"),
        new.clone(),
    );
    let changed = {
        let mut live = state.config.write().expect("config lock");
        let changed = live.config_hash != snapshot.config_hash;
        if changed {
            *live = Arc::new(snapshot);
        }
        changed
    };
    let spend_ttl_changed = old.settings.budget_spend_cache_ttl_seconds
        != new.settings.budget_spend_cache_ttl_seconds
        || state.spend_cache.ttl() != new_spend_ttl;
    if spend_ttl_changed {
        state.spend_cache.set_ttl(new_spend_ttl);
    }
    let ttl_changed = old.settings.key_cache_ttl_seconds != new.settings.key_cache_ttl_seconds;
    if ttl_changed {
        state
            .cache
            .set_ttl(Duration::from_secs_f64(new.settings.key_cache_ttl_seconds));
        state.cache.clear().await;
    }
    let admin_ttl_changed = old.settings.admin_principal_cache_ttl_seconds
        != new.settings.admin_principal_cache_ttl_seconds;
    if admin_ttl_changed {
        state.admin_principals.set_ttl(Duration::from_secs_f64(
            new.settings.admin_principal_cache_ttl_seconds,
        ));
    }
    // SSO: the issuer or the mappings may have changed — drop the cached
    // discovery/JWKS and every cached principal so the new config bites.
    state.oidc.clear();
    state.admin_principals.clear().await;
    // Workload issuers: a new or changed one is fetched now, a removed one
    // stops authenticating; unchanged ones keep their key sets.
    let issuers = state.current_config().workload_issuers.clone();
    state.workload.sync(&issuers).await;
    let delegation_issuers = crate::delegation_issuer_keys(&state.current_config());
    state.delegation.sync(&delegation_issuers).await;
    if let Some(alerts) = &state.admin_alerts {
        let settings = &state.current_config().alerts;
        alerts.set_wanted(
            settings
                .as_ref()
                .map(|alerts| alerts.admin_events.clone())
                .unwrap_or_default(),
        );
    }
    Ok(Applied {
        old,
        new,
        changed,
        ttl_changed,
        admin_ttl_changed,
        spend_ttl_changed,
    })
}

/// Tell the peers this pod reloaded, so a reload is cluster-wide however it
/// was triggered. `pg_notify` is transactional: queued and committed here, so
/// the peers hear it exactly when this reload is done. Best-effort — a pod
/// that cannot reach the database has bigger problems than a stale peer.
pub async fn notify_peers(state: &AppState) -> Result<(), sqlx::Error> {
    let mut tx = dbx::begin(&state.db).await?;
    einfachllm_core::events::notify(&mut tx, einfachllm_core::events::CONFIG_RELOAD, None).await?;
    tx.commit().await
}

/// Re-read published database metadata and apply it — the SIGHUP and peer-event
/// path. A config that fails to load keeps the running one, loudly.
///
/// `broadcast` is what separates the two callers: SIGHUP is an operator
/// reloading *the cluster* and must reach the peers exactly as
/// `POST /admin/reload` does, while a peer's own `config.reload` event must
/// not be echoed back or the fleet would notify itself in a loop.
pub async fn reload_from_database(state: &AppState, broadcast: bool, force: bool) {
    // Notifications and SIGHUP also refresh secret-manager references whose
    // resolved values may change without a new metadata version. Polling can
    // skip an unchanged version; a peer event must not discard a forced refresh.
    let _serialized = state.config_lock.lock().await;
    // A policy activation bumps `policy_state.revision` and not the metadata
    // version, so the poll has to compare both or it would skip the change
    // that matters most.
    let policy_revision = match einfachllm_core::policy::store::revision(&state.db).await {
        Ok(revision) => revision,
        Err(err) => {
            eprintln!("policy refresh failed, keeping the running config: {err}");
            return;
        }
    };
    let policy_unchanged = policy_revision
        == state
            .policy_revision
            .load(std::sync::atomic::Ordering::Acquire);
    // A catalog status change bumps `mcp_catalog_state.revision` and not the
    // metadata version either, so the poll compares it the same way.
    let catalog_revision = match einfachllm_core::mcp_catalog::revision(&state.db).await {
        Ok(revision) => revision,
        Err(err) => {
            eprintln!("mcp catalog refresh failed, keeping the running config: {err}");
            return;
        }
    };
    let catalog_unchanged =
        catalog_revision == state.mcp_catalog.read().expect("mcp catalog lock").revision;
    if !force {
        match einfachllm_core::config::store::active_version(&state.db).await {
            Ok(version)
                if version
                    == state
                        .config_version
                        .load(std::sync::atomic::Ordering::Acquire)
                    && policy_unchanged
                    && catalog_unchanged =>
            {
                return
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("config refresh failed, keeping the running config: {err}");
                return;
            }
        }
    }
    let stored = match crate::config_store::required(&state.db).await {
        Ok(stored) => stored,
        Err(err) => {
            eprintln!("config refresh failed, keeping the running config: {err}");
            return;
        }
    };
    if !force
        && stored.active_version
            == state
                .config_version
                .load(std::sync::atomic::Ordering::Acquire)
        && policy_unchanged
        && catalog_unchanged
    {
        return;
    }
    match einfachllm_core::config::store::load_with_revision(&state.db, stored.active).await {
        Ok((config, loaded_policy_revision)) => match apply(state, config).await {
            Ok(applied) => {
                if applied.changed {
                    let hash = state.current_config().config_hash.clone();
                    println!("config reloaded from database ({hash})");
                }
                state
                    .config_version
                    .store(stored.active_version, std::sync::atomic::Ordering::Release);
                state
                    .policy_revision
                    .store(loaded_policy_revision, std::sync::atomic::Ordering::Release);
                // The catalog rides the same reload: swap its snapshot even
                // when the config document itself did not change.
                refresh_catalog(state).await;
                // `POST /admin/reload` answers these in its body; SIGHUP and a
                // peer's `config.reload` have no body to answer in, and used
                // to drop them on the floor — so a reference the database no
                // longer resolves silently stopped enforcing anything.
                report_dangling(state, &applied.new).await;
                if broadcast && notify_peers(state).await.is_err() {
                    eprintln!("config reloaded locally, but the peers could not be notified");
                }
            }
            Err(err) => eprintln!("config reload failed, keeping the running config: {err}"),
        },
        Err(err) => eprintln!("config reload failed, keeping the running config: {err}"),
    }
}

/// Load the catalog and swap its serving snapshot, refreshing the Prometheus
/// gauge. A database that cannot be read keeps the running catalog — the
/// gates read the snapshot only, so a stale catalog enforces the last known
/// decisions rather than failing open.
pub async fn refresh_catalog(state: &AppState) {
    match einfachllm_core::mcp_catalog::load(&state.db).await {
        Ok(catalog) => {
            let counts = catalog.counts();
            *state.mcp_catalog.write().expect("mcp catalog lock") = Arc::new(catalog);
            state.metrics.set_mcp_catalog_tools(counts);
        }
        Err(err) => {
            eprintln!("mcp catalog refresh failed, keeping the running catalog: {err}");
        }
    }
}

/// Log the dangling references a reload leaves behind. A database that
/// cannot be read is reported as such rather than passed off as a clean
/// bill: the check not running is not the same as it finding nothing.
async fn report_dangling(state: &AppState, new: &Config) {
    match dangling_tenancy_refs(&state.db, new).await {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("warning: {warning}");
            }
        }
        Err(err) => eprintln!("warning: could not check tenancy references: {err}"),
    }
}

/// Every DB-authored reference into the config that the new document no
/// longer defines: a team's `limit_policy`, `member_limit_policy`,
/// `guardrail_policy` or `allowed_models`, and the role of any team's SSO group mapping (a custom role removed from
/// `settings.custom_roles` must not leave a login provisioning a role that no
/// longer resolves).
///
/// The load checks a model, provider, MCP server or A2A agent naming an
/// absent `limit_policy` against the policy records and fails. Team
/// references are written through the admin API, which checks them too, so a
/// dangling limit policy is only reachable through a direct database write —
/// and it fails open: `PolicyCatalog::resolve` reads a name it cannot find as
/// no policy at all. (A dangling *guardrail* policy fails closed.) Hence a
/// warning rather than silence, on every reload path.
///
/// Never fails a reload: an operator whose config no longer matches the
/// tenancy they authored gets told, not cut off.
pub async fn dangling_tenancy_refs(
    db: &einfachllm_core::auth::Db,
    new: &Config,
) -> Result<Vec<String>, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let team_rows = tx
        .fetch_all(
            "SELECT id, limit_policy, member_limit_policy, guardrail_policy, tool_policy, \
             CAST(allowed_models AS TEXT) AS allowed_models \
             FROM teams ORDER BY id",
            &[],
        )
        .await?;
    let mapping_rows = tx
        .fetch_all(
            "SELECT team_id, group_name, role FROM team_sso_groups \
             WHERE role IS NOT NULL ORDER BY group_name",
            &[],
        )
        .await?;
    // The tool_policy attachments: org and team ceilings, user and key
    // personal layers. Like the rate references they fail open (a dangling
    // name enforces nothing), so a warning rather than a refused reload.
    let org_tool_rows = tx
        .fetch_all(
            "SELECT id, tool_policy, limit_policy FROM organizations \
             WHERE tool_policy IS NOT NULL OR limit_policy IS NOT NULL ORDER BY id",
            &[],
        )
        .await?;
    let user_tool_rows = tx
        .fetch_all(
            "SELECT id, tool_policy FROM users \
             WHERE tool_policy IS NOT NULL ORDER BY id",
            &[],
        )
        .await?;
    let key_tool_rows = tx
        .fetch_all(
            "SELECT DISTINCT tool_policy FROM api_keys \
             WHERE tool_policy IS NOT NULL AND revoked = ?",
            &[Val::Bool(false)],
        )
        .await?;
    tx.rollback().await;

    struct TeamRow {
        id: String,
        limit_policy: Option<String>,
        member_limit_policy: Option<String>,
        guardrail_policy: Option<String>,
        tool_policy: Option<String>,
        allowed_models: Vec<String>,
    }
    let teams: Vec<TeamRow> = team_rows
        .iter()
        .map(|row| TeamRow {
            id: row.string_("id"),
            limit_policy: row.opt_string("limit_policy"),
            member_limit_policy: row.opt_string("member_limit_policy"),
            guardrail_policy: row.opt_string("guardrail_policy"),
            tool_policy: row.opt_string("tool_policy"),
            allowed_models: dbx::parse_json_list(row.opt_string("allowed_models")),
        })
        .collect();
    let refs: Vec<TeamRefs<'_>> = teams
        .iter()
        .map(|team| TeamRefs {
            team_id: &team.id,
            limit_policy: team.limit_policy.as_deref(),
            member_limit_policy: team.member_limit_policy.as_deref(),
            guardrail_policy: team.guardrail_policy.as_deref(),
            allowed_models: &team.allowed_models,
        })
        .collect();
    let mut warnings = tenancy_config_warnings(new, &refs);
    for row in &mapping_rows {
        let role = row.string_("role");
        let known = einfachllm_core::rbac::is_builtin_role(&role)
            || new
                .settings
                .custom_roles
                .iter()
                .any(|(name, _)| name == &role);
        if !known {
            warnings.push(format!(
                "team {} sso group {} references unknown role {}",
                einfachllm_core::textfmt::quote(&row.string_("team_id")),
                einfachllm_core::textfmt::quote(&row.string_("group_name")),
                einfachllm_core::textfmt::quote(&role)
            ));
        }
    }
    let tool_known = |name: &str| {
        name == UNLIMITED_POLICY || new.settings.tool_policy_names.iter().any(|n| n == name)
    };
    for row in &org_tool_rows {
        if let Some(name) = row.opt_string("tool_policy").filter(|n| !tool_known(n)) {
            warnings.push(format!(
                "org {} references unknown tool_policy {}",
                einfachllm_core::textfmt::quote(&row.string_("id")),
                einfachllm_core::textfmt::quote(&name)
            ));
        }
        // The org's rate-policy attachment: the same dangling-reference
        // warning keys and teams get.
        if let Some(name) = row.opt_string("limit_policy") {
            if name != UNLIMITED_POLICY && !new.settings.limit_policy_names.contains(&name) {
                warnings.push(format!(
                    "org {} references unknown limit_policy {}",
                    einfachllm_core::textfmt::quote(&row.string_("id")),
                    einfachllm_core::textfmt::quote(&name)
                ));
            }
        }
    }
    for team in &teams {
        if let Some(name) = team.tool_policy.as_deref().filter(|n| !tool_known(n)) {
            warnings.push(format!(
                "team {}: unknown tool_policy {}: no tool access policy of that name exists",
                einfachllm_core::textfmt::quote(&team.id),
                einfachllm_core::textfmt::quote(name)
            ));
        }
    }
    for row in &user_tool_rows {
        if let Some(name) = row.opt_string("tool_policy").filter(|n| !tool_known(n)) {
            warnings.push(format!(
                "user {} references unknown tool_policy {}",
                einfachllm_core::textfmt::quote(&row.string_("id")),
                einfachllm_core::textfmt::quote(&name)
            ));
        }
    }
    let key_tool_policies: BTreeSet<String> = key_tool_rows
        .iter()
        .filter_map(|row| row.opt_string("tool_policy"))
        .collect();
    for name in key_tool_policies {
        if !tool_known(&name) {
            warnings.push(format!(
                "api key(s) reference unknown tool_policy {}",
                einfachllm_core::textfmt::quote(&name)
            ));
        }
    }
    Ok(warnings)
}

/// The gateway's `ReloadSummary` for one applied reload, in its field order.
pub async fn summary(state: &AppState, applied: &Applied) -> Result<Json, sqlx::Error> {
    let mut tx = dbx::begin(&state.db).await?;
    let mut counts = [0i64; 3];
    for (slot, table) in counts.iter_mut().zip(["organizations", "teams", "users"]) {
        // `n` is the one column; the row reader has no integer accessor for
        // an aggregate, so the count travels as text.
        let row = tx
            .fetch_optional(
                &format!("SELECT CAST(count(*) AS TEXT) AS n FROM {table}"),
                &[],
            )
            .await?;
        *slot = row
            .map(|r| r.string_("n"))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
    }
    tx.rollback().await;

    let new = &applied.new;
    let mut warnings = dangling_tenancy_refs(&state.db, new).await?;
    // Attachments that enforce nothing, or only part of their policy. Boot
    // and reload stay permissive (a stored document written before the check
    // existed must still load), but the admin is told on every reload rather
    // than discovering it when a ceiling fails to bite.
    // Every one of them: the wholly inert attachments are the case this
    // warning exists for, so they must not stop the list at the first.
    warnings.extend(einfachllm_core::policy::attachment_warnings(new));
    warnings.extend(einfachllm_core::policy::budget_attachment_problems(new));

    let old = &applied.old;
    let old_providers: BTreeSet<&str> = old
        .providers
        .providers
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    let new_providers: BTreeSet<&str> = new
        .providers
        .providers
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    let old_models: BTreeSet<&str> = old.models.models.iter().map(|m| m.name.as_str()).collect();
    let new_models: BTreeSet<&str> = new.models.models.iter().map(|m| m.name.as_str()).collect();
    let mut rebuilt = vec![
        "router",
        "provider_guard",
        "scoped_limiter",
        "scoped_cost",
        "guardrails",
    ];
    if applied.ttl_changed {
        rebuilt.push("key_cache");
    }
    if applied.admin_ttl_changed {
        rebuilt.push("admin_principal_cache");
    }
    if applied.spend_ttl_changed {
        rebuilt.push("spend_cache");
    }
    rebuilt.push("budget_limits");
    if state.budget_alerts {
        rebuilt.push("budget_alerts");
    }
    Ok(json!({
        "status": "reloaded",
        "providers": new.providers.providers.len(),
        "models": new.models.models.len(),
        "aliases": new.models.aliases.len(),
        "orgs": counts[0],
        "teams": counts[1],
        "users": counts[2],
        "added_providers": new_providers.difference(&old_providers).collect::<Vec<_>>(),
        "tenancy_warnings": warnings,
        "removed_providers": old_providers.difference(&new_providers).collect::<Vec<_>>(),
        "added_models": new_models.difference(&old_models).collect::<Vec<_>>(),
        "removed_models": old_models.difference(&new_models).collect::<Vec<_>>(),
        "rebuilt": rebuilt,
        "restart_required": restart_required(old, new),
    }))
}

/// Sections the reload validated and
/// swapped but which are built once at boot, so the change waits for a
/// restart. Same names, same order.
pub fn restart_required(old: &Config, new: &Config) -> Vec<&'static str> {
    let (o, n) = (&old.settings, &new.settings);
    let mut pending = Vec::new();
    if o.observability != n.observability {
        pending.push("observability");
    }
    if o.audit != n.audit {
        pending.push("audit");
    }
    if o.alerts.webhook != n.alerts.webhook || o.alerts.email != n.alerts.email {
        pending.push("alerts.channels");
    }
    // The evaluator keeps the thresholds it was built with; the limits it
    // compares them against are read from the database every time.
    if o.alerts.thresholds != n.alerts.thresholds {
        pending.push("alerts.thresholds");
    }
    if o.rate_limit_redis_url != n.rate_limit_redis_url
        || o.rate_limit_redis_timeout_seconds != n.rate_limit_redis_timeout_seconds
    {
        pending.push("rate_limit_redis");
    }
    // The check loop is spawned at boot with its interval; the providers it
    // probes follow every reload.
    if o.health_check_interval_seconds != n.health_check_interval_seconds {
        pending.push("health_check");
    }
    if o.upstream_max_connections != n.upstream_max_connections
        || o.upstream_max_keepalive_connections != n.upstream_max_keepalive_connections
        || o.upstream_keepalive_expiry_seconds != n.upstream_keepalive_expiry_seconds
    {
        pending.push("upstream_pool");
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::config::loader::load_from_parts;
    use einfachllm_core::config::yaml::parse;

    fn config(settings: &str) -> Config {
        load_from_parts(
            &parse("providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n").unwrap(),
            &parse("models:\n  - name: m\n    provider: p\n    upstream_model: u\n").unwrap(),
            None,
            &parse(settings).unwrap(),
            &parse("{}").unwrap(),
            &parse("{}").unwrap(),
        )
        .expect("config")
    }

    #[test]
    fn restart_only_sections_are_the_gateways() {
        let base = config("{}");
        assert!(restart_required(&base, &base).is_empty());
        let changed = config(
            "observability: {usage: {batch_size: 7}}\n\
             audit: {retention_days: 3}\n\
             alerts: {webhook: {url: http://h}}\n\
             rate_limit_redis_url: redis://r\n\
             upstream_max_connections: 5\n",
        );
        assert_eq!(
            restart_required(&base, &changed),
            [
                "observability",
                "audit",
                "alerts.channels",
                "rate_limit_redis",
                "upstream_pool"
            ]
        );
        // Thresholds are built into the evaluator at boot, like the channels.
        let thresholds = config("alerts: {thresholds: [0.5]}\n");
        assert_eq!(restart_required(&base, &thresholds), ["alerts.thresholds"]);
        // A hot-reloadable setting is not a restart.
        let ttl = config("key_cache_ttl_seconds: 5\n");
        assert!(restart_required(&base, &ttl).is_empty());
        // Nor are the admin events: the notifier takes the new list.
        let events = |list: &str| {
            config(&format!(
                "alerts: {{webhook: {{url: http://h}}, admin_events: [{list}]}}\n"
            ))
        };
        assert!(restart_required(&events(""), &events("key_created")).is_empty());
    }

    /// A team whose `limit_policy` the new config no longer defines. The
    /// loader cannot see it — it is a database row — so
    /// this is the check that has to catch them, and every reload path now
    /// runs it rather than only `POST /admin/reload`.
    #[tokio::test]
    async fn dangling_database_references_are_reported() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        einfachllm_core::schema::migrate(&db).await.expect("schema");
        let einfachllm_core::auth::Db::Sqlite(pool) = &db else {
            unreachable!("built above")
        };
        sqlx::query(
            "INSERT INTO organizations (id, name, spend, allow_non_eu) \
             VALUES ('o', 'Org', 0.0, false)",
        )
        .execute(pool)
        .await
        .expect("org");
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend, annex_iii, audit_content, \
             allowed_models, limit_policy) \
             VALUES ('t', 'o', 'Team', 0.0, false, false, '[]', 'gone')",
        )
        .execute(pool)
        .await
        .expect("team");

        let cfg = config("limit_policies: {house: {rpm: 10}}\n");
        let warnings = dangling_tenancy_refs(&db, &cfg).await.expect("checked");
        assert_eq!(
            warnings,
            ["team 't': unknown limit_policy 'gone': no limit policy of that name exists"]
        );

        // A config that still defines it is silent.
        let defining = config("limit_policies: {gone: {rpm: 1}}\n");
        assert!(dangling_tenancy_refs(&db, &defining)
            .await
            .expect("checked")
            .is_empty());
    }

    /// A mapping's role is a per-team grant read from the database; removing
    /// the role from the config must be caught by the reload check, not left
    /// to provision a role that resolves to nothing.
    #[tokio::test]
    async fn an_sso_mapping_role_must_still_resolve() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        einfachllm_core::schema::migrate(&db).await.expect("schema");
        let einfachllm_core::auth::Db::Sqlite(pool) = &db else {
            unreachable!("built above")
        };
        sqlx::query(
            "INSERT INTO organizations (id, name, spend, allow_non_eu) \
             VALUES ('o', 'Org', 0.0, false)",
        )
        .execute(pool)
        .await
        .expect("org");
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend, annex_iii, audit_content, \
             allowed_models) VALUES ('t', 'o', 'Team', 0.0, false, false, '[]')",
        )
        .execute(pool)
        .await
        .expect("team");
        // A builtin role resolves; a custom role that the config does not
        // define does not.
        sqlx::query(
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES \
             ('t', 'ops', 'ghost-role'), ('t', 'staff', 'team_admin')",
        )
        .execute(pool)
        .await
        .expect("mappings");

        assert_eq!(
            dangling_tenancy_refs(&db, &config("{}"))
                .await
                .expect("checked"),
            ["team 't' sso group 'ops' references unknown role 'ghost-role'"]
        );
    }

    #[test]
    fn the_default_database_url_is_a_relative_sqlite_file() {
        assert_eq!(
            einfachllm_core::config::sqlx_database_url(DEFAULT_DATABASE_URL).unwrap(),
            "sqlite://./einfachllm.db"
        );
    }
}
