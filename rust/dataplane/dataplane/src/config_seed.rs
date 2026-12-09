//! First-start seed export — the inverse of the one-time bootstrap import.
//!
//! Reconstructs the bootstrap document from the database so a fresh deployment
//! started from this file rebuilds routing/config, organizations, teams (with
//! their governance), SSO group mappings, limit and budget policies. The bootstrap
//! already consumes exactly this shape on an empty database
//! (`config_store::bootstrap`: seed tenancy, import policies, import mappings).
//!
//! Bootstrap-only: the document carries `tenancy` and `governance.limit_policies`,
//! which the live config editor refuses (`store::check_document`). It is a
//! redeploy seed, **not a backup** — issued keys (hashed), cumulative spend,
//! usage/audit logs and sessions are deliberately excluded, and users are left
//! to SSO/SCIM to re-provision at login.
use einfachllm_core::auth::Db;
use einfachllm_core::dbx::all_rows;
use einfachllm_core::policy;
use serde_json::{json, Map, Value as Json};

use crate::admin_api::json_list_column;

/// Assemble the seed document from the active (or draft) metadata document.
pub async fn seed_document(db: &Db, base: &Json) -> Result<Json, String> {
    let mut doc = base.clone();

    let organizations = read_organizations(db).await?;
    let teams = read_teams(db).await?;
    doc["tenancy"] = json!({
        "organizations": organizations,
        "teams": teams,
        // Identities are re-provisioned by SSO/SCIM at login; not exported.
        "users": [],
    });

    let snapshot = policy::store::snapshot(db)
        .await
        .map_err(|e| format!("cannot read limit policies: {e}"))?;
    let mut policies = Map::new();
    let mut budgets = Map::new();
    for active in &snapshot.active {
        // The rate and budget kinds have a seed shape
        // (`governance.limit_policies` / `governance.budget_policies`);
        // tool_access policies are database records authored in the admin
        // UI (or imported from the key allowlists), not YAML seed input.
        if let Some(body) = active.body.as_rate() {
            policies.insert(active.name.clone(), policy_body_json(body));
        } else if let Some(body) = active.body.as_budget() {
            // From the records, not the stored document: the budget import
            // and the admin UI create budget policies the document never
            // names, and every team, org, model and provider reference in
            // this seed must resolve on the redeploy.
            budgets.insert(active.name.clone(), json!({ "windows": body.windows }));
        }
    }
    let governance = doc
        .as_object_mut()
        .ok_or("metadata must be an object")?
        .entry("governance".to_string())
        .or_insert_with(|| json!({}));
    governance["limit_policies"] = Json::Object(policies);
    governance["budget_policies"] = Json::Object(budgets);
    // The key default is legacy seed input the budget import removes; the
    // seed carries the member scope's defaults only.
    if snapshot.defaults.member.is_some() || snapshot.defaults.member_budget.is_some() {
        let mut defaults = Map::new();
        if let Some(member) = &snapshot.defaults.member {
            defaults.insert("member".into(), json!(member));
        }
        if let Some(budget) = &snapshot.defaults.member_budget {
            defaults.insert("member_budget".into(), json!(budget));
        }
        governance["defaults"] = Json::Object(defaults);
    } else if let Some(map) = governance.as_object_mut() {
        map.remove("defaults");
    }

    // The team records own the mappings; rebuild the upgrade-seed list from
    // them so a re-seed reflects current (not deleted) mappings. Only meaningful
    // when SSO is configured — the seed schema requires an issuer/client_id —
    // so leave the document untouched otherwise.
    let mappings = read_group_mappings(db).await?;
    if !mappings.is_empty() {
        if let Some(sso) = doc.pointer_mut("/access/sso") {
            sso["group_mappings"] = Json::Array(mappings);
        }
    }

    Ok(doc)
}

/// One policy's ceilings in the `governance.limit_policies` seed shape. Only
/// set dimensions are emitted; the loader defaults the rest.
fn policy_body_json(body: &policy::LimitBody) -> Json {
    let mut m = Map::new();
    if let Some(v) = body.rpm {
        m.insert("rpm".into(), json!(v));
    }
    if let Some(v) = body.tpm {
        m.insert("tpm".into(), json!(v));
    }
    if let Some(v) = body.successful_rpm {
        m.insert("successful_rpm".into(), json!(v));
    }
    Json::Object(m)
}

async fn read_organizations(db: &Db) -> Result<Vec<Json>, String> {
    let rows = all_rows(
        db,
        "SELECT id, name, allowed_regions, budget_policy FROM organizations ORDER BY id",
    )
    .await
    .map_err(|e| format!("cannot read organizations: {e}"))?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "id": row.string_("id"),
                "name": row.string_("name"),
                "allowed_regions": einfachllm_core::region::RegionCeiling::column_json(
                    row.opt_string("allowed_regions").as_deref(),
                ),
                // The money ceiling is a `budget` policy reference now; the
                // inline column is retired and no longer read or written.
                "budget_policy": row.opt_string("budget_policy"),
            })
        })
        .collect())
}

async fn read_teams(db: &Db) -> Result<Vec<Json>, String> {
    // `spend` is runtime state, not seed input — deliberately not selected.
    let rows = all_rows(
        db,
        "SELECT id, org_id, name, use_case, risk_class, annex_iii, \
         owner, contact, audit_content, allow_content_export_langfuse, \
         limit_policy, guardrail_policy, \
         CAST(allowed_models AS TEXT) AS allowed_models, \
         member_limit_policy, budget_policy, member_budget_policy FROM teams ORDER BY id",
    )
    .await
    .map_err(|e| format!("cannot read teams: {e}"))?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut m = Map::new();
            m.insert("id".into(), json!(row.string_("id")));
            m.insert("org".into(), json!(row.string_("org_id")));
            m.insert("name".into(), json!(row.string_("name")));
            // The money ceilings are `budget` policy references now; the
            // inline columns are retired.
            m.insert(
                "budget_policy".into(),
                json!(row.opt_string("budget_policy")),
            );
            m.insert(
                "member_budget_policy".into(),
                json!(row.opt_string("member_budget_policy")),
            );
            m.insert("limit_policy".into(), json!(row.opt_string("limit_policy")));
            m.insert(
                "guardrail_policy".into(),
                json!(row.opt_string("guardrail_policy")),
            );
            m.insert(
                "allowed_models".into(),
                json!(json_list_column(row.opt_string("allowed_models"))),
            );
            // `member_budget`/`member_budget_period` are references' job now.
            m.insert(
                "member_limit_policy".into(),
                json!(row.opt_string("member_limit_policy")),
            );
            m.insert("use_case".into(), json!(row.opt_string("use_case")));
            m.insert("risk_class".into(), json!(row.opt_string("risk_class")));
            m.insert("annex_iii".into(), json!(row.bool_("annex_iii")));
            m.insert("owner".into(), json!(row.opt_string("owner")));
            m.insert("contact".into(), json!(row.opt_string("contact")));
            m.insert("audit_content".into(), json!(row.bool_("audit_content")));
            m.insert(
                "allow_content_export_langfuse".into(),
                json!(row.bool_("allow_content_export_langfuse")),
            );
            Json::Object(m)
        })
        .collect())
}

async fn read_group_mappings(db: &Db) -> Result<Vec<Json>, String> {
    let rows = all_rows(
        db,
        "SELECT team_id, group_name, role FROM team_sso_groups ORDER BY group_name",
    )
    .await
    .map_err(|e| format!("cannot read sso group mappings: {e}"))?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut m = Map::new();
            m.insert("group".into(), json!(row.string_("group_name")));
            m.insert("team".into(), json!(row.string_("team_id")));
            if let Some(role) = row.opt_string("role") {
                m.insert("role".into(), json!(role));
            }
            Json::Object(m)
        })
        .collect())
}
