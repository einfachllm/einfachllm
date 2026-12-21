//! Bootstrap metadata and tenancy once; subsequent starts read only the DB.
use einfachllm_core::auth::Db;
use einfachllm_core::config::{
    loader,
    schema::Config,
    store::{self, Stored},
};
use einfachllm_core::policy::import::{self, DocumentEdit};

pub async fn required(db: &Db) -> Result<Stored, String> {
    store::read(db)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "metadata has not been initialized".into())
}

pub async fn bootstrap(db: &Db, dir: String) -> Result<(Stored, Config), String> {
    // `seed` is the config as its document stands, before the database
    // policies are folded in: the YAML on a first start, the stored metadata
    // on an upgrade. The one-time policy import reads its policies off it.
    let (seed, first_start) = match store::read(db).await.map_err(|e| e.to_string())? {
        Some(stored) => (store::parse(stored.active.clone()).await?, None),
        None => {
            let (document, config) = tokio::task::spawn_blocking(move || {
                let config = loader::load_config(&dir)?;
                let document = store::read_bootstrap(std::path::Path::new(&dir))?;
                Ok::<_, String>((document, config))
            })
            .await
            .map_err(|_| "bootstrap read failed".to_owned())??;
            einfachllm_core::config::DpConfig::from_config(
                &config,
                &crate::reload::database_url(),
            )?;
            (config, Some(document))
        }
    };
    // One transaction from the first metadata row to the publish of the
    // imports' reference changes. The stored document never carries the
    // policy sections, and each import returns metadata edits (model, alias,
    // provider, MCP-server and A2A-agent references) that exist only in
    // memory until that publish. Committed in steps, a boot that failed in
    // between would leave a database the next boot takes for a finished one,
    // and it would serve without the configured limits.
    let mut tx = einfachllm_core::dbx::begin(db)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(document) = &first_start {
        let initialized = store::initialize(&mut tx, document)
            .await
            .map_err(|e| e.to_string())?;
        if initialized {
            crate::bootstrap::seed_tenancy_in_transaction(&mut tx, seed.tenancy.as_ref())
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    let report = import::run_in(&mut tx, &seed)
        .await
        .map_err(|e| format!("limit policy import: {e}"))?;
    for note in &report.notes {
        eprintln!("limit policy import: {note}");
    }
    // The global per-model ceilings combine with the references the first
    // import just wrote, which `seed` does not show yet: hence `edits`.
    let modelrate = einfachllm_core::policy::modelrate::run_in(&mut tx, &seed, &report.edits)
        .await
        .map_err(|e| format!("model rate limit import: {e}"))?;
    for note in &modelrate.notes {
        eprintln!("model rate limit import: {note}");
    }
    // The allowed_tools ceiling becomes catalog approvals once: the listed
    // names are approved and the server's new tools default to pending —
    // exactly the semantics a non-empty allowed_tools had. The document
    // edit (new_tools: pending) is published with the imports' edits below.
    let catalog_servers: Vec<(String, Vec<String>)> = seed
        .mcp
        .servers
        .iter()
        .map(|s| (s.id.clone(), s.allowed_tools.clone()))
        .collect();
    let catalog_pending = einfachllm_core::mcp_catalog::import_allowed_tools_in(
        &mut tx,
        &catalog_servers,
        chrono::Utc::now(),
    )
    .await
    .map_err(|e| format!("mcp allowed_tools import: {e}"))?;
    // The key allowlist columns become tool_access policies once: each
    // distinct non-empty (allowed_mcp_servers, allowed_mcp_tools) pair is
    // one active policy the group's keys attach. The columns keep being
    // enforced during the transition, so effective access is unchanged.
    // DB rows only — no document edit — so it shares the imports'
    // transaction and marker gating.
    let migrated = einfachllm_core::policy::key_allowlists::run_in(&mut tx, chrono::Utc::now())
        .await
        .map_err(|e| format!("mcp key allowlist import: {e}"))?;
    if migrated > 0 {
        eprintln!("mcp key allowlists imported into {migrated} tool_access policy(ies)");
    }
    let mut edits = report.edits;
    edits.extend(modelrate.edits);
    let rewritten = rewrite_documents(&mut tx, &edits, &catalog_pending).await?;
    // The seed's `governance.budget_policies` become records, once. The limit
    // policy import does this itself; this covers a deployment that ran that
    // import before budget policies existed.
    let seeded = einfachllm_core::policy::budget_seed::seed_governance(
        &mut tx,
        &seed.settings.budget_policies,
        chrono::Utc::now(),
    )
    .await
    .map_err(|e| format!("budget policy seed: {e}"))?;
    if first_start.is_some() {
        // A seed whose references do not resolve is refused before anything
        // is stored, so the corrected file is read on the next start.
        let stored = store::read_in(&mut tx)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("metadata has not been initialized")?;
        store::load_in(&mut tx, stored.active).await?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("limit policy import: {e}"))?;
    if rewritten {
        eprintln!("limit policies moved out of the config document");
    }
    if !seeded.is_empty() {
        eprintln!(
            "budget policy seed: {} policy(ies) from governance.budget_policies",
            seeded.len()
        );
    }
    let stored = required(db).await?;
    let config = store::load(db, stored.active.clone()).await?;
    // Pre-table deployments kept their mappings in the config document; the
    // import makes them team records once, on the first boot of this binary.
    for group in crate::bootstrap::import_sso_mappings(db, seed.settings.sso.as_ref())
        .await
        .map_err(|e| e.to_string())?
    {
        eprintln!(
            "sso group mapping {group:?} names no team: not imported — add it on the team's page"
        );
    }
    // A per-team role replaces the base role now; memberships and SSO group
    // mappings written earlier with a role that resolves to nothing fall back
    // to the base role, once.
    let stale = crate::bootstrap::reset_stale_team_roles(db, &config.settings.custom_roles)
        .await
        .map_err(|e| e.to_string())?;
    for (team, user, role) in stale.memberships {
        eprintln!(
            "membership {user:?} in team {team:?} named unknown role {role:?}: reset to the base role"
        );
    }
    for (team, group, role) in stale.sso_groups {
        eprintln!(
            "sso group mapping {group:?} in team {team:?} named unknown role {role:?}: reset to the base role"
        );
    }
    Ok((stored, config))
}

/// Take the policy sections out of the published document and the draft,
/// and apply the import's reference changes to the metadata records, in the
/// import's own transaction. The metadata row is locked, so no peer publishes
/// in between. Returns whether anything changed.
async fn rewrite_documents(
    tx: &mut einfachllm_core::dbx::Tx,
    edits: &[DocumentEdit],
    catalog_pending: &[String],
) -> Result<bool, String> {
    let stored = store::read_in(tx)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("metadata has not been initialized")?;
    let mut active = stored.active.clone();
    let mut draft = stored.draft.clone();
    let active_changed = import::rewrite_document(&mut active, edits)
        | einfachllm_core::mcp_catalog::rewrite_document(&mut active, catalog_pending);
    let draft_changed = import::rewrite_document(&mut draft, edits)
        | einfachllm_core::mcp_catalog::rewrite_document(&mut draft, catalog_pending);
    if !active_changed && !draft_changed {
        return Ok(false);
    }
    store::publish_in(tx, &stored, &active, Some(&draft))
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

pub async fn active(db: &Db) -> Result<Config, String> {
    store::load(db, required(db).await?.active).await
}
pub fn bootstrap_dir() -> String {
    loader::get_config_dir()
}
