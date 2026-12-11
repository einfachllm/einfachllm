//! The one-time import of the key columns `allowed_mcp_servers` /
//! `allowed_mcp_tools` into `tool_access` policies (marker
//! `mcp_key_allowlists` in `config_imports`).
//!
//! Keys are grouped by their distinct `(allowed_mcp_servers,
//! allowed_mcp_tools)` pair; each NON-EMPTY pair becomes one active
//! `tool_access` policy `migrated-<hash8>` and every key of the group gets
//! `tool_policy` set to it:
//!
//! - non-empty servers → `servers.allow` = the list;
//! - non-empty tool patterns → `tools.allow` = the patterns;
//! - empty on one dimension → the section is absent (unrestricted, as today).
//!
//! Effective access is unchanged by construction: the columns keep being
//! enforced as an extra conjunct during the transition, and the policy
//! permits exactly what they permitted. The marker is written even when
//! nothing was imported, so a restart never resurrects or overwrites an
//! admin's later edits. Making the columns read-only and dropping them is a
//! later release.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use super::store::{insert_active_in, NewPolicy, PolicyError};
use super::tool_access::{PatternSection, ToolAccessBody};
use super::{tool_access_policy_id, PolicyBody};
use crate::dbx::{self, Val};

/// The `config_imports` marker of the one-time key-allowlist import.
pub const IMPORT_MARKER: &str = "mcp_key_allowlists";

/// Who the audit columns name for imported policies.
pub const IMPORT_ACTOR: &str = "config-import";

/// The policy name a group's pair migrates to: `migrated-<hash8>`, the first
/// eight hex digits of the pair's canonical hash. Deterministic, so a
/// re-run (were the marker ever lost) addresses the same records.
pub fn migrated_name(servers: &[String], tools: &[String]) -> String {
    format!(
        "migrated-{}",
        hex::encode(&pair_digest(servers, tools)[..4])
    )
}

/// The pair's canonical hash: the same document the name derives from.
fn pair_digest(servers: &[String], tools: &[String]) -> [u8; 32] {
    let document = serde_json::json!({"servers": servers, "tools": tools});
    Sha256::digest(serde_json::to_vec(&document).expect("canonical JSON")).into()
}

/// The name the import actually assigns: the canonical `migrated-<hash8>`,
/// with the hash extended toward the full digest while the name is taken
/// (by an earlier group of this run or an existing policy). Two distinct
/// pairs can share a 32-bit prefix; such a collision must not abort the
/// whole import on the name uniqueness constraint. Distinct pairs have
/// distinct full digests, so the extension terminates.
fn import_name(servers: &[String], tools: &[String], taken: &HashSet<String>) -> String {
    let digest = pair_digest(servers, tools);
    for len in [4, 6, 8, 12, 16] {
        let name = format!("migrated-{}", hex::encode(&digest[..len]));
        if !taken.contains(&name) {
            return name;
        }
    }
    format!("migrated-{}", hex::encode(digest))
}

/// Run the import inside the caller's transaction. Returns the number of
/// policies created. A marker already present means nothing runs — not even
/// the key reads — so an admin's detach or re-attach survives every reboot.
pub async fn run_in(tx: &mut dbx::Tx, now: DateTime<Utc>) -> Result<usize, PolicyError> {
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(IMPORT_MARKER)],
        )
        .await?
    {
        return Ok(0);
    }
    // Group the keys by their distinct pair. NULL and `[]` both read as the
    // empty list: the columns' own semantics (empty = unrestricted).
    let rows = tx
        .fetch_all(
            "SELECT id, tool_policy, CAST(allowed_mcp_servers AS TEXT) AS servers, \
             CAST(allowed_mcp_tools AS TEXT) AS tools FROM api_keys ORDER BY id",
            &[],
        )
        .await?;
    let mut groups: BTreeMap<(Vec<String>, Vec<String>), Vec<String>> = BTreeMap::new();
    for row in &rows {
        let servers = dbx::parse_json_list(row.opt_string("servers"));
        let tools = dbx::parse_json_list(row.opt_string("tools"));
        if servers.is_empty() && tools.is_empty() {
            continue;
        }
        // A key an admin already attached is left alone; the import only
        // fills the unset column.
        if row.opt_string("tool_policy").is_none() {
            groups
                .entry((servers, tools))
                .or_default()
                .push(row.string_("id"));
        }
    }
    // Names already in the policies table (any kind) plus the ones this
    // run assigns: a 32-bit prefix collision extends the hash instead of
    // aborting the import on the uniqueness constraint.
    let mut taken: HashSet<String> = tx
        .fetch_all("SELECT name FROM policies", &[])
        .await?
        .iter()
        .map(|r| r.string_("name"))
        .collect();
    let mut created = 0usize;
    for ((servers, tools), key_ids) in &groups {
        let name = import_name(servers, tools, &taken);
        taken.insert(name.clone());
        let body = PolicyBody::ToolAccess(ToolAccessBody {
            servers: (!servers.is_empty()).then(|| PatternSection {
                allow: servers.clone(),
                deny: Vec::new(),
            }),
            tools: (!tools.is_empty()).then(|| PatternSection {
                allow: tools.clone(),
                deny: Vec::new(),
            }),
            ..Default::default()
        });
        insert_active_in(
            tx,
            NewPolicy {
                id: &tool_access_policy_id(&name),
                name: &name,
                description: Some("Imported from key allowed_mcp_servers / allowed_mcp_tools"),
                body: &body,
                actor: IMPORT_ACTOR,
            },
            now,
        )
        .await?;
        created += 1;
        for key_id in key_ids {
            tx.execute(
                "UPDATE api_keys SET tool_policy = ? WHERE id = ? AND tool_policy IS NULL",
                &[Val::str(&name), Val::str(key_id)],
            )
            .await?;
        }
    }
    if created > 0 {
        super::store::bump_revision(tx).await?;
    }
    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(IMPORT_MARKER)],
    )
    .await?;
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Db;

    async fn memory() -> Db {
        let db = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::schema::migrate(&db).await.unwrap();
        db
    }

    async fn seed_key(db: &Db, id: &str, servers: &str, tools: &str) {
        let mut tx = dbx::begin(db).await.unwrap();
        tx.execute(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked, ip_allowlist, \
             allowed_mcp_servers, audit_content, allowed_mcp_tools, allowed_a2a_agents) \
             VALUES (?, 't', 'u', ?, 'p', ?, '[]', 0.0, false, false, '[]', ?, false, ?, '[]')",
            &[
                Val::str(id),
                Val::str(&format!("hash-{id}")),
                Val::str(id),
                Val::str(servers),
                Val::str(tools),
            ],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn key_policy(db: &Db, id: &str) -> Option<String> {
        let rows = dbx::all_rows_with(
            db,
            "SELECT tool_policy FROM api_keys WHERE id = ?",
            &[Val::str(id)],
        )
        .await
        .unwrap();
        rows.first().and_then(|r| r.opt_string("tool_policy"))
    }

    /// Two keys share one pair, a third has its own, a fourth is unrestricted:
    /// two policies, the right sections, and effective access unchanged.
    #[tokio::test]
    async fn the_import_groups_keys_and_preserves_access() {
        let db = memory().await;
        seed_key(&db, "k1", r#"["github"]"#, r#"["github__read*"]"#).await;
        seed_key(&db, "k2", r#"["github"]"#, r#"["github__read*"]"#).await;
        seed_key(&db, "k3", r#"["github","filesystem"]"#, "[]").await;
        seed_key(&db, "k4", "[]", "[]").await;
        seed_key(&db, "k5", "null", "null").await;

        let mut tx = dbx::begin(&db).await.unwrap();
        let created = run_in(&mut tx, Utc::now()).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(created, 2);

        let name12 = migrated_name(&["github".to_owned()], &["github__read*".to_owned()]);
        let name3 = migrated_name(&["github".to_owned(), "filesystem".to_owned()], &[]);
        assert_eq!(
            key_policy(&db, "k1").await.as_deref(),
            Some(name12.as_str())
        );
        assert_eq!(
            key_policy(&db, "k2").await.as_deref(),
            Some(name12.as_str())
        );
        assert_eq!(key_policy(&db, "k3").await.as_deref(), Some(name3.as_str()));
        assert_eq!(key_policy(&db, "k4").await, None);
        assert_eq!(key_policy(&db, "k5").await, None);

        // The bodies: the shared pair carries both sections, the servers-only
        // pair leaves tools absent (unrestricted, as today).
        let snapshot = super::super::store::snapshot(&db).await.unwrap();
        let by_name: std::collections::HashMap<_, _> = snapshot
            .active
            .iter()
            .map(|p| (p.name.as_str(), p.body.as_tool_access().unwrap()))
            .collect();
        let shared = by_name[name12.as_str()];
        assert_eq!(
            shared.servers.as_ref().unwrap().allow,
            vec!["github".to_owned()]
        );
        assert_eq!(
            shared.tools.as_ref().unwrap().allow,
            vec!["github__read*".to_owned()]
        );
        let servers_only = by_name[name3.as_str()];
        assert!(servers_only.tools.is_none());
        assert!(servers_only.permits("github", "github__anything"));
        assert!(servers_only.permits("filesystem", "filesystem__write"));
        assert!(!servers_only.permits("gitlab", "gitlab__read"));
        // The shared policy permits exactly what the columns permitted.
        assert!(shared.permits("github", "github__read"));
        assert!(shared.permits("github", "github__readme"));
        assert!(!shared.permits("github", "github__write"));
        assert!(!shared.permits("filesystem", "filesystem__read"));

        // The revision moved: the reload paths pick the new policies up.
        assert!(super::super::store::revision(&db).await.unwrap() > 0);
    }

    /// The marker gates the whole import: an admin's detach and a changed
    /// allowlist survive a re-boot untouched.
    #[tokio::test]
    async fn the_import_runs_once_and_never_overwrites_edits() {
        let db = memory().await;
        seed_key(&db, "k1", r#"["github"]"#, "[]").await;
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(run_in(&mut tx, Utc::now()).await.unwrap(), 1);
        tx.commit().await.unwrap();
        let name = migrated_name(&["github".to_owned()], &[]);
        assert_eq!(key_policy(&db, "k1").await.as_deref(), Some(name.as_str()));

        // The admin detaches the key and tightens the policy's active body
        // is not the import's business either; a new key with the old pair
        // must not resurrect the attachment on the next boot.
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE api_keys SET tool_policy = NULL WHERE id = 'k1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        seed_key(&db, "k2", r#"["github"]"#, "[]").await;
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(run_in(&mut tx, Utc::now()).await.unwrap(), 0);
        tx.commit().await.unwrap();
        assert_eq!(key_policy(&db, "k1").await, None);
        assert_eq!(key_policy(&db, "k2").await, None);
        // Still exactly one imported policy.
        let snapshot = super::super::store::snapshot(&db).await.unwrap();
        assert_eq!(snapshot.active.len(), 1);
    }

    /// A taken canonical name (a 32-bit prefix collision with another pair,
    /// or an existing policy of the same name) extends the hash instead of
    /// aborting the import; a free canonical name is used unchanged.
    #[test]
    fn a_name_collision_extends_the_hash() {
        let pair = (vec!["github".to_owned()], vec!["github__read*".to_owned()]);
        let canonical = migrated_name(&pair.0, &pair.1);
        let mut taken = HashSet::new();
        taken.insert(canonical.clone());
        let extended = import_name(&pair.0, &pair.1, &taken);
        assert_ne!(extended, canonical);
        assert!(
            extended.starts_with(&canonical),
            "same digest, longer prefix"
        );
        // Deterministic: the same inputs and taken set give the same name.
        assert_eq!(extended, import_name(&pair.0, &pair.1, &taken));
        // Every shorter prefix taken: the extension walks to the full digest.
        let digest = pair_digest(&pair.0, &pair.1);
        for len in [4, 6, 8, 12, 16] {
            taken.insert(format!("migrated-{}", hex::encode(&digest[..len])));
        }
        assert_eq!(
            import_name(&pair.0, &pair.1, &taken),
            format!("migrated-{}", hex::encode(digest))
        );
        // A free canonical name is used unchanged.
        let other = (vec!["gitlab".to_owned()], Vec::new());
        assert_eq!(
            import_name(&other.0, &other.1, &taken),
            migrated_name(&other.0, &other.1)
        );
    }

    /// A key the admin attached before the import keeps its attachment; the
    /// import only fills unset columns.
    #[tokio::test]
    async fn an_existing_attachment_is_left_alone() {
        let db = memory().await;
        seed_key(&db, "k1", r#"["github"]"#, "[]").await;
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE api_keys SET tool_policy = 'admin-choice' WHERE id = 'k1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(run_in(&mut tx, Utc::now()).await.unwrap(), 0);
        tx.commit().await.unwrap();
        assert_eq!(key_policy(&db, "k1").await.as_deref(), Some("admin-choice"));
    }
}
