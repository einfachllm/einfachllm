//! The one-time move of limit policies into the database.
//!
//! Before the merge there were two kinds: named policies in the config
//! document (`governance.limit_policies`, attached by name, with scope
//! defaults in `governance.defaults`) and versioned rate policies in the
//! database, which listed the entities they applied to. [`run`] makes the
//! first kind database records and turns the second kind's attachment lists
//! into the name references entities already carry, in one transaction
//! guarded by the `limit_policies` marker in `config_imports`. The marker is
//! written even when nothing was imported, so a restart never re-imports a
//! policy an admin removed from use.
//!
//! Nothing gets looser. An entity that both referenced a named policy and was
//! listed by rate policies gets one combined policy holding the smallest
//! value of each dimension — exact, because every one of those ceilings was
//! counted per entity already.
//!
//! The config document changes the caller applies are returned: the model,
//! provider, MCP-server and A2A-agent references live in metadata records,
//! which only the metadata store publishes.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::Utc;
use serde_json::Value;

use super::store::{insert_active_in, write_defaults, NewPolicy, PolicyError};
use super::{body_hash, policy_id, LimitBody, PolicyBody};
use crate::auth::Db;
use crate::config::schema::{Config, UNLIMITED_POLICY};
use crate::dbx::{self, Val};

/// The `config_imports` marker.
pub const MARKER: &str = "limit_policies";

/// Who the audit columns name for imported rows.
pub const ACTOR: &str = "config-import";

/// Serializes concurrent boots on Postgres (`"lpim"`).
const LOCK_KEY: i64 = 0x6C70_696D;

/// A metadata record whose `limit_policy` the import changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentEdit {
    /// `model` | `provider` | `mcp_server` | `a2a_agent`.
    pub scope: String,
    pub id: String,
    /// The policy the record names from now on; empty detaches it.
    pub policy: String,
}

#[derive(Debug, Default)]
pub struct Report {
    /// False when the marker was already there: nothing was touched.
    pub ran: bool,
    pub edits: Vec<DocumentEdit>,
    /// One line per decision an operator may want to know about.
    pub notes: Vec<String>,
}

/// The per-dimension minimum: `None` is "no ceiling", so any value wins.
fn tighter(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The body enforcing every one of `bodies` at once.
pub fn combine<'a>(bodies: impl IntoIterator<Item = &'a LimitBody>) -> LimitBody {
    let mut out = LimitBody::default();
    for body in bodies {
        out.rpm = tighter(out.rpm, body.rpm);
        out.tpm = tighter(out.tpm, body.tpm);
        out.successful_rpm = tighter(out.successful_rpm, body.successful_rpm);
    }
    out
}

/// The deterministic name of a combined policy, short enough for the name
/// limit whatever the entity id is.
fn combined_name(scope: &str, id: &str, current: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{scope}\0{id}\0{}", current.unwrap_or("")));
    format!("combined-{scope}-{}", &hex::encode(digest)[..10])
}

struct LegacyVersion {
    policy_id: String,
    version: i64,
    status: String,
    raw: Value,
}

/// Run the import once. `config` is the config as its document stands
/// (YAML on a first start, the stored metadata on an upgrade) — the source of
/// the named policies, the scope defaults and the metadata records' current
/// references.
pub async fn run(db: &Db, config: &Config) -> Result<Report, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let report = run_in(&mut tx, config).await?;
    tx.commit().await?;
    Ok(report)
}

/// [`run`] inside the caller's transaction, so the boot can commit it
/// together with the `model_rate_limits` import
/// ([`super::modelrate::run_in`]): the metadata edits both return exist only
/// in memory until the caller publishes them, and a marker committed without
/// its edits would lose them for good.
pub async fn run_in(tx: &mut dbx::Tx, config: &Config) -> Result<Report, PolicyError> {
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[Val::OptI64(Some(LOCK_KEY))],
        )
        .await?;
    }
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(MARKER)],
        )
        .await?
    {
        return Ok(Report::default());
    }
    let now = Utc::now();
    let mut report = Report {
        ran: true,
        ..Report::default()
    };

    // The database policies that exist already (the rate policies), and
    // every version body: legacy bodies carry an `attachments` list.
    let mut names_by_id: HashMap<String, String> = tx
        .fetch_all("SELECT id, name FROM policies WHERE kind = 'rate'", &[])
        .await?
        .iter()
        .map(|row| (row.string_("id"), row.string_("name")))
        .collect();
    let mut versions = Vec::new();
    for row in tx
        .fetch_all(
            "SELECT policy_id, version, status, body FROM policy_versions",
            &[],
        )
        .await?
    {
        let raw: Value = serde_json::from_str(&row.string_("body")).map_err(|err| {
            PolicyError::Invalid(format!("stored policy body is unreadable: {err}"))
        })?;
        versions.push(LegacyVersion {
            policy_id: row.string_("policy_id"),
            version: row.opt_i64("version").unwrap_or(0),
            status: row.string_("status"),
            raw,
        });
    }

    // A config name taken by a rate policy: the config policy keeps the
    // name, because entities reference config policies by it; the rate
    // policy, which nothing referenced by name, moves aside.
    let config_names: BTreeSet<&str> = config
        .settings
        .limit_policies
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    let mut taken: BTreeSet<String> = names_by_id.values().cloned().collect();
    taken.extend(config_names.iter().map(|n| (*n).to_owned()));
    for (id, name) in names_by_id.iter_mut() {
        if !config_names.contains(name.as_str()) {
            continue;
        }
        let mut renamed = format!("{name} (rate)");
        let mut n = 2;
        while taken.contains(&renamed) {
            renamed = format!("{name} (rate {n})");
            n += 1;
        }
        tx.execute(
            "UPDATE policies SET name = ? WHERE id = ?",
            &[Val::str(&renamed), Val::str(id.as_str())],
        )
        .await?;
        report.notes.push(format!(
            "rate policy {} renamed to {}: the config policy of that name keeps it",
            crate::textfmt::quote(name),
            crate::textfmt::quote(&renamed)
        ));
        taken.insert(renamed.clone());
        *name = renamed;
    }

    // Strip the attachment lists from every stored body, collecting the
    // active ones' attachments as (scope, entity) -> policy names.
    let mut attached: BTreeMap<(String, String), Vec<(String, LimitBody)>> = BTreeMap::new();
    for legacy in &versions {
        let Some(list) = legacy.raw.get("attachments").and_then(Value::as_array) else {
            continue;
        };
        let body: LimitBody = serde_json::from_value(legacy.raw.clone()).map_err(|err| {
            PolicyError::Invalid(format!("stored policy body is unreadable: {err}"))
        })?;
        if legacy.status == "active" {
            let name = names_by_id
                .get(&legacy.policy_id)
                .cloned()
                .unwrap_or_else(|| legacy.policy_id.clone());
            for attachment in list {
                let scope = attachment.get("scope").and_then(Value::as_str);
                let id = attachment.get("id").and_then(Value::as_str);
                if let (Some(scope), Some(id)) = (scope, id) {
                    attached
                        .entry((scope.to_owned(), id.to_owned()))
                        .or_default()
                        .push((name.clone(), body.clone()));
                }
            }
        }
        tx.execute(
            "UPDATE policy_versions SET body = ?, hash = ? WHERE policy_id = ? AND version = ?",
            &[
                Val::str(serde_json::to_string(&body).expect("a LimitBody serializes")),
                Val::str(body_hash(&body)),
                Val::str(&legacy.policy_id),
                Val::OptI64(Some(legacy.version)),
            ],
        )
        .await?;
    }

    // The config's named policies become records with an active version 1.
    let mut config_bodies: HashMap<String, LimitBody> = HashMap::new();
    for (name, policy) in &config.settings.limit_policies {
        let body = LimitBody::from_schema(policy);
        let mut id = policy_id(name);
        if names_by_id.contains_key(&id) {
            id = policy_id(&format!("{name}\0config"));
        }
        let wrapped = PolicyBody::Rate(body.clone());
        insert_active_in(
            tx,
            NewPolicy {
                id: &id,
                name,
                description: Some("Imported from governance.limit_policies"),
                body: &wrapped,
                actor: ACTOR,
            },
            now,
        )
        .await?;
        names_by_id.insert(id, name.clone());
        config_bodies.insert(name.clone(), body);
    }
    // The defaults may name a budget policy of the same document, so those
    // records come first (after the limit policies, which win a shared name).
    let budgets =
        super::budget_seed::seed_governance(tx, &config.settings.budget_policies, now).await?;
    if !budgets.is_empty() {
        report.notes.push(format!(
            "{} budget policy(ies) seeded from governance.budget_policies",
            budgets.len()
        ));
    }
    write_defaults(tx, &config.settings.default_limit_policies).await?;

    // Turn each rate-policy attachment into the entity's own reference.
    let mut created: BTreeSet<String> = BTreeSet::new();
    for ((scope, entity), rate) in &attached {
        // (row id, current reference, the default it falls back to)
        let rows: Vec<(String, Option<String>, Option<String>)> = match scope.as_str() {
            // Keys carry no limits (D4): a key attachment has nowhere to go.
            "key" => {
                report.notes.push(format!(
                    "key {} attached rate policies; keys carry no limits, so the \
                     attachment is dropped (attach them to the team member instead)",
                    crate::textfmt::quote(entity)
                ));
                continue;
            }
            "team" => tx
                .fetch_all(
                    "SELECT id, limit_policy FROM teams WHERE id = ?",
                    &[Val::str(entity)],
                )
                .await?
                .iter()
                .map(|row| (row.string_("id"), row.opt_string("limit_policy"), None))
                .collect(),
            _ => metadata_reference(config, scope, entity)
                .map(|current| vec![(entity.clone(), current, None)])
                .unwrap_or_default(),
        };
        if rows.is_empty() {
            report.notes.push(format!(
                "{scope} {} no longer exists: its rate policies are kept, attached to nothing",
                crate::textfmt::quote(entity)
            ));
            continue;
        }
        for (row_id, current, default) in rows {
            // What the entity enforced through its name reference.
            let effective = match current.as_deref() {
                None => default.as_deref(),
                Some(UNLIMITED_POLICY) => None,
                Some(name) => Some(name),
            }
            .and_then(|name| config_bodies.get(name).map(|body| (name, body)));
            let target = match (effective, rate.as_slice()) {
                (None, [(only, _)]) => only.clone(),
                _ => {
                    let name = combined_name(scope, entity, current.as_deref());
                    if created.insert(name.clone()) {
                        let mut parts: Vec<&str> = Vec::new();
                        let mut bodies: Vec<&LimitBody> = Vec::new();
                        if let Some((name, body)) = effective {
                            parts.push(name);
                            bodies.push(body);
                        }
                        for (name, body) in rate {
                            parts.push(name);
                            bodies.push(body);
                        }
                        let body = combine(bodies);
                        let description = format!(
                            "Combined at import for {scope} {entity}: {}",
                            parts.join(" + ")
                        );
                        let wrapped = PolicyBody::Rate(body.clone());
                        insert_active_in(
                            tx,
                            NewPolicy {
                                id: &policy_id(&name),
                                name: &name,
                                description: Some(&description),
                                body: &wrapped,
                                actor: ACTOR,
                            },
                            now,
                        )
                        .await?;
                        report.notes.push(format!(
                            "{scope} {} now references {}: {}",
                            crate::textfmt::quote(entity),
                            crate::textfmt::quote(&name),
                            parts.join(" + ")
                        ));
                    }
                    name
                }
            };
            match scope.as_str() {
                "team" => {
                    tx.execute(
                        "UPDATE teams SET limit_policy = ? WHERE id = ?",
                        &[Val::str(&target), Val::str(&row_id)],
                    )
                    .await?;
                }
                _ => report.edits.push(DocumentEdit {
                    scope: scope.clone(),
                    id: row_id,
                    policy: target,
                }),
            }
        }
    }

    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(MARKER)],
    )
    .await?;
    super::store::bump_revision(tx).await?;
    Ok(report)
}

/// The current `limit_policy` of a metadata record, `None` when the record
/// does not exist (the outer option) or names no policy (the inner one).
fn metadata_reference(config: &Config, scope: &str, id: &str) -> Option<Option<String>> {
    match scope {
        "model" => config
            .models
            .models
            .iter()
            .find(|m| m.name == id)
            .map(|m| m.limit_policy.clone()),
        "provider" => config
            .providers
            .providers
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.limit_policy.clone()),
        "mcp_server" => config
            .mcp
            .servers
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.limit_policy.clone()),
        "a2a_agent" => config
            .a2a
            .agents
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.limit_policy.clone()),
        _ => None,
    }
}

/// Apply the import's metadata edits to a document and take the policy
/// sections (including the per-model ceilings the `model_rate_limits`
/// import moved) out of it. Returns whether the document changed.
pub fn rewrite_document(document: &mut Value, edits: &[DocumentEdit]) -> bool {
    let mut changed = false;
    if let Some(governance) = document
        .get_mut("governance")
        .and_then(Value::as_object_mut)
    {
        for key in ["limit_policies", "defaults", "model_rate_limits"] {
            changed |= governance.shift_remove(key).is_some();
        }
    }
    for edit in edits {
        let (pointer, key) = match edit.scope.as_str() {
            "model" => ("/routing/models", "name"),
            "alias" => ("/routing/aliases", "name"),
            "provider" => ("/routing/providers", "id"),
            "mcp_server" => ("/upstreams/mcp/servers", "id"),
            "a2a_agent" => ("/upstreams/a2a/agents", "id"),
            _ => continue,
        };
        let Some(items) = document.pointer_mut(pointer).and_then(Value::as_array_mut) else {
            continue;
        };
        for item in items.iter_mut() {
            if item.get(key).and_then(Value::as_str) == Some(edit.id.as_str()) {
                // An empty policy detaches: the rate unify uses it for an
                // upstream that read nothing from its policy before.
                if edit.policy.is_empty() {
                    if let Some(object) = item.as_object_mut() {
                        changed |= object.shift_remove("limit_policy").is_some();
                    }
                } else {
                    item["limit_policy"] = Value::String(edit.policy.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn combining_keeps_the_tightest_value_of_each_dimension() {
        let named = LimitBody {
            rpm: Some(100),
            ..LimitBody::default()
        };
        let rate = LimitBody {
            rpm: Some(10),
            tpm: Some(1000),
            successful_rpm: Some(7),
        };
        let combined = combine([&named, &rate]);
        assert_eq!(combined.rpm, Some(10));
        assert_eq!(combined.tpm, Some(1000));
        assert_eq!(combined.successful_rpm, Some(7));
    }

    #[test]
    fn a_combined_name_fits_the_name_limit() {
        let name = combined_name("key", &"k".repeat(200), Some("house"));
        assert!(name.len() <= 64, "{name}");
        assert!(super::super::validate_name(&name).is_ok());
        assert_ne!(name, combined_name("key", &"k".repeat(200), None));
    }

    #[test]
    fn the_document_loses_its_policy_sections_and_gains_the_references() {
        let mut doc = json!({
            "governance": {"limit_policies": {"p": {"rpm": 1}}, "defaults": {"key": "p"},
                           "model_rate_limits": {"m": {"total": 1}}},
            "routing": {"models": [{"name": "m"}], "aliases": [{"name": "a"}],
                        "providers": [{"id": "p1"}]},
            "upstreams": {"mcp": {"servers": [{"id": "s"}]}}
        });
        let edits = [
            DocumentEdit {
                scope: "model".to_owned(),
                id: "m".to_owned(),
                policy: "x".to_owned(),
            },
            DocumentEdit {
                scope: "alias".to_owned(),
                id: "a".to_owned(),
                policy: "y".to_owned(),
            },
            DocumentEdit {
                scope: "mcp_server".to_owned(),
                id: "s".to_owned(),
                policy: "z".to_owned(),
            },
        ];
        assert!(rewrite_document(&mut doc, &edits));
        assert_eq!(doc["governance"], json!({}));
        assert_eq!(doc["routing"]["models"][0]["limit_policy"], "x");
        assert_eq!(doc["routing"]["aliases"][0]["limit_policy"], "y");
        assert_eq!(doc["routing"]["providers"][0].get("limit_policy"), None);
        assert_eq!(doc["upstreams"]["mcp"]["servers"][0]["limit_policy"], "z");
        assert!(!rewrite_document(&mut doc, &[]));
    }

    async fn db() -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        db
    }

    async fn exec(db: &Db, sql: &str, params: &[Val]) {
        let mut tx = dbx::begin(db).await.expect("tx");
        tx.execute(sql, params).await.expect(sql);
        tx.commit().await.expect("commit");
    }

    async fn rate_policy(db: &Db, name: &str, status: &str, body: Value) {
        let id = policy_id(name);
        exec(
            db,
            "INSERT INTO policies (id, kind, name, created_by, created_at) \
             VALUES (?, 'rate', ?, 'admin', '2026-01-01 00:00:00')",
            &[Val::str(&id), Val::str(name)],
        )
        .await;
        exec(
            db,
            "INSERT INTO policy_versions (policy_id, version, status, body, hash, created_by, \
             created_at) VALUES (?, 1, ?, ?, 'h', 'admin', '2026-01-01 00:00:00')",
            &[Val::str(&id), Val::str(status), Val::str(body.to_string())],
        )
        .await;
    }

    async fn reference(db: &Db, sql: &str, id: &str) -> Option<String> {
        dbx::all_rows_with(db, sql, &[Val::str(id)])
            .await
            .expect("read")
            .first()
            .and_then(|row| row.opt_string("limit_policy"))
    }

    #[tokio::test]
    async fn the_import_moves_both_kinds_into_one_and_runs_once() {
        let db = db().await;
        exec(
            &db,
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', false, 0)",
            &[],
        )
        .await;
        exec(
            &db,
            "INSERT INTO teams (id, org_id, name, spend) VALUES ('t1', 'o', 'T1', 0)",
            &[],
        )
        .await;
        rate_policy(
            &db,
            "house",
            "active",
            json!({"rpm": 10, "attachments": [{"scope": "team", "id": "t1"}]}),
        )
        .await;
        rate_policy(
            &db,
            "burst",
            "active",
            json!({"rpm": 3, "attachments": [
                {"scope": "key", "id": "root"},
                {"scope": "model", "id": "m"},
                {"scope": "team", "id": "gone"}
            ]}),
        )
        .await;
        rate_policy(
            &db,
            "later",
            "draft",
            json!({"rpm": 1, "attachments": [{"scope": "team", "id": "t1"}]}),
        )
        .await;
        let config = crate::config::loader::load_document(&json!({
            "routing": {
                "providers": [{"id": "p", "type": "local", "region": "local",
                               "base_url": "http://x"}],
                "models": [{"name": "m", "provider": "p", "upstream_model": "u"}]
            },
            "governance": {
                "limit_policies": {"house": {"rpm": 100}}
            }
        }))
        .expect("config");

        let report = run(&db, &config).await.expect("import");
        assert!(report.ran);
        // The config policy keeps its name; the rate policy moved aside.
        let snapshot = super::super::store::snapshot(&db).await.expect("snapshot");
        assert_eq!(snapshot.names, ["burst", "house", "house (rate)", "later"]);
        let house = snapshot.active.iter().find(|p| p.name == "house").unwrap();
        assert_eq!(house.body.as_rate().unwrap().rpm, Some(100));

        // One rate policy and no reference of its own: the team names it.
        assert_eq!(
            reference(&db, "SELECT limit_policy FROM teams WHERE id = ?", "t1").await,
            Some("house (rate)".to_owned())
        );
        // Keys carry no limits (D4): the key attachment is dropped, named in
        // the boot notes.
        assert!(
            report.notes.iter().any(|n| n.contains("key 'root'")),
            "{:?}",
            report.notes
        );
        // Metadata records change through the document.
        assert_eq!(
            report.edits,
            [DocumentEdit {
                scope: "model".to_owned(),
                id: "m".to_owned(),
                policy: "burst".to_owned(),
            }]
        );
        assert!(
            report.notes.iter().any(|n| n.contains("'gone'")),
            "{:?}",
            report.notes
        );
        // No body keeps its attachment list.
        for row in dbx::all_rows_with(&db, "SELECT body FROM policy_versions", &[])
            .await
            .unwrap()
        {
            assert!(!row.string_("body").contains("attachments"));
        }

        // The marker makes the second boot a no-op.
        let again = run(&db, &config).await.expect("second run");
        assert!(!again.ran);
        assert!(again.edits.is_empty());
    }
}
