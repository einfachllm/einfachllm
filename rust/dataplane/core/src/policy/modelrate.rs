//! The one-time move of the global per-model ceilings into policies.
//!
//! `governance.model_rate_limits` capped a model or alias with a hard
//! `total` and a soft `successful` requests-per-minute figure, shared by
//! every key and team — the last per-minute ceilings that lived in the
//! config document. [`run`] turns each entry into a limit policy attached to
//! the model or alias it names, in one transaction guarded by the
//! `model_rate_limits` marker in `config_imports`. The marker is written
//! even when nothing was imported, so a restart never re-imports a ceiling
//! an admin has since edited or removed.
//!
//! Nothing gets looser. A model that also enforced a policy through its
//! reference gets the combination — the smallest value of each dimension —
//! because both ceilings were counted on the same dispatch name already.
//! Entities with the same resulting ceilings share one policy: the buckets
//! are per name, so sharing a definition shares no allowance.

use std::collections::{BTreeSet, HashMap};

use chrono::Utc;

use super::import::{combine, DocumentEdit, ACTOR};
use super::store::{insert_active_in, NewPolicy, PolicyError};
use super::{body_hash, policy_id, LimitBody, PolicyBody};
use crate::auth::Db;
use crate::config::schema::{Config, UNLIMITED_POLICY};
use crate::dbx::{self, Val};

/// The `config_imports` marker.
pub const MARKER: &str = "model_rate_limits";

/// Serializes concurrent boots on Postgres (`"lmrl"`).
const LOCK_KEY: i64 = 0x6C6D_726C;

#[derive(Debug, Default)]
pub struct Report {
    /// False when the marker was already there: nothing was touched.
    pub ran: bool,
    /// Metadata records moved, `(scope, id, policy)`.
    pub edits: Vec<DocumentEdit>,
    /// One line per decision an operator may want to know about.
    pub notes: Vec<String>,
}

/// The deterministic name of a derived policy, short enough for the name
/// limit: content-addressed, so models with the same ceilings share one.
fn derived_name(body: &LimitBody) -> String {
    format!("model-{}", &body_hash(body)[..12])
}

pub async fn run(db: &Db, config: &Config) -> Result<Report, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let report = run_in(&mut tx, config, &[]).await?;
    tx.commit().await?;
    Ok(report)
}

/// [`run`] inside the caller's transaction, after the `limit_policies`
/// import ([`super::import::run_in`]) in the same one.
///
/// `pending` are the metadata edits that import returned and nobody has
/// published yet: `config` is the document as it stood before either import,
/// so a model the first import re-pointed (a database rate policy combined
/// into its reference) still shows its old reference there. The pending edit
/// is what the model enforces once the boot publishes, so the ceiling
/// combines with that — combining with the stale reference and publishing
/// after the pending edit would drop every dimension the first import moved.
pub async fn run_in(
    tx: &mut dbx::Tx,
    config: &Config,
    pending: &[DocumentEdit],
) -> Result<Report, PolicyError> {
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

    // What every policy name enforces today: the active version's body.
    let mut active: HashMap<String, LimitBody> = HashMap::new();
    for row in tx
        .fetch_all(
            "SELECT p.name, v.body FROM policies p \
             JOIN policy_versions v ON v.policy_id = p.id AND v.status = 'active' \
             WHERE p.kind = 'rate'",
            &[],
        )
        .await?
    {
        let body: LimitBody = serde_json::from_str(&row.string_("body")).map_err(|err| {
            PolicyError::Invalid(format!("stored policy body is unreadable: {err}"))
        })?;
        active.insert(row.string_("name"), body);
    }
    let mut names: BTreeSet<String> = tx
        .fetch_all("SELECT name FROM policies", &[])
        .await?
        .iter()
        .map(|row| row.string_("name"))
        .collect();

    for (name, limit) in &config.settings.model_rate_limits {
        let inline = LimitBody {
            rpm: limit.total,
            successful_rpm: limit.successful,
            ..LimitBody::default()
        };
        if !inline.has_ceiling() {
            continue;
        }
        // The model or alias the entry names, and what it already enforces
        // through its reference (`unlimited` and a dangling name enforce
        // nothing). Models and aliases are the dispatchable names; the
        // schema validated the key against both, so an absent record here
        // means it was dropped between validation and import — noted, not
        // attached to a policy nothing would reach.
        let (scope, current) = match config
            .models
            .models
            .iter()
            .find(|m| &m.name == name)
            .map(|m| ("model", m.limit_policy.clone()))
            .or_else(|| {
                config
                    .models
                    .aliases
                    .iter()
                    .find(|a| &a.name == name)
                    .map(|a| ("alias", a.limit_policy.clone()))
            }) {
            Some((scope, current)) => {
                // The last pending edit wins, as it will in the document.
                let pending = pending
                    .iter()
                    .rev()
                    .find(|e| e.scope == scope && &e.id == name)
                    .map(|e| Some(e.policy.clone()));
                (scope, pending.unwrap_or(current))
            }
            None => {
                report.notes.push(format!(
                    "model_rate_limits entry for missing model or alias {}: no record to attach it to",
                    crate::textfmt::quote(name)
                ));
                continue;
            }
        };
        let effective = match current.as_deref() {
            None => None,
            Some(UNLIMITED_POLICY) => None,
            Some(name) => active.get(name),
        };
        let body = match effective {
            Some(policy) => combine([policy, &inline]),
            None => combine([&inline]),
        };
        // The reference already enforces exactly this: keep the admin's name.
        if effective == Some(&body) {
            continue;
        }
        let policy = derived_name(&body);
        if names.insert(policy.clone()) {
            let wrapped = PolicyBody::Rate(body.clone());
            insert_active_in(
                tx,
                NewPolicy {
                    id: &policy_id(&policy),
                    name: &policy,
                    description: Some("Created at upgrade from governance.model_rate_limits"),
                    body: &wrapped,
                    actor: ACTOR,
                },
                now,
            )
            .await?;
            active.insert(policy.clone(), body);
        }
        report.edits.push(DocumentEdit {
            scope: scope.to_owned(),
            id: name.clone(),
            policy,
        });
    }

    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(MARKER)],
    )
    .await?;
    super::store::bump_revision(tx).await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use serde_json::Value;

    async fn db() -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        db
    }

    fn config(models: Value, aliases: Value, limits: Value) -> Config {
        crate::config::loader::load_document(&json!({
            "routing": {
                "providers": [{"id": "p", "type": "local", "region": "local",
                               "base_url": "http://x"}],
                "models": models,
                "aliases": aliases
            },
            "governance": {"model_rate_limits": limits}
        }))
        .expect("config")
    }

    async fn policy(db: &Db, name: &str, body: &LimitBody) {
        let body = PolicyBody::Rate(body.clone());
        let mut tx = dbx::begin(db).await.expect("tx");
        insert_active_in(
            &mut tx,
            NewPolicy {
                id: &policy_id(name),
                name,
                description: None,
                body: &body,
                actor: "t",
            },
            Utc::now(),
        )
        .await
        .expect("policy");
        tx.commit().await.expect("commit");
    }

    #[tokio::test]
    async fn model_ceilings_become_attached_policies_without_loosening() {
        let db = db().await;
        let house = LimitBody {
            rpm: Some(50),
            ..LimitBody::default()
        };
        policy(&db, "house", &house).await;
        let cfg = config(
            json!([
                {"name": "m", "provider": "p", "upstream_model": "u"},
                {"name": "n", "provider": "p", "upstream_model": "u",
                 "limit_policy": "house"},
                {"name": "shared", "provider": "p", "upstream_model": "u"},
                // An entry with neither half set moves nothing.
                {"name": "nolimits", "provider": "p", "upstream_model": "u"}
            ]),
            json!([
                {"name": "a", "targets": ["m"]},
                {"name": "gone", "targets": ["m"]}
            ]),
            json!({
                "m": {"total": 10, "successful": 8},
                // Combined with its reference: the tightest of each.
                "n": {"total": 20, "successful": 5},
                // Same ceilings as `m`: the same derived policy.
                "shared": {"total": 10, "successful": 8},
                // An alias can be the keyed name.
                "a": {"total": 3},
                // Neither half set: no ceiling, nothing to move.
                "nolimits": {}
            }),
        );

        let report = run(&db, &cfg).await.expect("import");
        assert!(report.ran);

        let snapshot = super::super::store::snapshot(&db).await.expect("snapshot");
        let body = |name: &str| {
            snapshot
                .active
                .iter()
                .find(|p| p.name == name)
                .and_then(|p| p.body.as_rate().cloned())
        };
        let m_body = LimitBody {
            rpm: Some(10),
            successful_rpm: Some(8),
            ..LimitBody::default()
        };
        let m_policy = derived_name(&m_body);
        // `m` and `shared` share one content-addressed policy.
        let edits: &[(String, String, String)] = &report
            .edits
            .iter()
            .map(|e| (e.scope.clone(), e.id.clone(), e.policy.clone()))
            .collect::<Vec<_>>();
        assert!(edits.contains(&("model".to_owned(), "m".to_owned(), m_policy.clone())));
        assert!(edits.contains(&("model".to_owned(), "shared".to_owned(), m_policy.clone())));
        assert_eq!(body(&m_policy), Some(m_body.clone()));
        // `n` keeps nothing looser than its reference.
        let n_body = LimitBody {
            rpm: Some(20),
            successful_rpm: Some(5),
            ..LimitBody::default()
        };
        let n_policy = derived_name(&n_body);
        assert!(edits.contains(&("model".to_owned(), "n".to_owned(), n_policy.clone())));
        assert_eq!(body(&n_policy), Some(n_body));
        // The alias scope edits the alias record.
        assert!(edits.contains(&(
            "alias".to_owned(),
            "a".to_owned(),
            derived_name(&LimitBody {
                rpm: Some(3),
                ..LimitBody::default()
            })
        )));
        // An entry with neither half set moved nothing: no policy for it.
        assert!(!snapshot.active.iter().any(|p| p.name.contains("nolimits")));
        assert_eq!(report.edits.len(), 4);

        // The marker makes the second boot a no-op.
        let again = run(&db, &cfg).await.expect("second run");
        assert!(!again.ran);
        assert!(again.edits.is_empty());
    }

    /// A record dropped between validation and import: the entry is noted
    /// and skipped, never attached to a policy nothing would reach.
    #[tokio::test]
    async fn an_entry_without_a_record_is_skipped_with_a_note() {
        let db = db().await;
        let cfg = config(
            json!([{"name": "m", "provider": "p", "upstream_model": "u"}]),
            json!([]),
            json!({"m": {"total": 4}}),
        );
        let mut cfg = cfg;
        cfg.models.models.clear();
        let report = run(&db, &cfg).await.expect("import");
        assert!(report.edits.is_empty());
        assert!(report.notes.iter().any(|n| n.contains("'m'")));
    }

    /// A legacy database rate policy attached to the model, as a deployment
    /// upgraded from before the policy merge still has it.
    async fn legacy_rate_policy(db: &Db, name: &str, body: Value) {
        let id = policy_id(name);
        let mut tx = dbx::begin(db).await.expect("tx");
        tx.execute(
            "INSERT INTO policies (id, kind, name, created_by, created_at) \
             VALUES (?, 'rate', ?, 'admin', '2026-01-01 00:00:00')",
            &[Val::str(&id), Val::str(name)],
        )
        .await
        .expect("policy");
        tx.execute(
            "INSERT INTO policy_versions (policy_id, version, status, body, hash, created_by, \
             created_at) VALUES (?, 1, 'active', ?, 'h', 'admin', '2026-01-01 00:00:00')",
            &[Val::str(&id), Val::str(body.to_string())],
        )
        .await
        .expect("version");
        tx.commit().await.expect("commit");
    }

    async fn marker_count(db: &Db) -> usize {
        dbx::all_rows_with(db, "SELECT name FROM config_imports", &[])
            .await
            .expect("markers")
            .len()
    }

    /// Both imports in one boot, as `config_store::bootstrap` runs them: the
    /// first re-points the model at a database rate policy, and the model
    /// ceiling has to combine with *that* — not with the reference the
    /// pre-import document still shows — or publishing the later edit drops
    /// the rate policy's dimensions.
    #[tokio::test]
    async fn the_ceiling_combines_with_the_reference_the_first_import_wrote() {
        let db = db().await;
        legacy_rate_policy(
            &db,
            "burst",
            json!({"tpm": 1000, "attachments": [{"scope": "model", "id": "m"}]}),
        )
        .await;
        let cfg = config(
            json!([{"name": "m", "provider": "p", "upstream_model": "u"}]),
            json!([]),
            json!({"m": {"total": 10}}),
        );

        let mut tx = dbx::begin(&db).await.expect("tx");
        let first = super::super::import::run_in(&mut tx, &cfg)
            .await
            .expect("limit policy import");
        assert_eq!(first.edits.len(), 1, "{:?}", first.edits);
        assert_eq!(first.edits[0].policy, "burst");
        let report = run_in(&mut tx, &cfg, &first.edits)
            .await
            .expect("model rate import");
        tx.commit().await.expect("commit");

        let expected = LimitBody {
            rpm: Some(10),
            tpm: Some(1000),
            ..LimitBody::default()
        };
        let policy = derived_name(&expected);
        assert_eq!(report.edits.len(), 1);
        assert_eq!(report.edits[0].policy, policy);
        let snapshot = super::super::store::snapshot(&db).await.expect("snapshot");
        let body = snapshot
            .active
            .iter()
            .find(|p| p.name == policy)
            .and_then(|p| p.body.as_rate().cloned());
        assert_eq!(body, Some(expected));

        // Published in the boot's order, the model keeps both dimensions.
        let mut document = json!({"routing": {"models": [{"name": "m"}]}});
        let mut edits = first.edits;
        edits.extend(report.edits);
        super::super::import::rewrite_document(&mut document, &edits);
        assert_eq!(document["routing"]["models"][0]["limit_policy"], policy);
    }

    /// The two imports share the boot's transaction: one that never commits
    /// (the second import failed, or the boot died) leaves neither marker, so
    /// the next boot runs both again and the metadata edits — which exist
    /// only in memory until the publish — are produced again, not lost.
    #[tokio::test]
    async fn an_uncommitted_boot_leaves_both_imports_to_run_again() {
        let db = db().await;
        let cfg = config(
            json!([{"name": "m", "provider": "p", "upstream_model": "u"}]),
            json!([]),
            json!({"m": {"total": 10}}),
        );

        {
            let mut tx = dbx::begin(&db).await.expect("tx");
            super::super::import::run_in(&mut tx, &cfg)
                .await
                .expect("limit policy import");
            let report = run_in(&mut tx, &cfg, &[]).await.expect("model rate import");
            assert_eq!(report.edits.len(), 1);
            // Dropped without a commit: rolled back.
        }
        assert_eq!(marker_count(&db).await, 0);

        let mut tx = dbx::begin(&db).await.expect("tx");
        let first = super::super::import::run_in(&mut tx, &cfg)
            .await
            .expect("limit policy import");
        assert!(first.ran);
        let report = run_in(&mut tx, &cfg, &first.edits)
            .await
            .expect("model rate import");
        tx.commit().await.expect("commit");
        assert!(report.ran);
        assert_eq!(report.edits.len(), 1);
        // The third is the budget policy seed, which the limit policy import
        // runs before it writes the scope defaults.
        assert_eq!(marker_count(&db).await, 3);
    }
}
