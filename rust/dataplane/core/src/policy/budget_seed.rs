//! The `budget` policy records' write helpers outside the policies API: the
//! first-start seed of `governance.budget_policies`, and the content-addressed
//! find-or-create behind the budget pickers' "Custom amount…".

use super::budget::{self, BudgetBody, BudgetWindow};
use super::store::{insert_active_in, NewPolicy, PolicyError};
use super::PolicyBody;
use crate::dbx::{self, Val};

/// Who the audit columns name for seeded rows.
pub const ACTOR: &str = "config-import";

/// `policies.origin` of the budget policies the upgrade import derived (an
/// earlier release); kept so those rows still group as custom amounts.
pub const ORIGIN_IMPORT: &str = "import";
/// `policies.origin` of the budget policies the UI's "Custom amount…" finds
/// or creates.
pub const ORIGIN_CUSTOM: &str = "custom";

/// Find or create the content-addressed budget policy for a window set: the
/// UI's "Custom amount…", so the same amount and period always lands on one
/// policy.
///
/// The readable name (`budget-100-calendar_month`) is reused when its active
/// version holds exactly these windows; when another policy (of any kind, or
/// a budget with other windows) already owns it, a hash suffix keeps the two
/// apart instead of silently attaching theirs. A created policy is active at
/// once and carries `origin`. Returns the name, the normalized body and
/// whether this call created it.
pub async fn find_or_create(
    tx: &mut dbx::Tx,
    windows: &[BudgetWindow],
    origin: &str,
    description: &str,
    actor: &str,
    now: jiff::Timestamp,
) -> Result<(String, BudgetBody, bool), PolicyError> {
    let mut sorted = windows.to_vec();
    sorted.sort_by_key(|window| {
        budget::PERIODS
            .iter()
            .position(|p| *p == window.period)
            .unwrap_or(usize::MAX)
    });
    let body = BudgetBody { windows: sorted };
    budget::validate_body(&body)?;
    let readable = budget::policy_name(&body);
    let suffixed = format!("{readable}-{}", &budget::body_hash(&body)[..8]);
    for name in [readable, suffixed] {
        let existing = tx
            .fetch_optional(
                "SELECT p.kind, v.body FROM policies p \
                 LEFT JOIN policy_versions v ON v.policy_id = p.id AND v.status = 'active' \
                 WHERE p.name = ?",
                &[Val::str(&name)],
            )
            .await?;
        let created = existing.is_none();
        let reusable = match &existing {
            None => {
                insert_active_in(
                    tx,
                    NewPolicy {
                        id: &super::budget_policy_id(&name),
                        name: &name,
                        description: Some(description),
                        body: &PolicyBody::Budget(body.clone()),
                        actor,
                    },
                    now,
                )
                .await?;
                tx.execute(
                    "UPDATE policies SET origin = ? WHERE name = ?",
                    &[Val::str(origin), Val::str(&name)],
                )
                .await?;
                true
            }
            Some(row) => {
                row.string_("kind") == budget::KIND_BUDGET
                    && row
                        .opt_string("body")
                        .and_then(|raw| serde_json::from_str::<BudgetBody>(&raw).ok())
                        .is_some_and(|stored| stored == body)
            }
        };
        if reusable {
            return Ok((name, body, created));
        }
    }
    Err(PolicyError::Conflict(format!(
        "no free name for the window set {}",
        budget::policy_name(&body)
    )))
}

/// Seed the `governance.budget_policies` section as policy records, on the
/// first boot only (marker `budget_policy_seed`).
///
/// Like the rate policies, this section is first-start input: the stored
/// document never carries it, and the config editor refuses it. A name the records already hold is left alone, so a seed never
/// overwrites an admin's later edit.
pub async fn seed_governance(
    tx: &mut dbx::Tx,
    seed: &[(String, BudgetBody)],
    now: jiff::Timestamp,
) -> Result<Vec<String>, PolicyError> {
    const SEED_MARKER: &str = "budget_policy_seed";
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(SEED_MARKER)],
        )
        .await?
    {
        return Ok(Vec::new());
    }
    let mut created = Vec::new();
    for (name, body) in seed {
        let name = name.as_str();
        budget::validate_body(body)?;
        let exists = tx
            .exists("SELECT id FROM policies WHERE name = ?", &[Val::str(name)])
            .await?;
        if exists {
            continue;
        }
        insert_active_in(
            tx,
            NewPolicy {
                id: &super::budget_policy_id(name),
                name,
                description: Some("Imported from governance.budget_policies"),
                body: &PolicyBody::Budget(body.clone()),
                actor: ACTOR,
            },
            now,
        )
        .await?;
        created.push(name.to_owned());
    }
    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(SEED_MARKER)],
    )
    .await?;
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> crate::auth::Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = crate::auth::Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        db
    }

    fn window(amount: f64, period: &str) -> BudgetWindow {
        BudgetWindow {
            amount,
            period: period.to_owned(),
        }
    }

    /// The same window set lands on one policy, normalized by period; a name
    /// another policy owns with other content gets a hash suffix.
    #[tokio::test]
    async fn find_or_create_reuses_the_same_windows_and_never_takes_a_foreign_name() {
        let db = db().await;
        let mut tx = dbx::begin(&db).await.unwrap();
        let (name, _, created) = find_or_create(
            &mut tx,
            &[window(100.0, "lifetime"), window(5.0, "day")],
            ORIGIN_CUSTOM,
            "Custom amount",
            "t",
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        assert!(created);
        let (again, _, created) = find_or_create(
            &mut tx,
            &[window(5.0, "day"), window(100.0, "lifetime")],
            ORIGIN_CUSTOM,
            "Custom amount",
            "t",
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        assert_eq!(again, name, "the same windows in another order");
        assert!(!created);
        // A rate policy owns the readable name of another window set.
        insert_active_in(
            &mut tx,
            NewPolicy {
                id: &super::super::policy_id("budget-7-week"),
                name: "budget-7-week",
                description: None,
                body: &PolicyBody::Rate(super::super::LimitBody {
                    rpm: Some(1),
                    ..Default::default()
                }),
                actor: "t",
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        let (suffixed, _, created) = find_or_create(
            &mut tx,
            &[window(7.0, "week")],
            ORIGIN_CUSTOM,
            "Custom amount",
            "t",
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        assert!(created);
        assert!(suffixed.starts_with("budget-7-week-"), "{suffixed}");
        let origin = tx
            .fetch_optional(
                "SELECT origin FROM policies WHERE name = ?",
                &[Val::str(&suffixed)],
            )
            .await
            .unwrap()
            .and_then(|row| row.opt_string("origin"));
        assert_eq!(origin.as_deref(), Some(ORIGIN_CUSTOM));
        tx.commit().await.unwrap();
    }

    /// The seed runs once: a second boot creates nothing, even for a name an
    /// admin deleted since.
    #[tokio::test]
    async fn the_seed_runs_once() {
        let db = db().await;
        let seed = vec![(
            "b".to_owned(),
            BudgetBody {
                windows: vec![window(10.0, "calendar_month")],
            },
        )];
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(
            seed_governance(&mut tx, &seed, jiff::Timestamp::now())
                .await
                .unwrap(),
            ["b"]
        );
        tx.execute("DELETE FROM policy_versions", &[])
            .await
            .unwrap();
        tx.execute("DELETE FROM policies", &[]).await.unwrap();
        assert!(seed_governance(&mut tx, &seed, jiff::Timestamp::now())
            .await
            .unwrap()
            .is_empty());
        tx.commit().await.unwrap();
    }
}
