//! SSO group → team mappings, as database records.
//!
//! A mapping belongs to a team: it is authored with the team's create/patch
//! call, deleted with the team, and read on every login and SCIM request —
//! never from the routing snapshot, so a new mapping applies at the next
//! sign-in without a reload. `access.sso.group_mappings` in YAML is the
//! one-time seed for a database that predates the table (see
//! `bootstrap::import_sso_mappings`).

use crate::auth::Db;
use crate::dbx;

/// One IdP group name mapped to a team, with the role it grants inside that
/// team (`None` = the SSO `default_role`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMapping {
    pub group: String,
    pub team: String,
    pub role: Option<String>,
}

/// Every mapping, ordered by group name. The order is what `map_identity`
/// uses for the "two groups on one team: the first naming a role wins" rule,
/// so it is deterministic rather than insertion order.
pub async fn all(db: &Db) -> Result<Vec<GroupMapping>, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let mappings = all_in(&mut tx).await?;
    tx.rollback().await;
    Ok(mappings)
}

/// The same read on a transaction a caller already holds — a login resolves
/// mappings and the team table inside one snapshot.
pub async fn all_in(tx: &mut dbx::Tx) -> Result<Vec<GroupMapping>, sqlx::Error> {
    let rows = tx
        .fetch_all(
            "SELECT team_id, group_name, role FROM team_sso_groups ORDER BY group_name",
            &[],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| GroupMapping {
            team: row.string_("team_id"),
            group: row.string_("group_name"),
            role: row.opt_string("role"),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_every_mapping_ordered_by_group() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0.0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend) VALUES ('b', 'o', 'B', 0.0), \
             ('a', 'o', 'A', 0.0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES \
             ('b', 'zeta', NULL), ('a', 'alpha', 'team_admin')",
        )
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(
            all(&db).await.unwrap(),
            vec![
                GroupMapping {
                    group: "alpha".to_owned(),
                    team: "a".to_owned(),
                    role: Some("team_admin".to_owned()),
                },
                GroupMapping {
                    group: "zeta".to_owned(),
                    team: "b".to_owned(),
                    role: None,
                },
            ]
        );
    }
}
