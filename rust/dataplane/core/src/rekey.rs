//! Move everything stored encrypted from the master key to the separate
//! encryption key (`einfachllm rekey`), and the checks around running without
//! a master key.
//!
//! The move is safe beside a running gateway that has both keys: it reads
//! values under either. It can be run again at any time; what already moved
//! is left alone.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::auth::Db;
use crate::config::encrypted_secrets::{
    self, reseal_mcp_token, reseal_reference, reseal_totp_secret, Resealed,
};
use crate::config::loader::rewrite_encrypted_refs;
use crate::dbx::{self, Tx, Val};
use crate::session::MASTER_SUBJECT;

/// What a run did. The names in `unreadable` never carry a value.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub credentials: u64,
    pub mcp_sign_ins: u64,
    pub second_factors: u64,
    pub conversations: u64,
    /// In use, and opened by neither key.
    pub unreadable: Vec<String>,
    /// Records of superseded configuration versions that neither key opens.
    pub old_versions_unreadable: u64,
    /// Stored conversations that neither key opens; they expire by themselves.
    pub conversations_unreadable: u64,
}

pub async fn run(db: &Db, old: &str, new: &str, now: i64) -> Result<Report, sqlx::Error> {
    let mut report = Report::default();
    let mut tx = dbx::begin(db).await?;
    configuration(&mut tx, old, new, &mut report).await?;
    mcp_sign_ins(&mut tx, old, new, &mut report).await?;
    totp_secrets(&mut tx, old, new, &mut report).await?;
    tx.commit().await?;
    (report.conversations, report.conversations_unreadable) =
        crate::response_state::rekey(db, old, new, now).await?;
    Ok(report)
}

async fn configuration(
    tx: &mut Tx,
    old: &str,
    new: &str,
    report: &mut Report,
) -> Result<(), sqlx::Error> {
    // The lock every configuration writer takes.
    let lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
    let Some(state) = tx
        .fetch_optional(
            &format!("SELECT active_version FROM metadata_state WHERE id = 1{lock}"),
            &[],
        )
        .await?
    else {
        return Ok(());
    };
    let active = state.opt_i64("active_version").unwrap_or(0);
    let mut draft_changed = false;
    // The same credential in several versions stays one reference: the draft
    // still equals the published version, and its history is still found.
    let mut new_references = BTreeMap::new();
    for (table, key, what) in [
        ("providers", "id", "provider"),
        ("metadata_sections", "name", "configuration section"),
    ] {
        let rows = tx
            .fetch_all(
                &format!(
                    "SELECT version, {key}, attributes FROM {table} \
                     WHERE attributes LIKE '%${{enc:%' ORDER BY version, {key}"
                ),
                &[],
            )
            .await?;
        for row in rows {
            let version = row.opt_i64("version").unwrap_or(0);
            let name = row.string_(key);
            let Ok(mut attributes) = serde_json::from_str::<Value>(&row.string_("attributes"))
            else {
                continue;
            };
            let (mut moved, mut unreadable) = (0, 0);
            let mut rewrite = |locator: &str, scope: Option<&str>| {
                let place = (locator.to_owned(), scope.map(str::to_owned));
                if let Some(reference) = new_references.get(&place) {
                    moved += 1;
                    return Some(String::clone(reference));
                }
                match reseal_reference(old, new, locator, scope) {
                    Ok(Resealed::Moved(reference)) => {
                        moved += 1;
                        new_references.insert(place, reference.clone());
                        Some(reference)
                    }
                    Ok(Resealed::Current) => None,
                    Err(_) => {
                        unreadable += 1;
                        None
                    }
                }
            };
            // A pasted credential is bound to its place under the loader's
            // section names; outside providers only MCP servers hold one.
            let (section, entry) = match table {
                "providers" => ("providers", Some(name.as_str())),
                _ => ("mcp", None),
            };
            rewrite_encrypted_refs(
                &mut attributes,
                section,
                entry,
                &mut Vec::new(),
                &mut rewrite,
            );
            if unreadable > 0 {
                if version == 0 || version == active {
                    let place = format!("{what} {}", crate::textfmt::quote(&name));
                    if !report.unreadable.contains(&place) {
                        report.unreadable.push(place);
                    }
                } else {
                    report.old_versions_unreadable += unreadable;
                }
            }
            if moved == 0 {
                continue;
            }
            tx.execute(
                &format!("UPDATE {table} SET attributes = ? WHERE version = ? AND {key} = ?"),
                &[
                    Val::str(attributes.to_string()),
                    Val::OptI64(Some(version)),
                    Val::str(&name),
                ],
            )
            .await?;
            report.credentials += moved;
            draft_changed |= version == 0;
        }
    }
    if draft_changed {
        // An editor that still holds the old references must reload first, or
        // its save would bring them back.
        tx.execute(
            "UPDATE metadata_state SET revision = revision + 1 WHERE id = 1",
            &[],
        )
        .await?;
    }
    Ok(())
}

async fn mcp_sign_ins(
    tx: &mut Tx,
    old: &str,
    new: &str,
    report: &mut Report,
) -> Result<(), sqlx::Error> {
    for (table, personal) in [("mcp_oauth_tokens", false), ("mcp_user_oauth_tokens", true)] {
        let user = if personal { ", user_id" } else { "" };
        let lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
        let rows = tx
            .fetch_all(
                &format!("SELECT server_id{user}, access_token, refresh_token FROM {table}{lock}"),
                &[],
            )
            .await?;
        for row in rows {
            let server = row.string_("server_id");
            let access = row.string_("access_token");
            let refresh = row.opt_string("refresh_token");
            let new_access = reseal_mcp_token(old, new, &access);
            let new_refresh = refresh
                .as_deref()
                .map(|token| reseal_mcp_token(old, new, token))
                .transpose();
            let (Ok(new_access), Ok(new_refresh)) = (new_access, new_refresh) else {
                let mut place = format!("sign-in to MCP server {}", crate::textfmt::quote(&server));
                if personal {
                    place = format!(
                        "{place} of user {}",
                        crate::textfmt::quote(&row.string_("user_id"))
                    );
                }
                report.unreadable.push(place);
                continue;
            };
            if new_access == Resealed::Current
                && matches!(new_refresh, None | Some(Resealed::Current))
            {
                continue;
            }
            let value = |resealed, stored| match resealed {
                Resealed::Moved(value) => value,
                Resealed::Current => stored,
            };
            let mut params = vec![
                Val::str(value(new_access, access)),
                Val::opt_str(new_refresh.map(|token| value(token, refresh.unwrap_or_default()))),
                Val::str(&server),
            ];
            let mut sql = format!(
                "UPDATE {table} SET access_token = ?, refresh_token = ? WHERE server_id = ?"
            );
            if personal {
                sql.push_str(" AND user_id = ?");
                params.push(Val::str(row.string_("user_id")));
            }
            report.mcp_sign_ins += tx.execute(&sql, &params).await?;
        }
    }
    Ok(())
}

async fn totp_secrets(
    tx: &mut Tx,
    old: &str,
    new: &str,
    report: &mut Report,
) -> Result<(), sqlx::Error> {
    let mut stored: Vec<(Option<String>, String)> = tx
        .fetch_all(
            "SELECT user_id, totp_secret FROM admin_credentials WHERE totp_secret IS NOT NULL",
            &[],
        )
        .await?
        .iter()
        .map(|row| (Some(row.string_("user_id")), row.string_("totp_secret")))
        .collect();
    stored.extend(
        tx.fetch_all(
            "SELECT totp_secret FROM master_credential \
             WHERE id = 1 AND totp_secret IS NOT NULL",
            &[],
        )
        .await?
        .iter()
        .map(|row| (None, row.string_("totp_secret"))),
    );
    for (user, secret) in stored {
        let subject = match &user {
            Some(user) => format!("u:{user}"),
            None => MASTER_SUBJECT.to_owned(),
        };
        let sealed = match reseal_totp_secret(old, new, &subject, &secret) {
            Ok(Resealed::Current) => continue,
            Ok(Resealed::Moved(sealed)) => sealed,
            Err(_) => {
                report.unreadable.push(match &user {
                    Some(user) => format!("second factor of {}", crate::textfmt::quote(user)),
                    None => "second factor of the master key".to_owned(),
                });
                continue;
            }
        };
        report.second_factors += match user {
            Some(user) => {
                tx.execute(
                    "UPDATE admin_credentials SET totp_secret = ? \
                     WHERE user_id = ? AND totp_secret = ?",
                    &[Val::str(sealed), Val::str(user), Val::str(secret)],
                )
                .await?
            }
            None => {
                tx.execute(
                    "UPDATE master_credential SET totp_secret = ? WHERE id = 1 AND totp_secret = ?",
                    &[Val::str(sealed), Val::str(secret)],
                )
                .await?
            }
        };
    }
    Ok(())
}

/// What a start without a master key should warn about. Credentials in the
/// configuration are not looked at: the start itself fails on one that does
/// not open.
pub async fn warnings_without_master_key(db: &Db, key: &str) -> Result<Vec<String>, sqlx::Error> {
    let mut warnings = Vec::new();
    let admins = dbx::all_rows_with(
        db,
        "SELECT id FROM users WHERE role = 'admin' AND disabled = ? LIMIT 1",
        &[Val::Bool(false)],
    )
    .await?;
    if admins.is_empty() {
        warnings.push(
            "no master key is set and no enabled user has the admin role: nobody can administer \
             this gateway. Set EINFACHLLM_MASTER_KEY and restart, then make a user an admin."
                .to_owned(),
        );
    }
    let mut left = 0;
    for (sql, pattern) in [
        (
            "SELECT server_id FROM mcp_oauth_tokens \
             WHERE access_token LIKE 'enc:%' AND access_token NOT LIKE ?",
            encrypted_secrets::mcp_token_pattern(key),
        ),
        (
            "SELECT server_id FROM mcp_user_oauth_tokens \
             WHERE access_token LIKE 'enc:%' AND access_token NOT LIKE ?",
            encrypted_secrets::mcp_token_pattern(key),
        ),
        (
            "SELECT user_id FROM admin_credentials \
             WHERE totp_secret LIKE 'enc:%' AND totp_secret NOT LIKE ?",
            encrypted_secrets::totp_pattern(key),
        ),
    ] {
        left += dbx::all_rows_with(db, sql, &[Val::str(pattern)])
            .await?
            .len();
    }
    if left > 0 {
        warnings.push(format!(
            "{left} stored sign-in(s) or second factor(s) are encrypted under another key and \
             cannot be read. Set the former EINFACHLLM_MASTER_KEY again, run `einfachllm rekey`, \
             then remove it."
        ));
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::encrypted_secrets::{
        open_mcp_token, open_totp_secret, seal_mcp_token, seal_totp_secret,
    };

    async fn exec(db: &Db, sql: &str, params: &[Val]) {
        let mut tx = dbx::begin(db).await.unwrap();
        tx.execute(sql, params).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn one(db: &Db, sql: &str, column: &str) -> String {
        dbx::all_rows(db, sql).await.unwrap()[0].string_(column)
    }

    async fn moves_everything(db: &Db) {
        let (old, new) = ("master-key-one", "encryption-key-one");
        exec(
            db,
            "INSERT INTO organizations (id, name, spend, allow_non_eu) VALUES ('o', 'O', 0, ?)",
            &[Val::Bool(false)],
        )
        .await;
        exec(db, "INSERT INTO users (id, email, type, role, org_id, disabled) VALUES ('ada', 'a@e.com', 'human', 'admin', 'o', ?)", &[Val::Bool(false)]).await;
        let totp = seal_totp_secret(old, "u:ada", "JBSWY3DPEHPK3PXP").unwrap();
        let foreign = seal_mcp_token("somebody-else", "lost").unwrap();
        let mut tx = dbx::begin(db).await.unwrap();
        let ts = tx.ts_placeholder();
        let now = chrono::Utc::now();
        let at = || Val::OptStr(Some(now.format("%Y-%m-%d %H:%M:%S+00:00").to_string()));
        tx.execute(
            &format!("INSERT INTO admin_credentials (user_id, totp_secret, totp_confirmed, totp_last_counter, updated_at) VALUES ('ada', ?, ?, 0, {ts})"),
            &[Val::str(&totp), Val::Bool(true), at()],
        ).await.unwrap();
        for (server, access) in [
            ("mine", seal_mcp_token(old, "access").unwrap()),
            ("plain", "legacy-token".to_owned()),
            ("lost", foreign),
        ] {
            tx.execute(
                &format!("INSERT INTO mcp_user_oauth_tokens (server_id, user_id, access_token, refresh_token, updated_at) VALUES (?, 'ada', ?, ?, {ts})"),
                &[Val::str(server), Val::str(access), Val::str(seal_mcp_token(old, "refresh").unwrap()), at()],
            ).await.unwrap();
        }
        tx.commit().await.unwrap();
        exec(
            db,
            "INSERT INTO metadata_state (id, revision, active_version) VALUES (1, 7, 1)",
            &[],
        )
        .await;

        assert_eq!(
            warnings_without_master_key(db, new).await.unwrap().len(),
            1,
            "an admin exists, and values are left under the old key"
        );
        let report = run(db, old, new, 0).await.unwrap();
        assert_eq!(
            (
                report.mcp_sign_ins,
                report.second_factors,
                report.credentials
            ),
            (2, 1, 0)
        );
        assert_eq!(
            report.unreadable,
            ["sign-in to MCP server 'lost' of user 'ada'"]
        );
        let access = one(
            db,
            "SELECT access_token FROM mcp_user_oauth_tokens WHERE server_id = 'mine'",
            "access_token",
        )
        .await;
        assert_eq!(open_mcp_token(&[new], &access).unwrap(), "access");
        let refresh = one(
            db,
            "SELECT refresh_token FROM mcp_user_oauth_tokens WHERE server_id = 'plain'",
            "refresh_token",
        )
        .await;
        assert_eq!(open_mcp_token(&[new], &refresh).unwrap(), "refresh");
        let secret = one(
            db,
            "SELECT totp_secret FROM admin_credentials",
            "totp_secret",
        )
        .await;
        assert_eq!(
            open_totp_secret(&[new], "u:ada", &secret).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );

        exec(
            db,
            "DELETE FROM mcp_user_oauth_tokens WHERE server_id = 'lost'",
            &[],
        )
        .await;
        assert_eq!(run(db, old, new, 0).await.unwrap(), Report::default());
        assert!(warnings_without_master_key(db, new)
            .await
            .unwrap()
            .is_empty());
        exec(db, "UPDATE users SET disabled = ?", &[Val::Bool(true)]).await;
        assert!(warnings_without_master_key(db, new).await.unwrap()[0].contains("nobody"));
    }

    #[tokio::test]
    async fn the_move_covers_sign_ins_and_second_factors_and_runs_twice() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.unwrap();
        moves_everything(&db).await;
    }

    #[tokio::test]
    #[ignore = "needs POSTGRES_URL"]
    async fn the_move_works_on_postgres() {
        use crate::metering::tests::{drop_postgres, fresh_postgres};
        let (admin, name, pool) = fresh_postgres("rekey").await;
        moves_everything(&Db::Postgres(pool.clone())).await;
        drop_postgres(admin, name, pool).await;
    }
}
