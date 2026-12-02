//! One transaction API over both backends.
//!
//! The read surfaces get by with `sqlx::query(...).fetch_all(pool)` per
//! driver, but a write surface needs several statements — read the row,
//! decide, mutate, queue the cross-pod notify — to commit or roll back as one
//! unit, exactly like the gateway's `async with sessionmaker() as session`.
//! Writing that twice per handler (once for SQLite, once for Postgres) is how
//! the two backends drift apart, so this module erases the driver behind one
//! [`Tx`].
//!
//! SQL is written once with `?` placeholders and rewritten to `$1, $2, …` for
//! Postgres; parameters are bound through [`Val`], which names the wire type
//! rather than leaving it to inference (the integer ceilings are Postgres
//! `INT4`, so they bind as `i32`; a bare `i64` fails the decode). Values are
//! always bound, never interpolated — every one of them is client input on
//! this surface.
//!
//! Two column types need a cast the placeholder alone cannot express, so they
//! have their own helpers: [`Tx::ts_placeholder`] for the
//! `DateTime(timezone=True)` columns (Postgres `timestamptz` from text) and
//! [`Tx::json_placeholder`] for the JSON columns.

use chrono::{DateTime, Utc};

use crate::auth::{Db, RowLike};

/// A bound parameter, typed the way the column is.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    OptStr(Option<String>),
    Bool(bool),
    F64(f64),
    OptF64(Option<f64>),
    /// A plain `integer` column (Postgres `INT4`).
    OptI32(Option<i32>),
    /// 64-bit counters (the WebAuthn sign count is stored unclamped).
    OptI64(Option<i64>),
}

impl Val {
    pub fn str(value: impl Into<String>) -> Val {
        Val::Str(value.into())
    }

    pub fn opt_str(value: Option<impl Into<String>>) -> Val {
        Val::OptStr(value.map(Into::into))
    }
}

/// Rewrite `?` placeholders to Postgres' positional `$n`.
///
/// The scan is lexically aware: a `?` inside a single-quoted literal, a
/// double-quoted identifier, a `--` line comment or a `/* */` block comment
/// is text, not a placeholder, and rewriting it would corrupt the statement
/// and shift every later placeholder's number. Conversely an apostrophe in a
/// comment (`-- don't`) or an identifier must not open a literal, or every
/// later `?` would be left unrewritten. A doubled quote (`''`, `""`) inside a
/// literal or identifier is an escaped quote, not its end. Dollar-quoted
/// strings are not used by this crate; a client value never reaches the SQL
/// as a literal anyway (it is bound as a parameter), so only the SQL this
/// crate writes itself is ever scanned here.
fn pg_sql(sql: &str) -> String {
    #[derive(PartialEq)]
    enum In {
        Code,
        Quoted(char),
        LineComment,
        BlockComment,
    }
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0;
    let mut state = In::Code;
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        out.push(ch);
        match state {
            In::Quoted(quote) => {
                if ch == quote {
                    // A doubled quote is an escaped one: stay inside.
                    if chars.peek() == Some(&quote) {
                        out.push(chars.next().expect("peeked"));
                    } else {
                        state = In::Code;
                    }
                }
            }
            In::LineComment => {
                if ch == '\n' {
                    state = In::Code;
                }
            }
            In::BlockComment => {
                if ch == '*' && chars.peek() == Some(&'/') {
                    out.push(chars.next().expect("peeked"));
                    state = In::Code;
                }
            }
            In::Code => match ch {
                '\'' | '"' => state = In::Quoted(ch),
                '-' if chars.peek() == Some(&'-') => {
                    out.push(chars.next().expect("peeked"));
                    state = In::LineComment;
                }
                '/' if chars.peek() == Some(&'*') => {
                    out.push(chars.next().expect("peeked"));
                    state = In::BlockComment;
                }
                '?' => {
                    out.pop();
                    n += 1;
                    out.push('$');
                    out.push_str(&n.to_string());
                }
                _ => {}
            },
        }
    }
    out
}

/// Marks SQL text as audited for sqlx's injection guard. Every caller builds
/// its text from compile-time constants only (table and column names,
/// placeholder rewrites like [`pg_sql`]); every value travels as a bind
/// parameter. Never pass text that carries request or stored data.
pub fn audited(sql: &str) -> sqlx::AssertSqlSafe<&str> {
    sqlx::AssertSqlSafe(sql)
}

type SqliteQuery<'q> = sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>;
type PgQuery<'q> = sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>;

fn bind_sqlite<'q>(query: SqliteQuery<'q>, value: &Val) -> SqliteQuery<'q> {
    match value {
        Val::Str(v) => query.bind(v.clone()),
        Val::OptStr(v) => query.bind(v.clone()),
        Val::Bool(v) => query.bind(*v),
        Val::F64(v) => query.bind(*v),
        Val::OptF64(v) => query.bind(*v),
        Val::OptI32(v) => query.bind(*v),
        Val::OptI64(v) => query.bind(*v),
    }
}

fn bind_pg<'q>(query: PgQuery<'q>, value: &Val) -> PgQuery<'q> {
    match value {
        Val::Str(v) => query.bind(v.clone()),
        Val::OptStr(v) => query.bind(v.clone()),
        Val::Bool(v) => query.bind(*v),
        Val::F64(v) => query.bind(*v),
        Val::OptF64(v) => query.bind(*v),
        Val::OptI32(v) => query.bind(*v),
        Val::OptI64(v) => query.bind(*v),
    }
}

/// An open transaction on either backend.
pub enum Tx {
    Sqlite(sqlx::Transaction<'static, sqlx::Sqlite>),
    Postgres(sqlx::Transaction<'static, sqlx::Postgres>),
}

/// Begin a transaction on the pool.
///
/// SQLite gets `BEGIN IMMEDIATE`, not the default deferred `BEGIN`: a write
/// surface reads before it writes, and a deferred transaction that upgrades
/// its shared lock while another writer (another pod, or this process's
/// own audit flusher) holds the reserved lock fails with
/// SQLITE_BUSY *at once*, without honouring `busy_timeout` — SQLite refuses
/// the upgrade rather than risk a deadlock. Taking the write lock up front
/// makes the wait a normal timed one. Same reasoning as the audit chain's
/// `BEGIN IMMEDIATE` (`audit.rs`).
pub async fn begin(db: &Db) -> Result<Tx, sqlx::Error> {
    Ok(match db {
        Db::Sqlite(pool) => Tx::Sqlite(pool.begin_with("BEGIN IMMEDIATE").await?),
        Db::Postgres(pool) => Tx::Postgres(pool.begin().await?),
    })
}

impl Tx {
    pub fn is_postgres(&self) -> bool {
        matches!(self, Tx::Postgres(_))
    }

    /// Placeholder for a `DateTime(timezone=True)` column: Postgres needs the
    /// text cast to `timestamptz`, SQLite stores the string as it is.
    pub fn ts_placeholder(&self) -> &'static str {
        if self.is_postgres() {
            "?::timestamptz"
        } else {
            "?"
        }
    }

    /// The stored form of an instant on this backend: SQLite keeps a zoneless
    /// UTC `YYYY-MM-DD HH:MM:SS.ffffff`,
    /// Postgres takes the same text with the offset.
    pub fn ts_value(&self, ts: DateTime<Utc>) -> Val {
        Val::Str(if self.is_postgres() {
            ts.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string()
        } else {
            ts.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
        })
    }

    /// Placeholder for a JSON column (Postgres `json`).
    pub fn json_placeholder(&self) -> &'static str {
        if self.is_postgres() {
            "?::json"
        } else {
            "?"
        }
    }

    /// Log a failed statement: an admin write that answers "database
    /// unavailable" without saying why is not operable.
    fn failed(sql: &str, err: sqlx::Error) -> sqlx::Error {
        eprintln!("admin write statement failed: {err}\n  {sql}");
        err
    }

    /// Run a statement; returns the number of rows it touched.
    pub async fn execute(&mut self, sql: &str, params: &[Val]) -> Result<u64, sqlx::Error> {
        match self {
            Tx::Sqlite(tx) => {
                let mut query = sqlx::query(audited(sql));
                for param in params {
                    query = bind_sqlite(query, param);
                }
                Ok(query
                    .execute(&mut **tx)
                    .await
                    .map_err(|err| Self::failed(sql, err))?
                    .rows_affected())
            }
            Tx::Postgres(tx) => {
                let rewritten = pg_sql(sql);
                let mut query = sqlx::query(audited(&rewritten));
                for param in params {
                    query = bind_pg(query, param);
                }
                Ok(query
                    .execute(&mut **tx)
                    .await
                    .map_err(|err| Self::failed(sql, err))?
                    .rows_affected())
            }
        }
    }

    /// The first row of a query, if any.
    pub async fn fetch_optional(
        &mut self,
        sql: &str,
        params: &[Val],
    ) -> Result<Option<Box<dyn RowLike>>, sqlx::Error> {
        Ok(self.fetch_all(sql, params).await?.into_iter().next())
    }

    /// Every row of a query.
    pub async fn fetch_all(
        &mut self,
        sql: &str,
        params: &[Val],
    ) -> Result<Vec<Box<dyn RowLike>>, sqlx::Error> {
        match self {
            Tx::Sqlite(tx) => {
                let mut query = sqlx::query(audited(sql));
                for param in params {
                    query = bind_sqlite(query, param);
                }
                Ok(query
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(|err| Self::failed(sql, err))?
                    .into_iter()
                    .map(|row| Box::new(row) as Box<dyn RowLike>)
                    .collect())
            }
            Tx::Postgres(tx) => {
                let rewritten = pg_sql(sql);
                let mut query = sqlx::query(audited(&rewritten));
                for param in params {
                    query = bind_pg(query, param);
                }
                Ok(query
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(|err| Self::failed(sql, err))?
                    .into_iter()
                    .map(|row| Box::new(row) as Box<dyn RowLike>)
                    .collect())
            }
        }
    }

    /// Whether a query returns at least one row.
    pub async fn exists(&mut self, sql: &str, params: &[Val]) -> Result<bool, sqlx::Error> {
        Ok(self.fetch_optional(sql, params).await?.is_some())
    }

    pub async fn commit(self) -> Result<(), sqlx::Error> {
        match self {
            Tx::Sqlite(tx) => tx.commit().await,
            Tx::Postgres(tx) => tx.commit().await,
        }
        .map_err(|err| Self::failed("COMMIT", err))
    }

    pub async fn rollback(self) {
        let _ = match self {
            Tx::Sqlite(tx) => tx.rollback().await,
            Tx::Postgres(tx) => tx.rollback().await,
        };
    }
}

/// A JSON list column as `json.dumps` writes it — `["a", "b"]`, the space
/// after each comma included, non-ASCII escaped as `\uXXXX`
/// (`ensure_ascii=True`), so a row this side writes is byte-identical to
/// the gateway's.
pub fn json_list(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|item| ensure_ascii(&serde_json::Value::String(item.clone()).to_string()))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// Escape non-ASCII after serializing: every non-ASCII scalar becomes
/// `\uXXXX` (surrogate pairs above the BMP). serde_json has already escaped
/// the quotes and control characters, so what is left is literal non-ASCII.
fn ensure_ascii(json: &str) -> String {
    if json.is_ascii() {
        return json.to_string();
    }
    let mut out = String::with_capacity(json.len() + 8);
    for unit in json.chars() {
        if unit.is_ascii() {
            out.push(unit);
        } else {
            let mut buf = [0u16; 2];
            for c in unit.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{c:04x}"));
            }
        }
    }
    out
}

/// Read a JSON list column back (`CAST(col AS TEXT)`); anything unparseable
/// reads as the unrestricted empty list, like a legacy NULL.
pub fn parse_json_list(raw: Option<String>) -> Vec<String> {
    raw.and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_numbered_for_postgres() {
        assert_eq!(
            pg_sql("UPDATE t SET a = ?, b = ?::json WHERE id = ?"),
            "UPDATE t SET a = $1, b = $2::json WHERE id = $3"
        );
        assert_eq!(pg_sql("SELECT 1"), "SELECT 1");
    }

    /// A `?` inside a string literal is data: rewriting it would corrupt the
    /// statement and shift every later placeholder's number by one.
    #[test]
    fn a_question_mark_inside_a_literal_is_not_a_placeholder() {
        assert_eq!(
            pg_sql("SELECT a FROM t WHERE b LIKE ? ESCAPE '\\' AND c = '?' AND d = ?"),
            "SELECT a FROM t WHERE b LIKE $1 ESCAPE '\\' AND c = '?' AND d = $2"
        );
        // An escaped quote (`''`) does not end the literal, so the `?` after
        // it is still data.
        assert_eq!(
            pg_sql("SELECT 'it''s ?' AS x, ?"),
            "SELECT 'it''s ?' AS x, $1"
        );
        // A literal that merely starts with a quote character.
        assert_eq!(pg_sql("SELECT '?' , ?"), "SELECT '?' , $1");
        assert_eq!(
            pg_sql("SELECT 'no placeholders'"),
            "SELECT 'no placeholders'"
        );
    }

    /// An apostrophe in a comment or a quoted identifier opens no literal, and
    /// a `?` in either is text: otherwise every later placeholder would be
    /// left as a bare `?` (or numbered one too many).
    #[test]
    fn comments_and_quoted_identifiers_are_not_scanned_for_placeholders() {
        assert_eq!(
            pg_sql("SELECT a -- user's id?\n FROM t WHERE b = ?"),
            "SELECT a -- user's id?\n FROM t WHERE b = $1"
        );
        assert_eq!(
            pg_sql("SELECT a /* don't ? */ FROM t WHERE b = ? AND c = ?"),
            "SELECT a /* don't ? */ FROM t WHERE b = $1 AND c = $2"
        );
        assert_eq!(
            pg_sql("SELECT \"it's?\" , \"a\"\"?\" FROM t WHERE b = ?"),
            "SELECT \"it's?\" , \"a\"\"?\" FROM t WHERE b = $1"
        );
        // A single `-` or `/` is an operator, not a comment.
        assert_eq!(
            pg_sql("SELECT a - ? / ? FROM t"),
            "SELECT a - $1 / $2 FROM t"
        );
    }

    #[test]
    fn json_lists_use_spaced_separators() {
        assert_eq!(json_list(&[]), "[]");
        assert_eq!(
            json_list(&["gpt-4o".to_owned(), "a\"b".to_owned()]),
            "[\"gpt-4o\", \"a\\\"b\"]"
        );
        assert_eq!(
            parse_json_list(Some("[\"a\", \"b\"]".to_owned())),
            vec!["a".to_owned(), "b".to_owned()]
        );
        assert_eq!(parse_json_list(None), Vec::<String>::new());
        assert_eq!(
            parse_json_list(Some("null".to_owned())),
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn a_transaction_reads_its_own_writes_and_rolls_back() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER, ok BOOLEAN, x REAL)")
            .execute(&pool)
            .await
            .unwrap();
        let db = Db::Sqlite(pool.clone());

        let mut tx = begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO t (id, n, ok, x) VALUES (?, ?, ?, ?)",
            &[
                Val::str("a"),
                Val::OptI32(Some(7)),
                Val::Bool(true),
                Val::OptF64(None),
            ],
        )
        .await
        .unwrap();
        let row = tx
            .fetch_optional("SELECT id, n, ok, x FROM t WHERE id = ?", &[Val::str("a")])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.string_("id"), "a");
        assert_eq!(row.opt_i64("n"), Some(7));
        assert!(row.bool_("ok"));
        assert_eq!(row.opt_f64("x"), None);
        tx.rollback().await;

        let mut tx = begin(&db).await.unwrap();
        assert!(!tx.exists("SELECT 1 FROM t", &[]).await.unwrap());
        tx.commit().await.unwrap();
    }

    #[test]
    fn json_list_escapes_like_json_dumps() {
        assert_eq!(json_list(&["münchen".to_owned()]), "[\"m\\u00fcnchen\"]");
        // Above the BMP: surrogate pair.
        assert_eq!(json_list(&["🦀".to_owned()]), "[\"\\ud83e\\udd80\"]");
        assert_eq!(json_list(&["plain".to_owned()]), "[\"plain\"]");
    }
}

/// Every row of a read-only query, as the dialect-erased `RowLike`.
///
/// Reads on the admin and stats surfaces build their SQL as text (the values
/// interpolated are internal ids and validated enums, never client input) and
/// map columns by name, so one helper serves both backends.
pub async fn all_rows(db: &Db, sql: &str) -> Result<Vec<Box<dyn RowLike>>, sqlx::Error> {
    all_rows_with(db, sql, &[]).await
}

/// [`all_rows`] with bound parameters, for a read that selects one row or one
/// entity — still without a transaction, so a read never takes SQLite's write
/// lock.
pub async fn all_rows_with(
    db: &Db,
    sql: &str,
    params: &[Val],
) -> Result<Vec<Box<dyn RowLike>>, sqlx::Error> {
    // Logged like a failed admin write: the callers answer "database
    // unavailable" without the cause, and a query that only one dialect
    // accepts would otherwise fail silently on the other.
    let log = |err: sqlx::Error| {
        eprintln!("read statement failed: {err}\n  {sql}");
        err
    };
    Ok(match db {
        Db::Sqlite(pool) => {
            let mut query = sqlx::query(audited(sql));
            for param in params {
                query = bind_sqlite(query, param);
            }
            query
                .fetch_all(pool)
                .await
                .map_err(log)?
                .into_iter()
                .map(|row| Box::new(row) as Box<dyn RowLike>)
                .collect()
        }
        Db::Postgres(pool) => {
            let rewritten = pg_sql(sql);
            let mut query = sqlx::query(audited(&rewritten));
            for param in params {
                query = bind_pg(query, param);
            }
            query
                .fetch_all(pool)
                .await
                .map_err(log)?
                .into_iter()
                .map(|row| Box::new(row) as Box<dyn RowLike>)
                .collect()
        }
    })
}
