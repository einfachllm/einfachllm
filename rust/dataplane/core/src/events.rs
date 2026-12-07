//! Cross-pod invalidation events.
//!
//! Every pod holds its own key cache, principal cache and
//! tenancy view. A revoke, a disable or a tenancy edit on one pod does not
//! reach the others until their TTL elapses, so each write broadcasts a small
//! event on one Postgres channel and the peers react at once. The wire format
//! is the gateway's, or a mixed cluster would talk past itself: one JSON
//! object with `type`, `payload` and the publisher's per-process `origin` (a
//! pod ignores what it published itself).
//!
//! `pg_notify` is transactional — queued inside the caller's transaction and
//! delivered exactly when it commits — so this is always called *before*
//! [`crate::dbx::Tx::commit`], never after. Best-effort, not a correctness
//! dependency: on SQLite it is a no-op and the caches' TTLs remain the
//! backstop.
//!
//! No content crosses the channel: a type plus, at most, a key *hash* or an
//! entity id (already what the database stores).

use std::sync::OnceLock;

use crate::dbx::{Tx, Val};

/// The gateway's channel name (`events.CHANNEL`).
pub const CHANNEL: &str = "einfachllm_events";

/// Drop this hashed key from the peer's key cache.
pub const KEY_REVOKE: &str = "key.revoke";
/// Drop this user's cached admin principal, and the whole key cache, on
/// every peer. Sent on enable as well as on disable: a disabled row is never
/// cached (both caches refuse it), so the enable event carries no principal
/// of its own to drop — it is the key cache that must go, because the keys
/// the disable revoked are being reinstated.
pub const USER_DISABLE: &str = "user.disable";
/// A session was revoked (logout): drop this subject's cached principal on
/// every peer. The payload is the session subject, `u:<user id>` or
/// `master`, never a bare user id.
pub const SESSION_REVOKE: &str = "session.revoke";
/// Tenancy changed; peers refresh their snapshot.
pub const TENANCY_CHANGED: &str = "tenancy.changed";
/// The active database configuration changed; peers load its new version.
pub const CONFIG_RELOAD: &str = "config.reload";
/// An MCP server's deployment or per-user OAuth token changed (connected or
/// disconnected); peers drop their cached token and MCP session.
pub const MCP_OAUTH_CHANGED: &str = "mcp.oauth.changed";
/// Stored answers of a team, a key's own scope or a single cache key were
/// removed or replaced (a purge, a team deletion, or a write that overwrote
/// or trimmed rows); peers evict the matching entries from their
/// process-local L1 response cache.
pub const RESPONSE_CACHE_PURGE: &str = "response_cache.purge";

/// This process's publisher id (`events.ORIGIN`): 8 random bytes as hex, so a
/// pod can ignore the events it published itself.
pub fn origin() -> &'static str {
    static ORIGIN: OnceLock<String> = OnceLock::new();
    ORIGIN.get_or_init(|| {
        use rand::Rng;
        let mut bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    })
}

/// Queue an event for the peer pods inside `tx`. No-op on non-Postgres
/// backends, exactly like the gateway's `notify`.
pub async fn notify(tx: &mut Tx, type_: &str, payload: Option<&str>) -> Result<(), sqlx::Error> {
    if !tx.is_postgres() {
        return Ok(());
    }
    let message = serde_json::json!({
        "type": type_,
        "payload": payload,
        "origin": origin(),
    })
    .to_string();
    tx.execute(
        "SELECT pg_notify(?::text, ?::text)",
        &[Val::str(CHANNEL), Val::Str(message)],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_is_stable_and_sixteen_hex_chars() {
        let first = origin();
        assert_eq!(first.len(), 16);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(first, origin());
    }

    #[tokio::test]
    async fn sqlite_never_publishes() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = crate::auth::Db::Sqlite(pool);
        let mut tx = crate::dbx::begin(&db).await.unwrap();
        // pg_notify does not exist on SQLite: reaching the statement would
        // error, so a silent Ok is the no-op.
        notify(&mut tx, KEY_REVOKE, Some("abc")).await.unwrap();
        tx.commit().await.unwrap();
    }
}
