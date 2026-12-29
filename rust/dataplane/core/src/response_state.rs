//! Gateway-held `/v1/responses` transcript state for translated targets.
//!
//! A translated (Chat-Completions) upstream keeps no server-side response
//! state, so `previous_response_id` can only work if the gateway owns the
//! transcript. When `settings.responses_state_enabled` is on, every completed
//! translated response is stored as one encrypted snapshot keyed by its
//! `resp_...` id and scoped to the owning team + key rotation lineage. A
//! follow-up resolves the id, reconstructs the full `input`, and strips
//! `previous_response_id` before translation.
//!
//! - **Owner binding.** The row carries `team_id`, `scope_kind` and
//!   `scope_id`; another team's or key lineage's id is refused as foreign
//!   (403 at the HTTP layer) rather than resolved. The ciphertext is sealed
//!   with the response id and owner as AAD, so a row cannot be replayed under
//!   another id or owner.
//! - **Content at rest.** The transcript (`model`, raw `input` items and
//!   `output` items) is AES-256-GCM ciphertext under a key derived from
//!   the server key (`server_keys`) with a domain-separated HKDF `info`. Without
//!   one there is no cipher, and the caller fails closed.
//! - **Bounds.** A row expires after the configured TTL; each scope keeps at
//!   most [`MAX_ENTRIES_PER_SCOPE`] rows (oldest evicted first) and a single
//!   snapshot is capped at [`MAX_STORED_BYTES`]. Expired rows are deleted by
//!   the periodic sweep, on write to their scope, and by team/key purges.
//! - **Owner liveness.** A request admitted before its team was deleted or
//!   its key lineage lost its last live key must not write a transcript after
//!   that purge committed. A store re-checks, inside its own transaction, that
//!   the team exists and (for a key lineage) that a live key remains; the
//!   purges and key rotation take the same locks ([`lock_team`],
//!   [`lock_lineages`]), so a check and a purge never interleave. On SQLite
//!   every write transaction is `BEGIN IMMEDIATE`, which already serializes
//!   them; the advisory locks are Postgres-only.

use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::{Db, Principal};
use crate::dbx::{self, Val};

/// The largest transcript snapshot stored. Larger ones fail to store and are
/// never written in the clear.
pub const MAX_STORED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum rows one key scope keeps; the oldest are evicted on write.
pub const MAX_ENTRIES_PER_SCOPE: i64 = 1000;

/// How often the expired-row sweep runs.
pub const SWEEP_INTERVAL_SECS: u64 = 600;

pub const SCOPE_KIND: &str = "key";

/// The lineage prefix of an OAuth-token principal (`oauth:<user>:<team>`,
/// built by the auth queries). It has no `api_keys` row to check.
const OAUTH_LINEAGE_PREFIX: &str = "oauth:";

/// Advisory-lock namespaces (the first key of Postgres' two-`int4` form,
/// which never overlaps the single-`bigint` keys used elsewhere).
const TEAM_LOCK_SPACE: i32 = 0x7253_7401;
const LINEAGE_LOCK_SPACE: i32 = 0x7253_7402;

const CIPHER_VERSION: &str = "v1";
const SALT: &[u8] = b"einfachllm response state";
const INFO: &[u8] = b"response state v1";

/// The owner scope of a principal: its team, its key rotation lineage, and a
/// partition for delegated/chained calls so two delegators or chain roots on
/// one broker key never share transcripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub team_id: String,
    pub scope_id: String,
    pub scope_kind: String,
}

fn scope_kind_for(principal: &Principal) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(d) = &principal.delegation {
        parts.push(format!("deleg:{}:{}", d.user_id, d.team_id));
    }
    if let Some((a, b)) = &principal.delegation_client {
        parts.push(format!("client:{a}:{b}"));
    }
    if !principal.delegation_teams.is_empty() {
        let mut teams = principal.delegation_teams.clone();
        teams.sort_unstable();
        teams.dedup();
        parts.push(format!("dteams:{}", teams.join("\u{1f}")));
    }
    if let Some(chain) = &principal.chain {
        parts.push(format!(
            "chain_root:{}:{}",
            chain.delegator_id.as_deref().unwrap_or(""),
            chain.delegation_team_id.as_deref().unwrap_or("")
        ));
        parts.push(format!("chain_path:{}", chain.path.join("\u{1f}")));
        parts.push(format!("chain_keys:{}", chain.caller_keys.join("\u{1f}")));
    }
    for ancestor in &principal.chain_ancestors {
        let human = ancestor
            .delegation
            .as_ref()
            .map(|d| format!("{}:{}", d.user_id, d.team_id))
            .unwrap_or_default();
        parts.push(format!("anc:{}:{human}", ancestor.key_id));
    }
    if parts.is_empty() {
        return SCOPE_KIND.to_owned();
    }
    let digest = Sha256::digest(parts.join("\n").as_bytes());
    format!("{SCOPE_KIND}:{}", hex::encode(&digest[..16]))
}

pub fn scope_for(principal: &Principal) -> Scope {
    Scope {
        team_id: principal.team_id.clone(),
        scope_id: principal.lineage_id.clone(),
        scope_kind: scope_kind_for(principal),
    }
}

/// The canonical snapshot stored per response id.
#[derive(Clone, Debug, PartialEq)]
pub struct Transcript {
    pub model: String,
    /// Raw Responses `input` items in order (without a transient
    /// `instructions` system message, which is not carried across turns).
    pub input: Vec<Value>,
    /// Raw Responses `output` items returned to the client.
    pub output: Vec<Value>,
}

impl Transcript {
    fn to_json(&self) -> Value {
        json!({
            "model": self.model,
            "input": Value::Array(self.input.clone()),
            "output": Value::Array(self.output.clone()),
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        Some(Transcript {
            model: value.get("model")?.as_str()?.to_owned(),
            input: value.get("input")?.as_array()?.clone(),
            output: value.get("output")?.as_array()?.clone(),
        })
    }
}

/// Lookup outcome for a response id.
#[derive(Debug)]
pub enum Lookup {
    Owned(Transcript),
    /// The id exists but belongs to a different tenant or key scope.
    Foreign,
    /// Unknown, expired, undecryptable, or not yet stored.
    Missing,
}

fn aad(scope: &Scope, response_id: &str) -> String {
    format!(
        "{}\n{}\n{}\n{response_id}",
        scope.scope_kind, scope.team_id, scope.scope_id
    )
}

/// The AEAD over stored transcripts. The derived key is distinct from the
/// response-cache and provider-credential keys (different HKDF salt/info).
pub struct Cipher {
    aead: LessSafeKey,
    id: String,
    /// Opens what was stored before a separate encryption key was set.
    previous: Option<Box<Cipher>>,
}

impl Cipher {
    pub fn from_env() -> Option<Cipher> {
        let keys = crate::server_keys::read_keys();
        let mut cipher = Cipher::from_master(keys.first()?)?;
        cipher.previous = keys
            .get(1)
            .and_then(|key| Cipher::from_master(key))
            .map(Box::new);
        Some(cipher)
    }

    pub fn from_master(master: &str) -> Option<Cipher> {
        let mut bytes = [0u8; 32];
        Salt::new(HKDF_SHA256, SALT)
            .extract(master.as_bytes())
            .expand(&[INFO], &AES_256_GCM)
            .ok()?
            .fill(&mut bytes)
            .ok()?;
        let id = hex::encode(
            &Sha256::digest([b"einfachllm response state key id ".as_slice(), &bytes].concat())
                [..4],
        );
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).ok()?);
        Some(Cipher {
            aead,
            id,
            previous: None,
        })
    }

    fn seal(&self, aad: &str, plain: &[u8]) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("the system RNG is available");
        let mut buffer = plain.to_vec();
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut buffer,
            )
            .expect("AES-GCM sealing does not fail on a bounded input");
        let mut framed = nonce.to_vec();
        framed.extend_from_slice(&buffer);
        format!(
            "{CIPHER_VERSION}.{}.{}",
            self.id,
            URL_SAFE_NO_PAD.encode(framed)
        )
    }

    fn open(&self, aad: &str, sealed: &str) -> Option<Vec<u8>> {
        let mut parts = sealed.splitn(3, '.');
        if parts.next()? != CIPHER_VERSION {
            return None;
        }
        if parts.next()? != self.id {
            return self.previous.as_ref()?.open(aad, sealed);
        }
        let framed = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        if framed.len() < NONCE_LEN {
            return None;
        }
        let (nonce, sealed) = framed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut buffer = sealed.to_vec();
        let plain = self
            .aead
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buffer)
            .ok()?;
        Some(plain.to_vec())
    }
}

/// Why a transcript was not stored.
#[derive(Debug)]
pub enum StoreError {
    TooLarge,
    /// The team is gone, or the key lineage has no live key left: a purge
    /// already ran (or is about to), so nothing is written.
    OwnerGone,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        StoreError::Db(err)
    }
}

/// The second advisory-lock key for `text`: the first four bytes of its
/// SHA-256. Computed here (not with `hashtext`) so a transaction taking
/// several locks can order them by the key the database actually locks.
fn lock_key(text: &str) -> i32 {
    let digest = Sha256::digest(text.as_bytes());
    i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

fn lineage_lock_key(team_id: &str, lineage_id: &str) -> i32 {
    lock_key(&format!("{team_id}\n{lineage_id}"))
}

/// Take the exclusive per-team lock (team deletion). A store holds the
/// shared form for its whole transaction, so a deletion waits for in-flight
/// stores and every later store sees the team gone. No-op on SQLite.
pub async fn lock_team(tx: &mut dbx::Tx, team_id: &str) -> Result<(), sqlx::Error> {
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?, ?)",
            &[
                Val::OptI32(Some(TEAM_LOCK_SPACE)),
                Val::OptI32(Some(lock_key(team_id))),
            ],
        )
        .await?;
    }
    Ok(())
}

/// Take the exclusive per-lineage locks of `(team_id, lineage_id)` pairs, in
/// one global order so two transactions locking overlapping sets cannot
/// deadlock. Every path that revokes or rotates a key, or stores a
/// transcript, takes its lineage's lock before it reads which keys are live.
/// No-op on SQLite.
pub async fn lock_lineages(tx: &mut dbx::Tx, lineages: &[(&str, &str)]) -> Result<(), sqlx::Error> {
    if !tx.is_postgres() {
        return Ok(());
    }
    let mut keys: Vec<i32> = lineages
        .iter()
        .map(|(team, lineage)| lineage_lock_key(team, lineage))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?, ?)",
            &[
                Val::OptI32(Some(LINEAGE_LOCK_SPACE)),
                Val::OptI32(Some(key)),
            ],
        )
        .await?;
    }
    Ok(())
}

/// Whether a key lineage still has a key that authenticates: not revoked,
/// and no `expires_at` or one not yet passed — the same boundary as
/// authentication (`auth.rs`: a key is expired once `expires_at < now`).
pub async fn lineage_has_live_key(
    tx: &mut dbx::Tx,
    team_id: &str,
    lineage_id: &str,
) -> Result<bool, sqlx::Error> {
    let unexpired = if tx.is_postgres() {
        "(expires_at IS NULL OR expires_at >= now())"
    } else {
        "(expires_at IS NULL OR julianday(expires_at) >= julianday('now'))"
    };
    tx.exists(
        &format!(
            "SELECT id FROM api_keys WHERE team_id = ? AND revoked = ? \
             AND COALESCE(lineage_id, id) = ? AND {unexpired} LIMIT 1"
        ),
        &[Val::str(team_id), Val::Bool(false), Val::str(lineage_id)],
    )
    .await
}

/// Purge a key lineage's transcripts if it has no live key left. The caller
/// holds the lineage's lock ([`lock_lineages`]) and has already applied its
/// own key mutations. Returns whether the lineage was purged.
pub async fn purge_key_if_lineage_dead(
    tx: &mut dbx::Tx,
    team_id: &str,
    lineage_id: &str,
) -> Result<bool, sqlx::Error> {
    if lineage_has_live_key(tx, team_id, lineage_id).await? {
        return Ok(false);
    }
    purge_key(tx, team_id, lineage_id).await?;
    Ok(true)
}

/// Whether the owner of `scope` can still hold state: its team exists and,
/// for a key lineage, a live key remains. Run under the store's locks.
async fn owner_live(tx: &mut dbx::Tx, scope: &Scope) -> Result<bool, sqlx::Error> {
    if !tx
        .exists(
            "SELECT id FROM teams WHERE id = ?",
            &[Val::str(&scope.team_id)],
        )
        .await?
    {
        return Ok(false);
    }
    if scope.scope_id.starts_with(OAUTH_LINEAGE_PREFIX) {
        // `oauth:<user>:<team>`: the user must still exist and be enabled.
        let Some(user_id) = scope
            .scope_id
            .strip_prefix(OAUTH_LINEAGE_PREFIX)
            .and_then(|rest| rest.strip_suffix(&format!(":{}", scope.team_id)))
        else {
            return Ok(false);
        };
        return tx
            .exists(
                "SELECT id FROM users WHERE id = ? AND disabled = ?",
                &[Val::str(user_id), Val::Bool(false)],
            )
            .await;
    }
    lineage_has_live_key(tx, &scope.team_id, &scope.scope_id).await
}

/// Resolve one stored transcript by response id, checking ownership first.
pub async fn lookup(
    db: &Db,
    cipher: &Cipher,
    scope: &Scope,
    response_id: &str,
    now: i64,
) -> Result<Lookup, sqlx::Error> {
    let rows = dbx::all_rows_with(
        db,
        "SELECT team_id, scope_kind, scope_id, body, expires_at FROM response_state \
         WHERE response_id = ?",
        &[Val::str(response_id)],
    )
    .await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(Lookup::Missing);
    };
    if row.string_("team_id") != scope.team_id
        || row.string_("scope_kind") != scope.scope_kind
        || row.string_("scope_id") != scope.scope_id
    {
        return Ok(Lookup::Foreign);
    }
    if row.opt_i64("expires_at").unwrap_or(0) <= now {
        return Ok(Lookup::Missing);
    }
    let plain = match cipher.open(&aad(scope, response_id), &row.string_("body")) {
        Some(plain) => plain,
        None => return Ok(Lookup::Missing),
    };
    let Ok(value) = serde_json::from_slice::<Value>(&plain) else {
        return Ok(Lookup::Missing);
    };
    Ok(Transcript::from_json(&value).map_or(Lookup::Missing, Lookup::Owned))
}

/// Move the live transcripts from `old` to `new` (`einfachllm rekey`): how many
/// moved, and how many neither key opens. A row that changed or expired
/// meanwhile is left alone.
pub async fn rekey(db: &Db, old: &str, new: &str, now: i64) -> Result<(u64, u64), sqlx::Error> {
    const BATCH: usize = 50;
    let (Some(old), Some(new)) = (Cipher::from_master(old), Cipher::from_master(new)) else {
        return Ok((0, 0));
    };
    let current = format!("{CIPHER_VERSION}.{}.%", new.id);
    let (mut moved, mut unreadable, mut after) = (0, 0, String::new());
    loop {
        let rows = dbx::all_rows_with(
            db,
            &format!(
                "SELECT response_id, team_id, scope_kind, scope_id, body FROM response_state \
                 WHERE response_id > ? AND expires_at > ? AND body NOT LIKE ? \
                 ORDER BY response_id LIMIT {BATCH}"
            ),
            &[Val::str(&after), Val::OptI64(Some(now)), Val::str(&current)],
        )
        .await?;
        for row in &rows {
            let (id, body) = (row.string_("response_id"), row.string_("body"));
            let scope = Scope {
                team_id: row.string_("team_id"),
                scope_id: row.string_("scope_id"),
                scope_kind: row.string_("scope_kind"),
            };
            let aad = aad(&scope, &id);
            match old.open(&aad, &body) {
                Some(plain) => {
                    let mut tx = dbx::begin(db).await?;
                    moved += tx
                        .execute(
                            "UPDATE response_state SET body = ? WHERE response_id = ? AND body = ?",
                            &[
                                Val::str(new.seal(&aad, &plain)),
                                Val::str(&id),
                                Val::str(&body),
                            ],
                        )
                        .await?;
                    tx.commit().await?;
                }
                None => unreadable += 1,
            }
            after = id;
        }
        if rows.len() < BATCH {
            return Ok((moved, unreadable));
        }
    }
}

/// Store one transcript snapshot, then drop the scope's expired rows and any
/// beyond [`MAX_ENTRIES_PER_SCOPE`] in the same transaction.
pub async fn store(
    db: &Db,
    cipher: &Cipher,
    scope: &Scope,
    response_id: &str,
    transcript: &Transcript,
    ttl_seconds: i64,
    now: i64,
) -> Result<(), StoreError> {
    store_with_cap(
        db,
        cipher,
        scope,
        response_id,
        transcript,
        ttl_seconds,
        now,
        MAX_ENTRIES_PER_SCOPE,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn store_with_cap(
    db: &Db,
    cipher: &Cipher,
    scope: &Scope,
    response_id: &str,
    transcript: &Transcript,
    ttl_seconds: i64,
    now: i64,
    max_entries: i64,
) -> Result<(), StoreError> {
    let plain = serde_json::to_vec(&transcript.to_json()).expect("a JSON value serializes");
    if plain.len() > MAX_STORED_BYTES {
        return Err(StoreError::TooLarge);
    }
    let sealed = cipher.seal(&aad(scope, response_id), &plain);
    let expires_at = now.saturating_add(ttl_seconds.max(1));
    let mut tx = dbx::begin(db).await?;
    // Serialize with team deletion (shared: stores of one team stay
    // concurrent), then with this lineage's other stores, revocations and
    // rotations, before checking the owner is still live.
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock_shared(?, ?)",
            &[
                Val::OptI32(Some(TEAM_LOCK_SPACE)),
                Val::OptI32(Some(lock_key(&scope.team_id))),
            ],
        )
        .await?;
    }
    lock_lineages(&mut tx, &[(&scope.team_id, &scope.scope_id)]).await?;
    if !owner_live(&mut tx, scope).await? {
        tx.rollback().await;
        return Err(StoreError::OwnerGone);
    }
    tx.execute(
        "INSERT INTO response_state (response_id, team_id, scope_kind, scope_id, model, body, \
         created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (response_id) DO UPDATE SET team_id = excluded.team_id, \
         scope_kind = excluded.scope_kind, scope_id = excluded.scope_id, \
         model = excluded.model, body = excluded.body, created_at = excluded.created_at, \
         expires_at = excluded.expires_at \
         WHERE response_state.team_id = excluded.team_id \
         AND response_state.scope_kind = excluded.scope_kind \
         AND response_state.scope_id = excluded.scope_id",
        &[
            Val::str(response_id),
            Val::str(&scope.team_id),
            Val::str(&scope.scope_kind),
            Val::str(&scope.scope_id),
            Val::str(&transcript.model),
            Val::Str(sealed),
            Val::OptI64(Some(now)),
            Val::OptI64(Some(expires_at)),
        ],
    )
    .await?;
    tx.execute(
        "DELETE FROM response_state WHERE team_id = ? AND scope_kind = ? AND scope_id = ? \
         AND expires_at <= ?",
        &[
            Val::str(&scope.team_id),
            Val::str(&scope.scope_kind),
            Val::str(&scope.scope_id),
            Val::OptI64(Some(now)),
        ],
    )
    .await?;
    // Keep the new row plus at most `max_entries - 1` others (newest first).
    // The new row is excluded from the ranking rather than ranked by its
    // timestamp: a row stamped older than the retained set (clock skew
    // between pods, a re-store of an id) would otherwise fall outside it and
    // be spared by the delete, leaving the scope one over its cap.
    let cutoff = tx
        .fetch_optional(
            "SELECT created_at, response_id FROM response_state \
             WHERE team_id = ? AND scope_kind = ? AND scope_id = ? AND response_id <> ? \
             ORDER BY created_at DESC, response_id DESC LIMIT 1 OFFSET ?",
            &[
                Val::str(&scope.team_id),
                Val::str(&scope.scope_kind),
                Val::str(&scope.scope_id),
                Val::str(response_id),
                Val::OptI64(Some(max_entries.max(1) - 1)),
            ],
        )
        .await?;
    if let Some(cutoff) = cutoff {
        // The cutoff row is the newest one to drop; it and everything after
        // it in the same order go.
        let at = cutoff.opt_i64("created_at").unwrap_or(now);
        let last = cutoff.string_("response_id");
        tx.execute(
            "DELETE FROM response_state WHERE team_id = ? AND scope_kind = ? AND scope_id = ? \
             AND response_id <> ? AND (created_at < ? OR (created_at = ? AND response_id <= ?))",
            &[
                Val::str(&scope.team_id),
                Val::str(&scope.scope_kind),
                Val::str(&scope.scope_id),
                Val::str(response_id),
                Val::OptI64(Some(at)),
                Val::OptI64(Some(at)),
                Val::str(&last),
            ],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Delete every stored transcript of a team (team deletion).
pub async fn purge_team(tx: &mut dbx::Tx, team_id: &str) -> Result<u64, sqlx::Error> {
    tx.execute(
        "DELETE FROM response_state WHERE team_id = ?",
        &[Val::str(team_id)],
    )
    .await
}

/// Delete one key lineage's stored transcripts (key revocation, once the
/// lineage has no live key).
pub async fn purge_key(
    tx: &mut dbx::Tx,
    team_id: &str,
    lineage_id: &str,
) -> Result<u64, sqlx::Error> {
    tx.execute(
        "DELETE FROM response_state WHERE team_id = ? AND scope_id = ?",
        &[Val::str(team_id), Val::str(lineage_id)],
    )
    .await
}

/// Delete every stored transcript belonging to one user's OAuth lineage(s),
/// across every scope-kind partition. Called on user deletion so a recreated
/// user id cannot inherit transcripts granted to the old identity.
pub async fn purge_oauth_user(tx: &mut dbx::Tx, user_id: &str) -> Result<u64, sqlx::Error> {
    let prefix = format!("{OAUTH_LINEAGE_PREFIX}{user_id}:");
    tx.execute(
        "DELETE FROM response_state WHERE scope_id = ? || team_id",
        &[Val::str(&prefix)],
    )
    .await
}

/// Delete every expired row. Harmless on several pods.
pub async fn sweep_expired(db: &Db, now: i64) -> Result<u64, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let removed = tx
        .execute(
            "DELETE FROM response_state WHERE expires_at <= ?",
            &[Val::OptI64(Some(now))],
        )
        .await?;
    tx.commit().await?;
    Ok(removed)
}

/// Start the periodic expiry sweep.
pub fn spawn_sweeper(db: Arc<Db>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_INTERVAL_SECS));
        loop {
            tick.tick().await;
            if let Err(err) = sweep_expired(&db, chrono::Utc::now().timestamp()).await {
                eprintln!("response state sweep failed: {err}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn sqlite() -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.unwrap();
        seed_key(&db, "team-a", "key-a", None, false).await;
        db
    }

    /// An org + team (if new) and one key whose id is its lineage root.
    async fn seed_key(db: &Db, team: &str, key: &str, expires_at: Option<&str>, revoked: bool) {
        let Db::Sqlite(pool) = db else {
            unreachable!("the unit tests run on SQLite")
        };
        sqlx::query(
            "INSERT OR IGNORE INTO organizations (id, name, allow_non_eu, spend) \
             VALUES ('org', 'org', 0, 0.0)",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR IGNORE INTO teams (id, org_id, name, spend) VALUES (?, 'org', ?, 0.0)",
        )
        .bind(team)
        .bind(team)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR IGNORE INTO users (id, org_id, type, role, disabled) \
             VALUES ('u', 'org', 'human', 'member', 0)",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked, expires_at) \
             VALUES (?, ?, 'u', ?, 'ein_', 'n', '[]', 0.0, 0, ?, ?)",
        )
        .bind(key)
        .bind(team)
        .bind(format!("hash-{key}"))
        .bind(revoked)
        .bind(expires_at)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn rows_in(db: &Db, scope: &Scope) -> Vec<String> {
        dbx::all_rows_with(
            db,
            "SELECT response_id FROM response_state WHERE team_id = ? AND scope_id = ? \
             ORDER BY response_id",
            &[Val::str(&scope.team_id), Val::str(&scope.scope_id)],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.string_("response_id"))
        .collect()
    }

    fn scope(team: &str, lineage: &str) -> Scope {
        Scope {
            team_id: team.to_owned(),
            scope_id: lineage.to_owned(),
            scope_kind: SCOPE_KIND.to_owned(),
        }
    }

    #[test]
    fn delegated_and_chained_principals_get_separate_scope_kinds() {
        let base = crate::auth::testutil::principal();
        let plain = scope_for(&base);
        assert_eq!(plain.scope_kind, SCOPE_KIND);
        assert_eq!(plain.scope_id, base.lineage_id);

        let mut alice = base.clone();
        alice.delegation = Some(crate::auth::Delegation {
            user_id: "alice".into(),
            team_id: "team-a".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: Vec::new(),
            expires_at: None,
        });
        let mut bob = alice.clone();
        bob.delegation.as_mut().unwrap().user_id = "bob".into();
        let a = scope_for(&alice);
        let b = scope_for(&bob);
        assert_eq!(a.scope_id, base.lineage_id);
        assert_eq!(b.scope_id, base.lineage_id);
        assert_ne!(a.scope_kind, SCOPE_KIND);
        assert_ne!(
            a.scope_kind, b.scope_kind,
            "delegators must not share state"
        );

        let mut chained = base.clone();
        chained.chain = Some(crate::chain::ChainRef {
            id: "node-1".into(),
            depth: 1,
            path: vec!["root".into(), "agent".into()],
            delegator_id: Some("root-user".into()),
            delegation_team_id: Some("team-a".into()),
            root_team_id: Some("team-a".into()),
            expires_at: chrono::Utc::now(),
            caller_keys: vec!["key-root".into()],
            session_id: None,
        });
        assert_ne!(scope_for(&chained).scope_kind, plain.scope_kind);
        assert_ne!(scope_for(&chained).scope_kind, a.scope_kind);
    }

    fn transcript(text: &str) -> Transcript {
        Transcript {
            model: "m".to_owned(),
            input: vec![json!({"type": "message", "role": "user", "content": "hi"})],
            output: vec![json!({"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": text}]})],
        }
    }

    #[tokio::test]
    async fn store_lookup_owner_ttl_eviction_and_purge() {
        let db = sqlite().await;
        let cipher = Cipher::from_master("response-state-test-master").unwrap();
        let a = scope("team-a", "key-a");
        store(&db, &cipher, &a, "resp_1", &transcript("one"), 3600, 1000)
            .await
            .unwrap();
        let Lookup::Owned(hit) = lookup(&db, &cipher, &a, "resp_1", 1001).await.unwrap() else {
            panic!("own id must resolve");
        };
        assert_eq!(hit, transcript("one"));

        // Another team or key lineage sees a foreign id, never the content.
        assert!(matches!(
            lookup(&db, &cipher, &scope("team-b", "key-a"), "resp_1", 1001)
                .await
                .unwrap(),
            Lookup::Foreign
        ));
        assert!(matches!(
            lookup(&db, &cipher, &scope("team-a", "key-b"), "resp_1", 1001)
                .await
                .unwrap(),
            Lookup::Foreign
        ));
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_unknown", 1001)
                .await
                .unwrap(),
            Lookup::Missing
        ));
        // Expired is missing.
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_1", 4600).await.unwrap(),
            Lookup::Missing
        ));
        // A different master key cannot decrypt the row.
        let rotated = Cipher::from_master("another-master").unwrap();
        assert!(matches!(
            lookup(&db, &rotated, &a, "resp_1", 1001).await.unwrap(),
            Lookup::Missing
        ));

        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(purge_key(&mut tx, "team-a", "key-a").await.unwrap(), 1);
        tx.commit().await.unwrap();
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_1", 1001).await.unwrap(),
            Lookup::Missing
        ));

        store(&db, &cipher, &a, "resp_2", &transcript("two"), 10, 2000)
            .await
            .unwrap();
        assert_eq!(sweep_expired(&db, 3000).await.unwrap(), 1);
        store(&db, &cipher, &a, "resp_3", &transcript("three"), 3600, 4000)
            .await
            .unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(purge_team(&mut tx, "team-a").await.unwrap(), 1);
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn evicts_oldest_beyond_scope_cap() {
        let db = sqlite().await;
        let cipher = Cipher::from_master("response-state-test-master").unwrap();
        let a = scope("team-a", "key-a");
        for (id, at) in [("resp_1", 1), ("resp_2", 2), ("resp_3", 3)] {
            store_with_cap(&db, &cipher, &a, id, &transcript(id), 3600, at, 2)
                .await
                .unwrap();
        }
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_1", 10).await.unwrap(),
            Lookup::Missing
        ));
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_2", 10).await.unwrap(),
            Lookup::Owned(_)
        ));
        assert!(matches!(
            lookup(&db, &cipher, &a, "resp_3", 10).await.unwrap(),
            Lookup::Owned(_)
        ));
    }

    /// A row stamped older than the retained set still counts against the
    /// cap: cap 2, two rows at t=100, a store at t=99 keeps two rows, the new
    /// one among them.
    #[tokio::test]
    async fn an_older_stamped_store_does_not_exceed_the_cap() {
        let db = sqlite().await;
        let cipher = Cipher::from_master("response-state-test-master").unwrap();
        let a = scope("team-a", "key-a");
        for id in ["resp_a", "resp_b"] {
            store_with_cap(&db, &cipher, &a, id, &transcript(id), 3600, 100, 2)
                .await
                .unwrap();
        }
        store_with_cap(
            &db,
            &cipher,
            &a,
            "resp_old",
            &transcript("old"),
            3600,
            99,
            2,
        )
        .await
        .unwrap();
        let rows = rows_in(&db, &a).await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.contains(&"resp_old".to_owned()), "{rows:?}");
        assert!(rows.contains(&"resp_b".to_owned()), "{rows:?}");

        // Re-storing an id already in the scope keeps it and the cap.
        store_with_cap(&db, &cipher, &a, "resp_b", &transcript("b2"), 3600, 101, 2)
            .await
            .unwrap();
        assert_eq!(rows_in(&db, &a).await, vec!["resp_b", "resp_old"]);
        store_with_cap(&db, &cipher, &a, "resp_c", &transcript("c"), 3600, 1, 1)
            .await
            .unwrap();
        assert_eq!(rows_in(&db, &a).await, vec!["resp_c"]);
    }

    /// A store re-checks its owner: a deleted team, a lineage whose keys are
    /// all revoked or expired writes nothing; a live rotated successor or an
    /// unexpired key keeps the lineage live.
    #[tokio::test]
    async fn a_store_for_a_dead_owner_writes_nothing() {
        let db = sqlite().await;
        let cipher = Cipher::from_master("response-state-test-master").unwrap();
        let gone = |r: Result<(), StoreError>| matches!(r, Err(StoreError::OwnerGone));

        // Unknown team.
        let ghost = scope("team-ghost", "key-a");
        assert!(gone(
            store(&db, &cipher, &ghost, "resp_g", &transcript("g"), 3600, 10).await
        ));
        // Revoked-only lineage.
        seed_key(&db, "team-a", "key-revoked", None, true).await;
        let revoked = scope("team-a", "key-revoked");
        assert!(gone(
            store(&db, &cipher, &revoked, "resp_r", &transcript("r"), 3600, 10).await
        ));
        // Expired-only lineage (same boundary as authentication).
        seed_key(
            &db,
            "team-a",
            "key-expired",
            Some("2000-01-01 00:00:00.000000"),
            false,
        )
        .await;
        let expired = scope("team-a", "key-expired");
        assert!(gone(
            store(&db, &cipher, &expired, "resp_e", &transcript("e"), 3600, 10).await
        ));
        // A future expiry is live.
        seed_key(
            &db,
            "team-a",
            "key-future",
            Some("2999-01-01 00:00:00.000000"),
            false,
        )
        .await;
        let future = scope("team-a", "key-future");
        store(&db, &cipher, &future, "resp_f", &transcript("f"), 3600, 10)
            .await
            .unwrap();
        // OAuth lineages have no key row: the team is what must exist.
        let oauth = scope("team-a", "oauth:u:team-a");
        store(&db, &cipher, &oauth, "resp_o", &transcript("o"), 3600, 10)
            .await
            .unwrap();
        assert!(gone(
            store(
                &db,
                &cipher,
                &scope("team-ghost", "oauth:u:team-ghost"),
                "resp_o2",
                &transcript("o"),
                3600,
                10
            )
            .await
        ));
        let all: i64 = match &db {
            Db::Sqlite(pool) => sqlx::query_scalar("SELECT COUNT(*) FROM response_state")
                .fetch_one(pool)
                .await
                .unwrap(),
            Db::Postgres(_) => unreachable!(),
        };
        assert_eq!(all, 2, "only the live owners' rows are stored");

        // purge_key_if_lineage_dead keeps a live lineage and purges a dead one.
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(!purge_key_if_lineage_dead(&mut tx, "team-a", "key-future")
            .await
            .unwrap());
        tx.execute(
            "UPDATE api_keys SET expires_at = '2000-01-01 00:00:00.000000' WHERE id = ?",
            &[Val::str("key-future")],
        )
        .await
        .unwrap();
        assert!(purge_key_if_lineage_dead(&mut tx, "team-a", "key-future")
            .await
            .unwrap());
        tx.commit().await.unwrap();
        assert!(rows_in(&db, &future).await.is_empty());
    }

    #[tokio::test]
    async fn purge_oauth_user_removes_only_that_users_oauth_transcripts() {
        let db = sqlite().await;
        let cipher = Cipher::from_master("master").unwrap();
        if let Db::Sqlite(pool) = &db {
            sqlx::query(
                "INSERT OR IGNORE INTO teams (id, org_id, name, spend) \
                 VALUES ('team-b', 'org', 'team-b', 0.0)",
            )
            .execute(pool)
            .await
            .unwrap();
            for uid in ["alice", "alice:bot"] {
                sqlx::query(
                    "INSERT INTO users (id, org_id, type, role, disabled) \
                     VALUES (?, 'org', 'human', 'member', 0)",
                )
                .bind(uid)
                .execute(pool)
                .await
                .unwrap();
            }
        }
        seed_key(&db, "team-a", "key-alice", None, false).await;

        let alice_a = scope("team-a", "oauth:alice:team-a");
        let alice_b_deleg = Scope {
            team_id: "team-b".to_owned(),
            scope_id: "oauth:alice:team-b".to_owned(),
            scope_kind: format!("{SCOPE_KIND}:deadbeef"),
        };
        let alice_bot = scope("team-b", "oauth:alice:bot:team-b");
        let key_scope = scope("team-a", "key-alice");

        store(
            &db,
            &cipher,
            &alice_a,
            "resp_a1",
            &transcript("a1"),
            3600,
            10,
        )
        .await
        .unwrap();
        store(
            &db,
            &cipher,
            &alice_b_deleg,
            "resp_a2",
            &transcript("a2"),
            3600,
            10,
        )
        .await
        .unwrap();
        store(
            &db,
            &cipher,
            &alice_bot,
            "resp_bot",
            &transcript("bot"),
            3600,
            10,
        )
        .await
        .unwrap();
        store(
            &db,
            &cipher,
            &key_scope,
            "resp_k",
            &transcript("k"),
            3600,
            10,
        )
        .await
        .unwrap();

        let mut tx = dbx::begin(&db).await.unwrap();
        let removed = purge_oauth_user(&mut tx, "alice").await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(removed, 2);

        assert!(matches!(
            lookup(&db, &cipher, &alice_a, "resp_a1", 20).await.unwrap(),
            Lookup::Missing
        ));
        assert!(matches!(
            lookup(&db, &cipher, &alice_b_deleg, "resp_a2", 20)
                .await
                .unwrap(),
            Lookup::Missing
        ));
        assert!(matches!(
            lookup(&db, &cipher, &alice_bot, "resp_bot", 20)
                .await
                .unwrap(),
            Lookup::Owned(_)
        ));
        assert!(matches!(
            lookup(&db, &cipher, &key_scope, "resp_k", 20)
                .await
                .unwrap(),
            Lookup::Owned(_)
        ));
    }
}
