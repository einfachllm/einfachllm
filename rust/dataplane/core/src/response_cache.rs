//! Exact-match response caching for `/v1/chat/completions`.
//!
//! A team or key with a `cache` policy attached (`crate::policy::cache`) has
//! its successful, complete chat answers stored here and replayed to an
//! identical later request without calling the provider. Off by default:
//! with no attachment nothing is read or written.
//!
//! - **Scope.** The cache key hashes the owning team, the sharing scope (the
//!   key's rotation lineage, or the team) and the model, so an answer is
//!   never served across teams, and across keys only with `share: team`. The
//!   scope comes from the authenticated principal only, never from the
//!   request. Delegated and chained calls are never cached: their rights are
//!   narrowed per call, which a shared answer cannot reflect.
//! - **Exact match.** The rest of the key is the request as the provider
//!   would receive it (after guardrail redaction) in canonical JSON — object
//!   keys sorted, every string exact — minus the fields that do not change
//!   the answer (`stream`, `stream_options`, `user`, `store`), plus the
//!   routing the model resolves to in the serving snapshot and the caller's
//!   region ceiling, so a changed target, selection policy (`local_first`,
//!   `fallback`, `strategy` …), upstream model or parameter override never
//!   replays an answer another configuration produced. No similarity
//!   matching.
//! - **Content at rest.** The stored answer is AES-256-GCM ciphertext under a
//!   key derived from `EINFACHLLM_MASTER_KEY`, bound to its cache key, so a
//!   row cannot be replayed under another key. The request text is not
//!   stored at all, only its hash. Without a master key nothing is cached.
//! - **Bounds.** A row expires after the policy's `ttl_seconds`; each sharing
//!   scope keeps at most `max_entries` rows, the oldest dropped first.
//!   Expired rows are deleted by the periodic sweep and when their scope is
//!   written.
//! - **L1.** A bounded process-local cache of decrypted answers sits in front
//!   of the table ([`ResponseCacheL1`]): bounded in bytes, in age
//!   ([`L1_MAX_AGE_SECONDS`]) and fenced against admin purges and team
//!   deletions, which are broadcast to the peer pods.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::auth::{Db, Principal};
use crate::dbx::{self, Val};
use crate::policy::cache::{CacheBody, Share, CACHE_OFF};

/// The largest answer that is stored. A longer one is served normally and
/// simply not cached.
pub const MAX_STORED_BYTES: usize = 256 * 1024;

/// The request fields that never change the answer, dropped from the key.
const IGNORED_FIELDS: &[&str] = &["stream", "stream_options", "user", "store"];

const CIPHER_VERSION: &str = "v1";
const SALT: &[u8] = b"einfachllm response cache";
const INFO: &[u8] = b"response cache v1";

/// Where a request's answers are shared, and under which policy.
#[derive(Clone, Debug, PartialEq)]
pub struct Scope {
    /// The owning tenant: every purge and every scope check reads it.
    pub team_id: String,
    pub share: Share,
    /// The key's rotation lineage (`share: key`) or the team id.
    pub scope_id: String,
    pub policy: String,
    pub body: CacheBody,
}

/// The cache scope of a principal, or `None` when it caches nothing: no
/// attachment, the key's `off` opt-out, a policy without an active version,
/// or a delegated / chained call.
pub fn resolve(principal: &Principal, policies: &HashMap<String, CacheBody>) -> Option<Scope> {
    if principal.delegation.is_some() || principal.chain.is_some() || principal.chain_only {
        return None;
    }
    let name = principal
        .cache_policy
        .as_deref()
        .filter(|name| *name != CACHE_OFF)?;
    let body = policies.get(name)?;
    let scope_id = match body.share {
        Share::Key => principal.lineage_id.clone(),
        Share::Team => principal.team_id.clone(),
    };
    Some(Scope {
        team_id: principal.team_id.clone(),
        share: body.share,
        scope_id,
        policy: name.to_owned(),
        body: body.clone(),
    })
}

/// The cache key of a chat request, or `None` when the request is not one
/// a stored answer may stand in for: more than one choice (`n > 1`), or no
/// `messages` list. `routing` is a fingerprint of what the model resolves to
/// in the serving snapshot (`DpConfig::route_fingerprint`).
pub fn cache_key(scope: &Scope, model: &str, routing: &str, payload: &Value) -> Option<String> {
    let object = payload.as_object()?;
    if object
        .get("n")
        .and_then(Value::as_i64)
        .is_some_and(|n| n != 1)
    {
        return None;
    }
    object.get("messages")?.as_array()?;
    let mut normalized = serde_json::Map::new();
    for (field, value) in object {
        if !IGNORED_FIELDS.contains(&field.as_str()) {
            normalized.insert(field.clone(), value.clone());
        }
    }
    let mut canonical = String::new();
    write_canonical(&Value::Object(normalized), &mut canonical);
    let mut hasher = Sha256::new();
    for part in [
        "einfachllm-response-cache-v1",
        &scope.team_id,
        scope.share.as_str(),
        &scope.scope_id,
        model,
        routing,
        &canonical,
    ] {
        // Length-prefixed, so no choice of ids makes two scopes hash alike.
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    Some(hex::encode(hasher.finalize()))
}

/// JSON with object keys sorted at every level: the crate keeps insertion
/// order (`preserve_order`), and two clients ordering keys differently must
/// still hit the same entry.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Whether an upstream chat completion may be stored: exactly one choice,
/// finished with `stop`, a plain text message and no tool calls. A cut-off
/// (`length`), filtered or tool-calling answer is served but never cached.
pub fn cacheable_response(parsed: &Value) -> bool {
    let Some(choices) = parsed.get("choices").and_then(Value::as_array) else {
        return false;
    };
    let [choice] = choices.as_slice() else {
        return false;
    };
    if choice.get("finish_reason").and_then(Value::as_str) != Some("stop") {
        return false;
    }
    let Some(message) = choice.get("message") else {
        return false;
    };
    let no_tools = message
        .get("tool_calls")
        .is_none_or(|calls| calls.is_null() || calls.as_array().is_some_and(Vec::is_empty));
    // The legacy single `function_call` is a tool call too.
    let no_function = message.get("function_call").is_none_or(Value::is_null);
    no_tools && no_function && message.get("content").is_some_and(Value::is_string)
}

/// The text of a stored answer's single message.
pub fn answer_text(parsed: &Value) -> &str {
    parsed
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The delta of a streamed cache replay: the stored message's `content` and
/// any side channels it carried (`reasoning_content`, `reasoning`,
/// `refusal`, `annotations`) so a streamed hit matches the buffered answer instead of
/// silently dropping them.
pub fn stream_delta(parsed: &Value) -> Value {
    let message = parsed
        .pointer("/choices/0/message")
        .and_then(Value::as_object);
    let mut delta = serde_json::Map::new();
    delta.insert("role".into(), Value::String("assistant".into()));
    delta.insert(
        "content".into(),
        Value::String(
            message
                .and_then(|m| m.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        ),
    );
    if let Some(message) = message {
        for key in ["reasoning_content", "reasoning", "refusal", "annotations"] {
            if let Some(value) = message.get(key).filter(|value| !value.is_null()) {
                delta.insert(key.into(), value.clone());
            }
        }
    }
    Value::Object(delta)
}

/// A stored answer with the figures a hit reports as saved.
#[derive(Clone, Debug, PartialEq)]
pub struct Stored {
    pub body: Value,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost: f64,
}

/// How long one pod serves an answer from L1 before it reads the table again,
/// whatever the row's own expiry. This is the bound on every way an
/// invalidation can fail to arrive: a listener connection that went
/// half-open without an error (no client-side TCP keepalive), a peer still
/// on a release that publishes no purge events during a rolling upgrade, or
/// a refresh (`Cache-Control: no-cache`) written by another pod. Within it a
/// pod may serve the answer the row held when it was read — a valid answer to
/// the identical request — but never one an admin purge or a team deletion
/// removed: those are broadcast and fenced (see [`ResponseCacheL1`]).
pub const L1_MAX_AGE_SECONDS: i64 = 30;

/// The most memory one gateway process spends on decrypted answers: each
/// entry is charged its exact plaintext length plus [`L1_ENTRY_OVERHEAD`].
/// Sized well below the chart's default container limit.
pub const L1_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// How many answers L1 is sized for up front; the byte bound decides.
const L1_ESTIMATED_ENTRIES: usize = 4_096;

/// What an entry costs beyond its body: the key, the scope ids and the
/// cache's own bookkeeping.
const L1_ENTRY_OVERHEAD: u64 = 256;

/// How many independent invalidation epochs teams and key scopes hash onto.
/// Two teams sharing a stripe only cost each other a re-read on a purge.
const L1_STRIPES: usize = 1_024;

/// The invalidation epochs a fill read before it went to the database. An
/// entry keeps the ticket it was filled under and is served only while all
/// three epochs are still current, so a purge that lands at any point after
/// the ticket was taken — before the insert, during it, or after it — makes
/// the entry unservable. No lock spans the read and the insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    global: u64,
    team: u64,
    scope: u64,
}

/// One decrypted answer in L1: the plaintext JSON, parsed per hit, so the
/// charge is exact and a hit never shares mutable state with another request.
#[derive(Clone)]
struct L1Entry {
    team_id: Arc<str>,
    scope_kind: &'static str,
    scope_id: Arc<str>,
    /// The earlier of the row's expiry and the fill time plus
    /// [`L1_MAX_AGE_SECONDS`].
    expires_at: i64,
    ticket: Ticket,
    plain: Arc<[u8]>,
    tokens_in: i64,
    tokens_out: i64,
    cost: f64,
}

#[derive(Clone)]
struct L1Weighter;

impl quick_cache::Weighter<String, L1Entry> for L1Weighter {
    fn weight(&self, key: &String, entry: &L1Entry) -> u64 {
        (entry.plain.len() + key.len() + entry.team_id.len() + entry.scope_id.len()) as u64
            + L1_ENTRY_OVERHEAD
    }
}

/// What L1 holds and how it has fared, for `/metrics`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct L1Stats {
    pub entries: u64,
    pub bytes: u64,
    pub hits: u64,
    pub misses: u64,
    /// Answers read from the table, or written, and published to L1.
    pub fills: u64,
    /// Entries or fills refused because a purge or the age bound overtook them.
    pub stale: u64,
    /// Whether L1 is serving: off on PostgreSQL until the peer listener is
    /// subscribed, and again whenever it loses its connection.
    pub enabled: bool,
}

/// The process-local read-through cache in front of the `response_cache`
/// table.
///
/// A hit costs a sharded lookup and a JSON parse of the plaintext; the table
/// costs a query plus an AES-GCM open. The table stays the source of truth:
/// L1 only holds what the database returned or what this process just
/// committed, for at most [`L1_MAX_AGE_SECONDS`], within [`L1_MAX_BYTES`].
/// Eviction is the cache's own (CLOCK-Pro, scan-resistant), not insertion
/// order.
///
/// **Invalidation.** An admin purge or a team deletion removes rows that must
/// not be served again. The deleting transaction broadcasts
/// `response_cache.purge` to the peers and commits in a task of its own
/// ([`commit_and_purge`]), so the local purge runs even when the request is
/// cancelled. A purge bumps the epoch of the team's (or the key scope's)
/// stripe; every entry carries the [`Ticket`] its fill took *before* reading
/// the database, and an entry whose ticket is behind is never served. A read
/// that started before the purge therefore cannot republish the deleted row,
/// and an invalidation of one team only ever costs the teams sharing its
/// stripe a re-read.
///
/// **Listener health.** On PostgreSQL a pod learns of peers' purges only
/// through its `LISTEN` connection, so L1 starts disabled there and is
/// enabled only once the subscription stands; losing the connection disables
/// it again and the resubscription clears it, since every event in the gap
/// is lost.
pub struct ResponseCacheL1 {
    cache: quick_cache::sync::Cache<String, L1Entry, L1Weighter>,
    max_age: i64,
    enabled: AtomicBool,
    global: AtomicU64,
    team_epochs: Box<[AtomicU64]>,
    scope_epochs: Box<[AtomicU64]>,
    stripes: RandomState,
    hits: AtomicU64,
    misses: AtomicU64,
    fills: AtomicU64,
    stale: AtomicU64,
}

impl Default for ResponseCacheL1 {
    /// Enabled at once: for SQLite, where there are no peers to listen to.
    fn default() -> Self {
        Self::new(L1_MAX_BYTES, L1_MAX_AGE_SECONDS, true)
    }
}

impl ResponseCacheL1 {
    /// `max_bytes` 0 keeps nothing; `enabled` false serves nothing until
    /// [`Self::listener_up`].
    pub fn new(max_bytes: u64, max_age_seconds: i64, enabled: bool) -> Self {
        let epochs = || (0..L1_STRIPES).map(|_| AtomicU64::new(0)).collect();
        Self {
            cache: quick_cache::sync::Cache::with_weighter(
                L1_ESTIMATED_ENTRIES,
                max_bytes,
                L1Weighter,
            ),
            max_age: max_age_seconds.max(0),
            enabled: AtomicBool::new(enabled),
            global: AtomicU64::new(0),
            team_epochs: epochs(),
            scope_epochs: epochs(),
            stripes: RandomState::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            fills: AtomicU64::new(0),
            stale: AtomicU64::new(0),
        }
    }

    /// L1 for a PostgreSQL deployment: disabled until the peer listener has
    /// subscribed, because until then a peer's purge would not reach it.
    pub fn awaiting_listener() -> Self {
        Self::new(L1_MAX_BYTES, L1_MAX_AGE_SECONDS, false)
    }

    fn team_stripe(&self, team_id: &str) -> &AtomicU64 {
        let index = self.stripes.hash_one(("team", team_id)) as usize % L1_STRIPES;
        &self.team_epochs[index]
    }

    fn scope_stripe(&self, team_id: &str, kind: &str, scope_id: &str) -> &AtomicU64 {
        let index = self.stripes.hash_one((team_id, kind, scope_id)) as usize % L1_STRIPES;
        &self.scope_epochs[index]
    }

    /// The epochs to take before a database read whose result will be
    /// offered to [`Self::put`].
    pub fn ticket(&self, scope: &Scope) -> Ticket {
        Ticket {
            global: self.global.load(Ordering::Acquire),
            team: self.team_stripe(&scope.team_id).load(Ordering::Acquire),
            scope: self
                .scope_stripe(&scope.team_id, scope.share.as_str(), &scope.scope_id)
                .load(Ordering::Acquire),
        }
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// The live answer for `key`, if L1 holds one for this scope. A row of
    /// another team or scope is never served; an expired or invalidated one
    /// reads as a miss and is dropped.
    pub fn get(&self, scope: &Scope, key: &str, now: i64) -> Option<Stored> {
        if !self.is_enabled() {
            return None;
        }
        let Some(entry) = self.cache.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let ours = *entry.team_id == *scope.team_id
            && entry.scope_kind == scope.share.as_str()
            && *entry.scope_id == *scope.scope_id;
        if !ours {
            // The key hashes the scope, so this cannot happen short of a
            // collision; never serve it, never touch another tenant's entry.
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let parsed = (entry.expires_at > now && entry.ticket == self.ticket(scope))
            .then(|| serde_json::from_slice::<Value>(&entry.plain).ok())
            .flatten();
        let Some(body) = parsed else {
            self.stale.fetch_add(1, Ordering::Relaxed);
            self.misses.fetch_add(1, Ordering::Relaxed);
            self.cache.remove_if(key, |current| {
                current.ticket == entry.ticket
                    && current.expires_at == entry.expires_at
                    && Arc::ptr_eq(&current.plain, &entry.plain)
            });
            return None;
        };
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(Stored {
            body,
            tokens_in: entry.tokens_in,
            tokens_out: entry.tokens_out,
            cost: entry.cost,
        })
    }

    /// Publish an answer read from (or just committed to) the table.
    /// `ticket` is what [`Self::ticket`] returned before that read or write
    /// started; a fill an invalidation has already overtaken is refused here,
    /// and one it overtakes later is refused at [`Self::get`]. Returns whether
    /// the answer was published.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        scope: &Scope,
        key: &str,
        plain: &[u8],
        tokens_in: i64,
        tokens_out: i64,
        cost: f64,
        row_expires_at: i64,
        now: i64,
        ticket: Ticket,
    ) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if ticket != self.ticket(scope) {
            self.stale.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let expires_at = row_expires_at.min(now.saturating_add(self.max_age));
        if expires_at <= now {
            return false;
        }
        self.cache.insert(
            key.to_owned(),
            L1Entry {
                team_id: Arc::from(scope.team_id.as_str()),
                scope_kind: scope.share.as_str(),
                scope_id: Arc::from(scope.scope_id.as_str()),
                expires_at,
                ticket,
                plain: Arc::from(plain),
                tokens_in,
                tokens_out,
                cost,
            },
        );
        self.fills.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Make every answer of `team_id` unservable, then free their memory.
    pub fn purge_team(&self, team_id: &str) {
        self.team_stripe(team_id).fetch_add(1, Ordering::AcqRel);
        self.cache.retain(|_, entry| *entry.team_id != *team_id);
    }

    /// Make the `share: key` answers of one key's rotation lineage
    /// unservable, then free their memory. The team's shared answers stay.
    pub fn purge_key(&self, team_id: &str, lineage_id: &str) {
        let kind = Share::Key.as_str();
        self.scope_stripe(team_id, kind, lineage_id)
            .fetch_add(1, Ordering::AcqRel);
        self.cache.retain(|_, entry| {
            !(*entry.team_id == *team_id
                && entry.scope_kind == kind
                && *entry.scope_id == *lineage_id)
        });
    }

    /// Make everything unservable and drop it.
    pub fn clear(&self) {
        self.global.fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
    }

    /// The peer listener is subscribed: drop whatever was filled while it was
    /// not (a peer's purge in that gap is lost), then serve again.
    pub fn listener_up(&self) {
        self.clear();
        self.enabled.store(true, Ordering::Release);
    }

    /// The peer listener lost its connection: stop serving and filling until
    /// it has subscribed again.
    pub fn listener_down(&self) {
        self.enabled.store(false, Ordering::Release);
        self.clear();
    }

    /// React to a `response_cache.purge` event from a peer pod. An unreadable
    /// payload clears everything: a narrower eviction on a payload this pod
    /// cannot read would leave the purged rows served.
    pub fn apply_peer_invalidation(&self, payload: &str) {
        match L1Purge::from_payload(payload) {
            Some(purge) => purge.apply(self),
            None => self.clear(),
        }
    }

    pub fn stats(&self) -> L1Stats {
        L1Stats {
            entries: self.cache.len() as u64,
            bytes: self.cache.weight(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            fills: self.fills.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
            enabled: self.is_enabled(),
        }
    }
}

/// Stored answers removed by an admin purge or a team deletion, as the
/// deleting transaction broadcasts them and as L1 applies them.
#[derive(Clone, Debug, PartialEq)]
pub enum L1Purge {
    Team(String),
    Key { team_id: String, lineage_id: String },
}

impl L1Purge {
    /// The `response_cache.purge` event payload.
    pub fn payload(&self) -> String {
        match self {
            L1Purge::Team(team_id) => serde_json::json!({"team": team_id}),
            L1Purge::Key {
                team_id,
                lineage_id,
            } => serde_json::json!({"team": team_id, "lineage": lineage_id}),
        }
        .to_string()
    }

    /// The purge a payload names, or `None` when it names none: no team.
    pub fn from_payload(payload: &str) -> Option<Self> {
        let parsed = serde_json::from_str::<Value>(payload).ok()?;
        let team_id = parsed.get("team")?.as_str()?.to_owned();
        Some(match parsed.get("lineage").and_then(Value::as_str) {
            Some(lineage) => L1Purge::Key {
                team_id,
                lineage_id: lineage.to_owned(),
            },
            None => L1Purge::Team(team_id),
        })
    }

    pub fn apply(&self, l1: &ResponseCacheL1) {
        match self {
            L1Purge::Team(team_id) => l1.purge_team(team_id),
            L1Purge::Key {
                team_id,
                lineage_id,
            } => l1.purge_key(team_id, lineage_id),
        }
    }
}

/// Commit a transaction that deleted stored answers (and queued their
/// `response_cache.purge` event), then apply the purge to this process's L1.
///
/// Both run in a task of their own: the caller is a request future that a
/// client disconnect can cancel at any await, and a commit interrupted there
/// may still land. Detached, the local purge runs exactly when — and only
/// if — the commit succeeded, so neither a cancelled request nor an early
/// eviction can leave this pod serving what the commit deleted.
pub async fn commit_and_purge(
    tx: dbx::Tx,
    l1: &Arc<ResponseCacheL1>,
    purge: L1Purge,
) -> Result<(), sqlx::Error> {
    let l1 = Arc::clone(l1);
    let task = tokio::spawn(async move {
        tx.commit().await?;
        purge.apply(&l1);
        Ok(())
    });
    match task.await {
        Ok(result) => result,
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Err(_) => Err(sqlx::Error::WorkerCrashed),
    }
}

/// The stored answer for `key` in `scope`, if one is live. A row this
/// process cannot decrypt (a rotated master key) reads as a miss.
pub async fn lookup(
    db: &Db,
    cipher: &Cipher,
    scope: &Scope,
    key: &str,
    now: i64,
) -> Result<Option<Stored>, sqlx::Error> {
    lookup_with_l1(db, None, cipher, scope, key, now).await
}

/// [`lookup`], with the process-local L1 in front when one is given. The
/// ticket is taken before the query, so a purge that commits while this read
/// is in flight keeps what it read from ever being served from L1.
pub async fn lookup_with_l1(
    db: &Db,
    l1: Option<&ResponseCacheL1>,
    cipher: &Cipher,
    scope: &Scope,
    key: &str,
    now: i64,
) -> Result<Option<Stored>, sqlx::Error> {
    if let Some(hit) = l1.and_then(|l1| l1.get(scope, key, now)) {
        return Ok(Some(hit));
    }
    let ticket = l1.map(|l1| l1.ticket(scope));
    let rows = dbx::all_rows_with(
        db,
        "SELECT body, tokens_in, tokens_out, cost, expires_at FROM response_cache \
         WHERE cache_key = ? AND team_id = ? AND expires_at > ?",
        &[
            Val::str(key),
            Val::str(&scope.team_id),
            Val::OptI64(Some(now)),
        ],
    )
    .await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let Some(plain) = cipher.open(key, &row.string_("body")) else {
        return Ok(None);
    };
    let Ok(body) = serde_json::from_slice::<Value>(&plain) else {
        return Ok(None);
    };
    let stored = Stored {
        body,
        tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
        tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
        cost: row.opt_f64("cost").unwrap_or(0.0),
    };
    if let (Some(l1), Some(ticket)) = (l1, ticket) {
        l1.put(
            scope,
            key,
            &plain,
            stored.tokens_in,
            stored.tokens_out,
            stored.cost,
            row.opt_i64("expires_at").unwrap_or(now),
            now,
            ticket,
        );
    }
    Ok(Some(stored))
}

/// Why an answer was not stored.
#[derive(Debug)]
pub enum StoreError {
    /// Larger than [`MAX_STORED_BYTES`].
    TooLarge,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        StoreError::Db(err)
    }
}

/// Store an answer under `key`, then drop the scope's expired rows and its
/// oldest beyond `max_entries` in one transaction. Under PostgreSQL's
/// `READ COMMITTED`, concurrent writes to the same scope are not serialized
/// and may briefly leave a few extra rows until the next write trims them.
#[allow(clippy::too_many_arguments)]
pub async fn store(
    db: &Db,
    cipher: &Cipher,
    scope: &Scope,
    model: &str,
    key: &str,
    body: &Value,
    tokens_in: i64,
    tokens_out: i64,
    cost: f64,
    now: i64,
) -> Result<(), StoreError> {
    store_with_l1(
        db, None, cipher, scope, model, key, body, tokens_in, tokens_out, cost, now,
    )
    .await
}

/// [`store`], publishing the committed answer to this process's L1.
///
/// A write broadcasts nothing: the rows it replaces or trims held valid
/// answers to their own identical requests, so a peer serving one of them for
/// up to [`L1_MAX_AGE_SECONDS`] is not stale in any sense that matters, and a
/// `NOTIFY` here would serialize every cache write's commit on PostgreSQL's
/// global notification-queue lock. Only purges are broadcast.
#[allow(clippy::too_many_arguments)]
pub async fn store_with_l1(
    db: &Db,
    l1: Option<&ResponseCacheL1>,
    cipher: &Cipher,
    scope: &Scope,
    model: &str,
    key: &str,
    body: &Value,
    tokens_in: i64,
    tokens_out: i64,
    cost: f64,
    now: i64,
) -> Result<(), StoreError> {
    let plain = serde_json::to_vec(body).expect("a JSON value serializes");
    if plain.len() > MAX_STORED_BYTES {
        return Err(StoreError::TooLarge);
    }
    let sealed = cipher.seal(key, &plain);
    let kind = scope.share.as_str();
    // Before the transaction: a purge committing while this write is in
    // flight may have deleted the row again, so it must fence the fill.
    let ticket = l1.map(|l1| l1.ticket(scope));
    let mut tx = dbx::begin(db).await?;
    tx.execute(
        "INSERT INTO response_cache (cache_key, team_id, scope_kind, scope_id, model, policy, \
         body, tokens_in, tokens_out, cost, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (cache_key) DO UPDATE SET body = excluded.body, \
         policy = excluded.policy, tokens_in = excluded.tokens_in, \
         tokens_out = excluded.tokens_out, cost = excluded.cost, \
         created_at = excluded.created_at, expires_at = excluded.expires_at",
        &[
            Val::str(key),
            Val::str(&scope.team_id),
            Val::str(kind),
            Val::str(&scope.scope_id),
            Val::str(model),
            Val::str(&scope.policy),
            Val::Str(sealed),
            Val::OptI64(Some(tokens_in)),
            Val::OptI64(Some(tokens_out)),
            Val::F64(cost),
            Val::OptI64(Some(now)),
            Val::OptI64(Some(now.saturating_add(scope.body.ttl_seconds))),
        ],
    )
    .await?;
    tx.execute(
        "DELETE FROM response_cache WHERE scope_kind = ? AND scope_id = ? AND expires_at <= ?",
        &[
            Val::str(kind),
            Val::str(&scope.scope_id),
            Val::OptI64(Some(now)),
        ],
    )
    .await?;
    // Keep exactly the `max_entries` newest rows. Newest is `created_at`
    // descending, the row just written first among equal timestamps (so a
    // write never evicts itself), then `cache_key` descending — a total
    // order, so rows written in the same second cannot leave the scope over
    // its bound. The cutoff is the last row kept; everything after it goes.
    let cutoff = tx
        .fetch_optional(
            "SELECT created_at, cache_key FROM response_cache \
             WHERE scope_kind = ? AND scope_id = ? \
             ORDER BY created_at DESC, CASE WHEN cache_key = ? THEN 0 ELSE 1 END, \
             cache_key DESC LIMIT 1 OFFSET ?",
            &[
                Val::str(kind),
                Val::str(&scope.scope_id),
                Val::str(key),
                Val::OptI64(Some(scope.body.max_entries.saturating_sub(1))),
            ],
        )
        .await?;
    if let Some(cutoff) = cutoff {
        let at = cutoff.opt_i64("created_at").unwrap_or(now);
        let last = cutoff.string_("cache_key");
        // Rows after the cutoff: older, or as old and ranked behind it. The
        // row just written ranks before every row of its second, so when it
        // is the cutoff every other row of that second goes.
        let same_second = if last == key {
            "created_at = ?"
        } else {
            "created_at = ? AND cache_key < ?"
        };
        let sql = format!(
            "DELETE FROM response_cache WHERE scope_kind = ? AND scope_id = ? \
             AND cache_key <> ? AND (created_at < ? OR ({same_second}))"
        );
        let mut params = vec![
            Val::str(kind),
            Val::str(&scope.scope_id),
            Val::str(key),
            Val::OptI64(Some(at)),
            Val::OptI64(Some(at)),
        ];
        if last != key {
            params.push(Val::str(&last));
        }
        tx.execute(&sql, &params).await?;
    }
    tx.commit().await?;
    if let (Some(l1), Some(ticket)) = (l1, ticket) {
        l1.put(
            scope,
            key,
            &plain,
            tokens_in,
            tokens_out,
            cost,
            now.saturating_add(scope.body.ttl_seconds),
            now,
            ticket,
        );
    }
    Ok(())
}

/// Delete every stored answer of a team. Returns the rows removed.
pub async fn purge_team(tx: &mut dbx::Tx, team_id: &str) -> Result<u64, sqlx::Error> {
    tx.execute(
        "DELETE FROM response_cache WHERE team_id = ?",
        &[Val::str(team_id)],
    )
    .await
}

/// Delete the answers one key shares on its own (`share: key`). Answers it
/// shares with its team are the team's and stay.
pub async fn purge_key(
    tx: &mut dbx::Tx,
    team_id: &str,
    lineage_id: &str,
) -> Result<u64, sqlx::Error> {
    tx.execute(
        "DELETE FROM response_cache WHERE team_id = ? AND scope_kind = ? AND scope_id = ?",
        &[
            Val::str(team_id),
            Val::str(Share::Key.as_str()),
            Val::str(lineage_id),
        ],
    )
    .await
}

/// Delete every expired row. Run periodically; harmless on several pods.
pub async fn sweep_expired(db: &Db, now: i64) -> Result<u64, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let removed = tx
        .execute(
            "DELETE FROM response_cache WHERE expires_at <= ?",
            &[Val::OptI64(Some(now))],
        )
        .await?;
    tx.commit().await?;
    Ok(removed)
}

/// How often the sweep runs.
pub const SWEEP_INTERVAL_SECS: u64 = 600;

/// Start the periodic sweep of expired rows.
pub fn spawn_sweeper(db: std::sync::Arc<Db>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_INTERVAL_SECS));
        loop {
            tick.tick().await;
            if let Err(err) = sweep_expired(&db, chrono::Utc::now().timestamp()).await {
                eprintln!("response cache sweep failed: {err}");
            }
        }
    });
}

/// The AEAD over stored answers. The derived key is distinct from the
/// provider-credential key (another HKDF `info`), and the cache key is the
/// AAD, so a ciphertext only opens on the row it was written for.
/// Without a master key there is no cipher, and the caller caches nothing:
/// content is never stored in the clear.
pub struct Cipher {
    aead: LessSafeKey,
    id: String,
}

impl Cipher {
    pub fn from_env() -> Option<Cipher> {
        let master = crate::config::loader::runtime_env(crate::adminauth::MASTER_KEY_ENV)
            .filter(|v| !v.is_empty())?;
        Cipher::from_master(&master)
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
            &Sha256::digest([b"einfachllm cache key id ".as_slice(), &bytes].concat())[..4],
        );
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).ok()?);
        Some(Cipher { aead, id })
    }

    fn seal(&self, key: &str, plain: &[u8]) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("the system RNG is available");
        let mut buffer = plain.to_vec();
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(key.as_bytes()),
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

    fn open(&self, key: &str, sealed: &str) -> Option<Vec<u8>> {
        let mut parts = sealed.splitn(3, '.');
        if parts.next()? != CIPHER_VERSION || parts.next()? != self.id {
            return None;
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
            .open_in_place(nonce, Aad::from(key.as_bytes()), &mut buffer)
            .ok()?;
        Some(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scope(share: Share, scope_id: &str) -> Scope {
        Scope {
            team_id: "team-a".to_owned(),
            share,
            scope_id: scope_id.to_owned(),
            policy: "faq".to_owned(),
            body: CacheBody {
                ttl_seconds: 3600,
                max_entries: 2,
                share,
            },
        }
    }

    fn chat(text: &str) -> Value {
        json!({"model": "m", "messages": [
            {"role": "system", "content": "Answer briefly."},
            {"role": "user", "content": text}
        ]})
    }

    #[test]
    fn transport_fields_and_key_order_do_not_change_the_key() {
        let s = scope(Share::Key, "k1");
        let base = cache_key(&s, "m", "route", &chat("How do I reset my password?")).unwrap();
        let mut streamed = chat("How do I reset my password?");
        streamed["stream"] = json!(true);
        streamed["stream_options"] = json!({"include_usage": true});
        streamed["user"] = json!("end-user-42");
        assert_eq!(cache_key(&s, "m", "route", &streamed).unwrap(), base);
        // Key order is not part of the identity.
        let reordered: Value = serde_json::from_str(
            r#"{"messages":[{"content":"Answer briefly.","role":"system"},
                {"content":"How do I reset my password?","role":"user"}],"model":"m"}"#,
        )
        .unwrap();
        assert_eq!(cache_key(&s, "m", "route", &reordered).unwrap(), base);
    }

    #[test]
    fn anything_else_changes_the_key() {
        let s = scope(Share::Key, "k1");
        let base = cache_key(&s, "m", "route", &chat("reset password")).unwrap();
        assert_ne!(
            cache_key(&s, "m", "route", &chat("reset passwords")).unwrap(),
            base
        );
        // Strings are compared exactly: case and whitespace can change the
        // answer ("Return exactly \"ABC\"", indented code).
        assert_ne!(
            cache_key(&s, "m", "route", &chat("Reset password")).unwrap(),
            base
        );
        assert_ne!(
            cache_key(&s, "m", "route", &chat("reset  password")).unwrap(),
            base
        );
        // So does the routing the model resolves to.
        assert_ne!(
            cache_key(&s, "m", "other-route", &chat("reset password")).unwrap(),
            base
        );
        assert_ne!(
            cache_key(&s, "other", "route", &chat("reset password")).unwrap(),
            base
        );
        let mut warmer = chat("reset password");
        warmer["temperature"] = json!(0.9);
        assert_ne!(cache_key(&s, "m", "route", &warmer).unwrap(), base);
        // The system prompt is compared exactly, case included.
        let mut system = chat("reset password");
        system["messages"][0]["content"] = json!("answer briefly.");
        assert_ne!(cache_key(&s, "m", "route", &system).unwrap(), base);
        // Another key, another team, or the team scope: another entry.
        assert_ne!(
            cache_key(
                &scope(Share::Key, "k2"),
                "m",
                "route",
                &chat("reset password")
            )
            .unwrap(),
            base
        );
        assert_ne!(
            cache_key(
                &scope(Share::Team, "k1"),
                "m",
                "route",
                &chat("reset password")
            )
            .unwrap(),
            base
        );
        let mut other_team = scope(Share::Key, "k1");
        other_team.team_id = "team-b".to_owned();
        assert_ne!(
            cache_key(&other_team, "m", "route", &chat("reset password")).unwrap(),
            base
        );
    }

    #[test]
    fn several_choices_or_no_messages_are_not_cacheable() {
        let s = scope(Share::Key, "k1");
        let mut several = chat("hi");
        several["n"] = json!(2);
        assert!(cache_key(&s, "m", "route", &several).is_none());
        let mut one = chat("hi");
        one["n"] = json!(1);
        assert!(cache_key(&s, "m", "route", &one).is_some());
        assert!(cache_key(&s, "m", "route", &json!({"model": "m", "input": "hi"})).is_none());
    }

    #[test]
    fn only_complete_plain_answers_are_stored() {
        let answer = |finish: &str, message: Value| json!({"choices": [{"index": 0, "finish_reason": finish, "message": message}]});
        let text = json!({"role": "assistant", "content": "Use the reset link."});
        assert!(cacheable_response(&answer("stop", text.clone())));
        assert!(!cacheable_response(&answer("length", text.clone())));
        assert!(!cacheable_response(&answer("content_filter", text)));
        assert!(!cacheable_response(&answer(
            "stop",
            json!({"role": "assistant", "content": null,
                   "tool_calls": [{"id": "c", "type": "function"}]})
        )));
        assert!(!cacheable_response(&answer(
            "stop",
            json!({"role": "assistant", "content": "",
                   "function_call": {"name": "f", "arguments": "{}"}})
        )));
        assert!(cacheable_response(&answer(
            "stop",
            json!({"role": "assistant", "content": "ok", "tool_calls": []})
        )));
        assert!(!cacheable_response(&json!({"choices": [
            {"finish_reason": "stop", "message": {"content": "a"}},
            {"finish_reason": "stop", "message": {"content": "b"}}
        ]})));
        // The streaming replay delta keeps the answer's side channels.
        let stored = answer(
            "stop",
            json!({
                "role": "assistant",
                "content": "ok",
                "reasoning_content": "thought",
                "refusal": null,
                "annotations": [{"type": "url_citation", "url": "https://example.com"}]
            }),
        );
        assert_eq!(
            stream_delta(&stored),
            json!({
                "role": "assistant",
                "content": "ok",
                "reasoning_content": "thought",
                "annotations": [{"type": "url_citation", "url": "https://example.com"}]
            })
        );
        assert_eq!(
            stream_delta(&answer(
                "stop",
                json!({"role": "assistant", "content": "x"})
            )),
            json!({"role": "assistant", "content": "x"})
        );
    }

    #[test]
    fn a_sealed_answer_opens_only_under_its_own_key() {
        let cipher = Cipher::from_master("test-master").unwrap();
        let sealed = cipher.seal("key-1", b"{\"a\":1}");
        assert!(!sealed.contains("\"a\""));
        assert_eq!(cipher.open("key-1", &sealed).unwrap(), b"{\"a\":1}");
        assert!(cipher.open("key-2", &sealed).is_none());
        let rotated = Cipher::from_master("another-master").unwrap();
        assert!(rotated.open("key-1", &sealed).is_none());
        assert!(cipher.open("key-1", "v1.zz.bad").is_none());
    }

    fn principal(policy: Option<&str>) -> Principal {
        let mut p = crate::auth::testutil::principal();
        p.team_id = "team-a".to_owned();
        p.lineage_id = "lineage-1".to_owned();
        p.cache_policy = policy.map(str::to_owned);
        p
    }

    #[test]
    fn the_scope_comes_from_the_principal_and_its_attachment() {
        let mut policies = HashMap::new();
        policies.insert(
            "faq".to_owned(),
            CacheBody {
                ttl_seconds: 60,
                max_entries: 10,
                share: Share::Key,
            },
        );
        policies.insert(
            "shared".to_owned(),
            CacheBody {
                ttl_seconds: 60,
                max_entries: 10,
                share: Share::Team,
            },
        );
        assert!(resolve(&principal(None), &policies).is_none());
        assert!(resolve(&principal(Some(CACHE_OFF)), &policies).is_none());
        // A name without an active version caches nothing.
        assert!(resolve(&principal(Some("draft-only")), &policies).is_none());
        let key = resolve(&principal(Some("faq")), &policies).unwrap();
        assert_eq!(
            (key.share, key.scope_id.as_str(), key.team_id.as_str()),
            (Share::Key, "lineage-1", "team-a")
        );
        let team = resolve(&principal(Some("shared")), &policies).unwrap();
        assert_eq!(
            (team.share, team.scope_id.as_str()),
            (Share::Team, "team-a")
        );
        let mut chained = principal(Some("faq"));
        chained.chain_only = true;
        assert!(resolve(&chained, &policies).is_none());
    }

    async fn sqlite() -> Db {
        // One connection: every connection to `:memory:` is its own database.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn store_lookup_expire_and_bound() {
        let c = Cipher::from_master("response-cache-test-master").unwrap();
        let db = sqlite().await;
        let s = scope(Share::Key, "k1");
        let answer = |text: &str| {
            json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]})
        };
        store(&db, &c, &s, "m", "key-1", &answer("one"), 10, 5, 0.25, 1000)
            .await
            .unwrap();
        let hit = lookup(&db, &c, &s, "key-1", 1001).await.unwrap().unwrap();
        assert_eq!(answer_text(&hit.body), "one");
        assert_eq!((hit.tokens_in, hit.tokens_out, hit.cost), (10, 5, 0.25));
        // Another team never reads it, even with the same cache key.
        let mut other = s.clone();
        other.team_id = "team-b".to_owned();
        assert!(lookup(&db, &c, &other, "key-1", 1001)
            .await
            .unwrap()
            .is_none());
        // Expired at created + ttl.
        assert!(lookup(&db, &c, &s, "key-1", 1000 + 3600)
            .await
            .unwrap()
            .is_none());

        // max_entries = 2: the third write drops the oldest.
        store(&db, &c, &s, "m", "key-2", &answer("two"), 1, 1, 0.0, 1010)
            .await
            .unwrap();
        store(&db, &c, &s, "m", "key-3", &answer("three"), 1, 1, 0.0, 1020)
            .await
            .unwrap();
        assert!(lookup(&db, &c, &s, "key-1", 1030).await.unwrap().is_none());
        assert!(lookup(&db, &c, &s, "key-2", 1030).await.unwrap().is_some());
        assert!(lookup(&db, &c, &s, "key-3", 1030).await.unwrap().is_some());

        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(purge_key(&mut tx, "team-a", "k1").await.unwrap(), 2);
        tx.commit().await.unwrap();
        assert!(lookup(&db, &c, &s, "key-3", 1030).await.unwrap().is_none());

        store(&db, &c, &s, "m", "key-4", &answer("four"), 1, 1, 0.0, 2000)
            .await
            .unwrap();
        assert_eq!(sweep_expired(&db, 2000 + 3600).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn writes_in_one_second_keep_the_scope_at_its_bound() {
        let c = Cipher::from_master("response-cache-test-master").unwrap();
        let db = sqlite().await;
        let s = scope(Share::Key, "k1"); // max_entries = 2
        let answer = json!({"choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": "x"}}]});
        // Keys in both orders around the one written last, all at t = 1000.
        for key in ["key-b", "key-d", "key-a", "key-c"] {
            store(&db, &c, &s, "m", key, &answer, 1, 1, 0.0, 1000)
                .await
                .unwrap();
            // The answer just written is always kept.
            assert!(lookup(&db, &c, &s, key, 1001).await.unwrap().is_some());
        }
        let rows = dbx::all_rows_with(
            &db,
            "SELECT cache_key FROM response_cache WHERE scope_id = ?",
            &[Val::str("k1")],
        )
        .await
        .unwrap();
        assert_eq!(
            rows.len(),
            2,
            "never over max_entries, even within one second"
        );
        // A bound of one keeps exactly the newest write.
        let mut one = s.clone();
        one.body.max_entries = 1;
        store(&db, &c, &one, "m", "key-e", &answer, 1, 1, 0.0, 1000)
            .await
            .unwrap();
        let rows = dbx::all_rows_with(
            &db,
            "SELECT cache_key FROM response_cache WHERE scope_id = ?",
            &[Val::str("k1")],
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].string_("cache_key"), "key-e");
    }

    fn answer(text: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": text}}]}))
        .unwrap()
    }

    /// Fill `l1` with `text` under `key`, as a read that just found the row.
    fn fill(l1: &ResponseCacheL1, s: &Scope, key: &str, text: &str) -> bool {
        let ticket = l1.ticket(s);
        l1.put(s, key, &answer(text), 1, 2, 0.5, 5_000, 1_000, ticket)
    }

    fn hit(l1: &ResponseCacheL1, s: &Scope, key: &str) -> Option<String> {
        l1.get(s, key, 1_001)
            .map(|stored| answer_text(&stored.body).to_owned())
    }

    #[test]
    fn l1_serves_only_its_own_scope_and_live_rows() {
        let l1 = ResponseCacheL1::default();
        let s = scope(Share::Key, "k1");
        assert!(fill(&l1, &s, "key-1", "one"));
        assert_eq!(hit(&l1, &s, "key-1").as_deref(), Some("one"));
        let got = l1.get(&s, "key-1", 1_001).unwrap();
        assert_eq!((got.tokens_in, got.tokens_out, got.cost), (1, 2, 0.5));
        // The same key under another team or scope is never served.
        let mut other = s.clone();
        other.team_id = "team-b".to_owned();
        assert!(hit(&l1, &other, "key-1").is_none());
        assert!(hit(&l1, &scope(Share::Key, "k2"), "key-1").is_none());
        assert!(
            hit(&l1, &s, "key-1").is_some(),
            "a foreign probe evicts nothing"
        );
        // Expired: a miss that gives the slot back.
        assert!(l1.get(&s, "key-1", 5_000).is_none());
        assert_eq!(l1.stats().entries, 0);
    }

    #[test]
    fn an_entry_lives_at_most_the_l1_max_age() {
        let l1 = ResponseCacheL1::default();
        let s = scope(Share::Key, "k1");
        let ticket = l1.ticket(&s);
        // The row lives an hour; L1 keeps it for L1_MAX_AGE_SECONDS only.
        assert!(l1.put(
            &s,
            "key-1",
            &answer("one"),
            1,
            1,
            0.0,
            1_000 + 3_600,
            1_000,
            ticket
        ));
        assert!(l1
            .get(&s, "key-1", 1_000 + L1_MAX_AGE_SECONDS - 1)
            .is_some());
        assert!(l1.get(&s, "key-1", 1_000 + L1_MAX_AGE_SECONDS).is_none());
        // A row already expired is not published at all.
        let ticket = l1.ticket(&s);
        assert!(!l1.put(&s, "key-2", &answer("two"), 1, 1, 0.0, 1_000, 1_000, ticket));
    }

    #[test]
    fn a_purge_overtaking_a_fill_keeps_it_unservable_whenever_it_lands() {
        let l1 = ResponseCacheL1::default();
        let s = scope(Share::Team, "team-a");
        // The purge lands between the ticket and the insert: refused.
        let ticket = l1.ticket(&s);
        l1.purge_team("team-a");
        assert!(!l1.put(
            &s,
            "key-1",
            &answer("deleted"),
            1,
            1,
            0.0,
            5_000,
            1_000,
            ticket
        ));
        assert!(hit(&l1, &s, "key-1").is_none());
        // The purge lands after the insert: the entry is never served.
        let ticket = l1.ticket(&s);
        assert!(l1.put(
            &s,
            "key-1",
            &answer("deleted"),
            1,
            1,
            0.0,
            5_000,
            1_000,
            ticket
        ));
        let ticket_before_purge = ticket;
        l1.purge_team("team-a");
        // Even re-inserted with the old ticket (a slow fill), it stays dead.
        l1.cache.insert(
            "key-1".to_owned(),
            L1Entry {
                team_id: Arc::from("team-a"),
                scope_kind: s.share.as_str(),
                scope_id: Arc::from("team-a"),
                expires_at: 5_000,
                ticket: ticket_before_purge,
                plain: Arc::from(answer("deleted").as_slice()),
                tokens_in: 1,
                tokens_out: 1,
                cost: 0.0,
            },
        );
        assert!(hit(&l1, &s, "key-1").is_none());
        // A read that starts after the purge is published normally.
        assert!(fill(&l1, &s, "key-1", "fresh"));
        assert_eq!(hit(&l1, &s, "key-1").as_deref(), Some("fresh"));
        assert!(l1.stats().stale >= 2);
    }

    #[test]
    fn each_purge_reaches_exactly_its_scope() {
        let l1 = ResponseCacheL1::default();
        // Epoch stripes are hashed with a random seed per instance; pick ids
        // on distinct stripes so an unrelated team or lineage never shares an
        // epoch with the purged scope.
        let team_scope = scope(Share::Team, "team-a");
        let team_scope_stripe = l1.scope_stripe(
            &team_scope.team_id,
            team_scope.share.as_str(),
            &team_scope.scope_id,
        );
        let key_lineage = (1..)
            .map(|i| format!("lineage-{i}"))
            .find(|id| !std::ptr::eq(l1.scope_stripe("team-a", "key", id), team_scope_stripe))
            .unwrap();
        let key_scope = scope(Share::Key, &key_lineage);
        let key_scope_stripe = l1.scope_stripe(
            &key_scope.team_id,
            key_scope.share.as_str(),
            &key_scope.scope_id,
        );
        let other_lineage = (2..)
            .map(|i| format!("lineage-{i}"))
            .find(|id| {
                id != &key_lineage
                    && !std::ptr::eq(l1.scope_stripe("team-a", "key", id), key_scope_stripe)
            })
            .unwrap();
        let other_key = scope(Share::Key, &other_lineage);
        let team_a_stripe = l1.team_stripe("team-a");
        let foreign_team = (1..)
            .map(|i| format!("team-b-{i}"))
            .find(|team| {
                !std::ptr::eq(l1.team_stripe(team), team_a_stripe)
                    && !std::ptr::eq(l1.scope_stripe(team, "key", &key_lineage), key_scope_stripe)
            })
            .unwrap();
        let mut foreign = scope(Share::Key, &key_lineage);
        foreign.team_id = foreign_team;
        for (s, key) in [
            (&key_scope, "a"),
            (&other_key, "b"),
            (&team_scope, "c"),
            (&foreign, "d"),
        ] {
            assert!(fill(&l1, s, key, key));
        }
        // A key purge drops one lineage and leaves the team's other answers.
        L1Purge::Key {
            team_id: "team-a".into(),
            lineage_id: key_lineage,
        }
        .apply(&l1);
        assert!(hit(&l1, &key_scope, "a").is_none());
        assert!(hit(&l1, &other_key, "b").is_some());
        assert!(hit(&l1, &team_scope, "c").is_some());
        assert!(
            hit(&l1, &foreign, "d").is_some(),
            "another team's lineage-1 stays"
        );
        // A team purge drops that team only.
        L1Purge::Team("team-a".into()).apply(&l1);
        assert!(hit(&l1, &other_key, "b").is_none());
        assert!(hit(&l1, &team_scope, "c").is_none());
        assert!(hit(&l1, &foreign, "d").is_some());
        l1.clear();
        assert_eq!(l1.stats().entries, 0);
    }

    #[test]
    fn peer_payloads_round_trip_and_unreadable_ones_clear() {
        for purge in [
            L1Purge::Team("t1".into()),
            L1Purge::Key {
                team_id: "t1".into(),
                lineage_id: "l1".into(),
            },
        ] {
            assert_eq!(L1Purge::from_payload(&purge.payload()), Some(purge));
        }
        let l1 = ResponseCacheL1::default();
        let s = scope(Share::Key, "k1");
        for payload in ["not json", r#"{"lineage":"k1"}"#, r#"{"team":7}"#] {
            assert!(fill(&l1, &s, "key-1", "one"));
            l1.apply_peer_invalidation(payload);
            assert!(hit(&l1, &s, "key-1").is_none(), "{payload} must clear");
        }
    }

    #[test]
    fn l1_serves_nothing_until_the_listener_stands() {
        let l1 = ResponseCacheL1::awaiting_listener();
        let s = scope(Share::Key, "k1");
        // A read taken while the listener is down...
        let ticket = l1.ticket(&s);
        assert!(!l1.put(&s, "key-1", &answer("one"), 1, 1, 0.0, 5_000, 1_000, ticket));
        assert!(!l1.stats().enabled);
        l1.listener_up();
        // ...cannot be published once it is up: the subscription cleared L1.
        assert!(!l1.put(&s, "key-1", &answer("one"), 1, 1, 0.0, 5_000, 1_000, ticket));
        assert!(fill(&l1, &s, "key-1", "one"));
        assert!(hit(&l1, &s, "key-1").is_some());
        // Losing the connection stops serving at once.
        l1.listener_down();
        assert!(hit(&l1, &s, "key-1").is_none());
        assert!(!fill(&l1, &s, "key-1", "one"));
        l1.listener_up();
        assert!(hit(&l1, &s, "key-1").is_none(), "nothing survives the gap");
    }

    #[test]
    fn the_byte_budget_bounds_l1_however_large_the_answers_are() {
        let l1 = ResponseCacheL1::new(1024 * 1024, L1_MAX_AGE_SECONDS, true);
        let s = scope(Share::Key, "k1");
        let big = "x".repeat(64 * 1024);
        for i in 0..64 {
            assert!(fill(&l1, &s, &format!("key-{i}"), &big));
        }
        let stats = l1.stats();
        assert!(stats.bytes <= 1024 * 1024, "{stats:?}");
        assert!(stats.entries < 64, "{stats:?}");
    }

    #[tokio::test]
    async fn l1_reads_through_and_a_write_publishes_what_it_committed() {
        let c = Cipher::from_master("l1-test-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::default();
        let s = scope(Share::Key, "k1");
        let body = |text: &str| serde_json::from_slice::<Value>(&answer(text)).unwrap();
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-1",
            &body("one"),
            10,
            5,
            0.25,
            1_000,
        )
        .await
        .unwrap();
        // Delete the row behind L1's back: the hit comes from L1.
        let mut tx = dbx::begin(&db).await.unwrap();
        purge_key(&mut tx, "team-a", "k1").await.unwrap();
        tx.commit().await.unwrap();
        let got = lookup_with_l1(&db, Some(&l1), &c, &s, "key-1", 1_001)
            .await
            .unwrap()
            .expect("served from L1");
        assert_eq!(answer_text(&got.body), "one");
        assert_eq!((got.tokens_in, got.tokens_out, got.cost), (10, 5, 0.25));
        // A table read fills L1 too.
        l1.clear();
        store(&db, &c, &s, "m", "key-2", &body("two"), 1, 1, 0.0, 1_000)
            .await
            .unwrap();
        assert!(hit(&l1, &s, "key-2").is_none());
        lookup_with_l1(&db, Some(&l1), &c, &s, "key-2", 1_001)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hit(&l1, &s, "key-2").as_deref(), Some("two"));
    }

    #[tokio::test]
    async fn commit_and_purge_purges_only_after_a_commit() {
        let db = sqlite().await;
        let l1 = Arc::new(ResponseCacheL1::default());
        let s = scope(Share::Team, "team-a");
        assert!(fill(&l1, &s, "key-1", "one"));
        let mut tx = dbx::begin(&db).await.unwrap();
        purge_team(&mut tx, "team-a").await.unwrap();
        commit_and_purge(tx, &l1, L1Purge::Team("team-a".into()))
            .await
            .unwrap();
        assert!(hit(&l1, &s, "key-1").is_none());

        // A request cancelled while the commit is in flight: the detached
        // task still commits and purges.
        assert!(fill(&l1, &s, "key-1", "one"));
        let tx = dbx::begin(&db).await.unwrap();
        let mut pending = Box::pin(commit_and_purge(tx, &l1, L1Purge::Team("team-a".into())));
        // Poll once so the task is spawned, then drop the request future.
        let _ = futures_util::poll!(pending.as_mut());
        drop(pending);
        for _ in 0..100 {
            if hit(&l1, &s, "key-1").is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            hit(&l1, &s, "key-1").is_none(),
            "the detached commit purged"
        );
    }
}
