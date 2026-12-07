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
//! - **L1.** A bounded process-local map of decrypted answers sits in front of
//!   the table, so a hot repeat costs a mutex and a clone instead of a query
//!   and an AES-GCM open. Every invalidation — a purge here, a purge on a peer
//!   pod, a dropped listener connection — bumps a generation counter, and a
//!   fill that started before a bump is dropped rather than published, so L1
//!   can never resurrect a row that was deleted while its read was in flight.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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

/// The most answers one gateway instance keeps decrypted in memory. The
/// table remains the source of truth; L1 is a bounded read-through cache, so
/// a scope holding more rows than this simply falls back to the database.
pub const L1_MAX_ENTRIES: usize = 4_096;

/// The most serialized answer bytes one gateway instance keeps decrypted in
/// memory. Without this bound the entry count alone would allow
/// `L1_MAX_ENTRIES * MAX_STORED_BYTES` — a gibibyte of bodies, several times
/// that once parsed — in a gateway process.
pub const L1_MAX_BYTES: usize = 256 * 1024 * 1024;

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

/// A stored answer with the figures a hit reports as saved.
#[derive(Clone, Debug, PartialEq)]
pub struct Stored {
    pub body: Value,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost: f64,
}

/// One decrypted answer in the process-local L1 cache.
#[derive(Clone)]
struct L1Entry {
    team_id: String,
    scope_kind: &'static str,
    scope_id: String,
    expires_at: i64,
    stored: Arc<Stored>,
    /// What this answer is charged against the byte budget: the length of its
    /// serialized body, which is the figure [`MAX_STORED_BYTES`] bounds.
    bytes: usize,
}

#[derive(Default)]
struct L1Inner {
    /// Live answers by cache key.
    entries: HashMap<String, L1Entry>,
    /// Insertion order of the keys in `entries`, oldest first. A key appears
    /// at most once: overwriting an entry moves its record to the back.
    order: VecDeque<String>,
    /// The sum of `bytes` over `entries`.
    bytes: usize,
}

/// Drop every eviction-queue record whose entry is gone. Called after any
/// eviction so `order` can never hold a key `entries` no longer has — the
/// queue is bounded by the entries it describes, not by how often they were
/// rewritten or invalidated.
fn prune_order(guard: &mut L1Inner) {
    let L1Inner { entries, order, .. } = guard;
    order.retain(|key| entries.contains_key(key));
}

/// Drop the entries `keep` rejects, keeping the byte total and the eviction
/// queue in step with what is left.
fn evict_locked(guard: &mut L1Inner, keep: impl Fn(&str, &L1Entry) -> bool) {
    guard.entries.retain(|key, entry| keep(key, entry));
    let kept: usize = guard.entries.values().map(|entry| entry.bytes).sum();
    guard.bytes = kept;
    prune_order(guard);
}

/// What an answer is charged against [`L1_MAX_BYTES`]: its serialized length,
/// the same figure [`MAX_STORED_BYTES`] bounds. A body that fails to
/// serialize is charged nothing rather than guessed at; it cannot be stored
/// either way, since [`store`] refuses it.
fn body_bytes(stored: &Stored) -> usize {
    serde_json::to_vec(&stored.body)
        .map(|v| v.len())
        .unwrap_or(0)
}

/// The process-local read-through cache in front of the `response_cache`
/// table.
///
/// A hit here costs a mutex and an `Arc` clone; the table costs a query plus
/// an AES-GCM open. The table stays the source of truth: L1 only ever holds a
/// row the database returned, and it is bounded twice — to
/// [`L1_MAX_ENTRIES`] answers and to [`L1_MAX_BYTES`] of stored bodies, so a
/// scope filling it with maximum-size answers cannot grow the process without
/// limit.
///
/// Every invalidation bumps `generation`. A caller reads the generation
/// *before* it touches the database and passes that value to [`Self::put`],
/// which drops the fill if an invalidation happened in between. Without that
/// fence a read that started before a purge would republish the deleted
/// answer after the purge cleared L1, and the pod would serve it until the
/// row's original expiry.
pub struct ResponseCacheL1 {
    max_entries: usize,
    max_bytes: usize,
    generation: AtomicU64,
    inner: Mutex<L1Inner>,
}

impl Default for ResponseCacheL1 {
    fn default() -> Self {
        Self::new(L1_MAX_ENTRIES, L1_MAX_BYTES)
    }
}

impl ResponseCacheL1 {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
            generation: AtomicU64::new(0),
            inner: Mutex::new(L1Inner::default()),
        }
    }

    /// The invalidation generation to read before a database read whose
    /// result will be offered to [`Self::put`].
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The live answer for `key`, if L1 holds one for this scope. A row of
    /// another team or another scope is never served, and an expired one
    /// reads as a miss and is dropped.
    pub fn get(&self, scope: &Scope, key: &str, now: i64) -> Option<Arc<Stored>> {
        let mut guard = self.lock();
        let entry = guard.entries.get(key)?;
        if entry.team_id != scope.team_id
            || entry.scope_kind != scope.share.as_str()
            || entry.scope_id != scope.scope_id
            || entry.expires_at <= now
        {
            // An expired entry is not worth a slot; a foreign one is not ours
            // to touch.
            if entry.team_id == scope.team_id && entry.expires_at <= now {
                let entry = guard.entries.remove(key)?;
                guard.bytes = guard.bytes.saturating_sub(entry.bytes);
                prune_order(&mut guard);
            }
            return None;
        }
        Some(Arc::clone(&entry.stored))
    }

    /// Publish an answer read from the database. `generation` is the value
    /// [`Self::generation`] returned before that read started: if any
    /// invalidation ran since, the answer is dropped rather than published.
    /// Returns `false` when the fill was fenced out.
    pub fn put(
        &self,
        scope: &Scope,
        key: &str,
        stored: Stored,
        expires_at: i64,
        generation: u64,
    ) -> bool {
        let mut guard = self.lock();
        if self.generation.load(Ordering::Acquire) != generation {
            return false;
        }
        let bytes = body_bytes(&stored);
        self.insert_locked(&mut guard, scope, key, Arc::new(stored), expires_at, bytes);
        true
    }
    /// Apply this process's own committed write to L1 in one critical
    /// section: fence out fills that read the previous row, drop the scope
    /// when the write trimmed rows, then publish the row just written.
    ///
    /// `generation` is the value [`Self::generation`] returned before the
    /// transaction committed. Holding the lock across the check and the
    /// mutation is what makes the fence airtight — no purge can slip between
    /// them.
    ///
    /// When the generation moved, an invalidation ran while this write was in
    /// flight, and it may or may not have covered this key: invalidations are
    /// scoped, the generation is global. The body this write replaced is then
    /// no longer provably absent from L1, so the key is *evicted* rather than
    /// left in place — returning without touching it would keep serving the
    /// answer the database no longer holds.
    ///
    /// The generation always advances on a successful update, because a fill
    /// that started before this write may hold the body it replaced; without
    /// the bump that fill would republish the stale answer over the fresh one.
    pub fn apply_write(
        &self,
        scope: &Scope,
        key: &str,
        stored: Stored,
        expires_at: i64,
        generation: u64,
        trimmed: bool,
    ) -> bool {
        let mut guard = self.lock();
        if self.generation.load(Ordering::Acquire) != generation {
            let kind = scope.share.as_str();
            self.generation.fetch_add(1, Ordering::AcqRel);
            evict_locked(&mut guard, |candidate, entry| {
                !(candidate == key
                    || (trimmed
                        && entry.team_id == scope.team_id
                        && entry.scope_kind == kind
                        && entry.scope_id == scope.scope_id))
            });
            return false;
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
        if trimmed {
            let kind = scope.share.as_str();
            evict_locked(&mut guard, |_, entry| {
                !(entry.team_id == scope.team_id
                    && entry.scope_kind == kind
                    && entry.scope_id == scope.scope_id)
            });
        }
        let bytes = body_bytes(&stored);
        self.insert_locked(&mut guard, scope, key, Arc::new(stored), expires_at, bytes);
        true
    }

    fn insert_locked(
        &self,
        guard: &mut L1Inner,
        scope: &Scope,
        key: &str,
        stored: Arc<Stored>,
        expires_at: i64,
        bytes: usize,
    ) {
        // An overwrite refreshes the entry and moves it to the back of the
        // eviction queue. Removing the old record first keeps exactly one
        // record per live key, so the queue cannot outgrow `entries` however
        // often the same key is rewritten.
        if let Some(old) = guard.entries.remove(key) {
            guard.bytes = guard.bytes.saturating_sub(old.bytes);
            guard.order.retain(|k| k != key);
        }
        // Two bounds, oldest first: the entry count, and the bytes those
        // entries hold. The second is what keeps a scope filling the cache
        // with maximum-size answers from growing the process without limit.
        while guard.entries.len() >= self.max_entries
            || (guard.bytes + bytes > self.max_bytes && !guard.entries.is_empty())
        {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&oldest) {
                guard.bytes = guard.bytes.saturating_sub(evicted.bytes);
            }
        }
        guard.bytes = guard.bytes.saturating_add(bytes);
        guard.entries.insert(
            key.to_owned(),
            L1Entry {
                team_id: scope.team_id.clone(),
                scope_kind: scope.share.as_str(),
                scope_id: scope.scope_id.clone(),
                expires_at,
                stored,
                bytes,
            },
        );
        guard.order.push_back(key.to_owned());
    }

    fn invalidate_locked(&self, guard: &mut L1Inner, keep: impl Fn(&str, &L1Entry) -> bool) {
        // Bump first, under the same lock the fills take: a fill that has
        // not taken the lock yet sees the new generation and is dropped.
        self.generation.fetch_add(1, Ordering::AcqRel);
        evict_locked(guard, keep);
    }

    /// The L1 lock. A panic while it was held must not take the cache down for
    /// the rest of the process: a poisoned map is still a valid map, and every
    /// path here only reads and evicts.
    fn lock(&self) -> std::sync::MutexGuard<'_, L1Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drop every entry of `team_id` and fence out fills that started before
    /// this call.
    pub fn purge_team(&self, team_id: &str) {
        let mut guard = self.lock();
        self.invalidate_locked(&mut guard, |_, entry| entry.team_id != team_id);
    }

    /// Drop the `share: key` entries of one key's rotation lineage, and fence
    /// out fills that started before this call.
    pub fn purge_key(&self, team_id: &str, lineage_id: &str) {
        let kind = Share::Key.as_str();
        let mut guard = self.lock();
        self.invalidate_locked(&mut guard, |_, entry| {
            !(entry.team_id == team_id && entry.scope_kind == kind && entry.scope_id == lineage_id)
        });
    }

    /// Drop every entry of one sharing scope, and fence out fills that
    /// started before this call. A trim removes rows of exactly one scope, so
    /// this is what a trim broadcasts: purging the whole team instead would
    /// throw away the unrelated `share: key` scopes of that team on every
    /// write once a scope sits at its bound.
    pub fn purge_scope(&self, team_id: &str, kind: &str, scope_id: &str) {
        let mut guard = self.lock();
        self.invalidate_locked(&mut guard, |_, entry| {
            !(entry.team_id == team_id && entry.scope_kind == kind && entry.scope_id == scope_id)
        });
    }

    /// Drop one answer of `team_id`, and fence out fills that started before
    /// this call. The team is part of the identity so a peer event can never
    /// evict another tenant's row that happens to share the cache key.
    pub fn forget(&self, team_id: &str, key: &str) {
        let mut guard = self.lock();
        self.invalidate_locked(&mut guard, |candidate, entry| {
            !(candidate == key && entry.team_id == team_id)
        });
    }

    /// Drop everything and fence out fills that started before this call.
    pub fn clear(&self) {
        let mut guard = self.lock();
        self.invalidate_locked(&mut guard, |_, _| false);
    }

    /// How many answers L1 holds.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// The serialized bytes L1 currently holds.
    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Encode a peer-invalidation payload for a team purge.
    pub fn team_purge_payload(team_id: &str) -> String {
        serde_json::json!({"team": team_id}).to_string()
    }

    /// Encode a peer-invalidation payload for a key-scoped purge.
    pub fn key_purge_payload(team_id: &str, lineage_id: &str) -> String {
        serde_json::json!({"team": team_id, "lineage": lineage_id}).to_string()
    }

    /// Encode a peer-invalidation payload for one sharing scope. A trim
    /// removes rows of exactly one scope, so this is what a trim broadcasts.
    pub fn scope_purge_payload(team_id: &str, kind: &str, scope_id: &str) -> String {
        serde_json::json!({"team": team_id, "kind": kind, "scope": scope_id}).to_string()
    }

    /// Encode a peer-invalidation payload for one replaced answer. A write
    /// that replaces an existing row invalidates exactly that row on the
    /// peers; clearing the whole scope would throw away every unrelated hot
    /// entry a scope keeps.
    pub fn row_purge_payload(team_id: &str, key: &str) -> String {
        serde_json::json!({"team": team_id, "key": key}).to_string()
    }

    /// React to a `response_cache.purge` event from a peer pod (`Some(json)`)
    /// or to a dropped Postgres listener connection (`None`, full clear).
    /// An unreadable payload clears everything: a partial eviction on a
    /// payload this pod cannot parse would leave the purged rows served.
    pub fn apply_peer_invalidation(&self, payload: Option<&str>) {
        let Some(raw) = payload else {
            self.clear();
            return;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
            self.clear();
            return;
        };
        let Some(team) = parsed.get("team").and_then(Value::as_str) else {
            self.clear();
            return;
        };
        // Each shape is checked on its own; anything that does not read as the
        // narrower one falls through to the broader eviction, never to none.
        if let Some(key) = parsed.get("key").and_then(Value::as_str) {
            self.forget(team, key);
        } else if let (Some(kind), Some(scope_id)) = (
            parsed.get("kind").and_then(Value::as_str),
            parsed.get("scope").and_then(Value::as_str),
        ) {
            self.purge_scope(team, kind, scope_id);
        } else if let Some(lineage) = parsed.get("lineage").and_then(Value::as_str) {
            self.purge_key(team, lineage);
        } else {
            self.purge_team(team);
        }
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
) -> Result<Option<Arc<Stored>>, sqlx::Error> {
    lookup_with_l1(db, None, cipher, scope, key, now).await
}

/// The lookup, with the process-local L1 cache in front when one is given.
///
/// The generation is read before the query and handed to the fill, so an
/// answer deleted between the two never reaches L1: a purge that commits
/// while this read is in flight clears L1 and bumps the generation, and the
/// fill below is fenced out.
///
/// The answer comes back behind an `Arc`, so an L1 hit shares the entry's
/// body instead of deep-cloning a parsed `Value` under the lock.
pub async fn lookup_with_l1(
    db: &Db,
    l1: Option<&ResponseCacheL1>,
    cipher: &Cipher,
    scope: &Scope,
    key: &str,
    now: i64,
) -> Result<Option<Arc<Stored>>, sqlx::Error> {
    let generation = l1.map(ResponseCacheL1::generation);
    if let Some(l1) = l1 {
        if let Some(hit) = l1.get(scope, key, now) {
            return Ok(Some(hit));
        }
    }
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
    let Some(body) = cipher
        .open(key, &row.string_("body"))
        .and_then(|plain| serde_json::from_slice::<Value>(&plain).ok())
    else {
        return Ok(None);
    };
    let stored = Stored {
        body,
        tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
        tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
        cost: row.opt_f64("cost").unwrap_or(0.0),
    };
    if let (Some(l1), Some(generation)) = (l1, generation) {
        l1.put(
            scope,
            key,
            stored.clone(),
            row.opt_i64("expires_at").unwrap_or(now),
            generation,
        );
    }
    Ok(Some(Arc::new(stored)))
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

/// [`store`], with the process-local L1 cache updated after the commit.
///
/// Every write that replaces an existing row or trims the scope broadcasts a
/// `response_cache.purge` event inside the same transaction, so a peer pod
/// evicts what this write invalidated instead of serving it until the row's
/// expiry. Without `l1` the write is the plain table write.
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
    let generation = l1.map(ResponseCacheL1::generation);
    // Armed before the transaction opens: if this future is cancelled after
    // the commit — a client disconnect drops it at its next pending await —
    // the row stays written while L1 would keep the body it replaced. The
    // guard evicts the key on drop, which is the safe direction: the next
    // request re-reads the table. On the normal path it is disarmed by
    // `apply_write` publishing the fresh row.
    let mut guard = l1.map(|l1| DropKey::new(l1, &scope.team_id, key));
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
    let expired = tx
        .execute(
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
    let mut trimmed = expired;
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
        trimmed += tx.execute(&sql, &params).await?;
    }
    // A peer pod holds the rows this write replaced or trimmed in its own L1
    // and would keep serving them. The event rides the same transaction, so
    // it is delivered exactly when the delete becomes visible.
    //
    // The row purge is unconditional: whether this write *replaced* an
    // existing row cannot be decided by a read taken before the `INSERT`.
    // Two concurrent writers both see no row, and the second one's
    // `ON CONFLICT DO UPDATE` still overwrites the first one's committed
    // body. A write always invalidates whatever a peer holds for its key, so
    // the event always goes. A trim removes rows of exactly one scope, so it
    // broadcasts that scope rather than the whole team — otherwise every store
    // into a full `share: team` scope would wipe the unrelated key scopes of
    // that team on every pod.
    let row_payload = ResponseCacheL1::row_purge_payload(&scope.team_id, key);
    crate::events::notify(
        &mut tx,
        crate::events::RESPONSE_CACHE_PURGE,
        Some(&row_payload),
    )
    .await?;
    if trimmed > 0 {
        let payload = ResponseCacheL1::scope_purge_payload(&scope.team_id, kind, &scope.scope_id);
        crate::events::notify(&mut tx, crate::events::RESPONSE_CACHE_PURGE, Some(&payload)).await?;
    }
    tx.commit().await?;
    if let (Some(l1), Some(generation)) = (l1, generation) {
        // Disarms the guard: L1 now holds the row this write committed.
        if let Some(guard) = guard.take() {
            guard.disarm();
        }
        l1.apply_write(
            scope,
            key,
            Stored {
                body: body.clone(),
                tokens_in,
                tokens_out,
                cost,
            },
            now.saturating_add(scope.body.ttl_seconds),
            generation,
            trimmed > 0,
        );
    }
    Ok(())
}

/// Evict one answer from L1 when a write future is dropped before it could
/// publish its own row.
///
/// A handler that stores an answer is a cancellable future: a client that
/// disconnects drops it at its next pending await, and the commit is already
/// durable at that point. Without this guard L1 would keep serving the body
/// the write replaced until its own expiry — on SQLite for up to
/// `ttl_seconds`, since there is no listener to deliver the peer event back to
/// this pod.
struct DropKey<'a> {
    l1: &'a ResponseCacheL1,
    team_id: String,
    key: String,
    armed: bool,
}

impl<'a> DropKey<'a> {
    fn new(l1: &'a ResponseCacheL1, team_id: &str, key: &str) -> Self {
        Self {
            l1,
            team_id: team_id.to_owned(),
            key: key.to_owned(),
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for DropKey<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.l1.forget(&self.team_id, &self.key);
        }
    }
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
        let master = std::env::var(crate::adminauth::MASTER_KEY_ENV)
            .ok()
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

    fn stored(text: &str) -> Stored {
        Stored {
            body: json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]}),
            tokens_in: 1,
            tokens_out: 2,
            cost: 0.5,
        }
    }

    #[test]
    fn l1_serves_only_its_own_team_and_live_rows() {
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        assert!(l1.put(&s, "key-1", stored("one"), 2000, l1.generation()));
        assert_eq!(answer_text(&l1.get(&s, "key-1", 1000).unwrap().body), "one");
        // Expired: a miss, not a stale answer.
        assert!(l1.get(&s, "key-1", 2000).is_none());
        // The same key under another team is never served.
        let mut other = s.clone();
        other.team_id = "team-b".to_owned();
        assert!(l1.get(&other, "key-1", 1000).is_none());
        // Unknown key.
        assert!(l1.get(&s, "key-2", 1000).is_none());
    }

    #[test]
    fn a_fill_started_before_an_invalidation_is_dropped() {
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        // The read started at this generation...
        let before = l1.generation();
        // ...and a purge commits while it is in flight.
        l1.purge_team("team-a");
        // The answer the read produced must not reach L1.
        assert!(!l1.put(&s, "key-1", stored("deleted"), 2000, before));
        assert!(l1.get(&s, "key-1", 1000).is_none());
        // A read that starts after the purge is published normally.
        let after = l1.generation();
        assert!(l1.put(&s, "key-1", stored("fresh"), 2000, after));
        assert_eq!(
            answer_text(&l1.get(&s, "key-1", 1000).unwrap().body),
            "fresh"
        );
    }

    #[test]
    fn every_invalidation_kind_fences_and_scopes_its_eviction() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let key_scope = scope(Share::Key, "lineage-1");
        let other_key = scope(Share::Key, "lineage-2");
        let team_scope = scope(Share::Team, "team-a");
        let mut foreign = scope(Share::Key, "lineage-1");
        foreign.team_id = "team-b".to_owned();
        let gen = l1.generation();
        for (scope_, key) in [
            (&key_scope, "a"),
            (&other_key, "b"),
            (&team_scope, "c"),
            (&foreign, "d"),
        ] {
            assert!(l1.put(scope_, key, stored(key), 2000, gen));
        }

        // A single-row forget drops exactly that row, and only this team's.
        l1.forget("team-a", "a");
        assert!(l1.get(&key_scope, "a", 1000).is_none());
        assert_eq!(l1.len(), 3);
        // The fill that read it before the forget is fenced out.
        assert!(!l1.put(&key_scope, "a", stored("a"), 2000, gen));

        // A key purge drops one lineage and leaves the team's shared rows.
        let gen = l1.generation();
        assert!(l1.put(&key_scope, "a", stored("a"), 2000, gen));
        l1.purge_key("team-a", "lineage-1");
        assert!(l1.get(&key_scope, "a", 1000).is_none());
        assert!(l1.get(&other_key, "b", 1000).is_some());
        assert!(l1.get(&team_scope, "c", 1000).is_some());

        // A team purge drops that team only.
        l1.purge_team("team-a");
        assert!(l1.get(&other_key, "b", 1000).is_none());
        assert!(l1.get(&team_scope, "c", 1000).is_none());
        assert!(l1.get(&foreign, "d", 1000).is_some());

        // A full clear drops the rest.
        l1.clear();
        assert!(l1.is_empty());
    }

    #[test]
    fn overwriting_a_key_keeps_one_order_record_and_stays_bounded() {
        let l1 = ResponseCacheL1::new(2, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        // `Cache-Control: no-cache` refreshes rewrite one key again and again.
        for round in 0..50 {
            let gen = l1.generation();
            assert!(l1.put(&s, "key-1", stored(&format!("v{round}")), 2000, gen));
        }
        // One key, one record: the queue did not grow with the rewrites.
        assert_eq!(l1.len(), 1);
        assert_eq!(l1.inner.lock().unwrap().order.len(), 1);
        assert_eq!(answer_text(&l1.get(&s, "key-1", 1000).unwrap().body), "v49");
        // Distinct keys still evict oldest-first at the bound.
        let gen = l1.generation();
        l1.put(&s, "key-2", stored("two"), 2000, gen);
        let gen = l1.generation();
        l1.put(&s, "key-3", stored("three"), 2000, gen);
        assert_eq!(l1.len(), 2);
        assert!(l1.get(&s, "key-1", 1000).is_none());
        assert!(l1.get(&s, "key-2", 1000).is_some());
        assert!(l1.get(&s, "key-3", 1000).is_some());
        // Eviction leaves no dangling order record either.
        assert_eq!(l1.inner.lock().unwrap().order.len(), 2);
    }

    #[test]
    fn a_write_fences_stale_fills_and_clears_a_trimmed_scope() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let gen = l1.generation();
        assert!(l1.put(&s, "key-1", stored("old"), 2000, gen));
        // A fill that read the row this write is about to replace.
        let stale = l1.generation();
        // The write commits: it replaces the row without trimming.
        assert!(l1.apply_write(&s, "key-1", stored("new"), 2000, stale, false));
        assert_eq!(answer_text(&l1.get(&s, "key-1", 1000).unwrap().body), "new");
        // The stale fill is fenced out, so it cannot republish the old body.
        assert!(!l1.put(&s, "key-1", stored("old"), 2000, stale));
        assert_eq!(answer_text(&l1.get(&s, "key-1", 1000).unwrap().body), "new");

        // A trimming write drops the whole scope, then publishes its own row.
        let gen = l1.generation();
        assert!(l1.put(&s, "key-2", stored("two"), 2000, gen));
        let before = l1.generation();
        assert!(l1.apply_write(&s, "key-3", stored("three"), 2000, before, true));
        assert!(l1.get(&s, "key-1", 1000).is_none());
        assert!(l1.get(&s, "key-2", 1000).is_none());
        assert_eq!(
            answer_text(&l1.get(&s, "key-3", 1000).unwrap().body),
            "three"
        );
        // A purge between the commit and the L1 update wins.
        let stale = l1.generation();
        l1.purge_team("team-a");
        assert!(!l1.apply_write(&s, "key-4", stored("four"), 2000, stale, false));
        assert!(l1.get(&s, "key-4", 1000).is_none());
    }

    #[test]
    fn a_write_fenced_by_an_unrelated_invalidation_evicts_its_own_key() {
        // The generation is global, the invalidations are scoped: an
        // invalidation for *another* scope moves the generation without
        // touching this key. A write that only returned would then leave the
        // body it replaced in L1, and the table's newer body would never be
        // served.
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let other = scope(Share::Key, "k2");
        let gen = l1.generation();
        assert!(l1.put(&s, "key-1", stored("old"), 2000, gen));

        // This write read the generation before its transaction opened.
        let stale = l1.generation();
        // An unrelated key's write commits and bumps the generation.
        assert!(l1.apply_write(&other, "key-9", stored("nine"), 2000, stale, false));
        // Now the first write commits its replacement. It is fenced, so it
        // publishes nothing — but it must not leave the replaced body behind.
        assert!(!l1.apply_write(&s, "key-1", stored("new"), 2000, stale, false));
        assert!(
            l1.get(&s, "key-1", 1000).is_none(),
            "the replaced answer must not survive a fenced write"
        );
        // The next lookup reads the table and serves the fresh body.
        assert!(l1.get(&other, "key-9", 1000).is_some());
    }

    #[test]
    fn a_trimming_write_fenced_by_an_unrelated_invalidation_evicts_its_scope() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let other = scope(Share::Key, "k2");
        let gen = l1.generation();
        assert!(l1.put(&s, "key-1", stored("one"), 2000, gen));
        assert!(l1.put(&other, "key-9", stored("nine"), 2000, gen));

        let stale = l1.generation();
        assert!(l1.apply_write(&other, "key-8", stored("eight"), 2000, stale, false));
        // The trim removed rows from `s`'s scope, so the whole scope goes even
        // though the unrelated write moved the generation.
        assert!(!l1.apply_write(&s, "key-2", stored("two"), 2000, stale, true));
        assert!(l1.get(&s, "key-1", 1000).is_none());
        assert!(l1.get(&s, "key-2", 1000).is_none());
        // The unrelated scope keeps what it has.
        assert!(l1.get(&other, "key-9", 1000).is_some());
    }

    #[test]
    fn the_byte_budget_bounds_l1_however_large_the_answers_are() {
        // One answer is small; the budget only fits a handful of them. The
        // entry bound alone would hold hundreds here.
        let answer = |text: &str| Stored {
            body: json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]}),
            tokens_in: 1,
            tokens_out: 1,
            cost: 0.0,
        };
        let one = body_bytes(&answer("x"));
        let l1 = ResponseCacheL1::new(1_000, one * 3);
        let s = scope(Share::Key, "k1");
        for i in 0..10 {
            let gen = l1.generation();
            assert!(l1.put(&s, &format!("key-{i}"), answer("x"), 2000, gen));
        }
        assert!(
            l1.len() <= 3,
            "the byte budget bounds L1, got {} entries",
            l1.len()
        );
        assert!(l1.bytes() <= one * 3);
        // The newest survives, the oldest went first.
        assert!(l1.get(&s, "key-9", 1000).is_some());
        assert!(l1.get(&s, "key-0", 1000).is_none());
        // An entry larger than the whole budget is still stored, alone: a
        // cache that refused it would never serve it, and the eviction loop
        // stops at an empty map rather than spinning.
        let gen = l1.generation();
        assert!(l1.put(&s, "huge", answer(&"y".repeat(one * 2)), 2000, gen));
        assert_eq!(l1.len(), 1);
    }

    #[test]
    fn an_expired_entry_is_dropped_on_read() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let gen = l1.generation();
        assert!(l1.put(&s, "key-1", stored("one"), 2000, gen));
        assert!(l1.get(&s, "key-1", 2000).is_none());
        assert_eq!(l1.len(), 0, "the expired entry gives its slot back");
        assert_eq!(l1.bytes(), 0);
    }

    #[test]
    fn a_scope_purge_leaves_the_other_scopes_of_the_team_alone() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let team_scope = scope(Share::Team, "team-a");
        let key_scope = scope(Share::Key, "lineage-1");
        let gen = l1.generation();
        assert!(l1.put(&team_scope, "a", stored("a"), 2000, gen));
        assert!(l1.put(&key_scope, "b", stored("b"), 2000, gen));
        // A trim of the team's shared scope broadcasts exactly that scope.
        l1.apply_peer_invalidation(Some(&ResponseCacheL1::scope_purge_payload(
            "team-a",
            Share::Team.as_str(),
            "team-a",
        )));
        assert!(l1.get(&team_scope, "a", 1000).is_none());
        assert!(
            l1.get(&key_scope, "b", 1000).is_some(),
            "an unrelated key scope of the team must survive a scope purge"
        );
        // A key purge is still keyed by lineage.
        l1.apply_peer_invalidation(Some(&ResponseCacheL1::key_purge_payload(
            "team-a",
            "lineage-1",
        )));
        assert!(l1.get(&key_scope, "b", 1000).is_none());
    }

    #[tokio::test]
    async fn a_cancelled_write_evicts_the_answer_it_replaced() {
        // What the Drop guard exists for: a write future cancelled after its
        // commit leaves the row replaced but L1 holding the old body.
        let c = Cipher::from_master("drop-guard-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let answer = |text: &str| {
            json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]})
        };
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-1",
            &answer("one"),
            1,
            1,
            0.0,
            1000,
        )
        .await
        .unwrap();
        assert_eq!(answer_text(&l1.get(&s, "key-1", 1001).unwrap().body), "one");

        // A write future that is dropped before it can publish: the guard is
        // armed before the transaction opens, so dropping it evicts the key.
        let guard = DropKey::new(&l1, "team-a", "key-1");
        drop(guard);
        assert!(
            l1.get(&s, "key-1", 1001).is_none(),
            "a cancelled write must not leave the replaced answer in L1"
        );
        // A disarmed guard (the normal path, where `apply_write` ran) does
        // nothing on drop.
        let gen = l1.generation();
        assert!(l1.put(&s, "key-1", stored("fresh"), 5000, gen));
        let guard = DropKey::new(&l1, "team-a", "key-1");
        guard.disarm();
        assert_eq!(
            answer_text(&l1.get(&s, "key-1", 1001).unwrap().body),
            "fresh"
        );
    }

    #[test]
    fn peer_payloads_evict_exactly_what_they_name() {
        let l1 = ResponseCacheL1::new(16, L1_MAX_BYTES);
        let key_scope = scope(Share::Key, "lineage-1");
        let team_scope = scope(Share::Team, "team-a");
        let gen = l1.generation();
        l1.put(&key_scope, "a", stored("a"), 2000, gen);
        l1.put(&team_scope, "b", stored("b"), 2000, gen);

        // One replaced row: only that row goes.
        l1.apply_peer_invalidation(Some(&ResponseCacheL1::row_purge_payload("team-a", "a")));
        assert!(l1.get(&key_scope, "a", 1000).is_none());
        assert!(l1.get(&team_scope, "b", 1000).is_some());

        // A key purge, a team purge, then a full clear.
        let gen = l1.generation();
        l1.put(&key_scope, "a", stored("a"), 2000, gen);
        l1.apply_peer_invalidation(Some(&ResponseCacheL1::key_purge_payload(
            "team-a",
            "lineage-1",
        )));
        assert!(l1.get(&key_scope, "a", 1000).is_none());
        assert!(l1.get(&team_scope, "b", 1000).is_some());

        l1.apply_peer_invalidation(Some(&ResponseCacheL1::team_purge_payload("team-a")));
        assert!(l1.is_empty());

        // A dropped listener connection and an unreadable payload both clear.
        let gen = l1.generation();
        l1.put(&key_scope, "a", stored("a"), 2000, gen);
        l1.apply_peer_invalidation(None);
        assert!(l1.is_empty());
        let gen = l1.generation();
        l1.put(&key_scope, "a", stored("a"), 2000, gen);
        l1.apply_peer_invalidation(Some("not json"));
        assert!(l1.is_empty());
        // A payload without a team is not trusted either.
        let gen = l1.generation();
        l1.put(&key_scope, "a", stored("a"), 2000, gen);
        l1.apply_peer_invalidation(Some(r#"{"key":"a"}"#));
        assert!(l1.is_empty());
    }

    #[tokio::test]
    async fn l1_serves_a_repeat_without_touching_the_database() {
        let c = Cipher::from_master("l1-test-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let answer = json!({"choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": "one"}}]});
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-1",
            &answer,
            10,
            5,
            0.25,
            1000,
        )
        .await
        .unwrap();
        // Delete the row behind L1's back, without telling L1. A lookup that
        // went to the database would now miss; a read-through cache answers
        // from L1, which is the property this pins.
        let mut tx = dbx::begin(&db).await.unwrap();
        purge_key(&mut tx, "team-a", "k1").await.unwrap();
        tx.commit().await.unwrap();
        let hit = lookup_with_l1(&db, Some(&l1), &c, &s, "key-1", 1001)
            .await
            .unwrap()
            .expect("L1 answers without consulting the table");
        assert_eq!(answer_text(&hit.body), "one");
        // Once L1 is told, the same lookup misses.
        l1.purge_key("team-a", "k1");
        assert!(lookup_with_l1(&db, Some(&l1), &c, &s, "key-1", 1001)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_purge_during_a_lookup_never_reaches_l1() {
        let c = Cipher::from_master("fence-test-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1");
        let answer = json!({"choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": "one"}}]});
        store(&db, &c, &s, "m", "key-1", &answer, 1, 1, 0.0, 1000)
            .await
            .unwrap();

        // Reproduce the race the fence exists for: the generation is read,
        // the row is deleted, and only then does the read finish and try to
        // publish what it saw.
        let generation = l1.generation();
        let mut tx = dbx::begin(&db).await.unwrap();
        purge_key(&mut tx, "team-a", "k1").await.unwrap();
        tx.commit().await.unwrap();
        l1.purge_key("team-a", "k1");
        assert!(!l1.put(&s, "key-1", stored("deleted"), 5000, generation));
        assert!(l1.get(&s, "key-1", 1001).is_none());
        // And the next lookup genuinely misses.
        assert!(lookup_with_l1(&db, Some(&l1), &c, &s, "key-1", 1001)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_write_that_trims_tells_the_peers() {
        // The event is queued inside the transaction; on SQLite `notify` is a
        // no-op, so what this pins is the local half: after a trimming write
        // L1 holds nothing the table no longer has, and the survivors are read
        // back through the table.
        let c = Cipher::from_master("trim-test-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::new(8, L1_MAX_BYTES);
        let s = scope(Share::Key, "k1"); // max_entries = 2
        let answer = |text: &str| {
            json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]})
        };
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-1",
            &answer("one"),
            1,
            1,
            0.0,
            1000,
        )
        .await
        .unwrap();
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-2",
            &answer("two"),
            1,
            1,
            0.0,
            1010,
        )
        .await
        .unwrap();
        store_with_l1(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-3",
            &answer("three"),
            1,
            1,
            0.0,
            1020,
        )
        .await
        .unwrap();
        // The trim dropped key-1 from the table, and L1 dropped the whole
        // scope with it: it cannot tell which rows the trim removed, so it
        // gives up every entry rather than risk serving a deleted one.
        assert!(l1.get(&s, "key-1", 1030).is_none());
        assert!(l1.get(&s, "key-2", 1030).is_none());
        assert_eq!(
            answer_text(&l1.get(&s, "key-3", 1030).unwrap().body),
            "three"
        );
        // The survivor is still in the table, so the next lookup refills it.
        let hit = lookup_with_l1(&db, Some(&l1), &c, &s, "key-2", 1030)
            .await
            .unwrap()
            .expect("key-2 survives the trim");
        assert_eq!(answer_text(&hit.body), "two");
        assert!(l1.get(&s, "key-2", 1030).is_some());
        // And the trimmed row stays gone on both sides.
        assert!(lookup_with_l1(&db, Some(&l1), &c, &s, "key-1", 1030)
            .await
            .unwrap()
            .is_none());
        assert!(l1.get(&s, "key-1", 1030).is_none());
    }
}
