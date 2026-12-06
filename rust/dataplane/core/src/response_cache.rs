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

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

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

/// Maximum entries held in the process-local L1 cache per gateway instance.
pub const L1_MAX_ENTRIES: usize = 4_096;

/// Maximum candidate rows scanned from the database when warming a cold
/// semantic partition.
pub const SEMANTIC_SCAN_LIMIT: i64 = 500;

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
    let mut canonical = String::new();
    write_canonical_filtered(object, IGNORED_FIELDS, &mut canonical);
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

/// Canonical JSON for a top-level object with `ignored` fields skipped,
/// without cloning the underlying `Value` tree.
fn write_canonical_filtered(
    map: &serde_json::Map<String, Value>,
    ignored: &[&str],
    out: &mut String,
) {
    let mut keys: Vec<&String> = map
        .keys()
        .filter(|k| !ignored.contains(&k.as_str()))
        .collect();
    keys.sort();
    out.push('{');
    for (i, key) in keys.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(key).expect("string serializes"));
        out.push(':');
        write_canonical(&map[key], out);
    }
    out.push('}');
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
                out.push_str(&serde_json::to_string(key).expect("string serializes"));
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

/// Extracted semantic-cache input for a chat request: a hard-partitioned
/// `context_hash` (everything except the final user message) and the final
/// user message text to embed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticInput {
    pub context_hash: String,
    pub query_text: String,
}

/// Extract the semantic-cache partition and query text for a chat request, or
/// `None` when semantic caching does not apply (not enabled on policy, tools
/// present, temperature above policy ceiling, multimodal or non-user last
/// message, or query text empty / exceeding `max_embed_chars`).
pub fn extract_semantic_input(
    scope: &Scope,
    model: &str,
    routing: &str,
    payload: &Value,
) -> Option<SemanticInput> {
    let semantic = scope.body.semantic.as_ref()?;
    let object = payload.as_object()?;
    if object
        .get("n")
        .and_then(Value::as_i64)
        .is_some_and(|n| n != 1)
    {
        return None;
    }
    // Tool-calling requests are sensitive to exact schemas and state; skip
    // semantic matching.
    let has_tools = object
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || object
            .get("functions")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        || object
            .get("tool_choice")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some("none"));
    if has_tools {
        return None;
    }
    if let Some(temp) = object.get("temperature").and_then(Value::as_f64) {
        if !temp.is_finite() || temp > semantic.max_temperature {
            return None;
        }
    }
    let messages = object.get("messages")?.as_array()?;
    let (last, prefix) = messages.split_last()?;
    let last_obj = last.as_object()?;
    if last_obj.get("role").and_then(Value::as_str) != Some("user") {
        return None;
    }
    let query_text = extract_plain_user_text(last_obj.get("content")?)?;
    let trimmed = query_text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > semantic.max_embed_chars {
        return None;
    }

    // Hard-partition everything except the final user message so two requests
    // with different system prompts, prior turns, models, routing, or
    // generation parameters can never cross-hit semantically.
    let mut params_canonical = String::new();
    const SEMANTIC_IGNORED: &[&str] = &["stream", "stream_options", "user", "store", "messages"];
    write_canonical_filtered(object, SEMANTIC_IGNORED, &mut params_canonical);

    let mut prefix_canonical = String::new();
    prefix_canonical.push('[');
    for (i, msg) in prefix.iter().enumerate() {
        if i > 0 {
            prefix_canonical.push(',');
        }
        write_canonical(msg, &mut prefix_canonical);
    }
    prefix_canonical.push(']');

    let mut hasher = Sha256::new();
    for part in [
        "einfachllm-semantic-context-v1",
        &scope.team_id,
        scope.share.as_str(),
        &scope.scope_id,
        model,
        routing,
        &semantic.embedding_model,
        &params_canonical,
        &prefix_canonical,
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    Some(SemanticInput {
        context_hash: hex::encode(hasher.finalize()),
        query_text: trimmed.to_owned(),
    })
}

/// Extract plain text from a user message's `content` (either a JSON string or
/// an array of `{"type": "text", "text": "..."}` parts). Returns `None` if any
/// non-text / multimodal part is present.
fn extract_plain_user_text(content: &Value) -> Option<String> {
    match content {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let mut out = String::new();
            for part in parts {
                let obj = part.as_object()?;
                if obj.get("type").and_then(Value::as_str) != Some("text") {
                    return None;
                }
                let text = obj.get("text").and_then(Value::as_str)?;
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
            Some(out)
        }
        _ => None,
    }
}

/// L2-normalize an embedding vector so cosine similarity reduces to a dot
/// product. Returns `None` on empty, non-finite, or zero-norm vectors.
pub fn normalize_l2(raw: &[f32]) -> Option<Vec<f32>> {
    if raw.is_empty() {
        return None;
    }
    let mut sum_sq: f64 = 0.0;
    for &v in raw {
        if !v.is_finite() {
            return None;
        }
        let d = f64::from(v);
        sum_sq += d * d;
    }
    let norm = sum_sq.sqrt();
    if norm <= f64::EPSILON || !norm.is_finite() {
        return None;
    }
    let inv = (1.0 / norm) as f32;
    Some(raw.iter().map(|&v| v * inv).collect())
}

/// Cosine similarity between two L2-normalized vectors. Returns `0.0` if
/// dimensions differ or are empty.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

/// Encrypt a normalized `f32` embedding vector for storage at rest, bound to
/// its `context_hash` via AES-256-GCM AAD.
pub fn seal_embedding(cipher: &Cipher, context_hash: &str, vec: &[f32]) -> String {
    let mut bytes = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    cipher.seal(context_hash, &bytes)
}

/// Decrypt an embedding vector sealed with [`seal_embedding`].
pub fn open_embedding(cipher: &Cipher, context_hash: &str, sealed: &str) -> Option<Vec<f32>> {
    let bytes = cipher.open(context_hash, sealed)?;
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let vec: Vec<f32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&chunk| f32::from_le_bytes(chunk))
        .collect();
    if vec.iter().all(|v| v.is_finite()) {
        Some(vec)
    } else {
        None
    }
}

/// A semantic cache hit with its cosine similarity score.
#[derive(Clone, Debug, PartialEq)]
pub struct SemanticHit {
    pub stored: Stored,
    pub similarity: f32,
    pub cache_key: String,
}

#[derive(Clone)]
struct L1Entry {
    team_id: String,
    scope_kind: String,
    scope_id: String,
    expires_at: i64,
    stored: Stored,
    context_hash: Option<String>,
    embedding: Option<Vec<f32>>,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct SemanticPartitionKey {
    team_id: String,
    scope_kind: String,
    scope_id: String,
    context_hash: String,
}

#[derive(Default)]
struct L1Inner {
    /// Exact entries keyed by `cache_key`.
    exact: HashMap<String, L1Entry>,
    /// FIFO insertion order for bounded eviction.
    order: VecDeque<String>,
    /// Partition index: `(team_id, scope_kind, scope_id, context_hash) -> Vec<cache_key>`.
    semantic_index: HashMap<SemanticPartitionKey, Vec<String>>,
    /// Partitions that have already been warmed from the database.
    warmed_partitions: std::collections::HashSet<SemanticPartitionKey>,
}

/// Bounded in-memory L1 cache for exact responses and semantic vector
/// partitions. Sits in front of the SQLite/PostgreSQL L2 table to serve hot
/// exact hits in sub-millisecond time and run semantic cosine scans without
/// hitting the database on every request.
pub struct ResponseCacheL1 {
    max_entries: usize,
    inner: Mutex<L1Inner>,
}

impl Default for ResponseCacheL1 {
    fn default() -> Self {
        Self::new(L1_MAX_ENTRIES)
    }
}

impl ResponseCacheL1 {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            inner: Mutex::new(L1Inner::default()),
        }
    }

    pub fn get_exact(&self, scope: &Scope, key: &str, now: i64) -> Option<Stored> {
        let guard = self.inner.lock().expect("response cache L1 lock");
        let entry = guard.exact.get(key)?;
        if entry.team_id != scope.team_id || entry.expires_at <= now {
            return None;
        }
        Some(entry.stored.clone())
    }

    pub fn put(
        &self,
        scope: &Scope,
        key: &str,
        stored: Stored,
        expires_at: i64,
        semantic: Option<(String, Vec<f32>)>,
    ) {
        let mut guard = self.inner.lock().expect("response cache L1 lock");
        Self::insert_locked(
            &mut guard,
            self.max_entries,
            scope,
            key,
            stored,
            expires_at,
            semantic,
        );
    }

    fn insert_locked(
        guard: &mut L1Inner,
        max_entries: usize,
        scope: &Scope,
        key: &str,
        stored: Stored,
        expires_at: i64,
        semantic: Option<(String, Vec<f32>)>,
    ) {
        // Remove previous semantic index pointer if overwriting the same key.
        if let Some(prev) = guard.exact.remove(key) {
            if let Some(ch) = prev.context_hash {
                let pkey = SemanticPartitionKey {
                    team_id: prev.team_id,
                    scope_kind: prev.scope_kind,
                    scope_id: prev.scope_id,
                    context_hash: ch,
                };
                if let Some(keys) = guard.semantic_index.get_mut(&pkey) {
                    keys.retain(|k| k != key);
                    if keys.is_empty() {
                        guard.semantic_index.remove(&pkey);
                    }
                }
            }
        }
        while guard.exact.len() >= max_entries {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            if let Some(evicted) = guard.exact.remove(&oldest) {
                if let Some(ch) = evicted.context_hash {
                    let pkey = SemanticPartitionKey {
                        team_id: evicted.team_id,
                        scope_kind: evicted.scope_kind,
                        scope_id: evicted.scope_id,
                        context_hash: ch,
                    };
                    if let Some(keys) = guard.semantic_index.get_mut(&pkey) {
                        keys.retain(|k| k != &oldest);
                        if keys.is_empty() {
                            guard.semantic_index.remove(&pkey);
                        }
                    }
                    // Partition is no longer complete in L1 after eviction.
                    guard.warmed_partitions.remove(&pkey);
                }
            }
        }

        let (context_hash, embedding) = match semantic {
            Some((ch, vec)) => (Some(ch), Some(vec)),
            None => (None, None),
        };
        if let Some(ch) = &context_hash {
            let pkey = SemanticPartitionKey {
                team_id: scope.team_id.clone(),
                scope_kind: scope.share.as_str().to_owned(),
                scope_id: scope.scope_id.clone(),
                context_hash: ch.clone(),
            };
            guard
                .semantic_index
                .entry(pkey)
                .or_default()
                .push(key.to_owned());
        }
        guard.exact.insert(
            key.to_owned(),
            L1Entry {
                team_id: scope.team_id.clone(),
                scope_kind: scope.share.as_str().to_owned(),
                scope_id: scope.scope_id.clone(),
                expires_at,
                stored,
                context_hash,
                embedding,
            },
        );
        guard.order.push_back(key.to_owned());
    }

    /// Search a warmed semantic partition in L1. Returns `None` if the
    /// partition has not been warmed from DB yet, or `Some(hit)` / `Some(None)`
    /// if the partition is warm.
    fn search_warmed_semantic(
        &self,
        scope: &Scope,
        context_hash: &str,
        query_vec: &[f32],
        threshold: f32,
        now: i64,
    ) -> Option<Option<SemanticHit>> {
        let guard = self.inner.lock().expect("response cache L1 lock");
        let pkey = SemanticPartitionKey {
            team_id: scope.team_id.clone(),
            scope_kind: scope.share.as_str().to_owned(),
            scope_id: scope.scope_id.clone(),
            context_hash: context_hash.to_owned(),
        };
        if !guard.warmed_partitions.contains(&pkey) {
            return None;
        }
        let Some(keys) = guard.semantic_index.get(&pkey) else {
            return Some(None);
        };
        let mut best: Option<SemanticHit> = None;
        for key in keys {
            let Some(entry) = guard.exact.get(key) else {
                continue;
            };
            if entry.team_id != scope.team_id || entry.expires_at <= now {
                continue;
            }
            let Some(vec) = entry.embedding.as_deref() else {
                continue;
            };
            let sim = cosine_similarity(query_vec, vec);
            if sim >= threshold && best.as_ref().is_none_or(|b| sim > b.similarity) {
                best = Some(SemanticHit {
                    stored: entry.stored.clone(),
                    similarity: sim,
                    cache_key: key.clone(),
                });
            }
        }
        Some(best)
    }

    fn mark_partition_warm(&self, scope: &Scope, context_hash: &str) {
        let mut guard = self.inner.lock().expect("response cache L1 lock");
        guard.warmed_partitions.insert(SemanticPartitionKey {
            team_id: scope.team_id.clone(),
            scope_kind: scope.share.as_str().to_owned(),
            scope_id: scope.scope_id.clone(),
            context_hash: context_hash.to_owned(),
        });
    }

    /// Drop every cached entry belonging to `team_id`.
    pub fn purge_team(&self, team_id: &str) {
        let mut guard = self.inner.lock().expect("response cache L1 lock");
        guard.exact.retain(|_, v| v.team_id != team_id);
        guard.semantic_index.retain(|k, _| k.team_id != team_id);
        guard.warmed_partitions.retain(|k| k.team_id != team_id);
        let exact = &guard.exact;
        let mut new_order = VecDeque::with_capacity(exact.len());
        for k in &guard.order {
            if exact.contains_key(k) {
                new_order.push_back(k.clone());
            }
        }
        guard.order = new_order;
    }

    /// Drop key-scoped (`share: key`) entries for `(team_id, lineage_id)`.
    pub fn purge_key(&self, team_id: &str, lineage_id: &str) {
        let mut guard = self.inner.lock().expect("response cache L1 lock");
        let kind = Share::Key.as_str();
        guard.exact.retain(|_, v| {
            !(v.team_id == team_id && v.scope_kind == kind && v.scope_id == lineage_id)
        });
        guard.semantic_index.retain(|k, _| {
            !(k.team_id == team_id && k.scope_kind == kind && k.scope_id == lineage_id)
        });
        guard.warmed_partitions.retain(|k| {
            !(k.team_id == team_id && k.scope_kind == kind && k.scope_id == lineage_id)
        });
        let exact = &guard.exact;
        let mut new_order = VecDeque::with_capacity(exact.len());
        for k in &guard.order {
            if exact.contains_key(k) {
                new_order.push_back(k.clone());
            }
        }
        guard.order = new_order;
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().expect("response cache L1 lock");
        guard.exact.clear();
        guard.order.clear();
        guard.semantic_index.clear();
        guard.warmed_partitions.clear();
    }

    /// Encode a peer-invalidation payload for a team purge.
    pub fn team_purge_payload(team_id: &str) -> String {
        serde_json::json!({"team": team_id}).to_string()
    }

    /// Encode a peer-invalidation payload for a key-scoped purge.
    pub fn key_purge_payload(team_id: &str, lineage_id: &str) -> String {
        serde_json::json!({"team": team_id, "lineage": lineage_id}).to_string()
    }

    /// React to a `response_cache.purge` event from a peer pod (`Some(json)`)
    /// or a dropped Postgres listener connection (`None` -> full clear).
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
        if let Some(lineage) = parsed.get("lineage").and_then(Value::as_str) {
            self.purge_key(team, lineage);
        } else {
            self.purge_team(team);
        }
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

/// Exact lookup with optional process-local L1 cache. Checks L1 first (sub-ms,
/// zero DB round-trip, zero AES-GCM decrypt), falling back to the database and
/// warming L1 on a database hit.
pub async fn lookup_with_l1(
    db: &Db,
    l1: Option<&ResponseCacheL1>,
    cipher: &Cipher,
    scope: &Scope,
    key: &str,
    now: i64,
) -> Result<Option<Stored>, sqlx::Error> {
    if let Some(l1) = l1 {
        if let Some(hit) = l1.get_exact(scope, key, now) {
            return Ok(Some(hit));
        }
    }
    let rows = dbx::all_rows_with(
        db,
        "SELECT body, tokens_in, tokens_out, cost, expires_at, context_hash, embedding \
         FROM response_cache \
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
    if let Some(l1) = l1 {
        let expires_at = row.opt_i64("expires_at").unwrap_or(now);
        let semantic = row
            .opt_string("context_hash")
            .zip(row.opt_string("embedding"))
            .and_then(|(ch, sealed)| open_embedding(cipher, &ch, &sealed).map(|v| (ch, v)));
        l1.put(scope, key, stored.clone(), expires_at, semantic);
    }
    Ok(Some(stored))
}

/// Semantic lookup within the hard-partitioned `(team_id, scope_kind, scope_id,
/// context_hash)` bucket. Searches the warmed L1 partition first; on a cold
/// partition, loads up to [`SEMANTIC_SCAN_LIMIT`] live rows from the database,
/// decrypts their embeddings, warms L1, and returns the highest-scoring match
/// at or above `threshold`.
#[allow(clippy::too_many_arguments)]
pub async fn lookup_semantic(
    db: &Db,
    l1: Option<&ResponseCacheL1>,
    cipher: &Cipher,
    scope: &Scope,
    context_hash: &str,
    query_vec: &[f32],
    threshold: f32,
    now: i64,
) -> Result<Option<SemanticHit>, sqlx::Error> {
    if query_vec.is_empty() {
        return Ok(None);
    }
    if let Some(l1) = l1 {
        if let Some(warm_result) =
            l1.search_warmed_semantic(scope, context_hash, query_vec, threshold, now)
        {
            return Ok(warm_result);
        }
    }
    let rows = dbx::all_rows_with(
        db,
        "SELECT cache_key, body, tokens_in, tokens_out, cost, expires_at, embedding \
         FROM response_cache \
         WHERE team_id = ? AND scope_kind = ? AND scope_id = ? \
           AND context_hash = ? AND embedding IS NOT NULL AND expires_at > ? \
         ORDER BY created_at DESC LIMIT ?",
        &[
            Val::str(&scope.team_id),
            Val::str(scope.share.as_str()),
            Val::str(&scope.scope_id),
            Val::str(context_hash),
            Val::OptI64(Some(now)),
            Val::OptI64(Some(SEMANTIC_SCAN_LIMIT)),
        ],
    )
    .await?;

    let mut best: Option<SemanticHit> = None;
    for row in rows {
        let key = row.string_("cache_key");
        let Some(sealed_emb) = row.opt_string("embedding") else {
            continue;
        };
        let Some(vec) = open_embedding(cipher, context_hash, &sealed_emb) else {
            continue;
        };
        let Some(body) = cipher
            .open(&key, &row.string_("body"))
            .and_then(|plain| serde_json::from_slice::<Value>(&plain).ok())
        else {
            continue;
        };
        let stored = Stored {
            body,
            tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
            tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
            cost: row.opt_f64("cost").unwrap_or(0.0),
        };
        let sim = cosine_similarity(query_vec, &vec);
        if let Some(l1) = l1 {
            let expires_at = row.opt_i64("expires_at").unwrap_or(now);
            l1.put(
                scope,
                &key,
                stored.clone(),
                expires_at,
                Some((context_hash.to_owned(), vec)),
            );
        }
        if sim >= threshold && best.as_ref().is_none_or(|b| sim > b.similarity) {
            best = Some(SemanticHit {
                stored,
                similarity: sim,
                cache_key: key,
            });
        }
    }
    if let Some(l1) = l1 {
        l1.mark_partition_warm(scope, context_hash);
    }
    Ok(best)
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
    store_with_semantic(
        db, None, cipher, scope, model, key, body, tokens_in, tokens_out, cost, now, None,
    )
    .await
}

/// Store an answer under `key` with optional semantic metadata
/// `(context_hash, normalized_embedding)` and warm the optional L1 cache.
#[allow(clippy::too_many_arguments)]
pub async fn store_with_semantic(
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
    semantic: Option<(&str, &[f32])>,
) -> Result<(), StoreError> {
    let plain = serde_json::to_vec(body).expect("a JSON value serializes");
    if plain.len() > MAX_STORED_BYTES {
        return Err(StoreError::TooLarge);
    }
    let sealed = cipher.seal(key, &plain);
    let (context_hash_opt, sealed_embedding_opt) = match semantic {
        Some((ch, vec)) if !vec.is_empty() => {
            (Some(ch.to_owned()), Some(seal_embedding(cipher, ch, vec)))
        }
        _ => (None, None),
    };
    let expires_at = now.saturating_add(scope.body.ttl_seconds);
    let kind = scope.share.as_str();
    let mut tx = dbx::begin(db).await?;
    tx.execute(
        "INSERT INTO response_cache (cache_key, team_id, scope_kind, scope_id, model, policy, \
         body, tokens_in, tokens_out, cost, created_at, expires_at, context_hash, embedding) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (cache_key) DO UPDATE SET body = excluded.body, \
         policy = excluded.policy, tokens_in = excluded.tokens_in, \
         tokens_out = excluded.tokens_out, cost = excluded.cost, \
         created_at = excluded.created_at, expires_at = excluded.expires_at, \
         context_hash = COALESCE(excluded.context_hash, response_cache.context_hash), \
         embedding = COALESCE(excluded.embedding, response_cache.embedding)",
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
            Val::OptI64(Some(expires_at)),
            Val::opt_str(context_hash_opt),
            Val::opt_str(sealed_embedding_opt),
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
    let mut trimmed = false;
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
        let deleted = tx.execute(&sql, &params).await?;
        trimmed = deleted > 0;
    }
    tx.commit().await?;
    if let Some(l1) = l1 {
        if trimmed {
            // Rows were evicted from this scope in DB; drop stale L1 entries
            // for the scope before inserting the fresh row so L1 never serves
            // an evicted entry.
            match scope.share {
                Share::Key => l1.purge_key(&scope.team_id, &scope.scope_id),
                Share::Team => l1.purge_team(&scope.team_id),
            }
        }
        l1.put(
            scope,
            key,
            Stored {
                body: body.clone(),
                tokens_in,
                tokens_out,
                cost,
            },
            expires_at,
            semantic.map(|(ch, v)| (ch.to_owned(), v.to_vec())),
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
                semantic: None,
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
                semantic: None,
            },
        );
        policies.insert(
            "shared".to_owned(),
            CacheBody {
                ttl_seconds: 60,
                max_entries: 10,
                share: Share::Team,
                semantic: None,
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

    fn semantic_scope(share: Share, scope_id: &str) -> Scope {
        Scope {
            team_id: "team-a".to_owned(),
            share,
            scope_id: scope_id.to_owned(),
            policy: "faq-semantic".to_owned(),
            body: CacheBody {
                ttl_seconds: 3600,
                max_entries: 10,
                share,
                semantic: Some(crate::policy::cache::SemanticCacheConfig {
                    embedding_model: "embed-eu".to_owned(),
                    similarity_threshold: 0.92,
                    max_embed_chars: 200,
                    max_temperature: 0.3,
                }),
            },
        }
    }

    #[test]
    fn semantic_input_partitions_context_and_enforces_safety_guards() {
        let s = semantic_scope(Share::Team, "team-a");
        let a = extract_semantic_input(&s, "m", "route", &chat("How do I reset my password?"))
            .expect("eligible");
        let b = extract_semantic_input(
            &s,
            "m",
            "route",
            &chat("I forgot my password, how to reset?"),
        )
        .expect("eligible");
        // Same system prompt, model, routing, and params -> identical context_hash.
        assert_eq!(a.context_hash, b.context_hash);
        assert_eq!(a.query_text, "How do I reset my password?");

        // Different system prompt -> different context_hash (never cross-hits).
        let mut diff_sys = chat("How do I reset my password?");
        diff_sys["messages"][0]["content"] = json!("Answer in German.");
        let c = extract_semantic_input(&s, "m", "route", &diff_sys).unwrap();
        assert_ne!(a.context_hash, c.context_hash);

        // Different temperature (within ceiling) -> different context_hash.
        let mut temp_ok = chat("How do I reset my password?");
        temp_ok["temperature"] = json!(0.2);
        let d = extract_semantic_input(&s, "m", "route", &temp_ok).unwrap();
        assert_ne!(a.context_hash, d.context_hash);

        // Temperature above ceiling -> ineligible.
        let mut temp_high = chat("How do I reset my password?");
        temp_high["temperature"] = json!(0.8);
        assert!(extract_semantic_input(&s, "m", "route", &temp_high).is_none());

        // Tools present -> ineligible.
        let mut with_tools = chat("How do I reset my password?");
        with_tools["tools"] = json!([{"type": "function", "function": {"name": "reset"}}]);
        assert!(extract_semantic_input(&s, "m", "route", &with_tools).is_none());

        // Over max_embed_chars -> ineligible (guards against RAG dilution).
        let long_query = "x".repeat(201);
        assert!(extract_semantic_input(&s, "m", "route", &chat(&long_query)).is_none());

        // Exact-only policy -> ineligible.
        assert!(
            extract_semantic_input(&scope(Share::Key, "k1"), "m", "route", &chat("hi")).is_none()
        );
    }

    #[test]
    fn embedding_normalization_similarity_and_aead_binding() {
        let a = normalize_l2(&[3.0, 4.0, 0.0]).unwrap();
        assert!((cosine_similarity(&a, &a) - 1.0).abs() < 1e-6);
        let b = normalize_l2(&[0.0, 0.0, 5.0]).unwrap();
        assert!(cosine_similarity(&a, &b).abs() < 1e-6);
        assert!(normalize_l2(&[0.0, 0.0]).is_none());
        assert!(normalize_l2(&[f32::NAN, 1.0]).is_none());

        let cipher = Cipher::from_master("semantic-test-master").unwrap();
        let sealed = seal_embedding(&cipher, "ctx-1", &a);
        let opened = open_embedding(&cipher, "ctx-1", &sealed).unwrap();
        assert!((cosine_similarity(&a, &opened) - 1.0).abs() < 1e-6);
        // Bound to context_hash AAD: cannot open under another context.
        assert!(open_embedding(&cipher, "ctx-2", &sealed).is_none());
    }

    #[tokio::test]
    async fn semantic_lookup_warm_cold_threshold_isolation_and_purge() {
        let c = Cipher::from_master("semantic-e2e-master").unwrap();
        let db = sqlite().await;
        let l1 = ResponseCacheL1::new(64);
        let s = semantic_scope(Share::Team, "team-a");
        let answer = |text: &str| {
            json!({"choices": [{"finish_reason": "stop",
                "message": {"role": "assistant", "content": text}}]})
        };
        let v_pw = normalize_l2(&[0.95, 0.30, 0.05]).unwrap();
        let v_pw_paraphrase = normalize_l2(&[0.94, 0.33, 0.06]).unwrap();
        let v_unrelated = normalize_l2(&[0.05, 0.10, 0.99]).unwrap();

        store_with_semantic(
            &db,
            Some(&l1),
            &c,
            &s,
            "m",
            "key-pw",
            &answer("Click Forgot Password."),
            40,
            12,
            0.002,
            1000,
            Some(("ctx-a", &v_pw)),
        )
        .await
        .unwrap();

        // Exact L1 hit works without hitting DB.
        let exact = lookup_with_l1(&db, Some(&l1), &c, &s, "key-pw", 1005)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer_text(&exact.body), "Click Forgot Password.");

        // Semantic lookup on cold partition warms L1 from DB and hits paraphrase.
        let hit = lookup_semantic(
            &db,
            Some(&l1),
            &c,
            &s,
            "ctx-a",
            &v_pw_paraphrase,
            0.92,
            1005,
        )
        .await
        .unwrap()
        .expect("paraphrase should hit");
        assert_eq!(answer_text(&hit.stored.body), "Click Forgot Password.");
        assert!(hit.similarity > 0.99);

        // Second lookup hits warmed L1 directly.
        let hit_l1 = lookup_semantic(
            &db,
            Some(&l1),
            &c,
            &s,
            "ctx-a",
            &v_pw_paraphrase,
            0.92,
            1006,
        )
        .await
        .unwrap()
        .expect("warm L1 should hit");
        assert_eq!(hit_l1.cache_key, "key-pw");

        // Unrelated query misses.
        assert!(
            lookup_semantic(&db, Some(&l1), &c, &s, "ctx-a", &v_unrelated, 0.92, 1006)
                .await
                .unwrap()
                .is_none()
        );

        // Different context_hash misses even with identical vector.
        assert!(
            lookup_semantic(&db, Some(&l1), &c, &s, "ctx-other", &v_pw, 0.92, 1006)
                .await
                .unwrap()
                .is_none()
        );

        // Another team never reads it.
        let mut other_team = s.clone();
        other_team.team_id = "team-b".to_owned();
        other_team.scope_id = "team-b".to_owned();
        assert!(
            lookup_semantic(&db, Some(&l1), &c, &other_team, "ctx-a", &v_pw, 0.92, 1006)
                .await
                .unwrap()
                .is_none()
        );

        // Purge removes from both DB and L1.
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(purge_team(&mut tx, "team-a").await.unwrap(), 1);
        tx.commit().await.unwrap();
        l1.purge_team("team-a");
        assert!(lookup_with_l1(&db, Some(&l1), &c, &s, "key-pw", 1007)
            .await
            .unwrap()
            .is_none());
        assert!(
            lookup_semantic(&db, Some(&l1), &c, &s, "ctx-a", &v_pw, 0.92, 1007)
                .await
                .unwrap()
                .is_none()
        );
    }
}
