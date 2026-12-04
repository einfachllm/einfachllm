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

use std::collections::HashMap;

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
    let rows = dbx::all_rows_with(
        db,
        "SELECT body, tokens_in, tokens_out, cost FROM response_cache \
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
    Ok(Some(Stored {
        body,
        tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
        tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
        cost: row.opt_f64("cost").unwrap_or(0.0),
    }))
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
    let plain = serde_json::to_vec(body).expect("a JSON value serializes");
    if plain.len() > MAX_STORED_BYTES {
        return Err(StoreError::TooLarge);
    }
    let sealed = cipher.seal(key, &plain);
    let kind = scope.share.as_str();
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
}
