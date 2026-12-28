//! Which team a provider-held Responses object belongs to.
//!
//! A native target keeps the state of `/v1/responses` at the provider, under
//! the one account all teams share. The provider serves any id of that account,
//! so the gateway remembers which team it handed an id to: a request that names
//! another team's response or stored item is refused before it leaves.
//!
//! - **What is stored.** SHA-256 of the id, the team, an expiry. No content.
//! - **Unknown ids are relayed.** An id from before this table existed, from
//!   outside the gateway, or whose row could not be written is the provider's
//!   to judge; only an id known to be another team's is refused.
//! - **An id may have several owners.** A self-hosted server that hands out the
//!   same id twice must not lock out the second team, and nobody can choose the
//!   id a provider gives them.
//! - **Written in batches off the request path**, like the other sinks.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::auth::Db;
use crate::dbx::{self, Val};

/// How long an id stays known. OpenAI keeps a stored response for at least 30
/// days.
pub const TTL_SECONDS: i64 = 35 * 24 * 3600;

const QUEUE_CAPACITY: usize = 10_000;
const FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const FLUSH_RETRIES: usize = 3;
/// Rows of one INSERT and ids of one lookup, below every engine's bind limit.
const CHUNK: usize = 200;

fn id_hash(id: &str) -> String {
    hex::encode(Sha256::digest(id.as_bytes()))
}

/// The ids a provider's response object made referable: its own and those of
/// its output items. Empty when the provider says it stored nothing.
pub fn ids_of(response: &Value) -> Vec<String> {
    if response.get("store").and_then(Value::as_bool) == Some(false) {
        return Vec::new();
    }
    let items = response
        .get("output")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    std::iter::once(response)
        .chain(items)
        .filter_map(|object| object.get("id")?.as_str())
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The ids a request asks the provider to resolve from its own storage:
/// `previous_response_id`, and every input item that names an id without
/// carrying its content.
pub fn referenced_ids(payload: &Value) -> Vec<String> {
    let previous = payload.get("previous_response_id").and_then(Value::as_str);
    let items = payload
        .get("input")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| !carries_its_content(item))
        .filter_map(|item| item.get("id")?.as_str());
    let mut ids: Vec<String> = previous
        .into_iter()
        .chain(items)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn carries_its_content(item: &Value) -> bool {
    let has = |field: &str| item.get(field).is_some_and(|value| !value.is_null());
    match item.get("type").and_then(Value::as_str) {
        Some("message") => has("content"),
        Some("function_call") => has("arguments"),
        Some("custom_tool_call") => has("input"),
        Some("function_call_output" | "custom_tool_call_output") => has("output"),
        // `{"role", "content"}` is a message without its type; a bare id
        // without one is an item reference.
        None => has("content"),
        _ => has("encrypted_content") || has("result"),
    }
}

struct Record {
    team_id: String,
    ids: Vec<String>,
}

enum Msg {
    Record(Record),
    Drain(oneshot::Sender<()>),
}

/// The background writer.
pub struct ResponseOwners {
    tx: mpsc::Sender<Msg>,
    dropped: AtomicU64,
}

impl ResponseOwners {
    /// Remember that `team_id` was handed `ids`. Never blocks: a full queue
    /// drops the record, and its ids stay unknown.
    pub fn record(&self, team_id: &str, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let record = Record {
            team_id: team_id.to_owned(),
            ids,
        };
        if self.tx.try_send(Msg::Record(record)).is_err() {
            self.lost(1);
        }
    }

    fn lost(&self, count: u64) {
        let before = self.dropped.fetch_add(count, Ordering::Relaxed);
        if (before + count).ilog2() != before.max(1).ilog2() || before == 0 {
            eprintln!(
                "response owners: {} records lost so far; their ids are not checked",
                before + count
            );
        }
    }

    /// Write everything queued so far and wait for it (shutdown).
    pub async fn drain(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(Msg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }
}

pub fn start(db: Arc<Db>) -> Arc<ResponseOwners> {
    let (tx, mut rx) = mpsc::channel::<Msg>(QUEUE_CAPACITY);
    let owners = Arc::new(ResponseOwners {
        tx,
        dropped: AtomicU64::new(0),
    });
    let sink = Arc::clone(&owners);
    tokio::spawn(async move {
        let mut batch: Vec<Record> = Vec::new();
        let mut tick = tokio::time::interval(FLUSH_INTERVAL);
        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Some(Msg::Record(record)) => {
                        batch.push(record);
                        if batch.len() >= CHUNK {
                            flush(&db, &sink, &mut batch).await;
                        }
                    }
                    Some(Msg::Drain(ack)) => {
                        flush(&db, &sink, &mut batch).await;
                        let _ = ack.send(());
                    }
                    None => return,
                },
                _ = tick.tick() => flush(&db, &sink, &mut batch).await,
            }
        }
    });
    owners
}

async fn flush(db: &Db, sink: &ResponseOwners, batch: &mut Vec<Record>) {
    let records = std::mem::take(batch);
    if records.is_empty() {
        return;
    }
    let expires_at = chrono::Utc::now().timestamp() + TTL_SECONDS;
    for attempt in 1..=FLUSH_RETRIES {
        match write(db, &records, expires_at).await {
            Ok(()) => return,
            Err(err) if attempt < FLUSH_RETRIES => {
                eprintln!("response owners: write attempt {attempt} failed, retrying: {err}");
                tokio::time::sleep(FLUSH_INTERVAL * attempt as u32).await;
            }
            Err(err) => {
                eprintln!("response owners: write failed: {err}");
                sink.lost(records.len() as u64);
            }
        }
    }
}

async fn write(db: &Db, records: &[Record], expires_at: i64) -> Result<(), sqlx::Error> {
    // Sorted, so two pods writing the same ids lock them in one order.
    let mut rows: Vec<(String, &str)> = records
        .iter()
        .flat_map(|record| {
            record
                .ids
                .iter()
                .map(|id| (id_hash(id), record.team_id.as_str()))
        })
        .collect();
    rows.sort_unstable();
    rows.dedup();
    let mut tx = dbx::begin(db).await?;
    for chunk in rows.chunks(CHUNK) {
        let mut params = Vec::with_capacity(chunk.len() * 3);
        for (hash, team) in chunk {
            params.push(Val::str(hash));
            params.push(Val::str(*team));
            params.push(Val::OptI64(Some(expires_at)));
        }
        tx.execute(
            &format!(
                "INSERT INTO response_owners (id_hash, team_id, expires_at) VALUES {} \
                 ON CONFLICT (id_hash, team_id) DO UPDATE SET expires_at = excluded.expires_at",
                vec!["(?, ?, ?)"; chunk.len()].join(", ")
            ),
            &params,
        )
        .await?;
    }
    tx.commit().await
}

/// Whether one of `ids` is known to belong to other teams only.
pub async fn any_foreign(db: &Db, team_id: &str, ids: &[String]) -> Result<bool, sqlx::Error> {
    let hashes: Vec<String> = ids.iter().map(|id| id_hash(id)).collect();
    for chunk in hashes.chunks(CHUNK) {
        let params: Vec<Val> = chunk.iter().map(Val::str).collect();
        let rows = dbx::all_rows_with(
            db,
            &format!(
                "SELECT id_hash, team_id FROM response_owners WHERE id_hash IN ({})",
                vec!["?"; chunk.len()].join(", ")
            ),
            &params,
        )
        .await?;
        let (own, other): (Vec<_>, Vec<_>) = rows
            .iter()
            .map(|row| (row.string_("id_hash"), row.string_("team_id")))
            .partition(|(_, owner)| owner == team_id);
        let own: HashSet<String> = own.into_iter().map(|(hash, _)| hash).collect();
        if other.iter().any(|(hash, _)| !own.contains(hash)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Detach a deleted team's ids from its id inside the caller's transaction. The
/// provider still holds the responses, so the rows stay until they expire, but
/// a new team of the same id must not inherit them.
pub async fn retire_team(tx: &mut dbx::Tx, team_id: &str) -> Result<u64, sqlx::Error> {
    let retired = format!("deleted:{}", uuid::Uuid::new_v4());
    tx.execute(
        "UPDATE response_owners SET team_id = ? WHERE team_id = ?",
        &[Val::str(retired), Val::str(team_id)],
    )
    .await
}

/// Delete every expired row. Harmless on several pods.
pub async fn sweep_expired(db: &Db, now: i64) -> Result<u64, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let removed = tx
        .execute(
            "DELETE FROM response_owners WHERE expires_at <= ?",
            &[Val::OptI64(Some(now))],
        )
        .await?;
    tx.commit().await?;
    Ok(removed)
}

/// Start the periodic expiry sweep.
pub fn spawn_sweeper(db: Arc<Db>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(
            crate::response_state::SWEEP_INTERVAL_SECS,
        ));
        loop {
            tick.tick().await;
            if let Err(err) = sweep_expired(&db, chrono::Utc::now().timestamp()).await {
                eprintln!("response owners sweep failed: {err}");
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
        db
    }

    fn record(team: &str, ids: &[&str]) -> Record {
        Record {
            team_id: team.to_owned(),
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    async fn foreign(db: &Db, team: &str, id: &str) -> bool {
        any_foreign(db, team, &[id.to_owned()]).await.unwrap()
    }

    #[tokio::test]
    async fn only_an_id_known_to_be_another_teams_is_foreign() {
        let db = sqlite().await;
        write(
            &db,
            &[
                record("a", &["resp_a", "twice"]),
                record("b", &["twice", "resp_b"]),
            ],
            100,
        )
        .await
        .unwrap();
        assert!(!foreign(&db, "a", "resp_a").await);
        assert!(foreign(&db, "b", "resp_a").await);
        assert!(!foreign(&db, "b", "unknown").await);
        assert!(!foreign(&db, "a", "twice").await);
        assert!(!foreign(&db, "b", "twice").await);
        assert!(foreign(&db, "c", "twice").await);
        let mut many: Vec<String> = (0..CHUNK).map(|n| format!("unknown-{n}")).collect();
        many.push("resp_a".to_owned());
        assert!(any_foreign(&db, "b", &many).await.unwrap());

        // Written again: kept longer, never twice.
        write(&db, &[record("a", &["resp_a"])], 200).await.unwrap();
        assert_eq!(sweep_expired(&db, 100).await.unwrap(), 3);
        assert!(foreign(&db, "b", "resp_a").await);
    }

    #[tokio::test]
    async fn a_new_team_of_the_same_id_inherits_nothing() {
        let db = sqlite().await;
        write(&db, &[record("a", &["resp_a"])], 100).await.unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        assert_eq!(retire_team(&mut tx, "a").await.unwrap(), 1);
        tx.commit().await.unwrap();
        assert!(foreign(&db, "a", "resp_a").await);
    }

    #[tokio::test]
    async fn drain_writes_what_is_queued() {
        let db = Arc::new(sqlite().await);
        let owners = start(Arc::clone(&db));
        owners.record("a", vec!["resp_a".to_owned()]);
        owners.drain().await;
        assert!(foreign(&db, "b", "resp_a").await);
    }

    #[test]
    fn a_response_names_itself_and_its_items_unless_not_stored() {
        let mut response = json!({"id": "resp_1", "output": [
            {"type": "reasoning", "id": "rs_1"}, {"type": "message", "id": "msg_1"}, {}
        ]});
        assert_eq!(ids_of(&response), ["resp_1", "rs_1", "msg_1"]);
        response["store"] = json!(true);
        assert_eq!(ids_of(&response).len(), 3);
        response["store"] = json!(false);
        assert!(ids_of(&response).is_empty());
    }

    #[test]
    fn only_items_the_provider_must_look_up_are_references() {
        let payload = json!({"previous_response_id": "resp_1", "input": [
            {"type": "item_reference", "id": "ref"},
            {"id": "untyped"},
            {"type": "reasoning", "id": "rs", "summary": []},
            {"type": "image_generation_call", "id": "ig"},
            {"type": "message", "id": "hollow"},
            {"type": "message", "id": "m", "role": "assistant", "content": []},
            {"id": "m2", "role": "user", "content": "hi"},
            {"type": "function_call", "id": "f", "arguments": "{}"},
            {"type": "function_call_output", "id": "fo", "output": "1"},
            {"type": "reasoning", "id": "rs2", "encrypted_content": "x"},
            {"type": "image_generation_call", "id": "ig2", "result": "x"}
        ]});
        assert_eq!(
            referenced_ids(&payload),
            ["hollow", "ig", "ref", "resp_1", "rs", "untyped"]
        );
        assert!(referenced_ids(&json!({"input": "hello"})).is_empty());
    }
}
