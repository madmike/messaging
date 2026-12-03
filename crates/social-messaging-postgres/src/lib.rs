//! Durable one-to-one messaging commands. The host authenticates the user/device
//! and resolves visible profiles before calling. Both policy hooks share the command transaction.
pub mod storage;

use serde_json::{json, Value};
use social_messaging::{ordered_pair, validate_receipt};
use sqlx::{PgPool, Postgres, Transaction};
use std::future::Future;
use storage::*;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("forbidden")]
    Forbidden,
    #[error("request_closed")]
    RequestClosed,
    #[error("idempotency_conflict")]
    IdempotencyConflict,
    #[error("invalid_cursor")]
    InvalidCursor,
    #[error("invalid_body")]
    InvalidBody,
    #[error("invalid_receipt")]
    InvalidReceipt,
    #[error("storage_unavailable")]
    Database(#[from] sqlx::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

pub trait Host: Sync {
    /// Check blocks in both directions under the same user locks as block mutations.
    fn blocked(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        a: Uuid,
        b: Uuid,
    ) -> impl Future<Output = sqlx::Result<bool>> + Send;
    /// Enqueue optional notification work inside the transaction. The worker delivers after commit.
    fn enqueue_notification(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        recipient: Uuid,
        conversation: Uuid,
        message: Uuid,
    ) -> impl Future<Output = sqlx::Result<()>> + Send;
}

async fn check_contact_policy(
    host: &impl Host,
    tx: &mut Transaction<'_, Postgres>,
    sender: Uuid,
    recipient: Uuid,
) -> Result<()> {
    if host.blocked(tx, sender, recipient).await? {
        return Err(Error::Forbidden);
    }
    let allowed: bool =
        sqlx::query_scalar("SELECT allow_requests FROM messaging.users WHERE user_id=$1")
            .bind(recipient)
            .fetch_one(&mut **tx)
            .await?;
    if allowed {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

/// Resolve an existing request or create one for the verified sender and visible target.
pub async fn request(
    host: &impl Host,
    pool: &PgPool,
    user: Uuid,
    device: Uuid,
    target: Uuid,
    body: &str,
) -> Result<Value> {
    if target == user {
        return Err(Error::Forbidden);
    }
    let mut tx = pool.begin().await?;
    lock_users(&mut tx, &[user, target]).await?;
    check_contact_policy(host, &mut tx, user, target).await?;
    let (lo, hi) = ordered_pair(user, target);
    let old: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id,status FROM messaging.requests WHERE lo=$1 AND hi=$2 AND mode='standard'",
    )
    .bind(lo)
    .bind(hi)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((id, status)) = old {
        if status == "declined" {
            return Err(Error::RequestClosed);
        }
        let v = request_json(&mut tx, id).await?;
        tx.commit().await?;
        return Ok(v);
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO messaging.requests(sender,recipient,body,device_id) VALUES($1,$2,$3,$4) RETURNING id",
    )
    .bind(user)
    .bind(target)
    .bind(social_messaging::request_body(body))
    .bind(device)
    .fetch_one(&mut *tx)
    .await?;
    emit(&mut tx, &[user, target], "request.created", id).await?;
    let v = request_json(&mut tx, id).await?;
    tx.commit().await?;
    Ok(v)
}

/// Accept or decline as the request recipient. Repeating the same decision is idempotent.
pub async fn accept(
    host: &impl Host,
    pool: &PgPool,
    user: Uuid,
    id: Uuid,
    accept: bool,
) -> Result<Value> {
    let (sender, recipient): (Uuid, Uuid) = sqlx::query_as(
        "SELECT sender,recipient FROM messaging.requests WHERE id=$1 AND recipient=$2",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(pool)
    .await?
    .ok_or(Error::Forbidden)?;
    let mut tx = pool.begin().await?;
    lock_users(&mut tx, &[sender, recipient]).await?;
    let status: String = sqlx::query_scalar("SELECT status FROM messaging.requests WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if status == "accepted" && accept {
        let (lo, hi) = ordered_pair(sender, recipient);
        let c: Uuid = sqlx::query_scalar(
            "SELECT id FROM messaging.conversations WHERE lo=$1 AND hi=$2 AND mode='standard'",
        )
        .bind(lo)
        .bind(hi)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(json!({"conversation_id":c}));
    }
    if status == "declined" && !accept {
        tx.commit().await?;
        return Ok(json!({"status":"declined"}));
    }
    if status != "pending" {
        return Err(Error::RequestClosed);
    }
    if accept {
        check_contact_policy(host, &mut tx, sender, recipient).await?;
    }
    sqlx::query("UPDATE messaging.requests SET status=$2 WHERE id=$1")
        .bind(id)
        .bind(if accept { "accepted" } else { "declined" })
        .execute(&mut *tx)
        .await?;
    let mut result = json!({"status":"declined"});
    if accept {
        let (lo, hi) = ordered_pair(sender, recipient);
        let c: Uuid = sqlx::query_scalar(
            "INSERT INTO messaging.conversations(lo, hi) VALUES ($1, $2)
             ON CONFLICT (lo, hi, mode) DO UPDATE SET lo=excluded.lo RETURNING id",
        )
        .bind(lo)
        .bind(hi)
        .fetch_one(&mut *tx)
        .await?;
        // The same user locks serialize acceptance and normal sends. Only the
        // pending -> accepted transition copies the introduction, so retries
        // cannot allocate another sequence or produce another message.
        let (body, device): (String, Option<Uuid>) =
            sqlx::query_as("SELECT body,device_id FROM messaging.requests WHERE id=$1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        if let Some(device) = device.filter(|_| !body.is_empty()) {
            let seq: i64 = sqlx::query_scalar(
                "UPDATE messaging.conversations SET last_seq=last_seq+1 WHERE id=$1 RETURNING last_seq",
            ).bind(c).fetch_one(&mut *tx).await?;
            sqlx::query("INSERT INTO messaging.messages(conversation_id,seq,sender,device_id,client_message_id,body,kind) VALUES($1,$2,$3,$4,$5,$6,'request')")
                .bind(c).bind(seq).bind(sender).bind(device).bind(id).bind(body)
                .execute(&mut *tx).await?;
            emit(&mut tx, &[sender, recipient], "message.created", c).await?;
        }
        result = json!({"conversation_id":c});
    }
    emit(&mut tx, &[sender, recipient], "request.changed", id).await?;
    tx.commit().await?;
    Ok(result)
}
/// A retry with the original client ID and body returns the committed message.
pub async fn send(
    host: &impl Host,
    pool: &PgPool,
    user: Uuid,
    device: Uuid,
    c: Uuid,
    client: Uuid,
    body: &str,
) -> Result<Value> {
    let (lo, hi) = conversation(pool, user, c).await?;
    let mut tx = pool.begin().await?;
    lock_users(&mut tx, &[lo, hi]).await?;
    let previous: Option<(String, Value)> = sqlx::query_as(
        "SELECT m.body, to_jsonb(m) || jsonb_build_object('seq', m.seq::text)
         FROM messaging.messages m WHERE conversation_id=$1 AND sender=$2 AND client_message_id=$3",
    )
    .bind(c)
    .bind(user)
    .bind(client)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((original_body, message)) = previous {
        if original_body != body {
            return Err(Error::IdempotencyConflict);
        }
        tx.commit().await?;
        return Ok(message);
    }
    if host.blocked(&mut tx, lo, hi).await? {
        return Err(Error::Forbidden);
    }
    social_messaging::validate_text(body).map_err(|_| Error::InvalidBody)?;
    let seq: i64 = sqlx::query_scalar(
        "UPDATE messaging.conversations SET last_seq=last_seq+1 WHERE id=$1 RETURNING last_seq",
    )
    .bind(c)
    .fetch_one(&mut *tx)
    .await?;
    let (message_id, value): (Uuid, Value) = sqlx::query_as(
        "INSERT INTO messaging.messages AS m
           (conversation_id, seq, sender, device_id, client_message_id, body)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING m.id, to_jsonb(m) || jsonb_build_object('seq', m.seq::text)",
    )
    .bind(c)
    .bind(seq)
    .bind(user)
    .bind(device)
    .bind(client)
    .bind(body)
    .fetch_one(&mut *tx)
    .await?;
    emit(&mut tx, &[lo, hi], "message.created", c).await?;
    let recipient = if user == lo { hi } else { lo };
    host.enqueue_notification(&mut tx, recipient, c, message_id)
        .await?;
    tx.commit().await?;
    Ok(value)
}

/// Advance user-wide watermarks after the client persists or views a message.
pub async fn receipts(pool: &PgPool, user: Uuid, id: Uuid, d: i64, read: i64) -> Result<()> {
    let (lo, hi) = conversation(pool, user, id).await?;
    let mut tx = pool.begin().await?;
    lock_users(&mut tx, &[lo, hi]).await?;
    let last: i64 = sqlx::query_scalar("SELECT last_seq FROM messaging.conversations WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !validate_receipt(d, read, last) {
        return Err(Error::InvalidReceipt);
    }
    let old: Option<(i64, i64)> = sqlx::query_as(
        "SELECT delivered_seq, read_seq FROM messaging.receipts WHERE conversation_id=$1 AND user_id=$2",
    ).bind(id).bind(user).fetch_optional(&mut *tx).await?;
    if old
        .map(|(od, or)| d > od || read > or)
        .unwrap_or(d > 0 || read > 0)
    {
        sqlx::query(
            "INSERT INTO messaging.receipts AS r (conversation_id,user_id,delivered_seq,read_seq)
             VALUES ($1,$2,$3,$4) ON CONFLICT (conversation_id,user_id) DO UPDATE SET
               delivered_seq=greatest(r.delivered_seq,excluded.delivered_seq),
               read_seq=greatest(r.read_seq,excluded.read_seq)",
        )
        .bind(id)
        .bind(user)
        .bind(d)
        .bind(read)
        .execute(&mut *tx)
        .await?;
        emit(&mut tx, &[lo, hi], "receipt.changed", id).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Initial schema for new installations. Existing hosts maintain their migration history.
pub const INITIAL_SCHEMA: &str = include_str!("../schema.sql");

fn cursor(after: Option<&str>) -> Result<i64> {
    after
        .unwrap_or("0")
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .ok_or(Error::InvalidCursor)
}

fn page(mut rows: Vec<Value>, after: i64) -> Value {
    let more = rows.len() > 100;
    rows.truncate(100);
    let next = rows
        .last()
        .and_then(|v| v["seq"].as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| after.to_string());
    json!({"items":rows,"next_cursor":next,"has_more":more})
}

/// Read committed conversation history after checking membership, including empty pages.
pub async fn history(pool: &PgPool, user: Uuid, id: Uuid, after: Option<&str>) -> Result<Value> {
    conversation(pool, user, id).await?;
    let after = cursor(after)?;
    let rows = sqlx::query_scalar(
        "SELECT to_jsonb(m) || jsonb_build_object('seq', m.seq::text)
        FROM messaging.messages m WHERE m.conversation_id=$1 AND m.seq>$2 ORDER BY m.seq LIMIT 101",
    )
    .bind(id)
    .bind(after)
    .fetch_all(pool)
    .await?;
    Ok(page(rows, after))
}

/// Catch up the authenticated user's private stream after a disconnect.
pub async fn changes(pool: &PgPool, user: Uuid, after: Option<&str>) -> Result<Value> {
    let after = cursor(after)?;
    let rows = sqlx::query_scalar(
        "SELECT jsonb_build_object('seq', seq::text, 'payload', payload)
        FROM messaging.events WHERE user_id=$1 AND seq>$2 ORDER BY seq LIMIT 101",
    )
    .bind(user)
    .bind(after)
    .fetch_all(pool)
    .await?;
    Ok(page(rows, after))
}
