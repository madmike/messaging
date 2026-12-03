use crate::{Error, Result};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Acquire once for all affected subjects, before reading or mutating contact policy.
pub async fn lock_users(tx: &mut Transaction<'_, Postgres>, users: &[Uuid]) -> Result<()> {
    let mut ids = users.to_vec();
    ids.sort();
    ids.dedup();
    for id in &ids {
        sqlx::query("INSERT INTO messaging.users(user_id) VALUES($1) ON CONFLICT DO NOTHING")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("SELECT user_id FROM messaging.users WHERE user_id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
    }
    Ok(())
}
/// Append one private event per subject already locked by this transaction.
pub async fn emit(
    tx: &mut Transaction<'_, Postgres>,
    users: &[Uuid],
    kind: &str,
    id: Uuid,
) -> Result<()> {
    for user in users {
        let seq: i64 = sqlx::query_scalar(
            "UPDATE messaging.users SET event_seq=event_seq+1 WHERE user_id=$1 RETURNING event_seq",
        )
        .bind(user)
        .fetch_one(&mut **tx)
        .await?;
        sqlx::query("INSERT INTO messaging.events(user_id,seq,payload) VALUES($1,$2,$3)")
            .bind(user)
            .bind(seq)
            .bind(json!({"type":kind,"id":id}))
            .execute(&mut **tx)
            .await?;
        sqlx::query("INSERT INTO messaging.outbox(user_id,seq) VALUES($1,$2)")
            .bind(user)
            .bind(seq)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
pub async fn conversation(pool: &PgPool, user: Uuid, id: Uuid) -> Result<(Uuid, Uuid)> {
    let pair: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT lo,hi FROM messaging.conversations WHERE id=$1 AND ($2=lo OR $2=hi)",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(pool)
    .await?;
    pair.ok_or(Error::Forbidden)
}
pub(crate) async fn request_json(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT to_jsonb(r) || jsonb_build_object('conversation_id',
                (SELECT c.id FROM messaging.conversations c
                 WHERE c.lo=r.lo AND c.hi=r.hi AND c.mode='standard'))
             FROM messaging.requests r WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?)
}
