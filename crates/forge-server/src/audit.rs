//! Append-only audit trail. Every state-changing action writes one row. The database refuses to
//! change or delete rows and chains them by hash (migration 0024).

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

pub async fn log(db: &PgPool, actor: Option<Uuid>, kind: &str, action: &str, ttype: &str, tid: &str, detail: Value) -> anyhow::Result<()> {
    let (id, hash): (i64, String) = sqlx::query_as("INSERT INTO audit_log(actor_user_id, actor_kind, action, target_type, target_id, detail) VALUES($1,$2,$3,$4,$5,$6) RETURNING id, hash")
        .bind(actor).bind(kind).bind(action).bind(ttype).bind(tid).bind(detail)
        .fetch_one(db).await?;
    // A copy outside the database: the chain alone cannot show that its newest rows were cut off.
    tracing::info!(audit = id, %hash, action, "audit");
    Ok(())
}

/// Recompute the whole chain. `broken` = the first row that does not follow from the one before it.
pub async fn verify(db: &PgPool) -> anyhow::Result<Value> {
    Ok(sqlx::query_scalar("WITH c AS (SELECT a.id, a.hash IS DISTINCT FROM audit_row_hash(a, a.prev_hash)
            OR a.prev_hash IS DISTINCT FROM lag(a.hash, 1, '') OVER (ORDER BY a.id) AS bad FROM audit_log a)
        SELECT json_build_object('rows', count(*), 'broken', min(id) FILTER (WHERE bad), 'last', max(id),
            'head', (SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1)) FROM c").fetch_one(db).await?)
}
