//! Append-only audit trail. Every state-changing action writes one row.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

pub async fn log(db: &PgPool, actor: Option<Uuid>, kind: &str, action: &str, ttype: &str, tid: &str, detail: Value) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO audit_log(actor_user_id, actor_kind, action, target_type, target_id, detail) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(actor).bind(kind).bind(action).bind(ttype).bind(tid).bind(detail)
        .execute(db).await?;
    Ok(())
}
