//! Persisted job queue + scheduler. Jobs live in PostgreSQL, are claimed with
//! `FOR UPDATE SKIP LOCKED`, retried with exponential back-off and recovered
//! after a restart (rows left 'running' by a crash go back to 'queued') — except the jobs that send
//! test traffic, which run once: neither a restart nor a failure sends it again.

use crate::state::AppState;
use anyhow::Result;
use serde_json::{json, Value};
use std::time::Duration;

pub async fn enqueue(st: &AppState, kind: &str, payload: Value) -> Result<i64> {
    enqueue_db(&st.db, kind, payload).await
}

pub async fn enqueue_db(db: &sqlx::PgPool, kind: &str, payload: Value) -> Result<i64> {
    Ok(sqlx::query_scalar("INSERT INTO jobs(kind,payload) VALUES($1,$2) RETURNING id").bind(kind).bind(payload).fetch_one(db).await?)
}

/// Enqueue unless an identical kind is already queued/running.
pub async fn enqueue_once(st: &AppState, kind: &str, payload: Value) -> Result<Option<i64>> {
    let busy: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind=$1 AND status IN ('queued','running'))")
        .bind(kind).fetch_one(&st.db).await?;
    if busy { Ok(None) } else { Ok(Some(enqueue(st, kind, payload).await?)) }
}

/// Jobs that send test traffic to a target.
const SENDS_TRAFFIC: [&str; 2] = ["fuzz_run", "poc_send"];

async fn dispatch(st: &AppState, kind: &str, payload: &Value, more_attempts: bool) -> Result<()> {
    match kind {
        "kev_sync" => crate::cve::kev_sync(st).await,
        "epss_sync" => crate::cve::epss_sync(st).await,
        "nvd_fetch" => crate::cve::nvd_fetch(st, payload["cve"].as_str().unwrap_or_default()).await,
        "nvd_enrich" => crate::cve::nvd_enrich(st, payload["limit"].as_i64().unwrap_or(40)).await,
        "validate" => crate::lab::run(st, payload["run_id"].as_str().unwrap_or_default()).await,
        "ai_task" => crate::ai::run_task(st, payload["task_id"].as_str().unwrap_or_default(), more_attempts).await,
        "ai_chat" => crate::chat::reply(st, payload["message_id"].as_i64().unwrap_or_default()).await,
        "knowledge_index" => crate::knowledge::index(st).await,
        "fortiweb_probe" => crate::fortiweb::probe(st).await,
        "fortiweb_push_test" => crate::fortiweb::push_test(st, payload["signature_id"].as_str().unwrap_or_default()).await,
        "satom_sync" => crate::satom::sync(st, payload["integration_id"].as_str().unwrap_or_default()).await,
        "fuzz_run" => crate::fuzz::run(st, payload["run_id"].as_str().unwrap_or_default()).await,
        "poc_send" => crate::poc::send(st, payload["run_id"].as_str().unwrap_or_default()).await,
        "poc_check" => crate::poc::check(st, payload["run_id"].as_str().unwrap_or_default()).await,
        "ares_judge" => crate::ares::judge(st, payload["run_id"].as_str().unwrap_or_default()).await,
        other => anyhow::bail!("unknown job kind {other}"),
    }
}

/// Non-retryable failures: the error message starts with "fatal:".
fn retryable(e: &anyhow::Error) -> bool {
    !format!("{e}").starts_with("fatal:")
}

async fn worker(st: AppState, n: usize) {
    loop {
        let claimed: Option<(i64, String, Value, i32, i32)> = sqlx::query_as(
            "UPDATE jobs SET status='running', attempts=attempts+1, started_at=now(), finished_at=NULL, updated_at=now() WHERE id = (
               SELECT id FROM jobs WHERE status='queued' AND run_after <= now() ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
             RETURNING id, kind, payload, attempts, max_attempts")
            .fetch_optional(&st.db).await.unwrap_or(None);
        let Some((id, kind, payload, attempts, max)) = claimed else {
            tokio::time::sleep(Duration::from_millis(800)).await;
            continue;
        };
        tracing::info!(job = id, kind = %kind, worker = n, attempt = attempts, "job start");
        let more_attempts = attempts < max;
        let res = crate::trace::JOB.scope(id, dispatch(&st, &kind, &payload, more_attempts)).await;
        match res {
            Ok(()) => {
                sqlx::query("UPDATE jobs SET status='done', last_error='', finished_at=now(), updated_at=now() WHERE id=$1").bind(id).execute(&st.db).await.ok();
                tracing::info!(job = id, kind = %kind, "job done");
            }
            Err(e) => {
                let msg = forge_core::redact::redact(&format!("{e:#}")).0;
                let again = retryable(&e) && attempts < max && !SENDS_TRAFFIC.contains(&kind.as_str());
                let backoff = 10i32 * 2i32.pow(attempts.clamp(0, 6) as u32);
                sqlx::query("UPDATE jobs SET status=$2, last_error=$3, run_after=now() + make_interval(secs => $4), finished_at=now(), updated_at=now() WHERE id=$1")
                    .bind(id).bind(if again { "queued" } else { "failed" }).bind(&msg).bind(backoff as f64).execute(&st.db).await.ok();
                tracing::warn!(job = id, kind = %kind, retry = again, error = %msg, "job failed");
            }
        }
    }
}

async fn scheduler(st: AppState) {
    loop {
        if let Err(e) = tick(&st).await {
            tracing::warn!(error = %format!("{e:#}"), "scheduler tick failed");
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

async fn tick(st: &AppState) -> Result<()> {
    let last: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar("SELECT max(finished_at) FROM source_syncs WHERE source='kev' AND ok")
        .fetch_one(&st.db).await?;
    let stale = last.map(|t| chrono::Utc::now() - t > chrono::Duration::hours(24)).unwrap_or(true);
    if stale {
        enqueue_once(st, "kev_sync", json!({})).await?;
    }
    // NVD enrichment trickle: highest-EPSS KEV entries without NVD data (public API rate limit ≈ 5 req / 30 s).
    let missing: i64 = sqlx::query_scalar("SELECT count(*) FROM cves WHERE kev AND nvd_fetched_at IS NULL").fetch_one(&st.db).await?;
    if missing > 0 {
        enqueue_once(st, "nvd_enrich", json!({"limit": 40})).await?;
    }
    crate::poc::expire_stale(st).await?;
    crate::trace::prune(&st.db).await?;
    enqueue_once(st, "knowledge_index", json!({})).await?;
    // SATOM inventory refresh every tick for connected integrations.
    let ids: Vec<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM integrations WHERE kind='satom' AND enabled AND token_enc IS NOT NULL").fetch_all(&st.db).await?;
    for id in ids {
        let busy: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='satom_sync' AND status IN ('queued','running') AND payload->>'integration_id'=$1)")
            .bind(id.to_string()).fetch_one(&st.db).await?;
        if !busy {
            enqueue(st, "satom_sync", json!({"integration_id": id})).await?;
        }
    }
    Ok(())
}

/// After a restart: put interrupted work back in the queue, and end the tests instead of sending them again.
pub async fn recover(st: &AppState) -> Result<()> {
    let cut: Vec<(String, Value)> = sqlx::query_as("UPDATE jobs SET status='cancelled', last_error='FORGE restarted: a test never starts again on its own', finished_at=now(), updated_at=now()
        WHERE kind = ANY($1) AND status IN ('queued','running') RETURNING kind, payload").bind(&SENDS_TRAFFIC[..]).fetch_all(&st.db).await?;
    for (kind, payload) in cut {
        let Ok(id) = uuid::Uuid::parse_str(payload["run_id"].as_str().unwrap_or_default()) else { continue };
        tracing::warn!(kind = %kind, run = %id, "test ended by a restart");
        if kind == "poc_send" {
            crate::poc::fail(st, id, "FORGE restarted while the requests were being sent; start a new PoC").await?;
        } else {
            crate::fuzz::end(st, id, "FORGE restarted during the run; start a new one to repeat it").await?;
        }
    }
    crate::ares::recover(st).await?;
    let n = sqlx::query("UPDATE jobs SET status='queued', updated_at=now() WHERE status='running'").execute(&st.db).await?.rows_affected();
    sqlx::query("UPDATE ai_tasks SET status='queued' WHERE status='running'").execute(&st.db).await?;
    sqlx::query("UPDATE validation_runs SET status='queued' WHERE status='running'").execute(&st.db).await?;
    // A sync cut by the restart never finishes: its re-queued job opens a new row.
    sqlx::query("UPDATE source_syncs SET finished_at=now(), ok=false, summary=summary || '{\"error\": \"interrupted by a restart\"}' WHERE finished_at IS NULL").execute(&st.db).await?;
    if n > 0 {
        tracing::warn!(recovered = n, "re-queued jobs interrupted by a restart");
    }
    Ok(())
}

pub async fn start(st: AppState) -> Result<()> {
    recover(&st).await?;
    for i in 0..3 {
        tokio::spawn(worker(st.clone(), i));
    }
    tokio::spawn(crate::ares::watch(st.clone()));
    tokio::spawn(scheduler(st));
    Ok(())
}
