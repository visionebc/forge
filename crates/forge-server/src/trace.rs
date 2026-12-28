//! Step-by-step trace of a research case: every outbound call FORGE makes for it (target site
//! through the FortiWeb, SATOM, AI provider) with its request, response, status and time, plus
//! the jobs, AI tasks, lab validations and audit entries that belong to the case.
//! Recording never fails the caller: a lost trace row is logged, the work goes on.

use crate::state::{list_sql, AppState};
use anyhow::Result;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

tokio::task_local! {
    /// The jobs row being executed (set by the job worker around `dispatch`).
    pub static JOB: i64;
}

/// Longest text body kept per trace row.
pub const BODY_MAX: usize = 16 * 1024;

#[derive(Default)]
pub struct Ev {
    pub step: &'static str,
    pub actor: String,
    pub peer: String,
    pub method: String,
    pub url: String,
    pub request: Value,
    pub response: Value,
    pub status: Option<i32>,
    pub ms: Option<i32>,
    pub error: String,
}

pub fn cut(s: &str) -> String {
    if s.len() <= BODY_MAX { return s.to_string(); }
    let mut i = BODY_MAX;
    while !s.is_char_boundary(i) { i -= 1; }
    format!("{}… [{} more bytes]", &s[..i], s.len() - i)
}

pub async fn record(db: &PgPool, subject: &str, e: Ev) {
    let job = JOB.try_with(|j| *j).ok();
    let r = sqlx::query("INSERT INTO trace_events(subject,job_id,step,actor,peer,method,url,request,response,status,duration_ms,error)
                         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(subject).bind(job).bind(e.step).bind(&e.actor).bind(&e.peer).bind(&e.method).bind(&e.url)
        .bind(&e.request).bind(&e.response).bind(e.status).bind(e.ms).bind(&e.error).execute(db).await;
    if let Err(err) = r { tracing::warn!(subject, step = e.step, error = %err, "trace row lost"); }
}

/// Trace rows older than this are deleted by the scheduler; a case keeps its PoC verdicts and evidence in
/// `research_poc_runs` and its history in the audit log.
pub const RETENTION_DAYS: i32 = 180;

/// shortcut: fixed retention and a full scan of trace_events per scheduler tick (no index on `at`);
/// make it a setting + index if the table grows past a few million rows.
pub async fn prune(db: &PgPool) -> Result<u64> {
    Ok(sqlx::query("DELETE FROM trace_events WHERE at < now() - make_interval(days => $1)").bind(RETENTION_DAYS).execute(db).await?.rows_affected())
}

async fn rows(db: &PgPool, sql: &str, case: Uuid) -> Result<Value> {
    Ok(sqlx::query_scalar(&list_sql(sql)).bind(case).fetch_one(db).await?)
}

/// Everything recorded for one case (its own subject + its signatures').
pub async fn for_case(st: &AppState, case: Uuid) -> Result<Value> {
    let db = &st.db;
    let events = rows(db, "SELECT id, at, subject, job_id, step, actor, peer, method, url, request, response, status, duration_ms, error
         FROM trace_events WHERE subject IN (SELECT 'research:'||$1::text UNION ALL SELECT 'signature:'||id::text FROM signatures WHERE research_case_id=$1)
         ORDER BY id", case).await?;
    let tasks = rows(db, "SELECT t.id, t.agent_slug, t.subject_type, t.status, t.review_state, t.provider_name, t.model, t.instruction, t.output, t.artifact_issues,
                t.error, t.prompt_tokens, t.completion_tokens, t.duration_ms, t.created_at, t.started_at, t.finished_at, t.parent_task_id
         FROM ai_tasks t WHERE (t.subject_type='research' AND t.subject_id=$1::text)
            OR (t.subject_type='signature' AND t.subject_id IN (SELECT id::text FROM signatures WHERE research_case_id=$1)) ORDER BY t.created_at", case).await?;
    let validations = rows(db, "SELECT v.id, s.slug, v.version, v.engine, v.engine_image, v.status, v.corpus_size, v.summary, v.evidence, v.error, v.rule_text,
                v.created_at, v.started_at, v.finished_at, round(extract(epoch FROM v.finished_at - v.started_at)*1000)::int AS ms
         FROM validation_runs v JOIN signatures s ON s.id=v.signature_id WHERE s.research_case_id=$1 ORDER BY v.created_at", case).await?;
    let jobs = rows(db, "SELECT j.id, j.kind, j.status, j.attempts, j.max_attempts, j.payload, j.last_error, j.created_at, j.run_after, j.started_at, j.finished_at,
                round(extract(epoch FROM j.finished_at - j.started_at)*1000)::int AS ms
         FROM jobs j WHERE j.payload->>'run_id' IN (SELECT id::text FROM research_poc_runs WHERE case_id=$1
                 UNION ALL SELECT v.id::text FROM validation_runs v JOIN signatures s ON s.id=v.signature_id WHERE s.research_case_id=$1)
            OR j.payload->>'task_id' IN (SELECT id::text FROM ai_tasks WHERE (subject_type='research' AND subject_id=$1::text)
                 OR (subject_type='signature' AND subject_id IN (SELECT id::text FROM signatures WHERE research_case_id=$1)))
         ORDER BY j.id", case).await?;
    let audit = rows(db, "SELECT a.at, a.actor_kind, u.username, a.action, a.target_type, a.target_id, a.detail FROM audit_log a LEFT JOIN users u ON u.id=a.actor_user_id
         WHERE (a.target_type='research_case' AND a.target_id=$1::text)
            OR (a.target_type='ai_task' AND a.target_id IN (SELECT id::text FROM ai_tasks WHERE subject_type='research' AND subject_id=$1::text))
         ORDER BY a.at, a.id", case).await?;
    Ok(json!({"case": case, "events": events, "jobs": jobs, "ai_tasks": tasks, "validations": validations, "audit": audit}))
}

#[cfg(test)]
mod tests {
    #[test]
    fn cut_keeps_char_boundaries() {
        let s = "é".repeat(super::BODY_MAX); // 2 bytes each
        let c = super::cut(&s);
        assert!(c.contains("more bytes]") && c.len() < s.len());
        assert_eq!(super::cut("short"), "short");
    }
}
