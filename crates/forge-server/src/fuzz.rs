//! Controlled fuzzing: replace the marker FUZZ in a base request with each payload and send every
//! one through the single egress proxy (tagged `fuzzer`, so each is scope-checked and lands in the
//! one HTTP history). Sequential and rate-limited by design — never unrestricted high-volume
//! testing — capped at `max_requests` and stoppable mid-run (the job re-reads stop_requested).
//!
//! shortcut: the payload is inserted literally (no automatic URL-encoding); the operator pre-encodes
//! when a parameter needs it. Sequential (concurrency 1) keeps it simple and naturally rate-limited;
//! add bounded concurrency only if a run is too slow for a real engagement.

use crate::state::AppState;
use anyhow::{Context, Result};
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

pub const MAX_REQUESTS: i32 = 1000;
pub const MIN_DELAY_MS: i32 = 50;

/// Effective caps. The hard consts are a ceiling an admin can only tighten
/// (Settings on the fuzzer page): `fuzz.max_cap` is clamped to 1..=MAX_REQUESTS
/// and `fuzz.min_delay_ms` is at least MIN_DELAY_MS, so a stored value can never
/// weaken the code's safety floor. Unset ⇒ the hard defaults.
/// A stored ceiling can only tighten: bounded to 1..=MAX_REQUESTS, default the hard cap.
pub fn clamp_cap(stored: Option<i32>) -> i32 { stored.unwrap_or(MAX_REQUESTS).clamp(1, MAX_REQUESTS) }
/// A stored floor can only raise the delay: at least MIN_DELAY_MS, default the hard floor.
pub fn clamp_delay(stored: Option<i32>) -> i32 { stored.unwrap_or(MIN_DELAY_MS).max(MIN_DELAY_MS) }

pub async fn limits(db: &sqlx::PgPool) -> (i32, i32) {
    let n = |k: &'static str| async move { crate::state::setting(db, k).await.and_then(|v| v.as_i64()).map(|x| x as i32) };
    (clamp_cap(n("fuzz.max_cap").await), clamp_delay(n("fuzz.min_delay_ms").await))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stored_limits_can_only_tighten_never_weaken() {
        assert_eq!(clamp_cap(None), MAX_REQUESTS);
        assert_eq!(clamp_cap(Some(50)), 50);          // an admin may lower it
        assert_eq!(clamp_cap(Some(99999)), MAX_REQUESTS); // never above the hard ceiling
        assert_eq!(clamp_cap(Some(0)), 1);            // always at least one
        assert_eq!(clamp_delay(None), MIN_DELAY_MS);
        assert_eq!(clamp_delay(Some(500)), 500);      // an admin may slow it down
        assert_eq!(clamp_delay(Some(1)), MIN_DELAY_MS); // never below the hard floor
    }
}

/// End a run that did not finish, keeping the results it has.
pub async fn end(st: &AppState, id: Uuid, why: &str) -> Result<()> {
    sqlx::query("UPDATE fuzz_runs SET status='error', error=$2, finished_at=now() WHERE id=$1 AND status IN ('queued','running')")
        .bind(id).bind(why).execute(&st.db).await?;
    Ok(())
}

pub async fn run(st: &AppState, run_id: &str) -> Result<()> {
    let id = Uuid::parse_str(run_id).context("fatal: bad fuzz run id")?;
    // Only a run that never started: what was sent once is not sent again.
    if sqlx::query("UPDATE fuzz_runs SET status='running' WHERE id=$1 AND status='queued'").bind(id).execute(&st.db).await?.rows_affected() == 0 { return Ok(()); }
    let res = send_all(st, id).await;
    if let Err(e) = &res { end(st, id, &format!("the run failed: {e:#}")).await?; }
    res
}

async fn send_all(st: &AppState, id: Uuid) -> Result<()> {
    let (method, url_t, headers, body, payloads, max_req, delay): (String, String, String, String, String, i32, i32) =
        sqlx::query_as("SELECT method, url_template, headers, body, payloads, max_requests, delay_ms FROM fuzz_runs WHERE id=$1")
            .bind(id).fetch_one(&st.db).await?;
    let (cap, min_delay) = limits(&st.db).await;
    let max = max_req.clamp(1, cap) as usize;
    let delay = delay.max(min_delay) as u64;
    let list: Vec<String> = payloads.lines().map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).take(max).collect();

    let mut stopped = false;
    for p in &list {
        // Honour a stop click without blocking: one cheap read per iteration.
        if sqlx::query_scalar::<_, bool>("SELECT stop_requested FROM fuzz_runs WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap_or(false) {
            stopped = true;
            break;
        }
        let sub = |s: &str| s.replace("FUZZ", p);
        let res = crate::proxy::send_via_proxy("fuzzer", &method, &sub(&url_t), &sub(&headers), &sub(&body)).await
            .unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
        let row = json!({"payload": p, "status": res["status"], "len": res["resp_len"], "ms": res["ms"],
            "error": res["error"].as_str().unwrap_or("")});
        sqlx::query("UPDATE fuzz_runs SET results = results || $2::jsonb, sent = sent + 1 WHERE id=$1")
            .bind(id).bind(json!([row])).execute(&st.db).await?;
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    sqlx::query("UPDATE fuzz_runs SET status=$2, finished_at=now() WHERE id=$1")
        .bind(id).bind(if stopped { "stopped" } else { "done" }).execute(&st.db).await?;
    Ok(())
}
