//! Research-case PoC against a REAL FortiWeb, judged by that FortiWeb's attack log.
//!
//! Cycle: analysis/mitigation → **poc** (FORGE fired the requests) →
//! **checked** (SATOM's attack log shows FORGE's rule blocked every attack request and caught no
//! benign one) → **closed** (a person with `research.close` approves). A failed PoC sends the
//! case back to **analysis** with the evidence; an unreadable log (SATOM/device down,
//! endpoint moved) is an *error*: the case returns to where it was, nothing is concluded.
//!
//! Where the signature runs is SATOM's business: a PoC targets one SATOM deployment
//! (`forge_imports.id` = signature × FortiWeb, read from `/api/v1/forge/deployments`) and a
//! target URL the user gives (the site behind that FortiWeb's server policy). FORGE sends the
//! requests itself (curl `--path-as-is`: `.%2e/` must reach the WAF un-normalised; reqwest's
//! URL parser would resolve it) and only READS SATOM back:
//!   GET /api/v1/forge/attack-log?import_id=&since=&marker=   (SATOM 4.20+, read cap `forge`)
//! Every request carries its own tag `<marker>.<n>` in the User-Agent (`FORGE-PoC/<tag>`)
//! and in the query (`forge_poc=<tag>`), which is how a log row is tied to a request.

use crate::state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use uuid::Uuid;

/// SATOM is asked this many times, 15 s apart, before a missing log row (or an unreadable log) concludes the run.
const MAX_CHECKS: i32 = 6;
const CHECK_GAP_S: f64 = 15.0;
/// A run still `running` after this long lost its job (crash, DB outage): it is ended as an error.
const STALE_MIN: f64 = 20.0;

pub fn valid_target(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://").or_else(|| u.strip_prefix("https://")) else { return false };
    let (host, port) = rest.split_once(':').unwrap_or((rest, "443"));
    !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

/// The "request to prove" a user types: `METHOD /path?query`, sent byte for byte.
pub fn parse_request(line: &str) -> Option<(String, String, String)> {
    let line = line.trim();
    if line.is_empty() || line.len() > 2048 || line.bytes().any(|b| b < 0x21 && b != b' ' || b == 0x7f) { return None; }
    let (method, target) = line.split_once(' ').map(|(m, t)| (m, t.trim())).unwrap_or(("GET", line));
    if !(3..=10).contains(&method.len()) || !method.bytes().all(|b| b.is_ascii_uppercase()) || !target.starts_with('/') || target.contains(' ') { return None; }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some((method.to_string(), path.to_string(), query.to_string()))
}

/// Whole-token match: `rule` appears in `msg` delimited by anything that cannot be part of a rule name.
fn mentions(msg: &str, rule: &str) -> bool {
    !rule.is_empty() && msg.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')).any(|w| w == rule)
}

/// The log row belongs to request `tag` (User-Agent exact, or the query token as FortiWeb logs it).
fn row_is(row: &Value, tag: &str) -> bool {
    if row["http_agent"].as_str() == Some(&format!("FORGE-PoC/{tag}")) { return true; }
    let url = row["http_url"].as_str().unwrap_or("");
    ["forge_poc%3D", "forge_poc="].iter().any(|k| {
        let needle = format!("{k}{tag}");
        url.match_indices(&needle).any(|(i, _)| {
            let rest = &url[i + needle.len()..];
            rest.is_empty() || rest.starts_with('&') || rest.starts_with("%26")
        })
    })
}

/// Monitor mode: the FortiWeb logs the rule's action but stops nothing.
/// shortcut: a SATOM older than 6e05b99e5 does not send `full`, so there only the action counts.
fn monitored(row: &Value) -> bool {
    row["full"]["monitor_status"].as_str().is_some_and(|m| m.to_ascii_lowercase().starts_with("enable"))
}

/// The FortiWeb stopped the request (Alert_Deny, Period_Block…). `Alert`, or an action not known to stop it, is only a detection.
fn blocked(row: &Value) -> bool {
    let action = row["action"].as_str().unwrap_or("").to_ascii_lowercase();
    !monitored(row) && (action.contains("deny") || action.contains("block"))
}

#[derive(Debug, PartialEq)]
pub enum Verdict { Passed, Failed, Pending }

/// Judge one run: `sent` = the requests as recorded (`tag`, `expect_block`), `rows` = what
/// SATOM read off the FortiWeb's attack log. Returns the verdict, per-request results and why.
pub fn evaluate(rule: &str, sent: &[Value], rows: &[Value]) -> (Verdict, Vec<Value>, String) {
    let mut out = Vec::new();
    let (mut missing, mut fp, mut errs, mut passed_through) = (0, 0, 0, 0);
    for s in sent {
        let tag = s["tag"].as_str().unwrap_or("");
        let expect = s["expect_block"].as_bool().unwrap_or(false);
        let mine: Vec<&Value> = rows.iter().filter(|r| row_is(r, tag)).collect();
        let ours: Vec<&&Value> = mine.iter().filter(|r| mentions(r["msg"].as_str().unwrap_or(""), rule)).collect();
        let sent_ok = s["http_code"].as_u64().unwrap_or(0) != 0;
        let stopped = ours.iter().copied().copied().find(|r| blocked(r));
        let outcome = match (expect, ours.is_empty(), sent_ok) {
            (_, _, false) => { errs += 1; "NOT_SENT" }
            (true, false, _) if stopped.is_none() => { passed_through += 1; "ALERT_ONLY" }
            (true, false, _) => "TP",
            (true, true, _) => { missing += 1; "FN" }
            (false, true, _) => "TN",
            (false, false, _) => { fp += 1; "FP" }
        };
        let hit = stopped.or(ours.first().copied().copied());
        out.push(json!({"n": s["n"], "name": s["name"], "kind": s["kind"], "expect_block": expect, "http_code": s["http_code"],
            "outcome": outcome, "action": hit.map(|r| r["action"].clone()), "monitor_mode": hit.is_some_and(monitored), "msg_id": hit.map(|r| r["msg_id"].clone()),
            "msg": hit.map(|r| r["msg"].clone()), "other_rules": mine.len() - ours.len()}));
    }
    let attacks = sent.iter().filter(|s| s["expect_block"].as_bool() == Some(true)).count();
    if errs > 0 { return (Verdict::Failed, out, format!("{errs} request(s) never reached the target (connection refused / timeout)")); }
    if fp > 0 { return (Verdict::Failed, out, format!("{fp} benign request(s) caught by {rule}: false positive")); }
    if attacks == 0 { return (Verdict::Failed, out, "no attack request: add a positive test case or a request to prove".into()); }
    if passed_through > 0 {
        return (Verdict::Failed, out, format!("{passed_through} of {attacks} attack request(s) detected by {rule} but not blocked: its action only alerts, or the policy is in monitor mode"));
    }
    if missing > 0 {
        return (Verdict::Pending, out, format!("{missing} of {attacks} attack request(s) not in the attack log as {rule}"));
    }
    (Verdict::Passed, out, format!("{rule} blocked all {attacks} attack request(s); no benign request caught"))
}

async fn enqueue_in(st: &AppState, kind: &str, payload: Value, secs: f64) -> Result<()> {
    sqlx::query("INSERT INTO jobs(kind,payload,run_after) VALUES($1,$2, now() + make_interval(secs => $3))")
        .bind(kind).bind(payload).bind(secs).execute(&st.db).await?;
    Ok(())
}

async fn set_case(st: &AppState, case: Uuid, from: &str, to: &str, why: &str, run: Uuid) -> Result<bool> {
    let n = sqlx::query("UPDATE research_cases SET status=$3, updated_at=now() WHERE id=$1 AND status=$2")
        .bind(case).bind(from).bind(to).execute(&st.db).await?.rows_affected();
    if n == 1 {
        crate::audit::log(&st.db, None, "system", "research.status", "research_case", &case.to_string(),
            json!({"from": from, "to": to, "reason": why, "poc_run": run})).await?;
    }
    Ok(n == 1)
}

/// The target must be an asset somebody registered in ARES, inside an engagement that is authorised and
/// in scope now. Returns the address to send to, so what was checked is what gets the traffic.
async fn authorised(st: &AppState, target: &str, appliance: &str) -> Result<std::net::IpAddr> {
    let want = crate::ares::parse_url(target)?;
    let assets: Vec<(String, Uuid, String)> = sqlx::query_as(
        "SELECT a.base_url, a.engagement_id, coalesce(d.name, '') FROM range_assets a
         LEFT JOIN devices d ON d.integration_id=a.integration_id AND d.remote_id=a.appliance WHERE a.enabled").fetch_all(&st.db).await?;
    let mut why = "it is not a registered asset (Validation › ARES › Assets)".to_string();
    for (url, engagement, on) in assets {
        if crate::ares::parse_url(&url).ok().as_ref() != Some(&want) { continue; }
        if !on.is_empty() && !on.eq_ignore_ascii_case(appliance) { why = format!("that asset is behind {on}, not behind {appliance}"); continue; }
        let ip = crate::ares::resolve(target).await?.ip;
        match crate::ares::in_scope(st, engagement, &want.1, &ip.to_string(), want.2).await? {
            Ok(()) => return Ok(ip),
            Err(e) => why = e,
        }
    }
    bail!("FORGE will not send to {target}: {why}")
}

/// Start a PoC (web handler, already permission-checked). Moves the case to `poc`.
/// `integration` + `import_id` = one SATOM deployment (`forge_imports.id` is only unique within its SATOM).
pub async fn start(st: &AppState, case: Uuid, user: Uuid, integration: Uuid, import_id: i64, target: &str, extra: Option<(String, String, String)>) -> Result<Uuid> {
    let target = target.trim().trim_end_matches('/');
    if !valid_target(target) { bail!("target: the base URL of the site behind the FortiWeb, e.g. http://10.20.30.115:8080 (no path)"); }
    let (status,): (String,) = sqlx::query_as("SELECT status FROM research_cases WHERE id=$1").bind(case).fetch_one(&st.db).await?;
    if status == "poc" { bail!("a PoC is already running for this case"); }
    if status == "closed" { bail!("the case is closed: reopen it (status analysis) to run a new PoC"); }
    // The deployment as SATOM last reported it (signature × FortiWeb).
    let dep: Option<Value> = sqlx::query_scalar(
        "SELECT d FROM integrations i, jsonb_array_elements(coalesce(i.deployments,'[]'::jsonb)) d
         WHERE i.id=$1 AND i.kind='satom' AND i.enabled AND (d->>'id')::bigint=$2").bind(integration).bind(import_id).fetch_optional(&st.db).await?;
    let Some(dep) = dep else { bail!("SATOM deployment #{import_id} is unknown here: sync the SATOM pairing (Settings › Integrations)") };
    let s = |k: &str| dep[k].as_str().unwrap_or("?").to_string();
    if dep["state"] != "deployed" { bail!("SATOM reports {} on {} as '{}', not deployed", s("signature"), s("appliance"), s("state")); }
    let slug = dep["signature"].as_str().unwrap_or("");
    let rule = dep["rule_name"].as_str().unwrap_or("");
    if rule.is_empty() { bail!("SATOM did not report the rule name of this deployment"); }
    authorised(st, target, dep["appliance"].as_str().unwrap_or("")).await?;
    // Requests: the signature's own corpus + the benign baseline + the user's request to prove.
    let mut cases: Vec<(String, String, String, String, String, Value, String, bool)> = sqlx::query_as(
        "SELECT name, kind, method, path, query, headers, body, expect_block FROM test_cases
         WHERE signature_id=(SELECT id FROM signatures WHERE slug=$1) OR corpus='benign-baseline' ORDER BY expect_block DESC, name")
        .bind(slug).fetch_all(&st.db).await?;
    if let Some((m, p, q)) = &extra {
        cases.insert(0, ("Request to prove (from the case)".into(), "poc".into(), m.clone(), p.clone(), q.clone(), json!({}), String::new(), true));
    }
    let marker = format!("fp{}", &Uuid::new_v4().simple().to_string()[..12]);
    let requests: Vec<Value> = cases.iter().enumerate().map(|(n, (name, kind, method, path, query, headers, body, expect))| json!({
        "n": n + 1, "tag": format!("{marker}.{}", n + 1), "name": name, "kind": kind, "method": method, "path": path,
        "query": query, "headers": headers, "body": body, "expect_block": expect, "http_code": null})).collect();
    let id = Uuid::new_v4();
    let attempt: i32 = sqlx::query_scalar("SELECT coalesce(max(attempt),0)+1 FROM research_poc_runs WHERE case_id=$1").bind(case).fetch_one(&st.db).await?;
    let mut tx = st.db.begin().await?;
    let moved = sqlx::query("UPDATE research_cases SET status='poc', updated_at=now(), poc_input=$3 WHERE id=$1 AND status=$2")
        .bind(case).bind(&status).bind(json!({"deployment": format!("{integration}:{import_id}"), "target_url": target,
            "request": extra.as_ref().map(|(m, p, q)| if q.is_empty() { format!("{m} {p}") } else { format!("{m} {p}?{q}") }).unwrap_or_default()}))
        .execute(&mut *tx).await?.rows_affected();
    if moved != 1 { bail!("the case changed meanwhile, reload the page"); }
    sqlx::query("INSERT INTO research_poc_runs(id,case_id,attempt,integration_id,satom_import_id,signature_slug,rule_name,appliance,firmware,target_url,marker,prev_status,requests,started_by)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
        .bind(id).bind(case).bind(attempt).bind(integration).bind(import_id).bind(slug).bind(rule)
        .bind(dep["appliance"].as_str().unwrap_or("")).bind(dep["firmware"].as_str().unwrap_or("")).bind(target).bind(&marker).bind(&status)
        .bind(Value::Array(requests)).bind(user).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::audit::log(&st.db, Some(user), "user", "research.poc_started", "research_case", &case.to_string(),
        json!({"run": id, "attempt": attempt, "from": status, "signature": slug, "appliance": dep["appliance"], "target": target, "requests": cases.len()})).await?;
    let who: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1").bind(user).fetch_optional(&st.db).await?.unwrap_or_default();
    let planned: Value = sqlx::query_scalar("SELECT requests FROM research_poc_runs WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    crate::trace::record(&st.db, &format!("research:{case}"), crate::trace::Ev { step: "poc.start", actor: who, peer: "forge".into(),
        request: json!({"satom_pairing": integration, "import_id": import_id, "target_url": target,
            "request_to_prove": extra.as_ref().map(|(m, p, q)| if q.is_empty() { format!("{m} {p}") } else { format!("{m} {p}?{q}") })}),
        response: json!({"run": id, "attempt": attempt, "marker": marker, "case_status": {"from": status, "to": "poc"}, "deployment": dep, "requests": planned}),
        ..Default::default() }).await;
    crate::jobs::enqueue(st, "poc_send", json!({"run_id": id})).await?;
    Ok(id)
}

/// Job `poc_send`: fire every request once, record the client-side HTTP code, schedule the check.
/// Any failure ends the run as an error (the case returns to where it was) instead of leaving it in `poc`.
pub async fn send(st: &AppState, run_id: &str) -> Result<()> {
    let id = Uuid::parse_str(run_id).context("fatal: bad run id")?;
    match send_requests(st, id).await {
        Ok(()) => Ok(()),
        Err(e) => fail(st, id, &format!("sending the PoC requests failed: {e:#}")).await,
    }
}

async fn send_requests(st: &AppState, id: Uuid) -> Result<()> {
    let (case, target, requests, status, appliance): (Uuid, String, Value, String, String) =
        sqlx::query_as("SELECT case_id, target_url, requests, status, appliance FROM research_poc_runs WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    if status != "running" { return Ok(()); }
    let ip = authorised(st, &target, &appliance).await?; // again: the authorisation may have ended since the click
    let (_, host, port) = crate::ares::parse_url(&target)?;
    let since: i64 = sqlx::query_scalar("SELECT extract(epoch FROM now())::bigint - 5").fetch_one(&st.db).await?;
    let subject = format!("research:{case}");
    let mut out = Vec::new();
    for r in requests.as_array().cloned().unwrap_or_default() {
        let tag = r["tag"].as_str().unwrap_or("").to_string();
        let q = r["query"].as_str().unwrap_or("");
        let method = r["method"].as_str().unwrap_or("GET").to_string();
        let url = format!("{target}{}?{}{}forge_poc={tag}", r["path"].as_str().unwrap_or("/"), q, if q.is_empty() { "" } else { "&" });
        // -k: the target's certificate is irrelevant to the PoC; no proxy: lab/customer-internal targets.
        // -i + the -w trailer: status line, headers and body of what came back through the FortiWeb, for the trace.
        let mut a: Vec<String> = vec!["-s".into(), "-S".into(), "-i".into(), "-g".into(), "-k".into(), "--path-as-is".into(), "--noproxy".into(), "*".into(), "--resolve".into(), format!("{host}:{port}:{ip}"),
            "-w".into(), "\n__FORGE__%{http_code} %{time_total}".into(), "--max-time".into(), "10".into(), "-A".into(), format!("FORGE-PoC/{tag}"), "-X".into(), method.clone()];
        if let Some(h) = r["headers"].as_object() {
            for (k, v) in h.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) { a.push("-H".into()); a.push(format!("{k}: {}", v.as_str().unwrap_or(""))); }
        }
        if let Some(b) = r["body"].as_str().filter(|b| !b.is_empty()) { a.push("--data-binary".into()); a.push(b.into()); }
        a.push("--".into());
        a.push(url.clone());
        let o = tokio::process::Command::new("curl").args(&a).output().await.context("curl missing on this host")?;
        let raw = String::from_utf8_lossy(&o.stdout);
        let (resp, tail) = raw.rsplit_once("\n__FORGE__").unwrap_or((&raw, "000 0"));
        let (code_s, secs) = tail.trim().split_once(' ').unwrap_or((tail.trim(), "0"));
        let code: u16 = code_s.parse().unwrap_or(0);
        let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((resp, ""));
        let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
        crate::trace::record(&st.db, &subject, crate::trace::Ev { step: "poc.request", actor: "forge".into(), peer: target.clone(), method: method.clone(), url,
            request: json!({"n": r["n"], "name": r["name"], "kind": r["kind"], "expect_block": r["expect_block"], "tag": tag,
                "headers": r["headers"], "body": r["body"], "command": std::iter::once("curl".to_string()).chain(a.iter().cloned()).collect::<Vec<_>>()}),
            response: json!({"http_code": code, "headers": head.lines().collect::<Vec<_>>(), "body": crate::trace::cut(body), "curl_exit": o.status.code()}),
            status: Some(code as i32), ms: secs.parse::<f64>().ok().map(|s| (s * 1000.0).round() as i32),
            error: if code == 0 { stderr } else { String::new() } }).await;
        let mut r = r.clone();
        r["http_code"] = json!(code);
        out.push(r);
    }
    sqlx::query("UPDATE research_poc_runs SET requests=$2, since_epoch=$3 WHERE id=$1").bind(id).bind(Value::Array(out)).bind(since).execute(&st.db).await?;
    enqueue_in(st, "poc_check", json!({"run_id": id}), 10.0).await
}

/// Job `poc_check`: ask SATOM what the FortiWeb logged for this run and conclude (or ask again).
pub async fn check(st: &AppState, run_id: &str) -> Result<()> {
    let id = Uuid::parse_str(run_id).context("fatal: bad run id")?;
    let (case, integration, import_id, marker, since, status): (Uuid, Option<Uuid>, i64, String, i64, String) =
        sqlx::query_as("SELECT case_id, integration_id, satom_import_id, marker, since_epoch, status FROM research_poc_runs WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    if status != "running" { return Ok(()); }
    let path = format!("forge/attack-log?import_id={import_id}&since={since}&marker={marker}");
    let rows = match integration {
        None => Err("the SATOM pairing of this run was removed".to_string()),
        Some(i) => {
            let (base, name): (String, String) = sqlx::query_as("SELECT base_url, name FROM integrations WHERE id=$1").bind(i).fetch_optional(&st.db).await?.unwrap_or_default();
            let t0 = std::time::Instant::now();
            let res = crate::satom::call(st, i, &path).await;
            let ms = t0.elapsed().as_millis() as i32;
            let (status, response, error) = match &res {
                Ok((c, v)) => (Some(*c as i32), v.clone(), String::new()),
                Err(e) => (None, Value::Null, format!("{e:#}")),
            };
            crate::trace::record(&st.db, &format!("research:{case}"), crate::trace::Ev { step: "satom.attack_log", actor: "forge".into(),
                peer: format!("SATOM {name}"), method: "GET".into(), url: format!("{base}/api/v1/{path}"),
                request: json!({"import_id": import_id, "since": since, "marker": marker}), response, status, ms: Some(ms), error }).await;
            if let Ok((_, v)) = &res { satom_path(st, case, &name, v).await; }
            match res {
                Ok((200, v)) => Ok(v["rows"].as_array().cloned().unwrap_or_default()),
                Ok((404, v)) if v["error"].is_null() => Err("this SATOM has no /api/v1/forge/attack-log (needs SATOM 4.20 or later)".into()),
                Ok((code, v)) => Err(format!("SATOM HTTP {code}: {}", v["error"].as_str().or(v["message"].as_str()).unwrap_or(""))),
                Err(e) => Err(format!("{e:#}")),
            }
        }
    };
    apply(st, id, rows).await
}

/// SATOM's own path for one attack-log read (SATOM 6e05b99e5+): every call it made to the FortiWeb
/// (`trace`: login, log pages, config reads, with status and ms) and where the rows' server policies
/// forward (`backend`, derived from the device configuration, not observed), each as its own trace
/// step after the `satom.attack_log` row. An older SATOM sends neither: nothing is recorded.
pub(crate) async fn satom_path(st: &AppState, case: Uuid, satom: &str, v: &Value) {
    let subject = format!("research:{case}");
    let actor = format!("SATOM {satom}");
    let device = v["appliance"].as_str().filter(|s| !s.is_empty()).unwrap_or("FortiWeb").to_string();
    for c in v["trace"].as_array().into_iter().flatten() {
        crate::trace::record(&st.db, &subject, crate::trace::Ev { step: "satom.fortiweb", actor: actor.clone(), peer: device.clone(),
            method: c["method"].as_str().unwrap_or("").to_string(), url: c["url"].as_str().unwrap_or("").to_string(),
            request: json!({"at": c["at"]}), response: if c["note"].is_null() { Value::Null } else { json!({"note": c["note"], "ok": c["ok"]}) },
            status: c["status"].as_i64().map(|s| s as i32), ms: c["ms"].as_i64().map(|s| s as i32),
            error: c["error"].as_str().unwrap_or("").to_string() }).await;
    }
    for b in v["backend"].as_array().into_iter().flatten() {
        crate::trace::record(&st.db, &subject, crate::trace::Ev { step: "fortiweb.backend", actor: actor.clone(), peer: device.clone(),
            request: json!({"policy": b["policy"], "source": "FortiWeb configuration (derived, not observed)"}), response: b.clone(),
            error: b["error"].as_str().unwrap_or("").to_string(), ..Default::default() }).await;
    }
}

/// Conclude (or re-schedule) a run from what SATOM returned. Separate from `check` so tests can feed rows.
pub async fn apply(st: &AppState, id: Uuid, rows: Result<Vec<Value>, String>) -> Result<()> {
    let (case, rule, requests, checks): (Uuid, String, Value, i32) =
        sqlx::query_as("SELECT case_id, rule_name, requests, checks+1 FROM research_poc_runs WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    let rows = match rows {
        Ok(r) => r,
        // SATOM / the device may be briefly unreachable: ask again within the same budget, then give up.
        Err(e) if checks < MAX_CHECKS => {
            sqlx::query("UPDATE research_poc_runs SET checks=$2, reason=$3 WHERE id=$1").bind(id).bind(checks).bind(format!("attack log not readable yet: {e}")).execute(&st.db).await?;
            return enqueue_in(st, "poc_check", json!({"run_id": id}), CHECK_GAP_S).await;
        }
        Err(e) => return fail(st, id, &e).await,
    };
    let (v, results, why) = evaluate(&rule, requests.as_array().map(|a| a.as_slice()).unwrap_or(&[]), &rows);
    let verdict = |state: &str, case_to: Value| crate::trace::Ev { step: "poc.verdict", actor: "forge".into(), peer: "forge".into(),
        request: json!({"rule": rule, "check": checks, "max_checks": MAX_CHECKS, "log_rows": rows.len()}),
        response: json!({"verdict": state, "reason": why, "case_to": case_to, "results": results}), ..Default::default() };
    if v == Verdict::Pending && checks < MAX_CHECKS {
        crate::trace::record(&st.db, &format!("research:{case}"), verdict("pending (next read in 15 s)", Value::Null)).await;
        sqlx::query("UPDATE research_poc_runs SET checks=$2, reason=$3, evidence=$4 WHERE id=$1").bind(id).bind(checks).bind(&why).bind(json!(results)).execute(&st.db).await?;
        return enqueue_in(st, "poc_check", json!({"run_id": id}), CHECK_GAP_S).await;
    }
    let (run_status, case_to, action) = if v == Verdict::Passed { ("passed", "checked", "research.poc_passed") } else { ("failed", "analysis", "research.poc_failed") };
    crate::trace::record(&st.db, &format!("research:{case}"), verdict(run_status, json!(case_to))).await;
    sqlx::query("UPDATE research_poc_runs SET status=$2, checks=$3, reason=$4, evidence=$5, log_rows=$6, finished_at=now() WHERE id=$1")
        .bind(id).bind(run_status).bind(checks).bind(&why).bind(json!(results)).bind(json!(rows)).execute(&st.db).await?;
    set_case(st, case, "poc", case_to, &why, id).await?;
    crate::audit::log(&st.db, None, "system", action, "research_case", &case.to_string(), json!({"run": id, "reason": why})).await?;
    Ok(())
}

/// End a run as an error: nothing is concluded, the case returns to the status it had before the PoC.
pub(crate) async fn fail(st: &AppState, id: Uuid, e: &str) -> Result<()> {
    let (case, prev): (Uuid, String) = sqlx::query_as("SELECT case_id, prev_status FROM research_poc_runs WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    let n = sqlx::query("UPDATE research_poc_runs SET status='error', reason=$2, finished_at=now() WHERE id=$1 AND status='running'").bind(id).bind(e).execute(&st.db).await?.rows_affected();
    if n == 1 {
        set_case(st, case, "poc", &prev, &format!("PoC not concluded: {e}"), id).await?;
        crate::audit::log(&st.db, None, "system", "research.poc_error", "research_case", &case.to_string(), json!({"run": id, "error": e})).await?;
    }
    Ok(())
}

/// Scheduler: runs still `running` after STALE_MIN minutes lost their job; end them so no case stays in `poc`.
pub async fn expire_stale(st: &AppState) -> Result<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM research_poc_runs WHERE status='running' AND started_at < now() - make_interval(mins => $1::int)")
        .bind(STALE_MIN as i32).fetch_all(&st.db).await?;
    for id in ids { fail(st, id, &format!("no result within {STALE_MIN} minutes (the PoC job was lost)")).await?; }
    Ok(())
}

/// The person's approval: `checked` → `closed`.
pub async fn close(st: &AppState, case: Uuid, user: Uuid, comment: &str) -> Result<()> {
    let run: Option<Uuid> = sqlx::query_scalar("SELECT id FROM research_poc_runs WHERE case_id=$1 AND status='passed' ORDER BY started_at DESC LIMIT 1").bind(case).fetch_optional(&st.db).await?;
    let n = sqlx::query("UPDATE research_cases SET status='closed', updated_at=now() WHERE id=$1 AND status='checked'").bind(case).execute(&st.db).await?.rows_affected();
    if n != 1 { bail!("only a checked case (PoC passed on a FortiWeb) can be approved and closed"); }
    if !comment.trim().is_empty() {
        sqlx::query("INSERT INTO research_notes(id,case_id,author_kind,author_user_id,body) VALUES($1,$2,'human',$3,$4)")
            .bind(Uuid::new_v4()).bind(case).bind(user).bind(format!("Approved and closed: {}", comment.trim())).execute(&st.db).await?;
    }
    crate::audit::log(&st.db, Some(user), "user", "research.closed", "research_case", &case.to_string(), json!({"from": "checked", "poc_run": run, "comment": comment.trim()})).await?;
    Ok(())
}

pub async fn runs(st: &AppState, case: Uuid) -> Result<Value> {
    Ok(sqlx::query_scalar(&crate::state::list_sql(
        "SELECT p.id, p.attempt, p.signature_slug, p.rule_name, p.appliance, p.firmware, p.target_url, p.status, p.reason, p.checks,
                p.evidence, p.started_at, p.finished_at, u.username AS started_by
         FROM research_poc_runs p LEFT JOIN users u ON u.id=p.started_by WHERE p.case_id=$1 ORDER BY p.started_at DESC"))
        .bind(case).fetch_one(&st.db).await?)
}

/// Deployments a PoC can target (every paired SATOM, state deployed).
pub async fn targets(st: &AppState) -> Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(json_agg(d || jsonb_build_object('integration_id', i.id, 'satom', i.name) ORDER BY d->>'signature', d->>'appliance'),'[]') FROM integrations i, jsonb_array_elements(coalesce(i.deployments,'[]'::jsonb)) d
         WHERE i.kind='satom' AND i.enabled AND d->>'state'='deployed'").fetch_one(&st.db).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sent(n: u32, expect: bool) -> Value { json!({"n": n, "tag": format!("fpabc.{n}"), "name": format!("c{n}"), "kind": if expect {"positive"} else {"negative"}, "expect_block": expect, "http_code": 302}) }
    fn row(tag: &str, msg: &str) -> Value { json!({"http_agent": format!("FORGE-PoC/{tag}"), "http_url": "/x", "msg": msg, "action": "Alert_Deny", "msg_id": "1"}) }
    const RULE: &str = "forge-path-traversal-uri";
    const HIT: &str = "Raw URI triggered custom signature rule forge-path-traversal-uri";

    #[test]
    fn passes_only_when_every_attack_is_ours_and_no_benign() {
        let s = vec![sent(1, true), sent(2, false)];
        assert_eq!(evaluate(RULE, &s, &[row("fpabc.1", HIT)]).0, Verdict::Passed);
        // benign request caught by our rule = false positive
        assert_eq!(evaluate(RULE, &s, &[row("fpabc.1", HIT), row("fpabc.2", HIT)]).0, Verdict::Failed);
        // attack caught by ANOTHER rule does not prove ours
        assert_eq!(evaluate(RULE, &s, &[row("fpabc.1", "Parameter triggered signature ID 010000045")]).0, Verdict::Pending);
        // a longer rule name sharing the prefix is not ours; tag .1 must not match .10
        assert_eq!(evaluate(RULE, &s, &[row("fpabc.1", &format!("{HIT}-v2"))]).0, Verdict::Pending);
        assert_eq!(evaluate(RULE, &s, &[row("fpabc.10", HIT)]).0, Verdict::Pending);
    }
    #[test]
    fn a_detected_attack_that_was_not_blocked_fails() {
        let s = vec![sent(1, true), sent(2, false)];
        let with = |action: &str, monitor: &str| { let mut r = row("fpabc.1", HIT); r["action"] = json!(action); r["full"] = json!({"monitor_status": monitor}); r };
        for (action, monitor, want) in [("Alert_Deny", "Disabled", Verdict::Passed), ("Period_Block", "Disabled", Verdict::Passed),
            ("Alert", "Disabled", Verdict::Failed), ("", "Disabled", Verdict::Failed), ("Alert_Deny", "Enabled", Verdict::Failed)] {
            assert_eq!(evaluate(RULE, &s, &[with(action, monitor)]).0, want, "{action} / monitor {monitor}");
        }
        let (_, out, why) = evaluate(RULE, &s, &[with("Alert", "Disabled")]);
        assert_eq!(out[0]["outcome"], "ALERT_ONLY");
        assert!(why.contains("not blocked"), "{why}");
        // another rule blocking the request does not make ours a block
        let mut other = with("Alert_Deny", "Disabled"); other["msg"] = json!("Parameter triggered signature ID 010000045");
        assert_eq!(evaluate(RULE, &s, &[with("Alert", "Disabled"), other]).0, Verdict::Failed);
        // an alert on normal traffic is still a false positive
        assert_eq!(evaluate(RULE, &s, &[with("Alert_Deny", "Disabled"), { let mut r = with("Alert", "Disabled"); r["http_agent"] = json!("FORGE-PoC/fpabc.2"); r }]).0, Verdict::Failed);
    }
    #[test]
    fn url_token_and_not_sent() {
        let s = vec![sent(1, true)];
        let r = json!({"http_agent": "curl", "http_url": "/cgi-bin/../etc?forge_poc%3Dfpabc.1", "msg": HIT, "action": "Alert_Deny"});
        assert_eq!(evaluate(RULE, &s, &[r]).0, Verdict::Passed);
        let r = json!({"http_agent": "curl", "http_url": "/x?forge_poc%3Dfpabc.12", "msg": HIT});
        assert_eq!(evaluate(RULE, &s, &[r]).0, Verdict::Pending);
        let mut s0 = sent(1, true); s0["http_code"] = json!(0);
        assert_eq!(evaluate(RULE, &[s0], &[]).0, Verdict::Failed);
        assert_eq!(evaluate(RULE, &[sent(1, false)], &[]).0, Verdict::Failed, "no attack request proves nothing");
    }
    #[test]
    fn inputs() {
        assert!(valid_target("http://10.20.30.115:8080") && valid_target("https://site.example.com"));
        assert!(!valid_target("http://h/path") && !valid_target("ftp://h") && !valid_target("http://h:0") && !valid_target("http://a b"));
        assert_eq!(parse_request("GET /cgi-bin/.%2e/.%2e/etc/passwd?a=1"), Some(("GET".into(), "/cgi-bin/.%2e/.%2e/etc/passwd".into(), "a=1".into())));
        assert_eq!(parse_request("/x").map(|r| r.0), Some("GET".into()));
        assert!(parse_request("GET x").is_none() && parse_request("get /x").is_none() && parse_request("GET /a b").is_none() && parse_request("GET /a\r\nX: y").is_none());
    }
}
