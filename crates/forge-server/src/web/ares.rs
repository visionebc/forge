//! ARES pages. The rules live in `crate::ares`; here only forms, tables and files to download.

use crate::ares::{self as range, Ask, Plan};
use crate::state::{field, flash, keep_qs, list, list_sql, one_sql, render, set_setting, shown, to, uuid, AppError, AppState, Form, R};
use crate::{audit, auth};
use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Json, Response};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use forge_core::ares::{self as core, Fault, Limits, Load, Profile, StopIf, Work};
use forge_core::pdf::{self, Block};
use serde_json::{json, Value};
use uuid::Uuid;

pub const PLATFORMS: [&str; 8] = ["fortiweb", "fortiadc", "modsecurity", "coraza", "haproxy", "nginx", "opnsense", "other"];
/// (kind, title, what it answers)
const KINDS: [(&str, &str, &str); 10] = [
    ("probes", "Security checks", "Does the device stop the attacks it should, and let everybody else through?"),
    ("load", "Load", "How does it behave with traffic: rate, latency, errors, capacity?"),
    ("fault", "Failure of a server", "How long is the service lost when a server behind the device fails under load?"),
    ("limit", "Rate limit", "Does the protection act just over its limit, and leave the other visitors alone?"),
    ("bot", "Bot mitigation", "Does a person's browser get through, and are robots recognised? A browser nobody touches, scripts and a crawler that follows every link, also the hidden ones."),
    ("tls", "TLS", "Versions, ciphers, certificate and the cost of a handshake."),
    ("api", "API contract", "Is what breaks the OpenAPI contract refused?"),
    ("tcp", "TCP", "Connection time, round trip and throughput."),
    ("udp", "UDP", "Round trip, jitter and loss."),
    ("dns", "DNS", "Answers per second and their latency."),
];
const RUN_ROW: &str = "SELECT r.id, r.n, r.status, r.verdict, r.reason, r.risk, r.regression, r.plan->>'title' AS title, r.plan->'work'->>'do' AS kind, r.asset_id, a.name AS asset, a.platform, r.batch, c.name AS campaign, u.username, r.created_at, r.ended_at, r.summary->'totals' AS totals, r.summary->'capacity' AS capacity, r.device->>'firmware' AS firmware
    FROM range_runs r JOIN range_assets a ON a.id=r.asset_id LEFT JOIN users u ON u.id=r.requested_by LEFT JOIN range_campaigns c ON c.id=r.campaign_id";

async fn guard(st: &AppState, jar: &CookieJar, f: &Form, perm: &str) -> Result<auth::User, AppError> {
    let u = auth::require(st, jar).await?;
    u.check_csrf(field(f, "csrf"))?;
    if !perm.is_empty() { u.need(perm)?; }
    Ok(u)
}
fn num<T: std::str::FromStr>(f: &Form, k: &str, default: T) -> Result<T> {
    match field(f, k).trim() { "" => Ok(default), s => s.parse().ok().with_context(|| format!("“{}” is not a valid number", k.replace('_', " "))) }
}
async fn frame(st: &AppState) -> Result<Value, AppError> {
    Ok(json!({"on": range::enabled(st).await, "live": sqlx::query_scalar::<_, i64>("SELECT count(*) FROM range_runs WHERE status IN ('queued','running','awaiting_approval')").fetch_one(&st.db).await?}))
}

// --------------------------------------------------------------- dashboard ---

pub async fn dashboard(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let k: Value = sqlx::query_scalar(&one_sql("SELECT count(*) FILTER (WHERE verdict='passed') AS passed, count(*) FILTER (WHERE verdict='failed') AS failed, count(*) FILTER (WHERE verdict='inconclusive') AS inconclusive,
        count(*) FILTER (WHERE regression) AS worse, (SELECT count(*) FROM range_runs WHERE status='awaiting_approval') AS waiting, (SELECT count(*) FROM range_runs WHERE status IN ('queued','running','collecting')) AS active,
        (SELECT count(*) FROM range_assets WHERE enabled) AS assets, (SELECT count(*) FROM range_runners WHERE enabled) AS runners, (SELECT count(*) FROM range_runners WHERE enabled AND last_seen > now() - interval '30 seconds') AS online
        FROM range_runs WHERE created_at > now() - interval '30 days'")).fetch_one(&st.db).await?;
    let cover = range::coverage(&st).await?;
    let mut checks: Vec<(bool, String, String)> = cover.iter().map(|c| (c["technique"] == "", s(&c["check"]).into(), s(&c["technique"]).into())).collect();
    checks.sort(); checks.dedup();
    let techniques: Vec<Value> = checks.into_iter().map(|c| json!({"name": c.1, "id": c.2})).collect();
    let mut assets: Vec<(String, String)> = cover.iter().map(|c| (c["asset"].as_str().unwrap_or("").into(), c["asset_id"].as_str().unwrap_or("").into())).collect();
    assets.sort(); assets.dedup();
    let matrix: Vec<Value> = assets.iter().map(|(name, id)| json!({"name": name, "id": id, "cells": techniques.iter().map(|t| cover.iter().find(|c| c["asset_id"] == **id && c["check"] == t["name"])).collect::<Vec<_>>()})).collect();
    let capacity = list(&st.db, "SELECT * FROM (SELECT DISTINCT ON (r.asset_id) r.id, a.name, (r.summary->>'capacity')::float8 AS n, r.ended_at FROM range_runs r JOIN range_assets a ON a.id=r.asset_id
        WHERE r.status='done' AND (r.summary->>'capacity')::float8 > 0 ORDER BY r.asset_id, r.n DESC) x ORDER BY n DESC").await?;
    let days = list(&st.db, "SELECT to_char(d,'MM-DD') AS day, count(r.id) FILTER (WHERE verdict='passed') AS passed, count(r.id) FILTER (WHERE verdict='failed') AS failed, count(r.id) FILTER (WHERE verdict='inconclusive') AS inconclusive
        FROM generate_series(current_date-13, current_date, '1 day') d LEFT JOIN range_runs r ON r.created_at::date=d::date GROUP BY d ORDER BY d").await?;
    let most = days.as_array().into_iter().flatten().map(|d| ["passed", "failed", "inconclusive"].iter().filter_map(|k| d[*k].as_i64()).sum::<i64>()).max().unwrap_or(0);
    let worse = list(&st.db, &format!("{RUN_ROW} WHERE r.regression AND r.created_at > now() - interval '30 days' ORDER BY r.n DESC LIMIT 8")).await?;
    let recent = list(&st.db, &format!("{RUN_ROW} ORDER BY r.n DESC LIMIT 12")).await?;
    render(&st, Some(&u), "ares.html", json!({"k": k, "techniques": techniques, "matrix": matrix, "capacity": capacity, "days": days, "most": most, "worse": worse, "recent": recent, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

pub async fn switch(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.runners").await?;
    let on = field(&f, "on") == "true";
    if on { range::order_key(&st).await?; }
    set_setting(&st.db, range::ENABLED, json!(on)).await?;
    audit::log(&st.db, Some(u.id), "user", "ares.switch", "settings", range::ENABLED, json!({"on": on})).await?;
    Ok(flash("/ares/runners", if on { "ARES is on" } else { "ARES is off: running tests stop within a second" }))
}

/// For anybody who is signed in.
pub async fn stop_all(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "").await?;
    let n = range::stop(&st, None, Some(u.id), &format!("everything was stopped by {}", u.username)).await?;
    Ok(flash("/ares/runs", &format!("{n} test(s) stopped")))
}

// ------------------------------------------------------------------ assets ---

pub async fn assets(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT a.*, NULL AS openapi, a.openapi IS NOT NULL AS has_api, e.name AS engagement, d.name AS device, d.firmware, (SELECT count(*) FROM range_runs WHERE asset_id=a.id) AS runs,
        (SELECT row_to_json(x) FROM (SELECT id, n, verdict, status, ended_at FROM range_runs WHERE asset_id=a.id ORDER BY n DESC LIMIT 1) x) AS last
        FROM range_assets a JOIN engagements e ON e.id=a.engagement_id LEFT JOIN devices d ON d.integration_id=a.integration_id AND d.remote_id=a.appliance ORDER BY a.enabled DESC, a.name").await?;
    render(&st, Some(&u), "ares_assets.html", json!({"rows": rows, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

async fn asset_ctx(st: &AppState) -> Result<Value, AppError> {
    Ok(json!({"engagements": list(&st.db, "SELECT id, name, status FROM engagements WHERE status='active' ORDER BY name").await?, "platforms": PLATFORMS,
        "devices": list(&st.db, "SELECT d.integration_id, d.remote_id, d.name, d.kind, d.firmware, i.name AS satom FROM devices d JOIN integrations i ON i.id=d.integration_id WHERE i.kind='satom' AND i.enabled ORDER BY d.name").await?}))
}

pub async fn asset_new(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need("range.assets")?;
    let mut c = asset_ctx(&st).await?;
    c["a"] = json!({"engagement_id": q.get("engagement"), "platform": "fortiweb", "must_block": true, "log_source": "satom", "servers": [], "base_url": q.get("url").cloned().unwrap_or_default(), "name": "", "direct_url": "", "appliance": ""});
    c["ares"] = frame(&st).await?;
    render(&st, Some(&u), "ares_asset.html", c)
}

pub async fn asset(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let a: Value = sqlx::query_scalar(&one_sql("SELECT a.*, e.name AS engagement, d.name AS device, d.firmware FROM range_assets a JOIN engagements e ON e.id=a.engagement_id LEFT JOIN devices d ON d.integration_id=a.integration_id AND d.remote_id=a.appliance WHERE a.id=$1")).bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let mut c = asset_ctx(&st).await?;
    c["a"] = a;
    c["runs"] = sqlx::query_scalar(&list_sql(&format!("{RUN_ROW} WHERE r.asset_id=$1 ORDER BY r.n DESC LIMIT 30"))).bind(id).fetch_one(&st.db).await?;
    c["cover"] = json!(range::coverage(&st).await?.into_iter().filter(|c| c["asset_id"] == json!(id)).collect::<Vec<_>>());
    // One line per load test that was repeated: the same question, over time.
    let hist: Vec<(String, String, f64)> = sqlx::query_as("SELECT test_key, plan->>'title', (summary->'totals'->>'p95')::float8 FROM range_runs WHERE asset_id=$1 AND status='done' AND summary->'totals'->>'p95' IS NOT NULL ORDER BY n DESC LIMIT 200").bind(id).fetch_all(&st.db).await?;
    let mut lines: Vec<(String, String, Vec<f64>)> = Vec::new();
    for (k, t, v) in hist.into_iter().rev() { match lines.iter_mut().find(|l| l.0 == k) { Some(l) => l.2.push(v), None => lines.push((k, t, vec![v])) } }
    c["charts"] = lines.iter().filter(|l| l.2.len() > 1).map(|l| chart(&format!("{}: p95 of each run", l.1), "ms", "run", &l.2)).collect();
    c["msg"] = json!(q.get("msg"));
    c["ares"] = frame(&st).await?;
    render(&st, Some(&u), "ares_asset.html", c)
}

/// Saves a new asset (no id) or an existing one. A changed address is checked against the scope at once, not at the first test.
async fn save_asset(st: &AppState, f: &Form, user: Uuid, id: Option<Uuid>) -> Result<Uuid> {
    let name = field(f, "name").trim();
    ensure!((3..=80).contains(&name.len()), "name: 3 to 80 characters");
    let eng = Uuid::parse_str(field(f, "engagement_id")).context("choose the engagement that authorises the tests")?;
    let platform = field(f, "platform");
    ensure!(PLATFORMS.contains(&platform), "choose the platform");
    let env = if field(f, "environment") == "test" { "test" } else { "lab" };
    let (base, direct) = (field(f, "base_url").trim().trim_end_matches('/'), field(f, "direct_url").trim().trim_end_matches('/'));
    for u in [base, direct] { if u == base || !u.is_empty() { range::parse_url(u)?; } }
    let servers: Vec<String> = field(f, "servers").split([',', ' ', '\n', '\r']).filter(|s| !s.is_empty()).map(|s| s.parse::<std::net::IpAddr>().map(|i| i.to_string()).with_context(|| format!("“{s}” is not an address"))).collect::<Result<_>>()?;
    ensure!(servers.len() <= 32, "at most 32 servers");
    let (integration, appliance) = match field(f, "device").split_once('|') { Some((i, a)) => (Some(Uuid::parse_str(i)?), a.to_string()), None => (None, String::new()) };
    let log = match field(f, "log_source") { "satom" => { ensure!(integration.is_some(), "to read the log through SATOM, choose its device"); "satom" } "runner" => "runner", _ => "none" };
    let rps: Option<i32> = match field(f, "known_rps").trim() { "" => None, s => Some(s.parse().ok().filter(|n| *n > 0).context("known rate: a number of requests per second")?) };
    let api: Option<Value> = match field(f, "openapi").trim() { "" => None, s => { let d: Value = serde_json::from_str(s).context("the OpenAPI document has to be JSON")?; core::endpoints(&d)?; Some(d) } };
    let policy = field(f, "policy").trim();
    ensure!(policy.len() <= 128, "policy: at most 128 characters");
    let new = id.is_none();
    let id = id.unwrap_or_else(Uuid::new_v4);
    if new {
        sqlx::query("INSERT INTO range_assets(id,engagement_id,name,base_url,direct_url,servers,environment,platform,must_block,log_source,integration_id,appliance,known_rps,openapi,created_by,policy) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)")
    } else {
        sqlx::query("UPDATE range_assets SET engagement_id=$2,name=$3,base_url=$4,direct_url=$5,servers=$6,environment=$7,platform=$8,must_block=$9,log_source=$10,integration_id=$11,appliance=$12,known_rps=$13,openapi=$14,policy=$16,updated_at=now() WHERE id=$1 AND $15::uuid IS NOT NULL")
    }.bind(id).bind(eng).bind(name).bind(base).bind(direct).bind(&servers).bind(env).bind(platform).bind(field(f, "must_block") == "on").bind(log).bind(integration).bind(&appliance).bind(rps).bind(api).bind(user).bind(policy).execute(&st.db).await?;
    audit::log(&st.db, Some(user), "user", if new { "ares.asset_created" } else { "ares.asset_updated" }, "range_asset", &id.to_string(), json!({"name": name, "url": base, "direct": direct, "servers": servers, "engagement": eng})).await?;
    Ok(id)
}

pub async fn asset_create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.assets").await?;
    Ok(match save_asset(&st, &f, u.id, None).await { Ok(id) => to(&format!("/ares/assets/{id}")), Err(e) => flash("/ares/assets", &shown(&e)) })
}
pub async fn asset_update(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.assets").await?;
    let id = uuid(&id)?;
    let back = format!("/ares/assets/{id}");
    Ok(match save_asset(&st, &f, u.id, Some(id)).await { Ok(_) => flash(&back, "saved"), Err(e) => flash(&back, &shown(&e)) })
}
pub async fn asset_toggle(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.assets").await?;
    let id = uuid(&id)?;
    let on: bool = sqlx::query_scalar("UPDATE range_assets SET enabled=NOT enabled, updated_at=now() WHERE id=$1 RETURNING enabled").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "ares.asset_toggle", "range_asset", &id.to_string(), json!({"enabled": on})).await?;
    Ok(flash("/ares/assets", if on { "asset enabled" } else { "asset disabled: no test can use it" }))
}

// ---------------------------------------------------------------- new test ---

pub async fn new(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need("range.run")?;
    let kind = KINDS.iter().find(|k| k.0 == field(&q, "kind")).unwrap_or(&KINDS[0]);
    render(&st, Some(&u), "ares_new.html", json!({
        "kind": kind.0, "kinds": KINDS, "about": kind.2, "asset": field(&q, "asset"), "capture": field(&q, "capture"),
        "assets": list(&st.db, "SELECT id, name, base_url, platform, servers, openapi IS NOT NULL AS has_api, direct_url<>'' AS direct FROM range_assets WHERE enabled ORDER BY name").await?,
        "runners": list(&st.db, "SELECT id, name, last_seen > now() - interval '30 seconds' AS online, info FROM range_runners WHERE enabled ORDER BY name").await?,
        "captures": list(&st.db, "SELECT id, name, summary->>'curve_of' AS of FROM range_captures ORDER BY created_at DESC LIMIT 100").await?,
        "scenarios": core::catalogue(), "limits": range::limits(), "stop": range::stop_if(), "r1": {"rps": core::R1_RPS, "conns": core::R1_CONNS},
        "max": {"rps": core::MAX_RPS, "conns": core::MAX_CONNS, "secs": core::MAX_SECS, "endurance": core::ENDURANCE_SECS, "endurance_rps": core::ENDURANCE_RPS, "fault": core::MAX_FAULT_S}, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

async fn ask_of(st: &AppState, f: &Form) -> Result<Ask> {
    let a = range::asset(st, Uuid::parse_str(field(f, "asset")).context("choose an asset")?).await?;
    let d = range::limits();
    let limits = Limits { rps: num(f, "rps", d.rps)?, conns: num(f, "conns", d.conns)?, secs: num(f, "secs", d.secs)?, bytes: num::<u64>(f, "mb", d.bytes >> 20)?.saturating_mul(1 << 20) };
    let path = match field(f, "path").trim() { "" => "/", p => p }.to_string();
    let scenarios: Vec<String> = core::catalogue().iter().filter(|s| field(f, &format!("s_{}", s.slug)) == "on").map(|s| s.slug.to_string()).collect();
    let work = match field(f, "kind") {
        "probes" => Work::Probes { scenarios },
        k @ ("load" | "fault") => {
            let mut curve: Vec<u32> = Vec::new();
            if let Ok(id) = Uuid::parse_str(field(f, "capture")) {
                let c: Value = sqlx::query_scalar("SELECT summary->'curve' FROM range_captures WHERE id=$1").bind(id).fetch_optional(&st.db).await?.context("unknown capture")?;
                curve = serde_json::from_value(c)?;
                let top = curve.iter().copied().max().unwrap_or(0);
                ensure!(top > 0, "that capture has no requests or connections to imitate");
                // Its shape, at the rate of this test.
                for v in &mut curve { *v = (*v as u64 * limits.rps as u64 / top as u64) as u32; }
            }
            let load = Load { profile: Profile::parse(field(f, "profile")).unwrap_or(Profile::Constant), http: if field(f, "http") == "2" { "2" } else { "1.1" }.into(), path, reuse: field(f, "reuse") != "off",
                body: num::<u32>(f, "body_kb", 0)?.saturating_mul(1024), slow_readers: num(f, "slow_readers", 0)?, curve };
            let fault = if k == "fault" {
                let x = Fault { server: field(f, "server").parse().context("choose the server that fails")?, kind: field(f, "fault_kind").into(), at_s: num(f, "at_s", 20)?, for_s: num(f, "for_s", 20)?, tolerate_s: num(f, "tolerate_s", 5)? };
                range::check_fault(&a, &x)?;
                Some(x)
            } else { None };
            Work::Load { load, scenarios, fault }
        }
        "tls" => Work::Tls,
        "limit" => Work::Limit { path, limit: num(f, "limit", 0)?, window_s: num(f, "window_s", 1)? },
        "bot" => Work::Bot { path },
        "api" => Work::Api { endpoints: core::endpoints(a.openapi.as_ref().context("the asset has no OpenAPI document: add it on its page")?)?.0 },
        "tcp" => Work::Tcp, "udp" => Work::Udp,
        "dns" => Work::Dns { zone: field(f, "zone").trim().into() },
        _ => anyhow::bail!("choose a kind of test"),
    };
    let s = range::stop_if();
    Ok(Ask { asset: a.id, runner: Uuid::parse_str(field(f, "runner")).ok(), title: field(f, "title").into(), work, limits, stop_if: StopIf { error_pct: num(f, "error_pct", s.error_pct)?, p95_ms: num(f, "p95_ms", s.p95_ms)? } })
}

async fn show_plan(st: &AppState, u: &auth::User, ask: &Ask, back: &str) -> R {
    let (p, checks) = match range::preview(st, ask).await { Ok(x) => x, Err(e) => return Ok(flash(back, &shown(&e))) };
    render(st, Some(u), "ares_plan.html", json!({"p": p, "sha": p.sha256(), "checks": checks, "ok": range::failed_checks(&checks).is_empty(), "ask": serde_json::to_string(ask)?, "work": p.work, "back": back,
        "campaigns": list(&st.db, "SELECT id, name, schedule FROM range_campaigns ORDER BY name").await?, "ares": frame(st).await?}))
}

/// Works out the plan and sends nothing.
pub async fn preview(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.run").await?;
    let back = format!("/ares/new?kind={}&asset={}", crate::state::urlenc(field(&f, "kind")), crate::state::urlenc(field(&f, "asset")));
    match ask_of(&st, &f).await { Ok(a) => show_plan(&st, &u, &a, &back).await, Err(e) => Ok(flash(&back, &shown(&e))) }
}

pub async fn create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.run").await?;
    let ask: Ask = serde_json::from_str(field(&f, "ask")).map_err(|_| AppError::bad("bad request"))?;
    Ok(match range::create(&st, &ask, Some(field(&f, "sha")), u.id, None).await { Ok(id) => to(&format!("/ares/runs/{id}")), Err(e) => flash("/ares/new", &shown(&e)) })
}

fn ask_from_plan(p: &Plan) -> Ask { Ask { asset: p.asset, runner: Some(p.runner), title: p.title.clone(), work: p.work.clone(), limits: p.limits, stop_if: p.stop_if.clone() } }

/// The same test again, through the plan page: everything is checked with today's addresses.
pub async fn again(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.run").await?;
    let id = uuid(&id)?;
    let p: Value = sqlx::query_scalar("SELECT plan FROM range_runs WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    show_plan(&st, &u, &ask_from_plan(&serde_json::from_value(p)?), &format!("/ares/runs/{id}")).await
}

// -------------------------------------------------------------------- runs ---

pub async fn runs(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let (page, per) = (field(&q, "page").parse::<i64>().unwrap_or(1).max(1), 50i64);
    let cond = "($1='' OR r.verdict=$1 OR r.status=$1) AND ($2='' OR r.plan->'work'->>'do'=$2) AND ($3='' OR a.name ILIKE '%'||$3||'%') AND ($4='' OR r.batch::text=$4)";
    let (v, k, a, b) = (field(&q, "state"), field(&q, "kind"), field(&q, "asset"), field(&q, "batch"));
    let rows: Value = sqlx::query_scalar(&list_sql(&format!("{RUN_ROW} WHERE {cond} ORDER BY r.n DESC LIMIT {per} OFFSET $5"))).bind(v).bind(k).bind(a).bind(b).bind((page - 1) * per).fetch_one(&st.db).await?;
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM range_runs r JOIN range_assets a ON a.id=r.asset_id WHERE {cond}")).bind(v).bind(k).bind(a).bind(b).fetch_one(&st.db).await?;
    let live = rows.as_array().into_iter().flatten().any(|r| ["queued", "running", "collecting"].contains(&r["status"].as_str().unwrap_or("")));
    render(&st, Some(&u), "ares_runs.html", json!({"rows": rows, "total": total, "page": page, "pages": (total + per - 1) / per, "qs": keep_qs(&q), "q": q, "live": live,
        "kinds": KINDS.iter().filter(|k| k.0 != "fault").map(|k| [k.0, k.1]).collect::<Vec<_>>(), "ares": frame(&st).await?, "msg": q.get("msg")}))
}

/// Points and SVG path of one series: 600 × 120, the baseline at the bottom.
fn chart(title: &str, unit: &str, step: &str, v: &[f64]) -> Value {
    let max = v.iter().cloned().fold(0.0, f64::max);
    let pts: Vec<(f64, f64)> = v.iter().enumerate().map(|(i, y)| (i as f64 * 600.0 / (v.len().max(2) - 1) as f64, 118.0 - y * 108.0 / max.max(1e-9))).collect();
    json!({"title": title, "unit": unit, "step": step, "max": max, "points": v.iter().map(|x| (x * 10.0).round() / 10.0).collect::<Vec<_>>(),
        "path": pts.iter().enumerate().map(|(i, (x, y))| format!("{}{x:.1} {y:.1}", if i == 0 { "M" } else { "L" })).collect::<Vec<_>>().join(" ")})
}

type SampleRow = (i32, i32, i32, i32, i32, f64, f64, f64, i64);
async fn samples(st: &AppState, id: Uuid) -> Result<Vec<SampleRow>> {
    Ok(sqlx::query_as("SELECT t,want,sent,ok,errors,p50,p95,p99,bytes FROM range_samples WHERE run_id=$1 ORDER BY t").bind(id).fetch_all(&st.db).await?)
}
/// At most 300 points: an hours-long run shows the worst value of each stretch, never an average that hides it.
fn thin(v: Vec<f64>) -> Vec<f64> { let n = v.len().div_ceil(300).max(1); v.chunks(n).map(|c| c.iter().cloned().fold(0.0, f64::max)).collect() }

async fn load_run(st: &AppState, id: Uuid) -> Result<Value, AppError> {
    let mut r: Value = sqlx::query_scalar(&one_sql("SELECT r.*, NULL AS report, a.name AS asset, a.platform, e.name AS engagement, w.name AS runner, q.username AS requested, p.username AS approved, c.name AS campaign, b.n AS baseline_n
        FROM range_runs r JOIN range_assets a ON a.id=r.asset_id JOIN engagements e ON e.id=r.engagement_id JOIN range_runners w ON w.id=r.runner_id LEFT JOIN users q ON q.id=r.requested_by LEFT JOIN users p ON p.id=r.approved_by
        LEFT JOIN range_campaigns c ON c.id=r.campaign_id LEFT JOIN range_runs b ON b.id=r.baseline_id WHERE r.id=$1")).bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    r["results"] = sqlx::query_scalar(&list_sql("SELECT * FROM range_results WHERE run_id=$1 ORDER BY n")).bind(id).fetch_one(&st.db).await?;
    Ok(r)
}

pub async fn run(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let r = load_run(&st, id).await?;
    let s = samples(&st, id).await?;
    let col = |f: fn(&SampleRow) -> f64| thin(s.iter().map(f).collect());
    let charts = if s.len() < 2 { vec![] } else { vec![chart("Good answers per second", "per second", "s", &col(|x| x.3 as f64)), chart("p95 latency", "ms", "s", &col(|x| x.6)), chart("Errors per second", "per second", "s", &col(|x| x.4 as f64))] };
    let others: Value = sqlx::query_scalar(&list_sql("SELECT x.id, x.n, x.verdict, x.ended_at, a.name AS asset FROM range_runs x JOIN range_assets a ON a.id=x.asset_id, range_runs r WHERE r.id=$1 AND x.id<>r.id AND x.status='done' AND x.plan->'work'->>'do'=r.plan->'work'->>'do' ORDER BY (x.test_key=r.test_key) DESC, x.n DESC LIMIT 40")).bind(id).fetch_one(&st.db).await?;
    let live = ["queued", "running", "collecting"].contains(&r["status"].as_str().unwrap_or(""));
    let findings: Value = sqlx::query_scalar(&list_sql("SELECT id, title FROM findings WHERE category=$1")).bind(format!("ARES #{}", r["n"])).fetch_one(&st.db).await?;
    render(&st, Some(&u), "ares_run.html", json!({"mine": r["requested_by"] == json!(u.id), "r": r, "charts": charts, "seconds": s.len(), "others": others, "live": live, "findings": findings,
        // Agents that explain; those that write signatures or tests start from a research case.
        "agents": super::pages::agent_list().as_array().into_iter().flatten().filter(|a| a["output"] == "note").collect::<Vec<_>>(), "tasks": super::pages::ai_tasks_for(&st, "range_run", &id.to_string()).await?, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

pub async fn decide(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.approve").await?;
    let id = uuid(&id)?;
    let ok = field(&f, "decision") == "approve";
    Ok(flash(&format!("/ares/runs/{id}"), &match range::decide(&st, id, u.id, ok, field(&f, "sha")).await { Ok(()) => if ok { "approved: the runner takes it now".into() } else { "rejected".to_string() }, Err(e) => shown(&e) }))
}

pub async fn stop(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "").await?;
    let id = uuid(&id)?;
    let n = range::stop(&st, Some(id), Some(u.id), &format!("stopped by {}", u.username)).await?;
    Ok(flash(&format!("/ares/runs/{id}"), if n > 0 { "stopping" } else { "it had already ended" }))
}

/// What failed becomes a finding of the engagement, with the run as its evidence.
pub async fn finding(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "engagements.edit").await?;
    let id = uuid(&id)?;
    let r = load_run(&st, id).await?;
    let back = format!("/ares/runs/{id}");
    if r["verdict"] != "failed" { return Ok(flash(&back, "only a failed test becomes a finding")); }
    let text: String = r["results"].as_array().into_iter().flatten().filter(|x| ["missed", "detected", "false_positive"].contains(&x["outcome"].as_str().unwrap_or("")))
        .map(|x| format!("- {} · {}: {}\n  {}\n", s(&x["scenario"]), s(&x["name"]), s(&x["outcome"]).replace('_', " "), s(&x["request"]))).collect();
    let fid = Uuid::new_v4();
    let eng = uuid(s(&r["engagement_id"]))?;
    sqlx::query("INSERT INTO findings(id,engagement_id,title,description,category,severity,source,impact,recommendation,created_by) VALUES($1,$2,$3,$4,$5,'medium','tool','','',$6)")
        .bind(fid).bind(eng).bind(format!("{} on {}", s(&r["plan"]["title"]), s(&r["asset"]))).bind(format!("ARES test #{} ({}).\n{}\n\n{text}", r["n"], s(&r["ended_at"]), s(&r["reason"]))).bind(format!("ARES #{}", r["n"])).bind(u.id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "finding.create", "finding", &fid.to_string(), json!({"engagement": eng, "source": "tool", "ares_run": id})).await?;
    Ok(to(&format!("/manual/findings/{fid}")))
}
fn s(v: &Value) -> &str { v.as_str().unwrap_or("") }

/// Two runs side by side: before and after a change, or two policies with the same traffic.
pub async fn compare(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let (a, b) = (load_run(&st, uuid(field(&q, "a"))?).await?, load_run(&st, uuid(field(&q, "b"))?).await?);
    let none = vec![];
    let (ra, rb) = (a["results"].as_array().unwrap_or(&none), b["results"].as_array().unwrap_or(&none));
    let rows: Vec<Value> = ra.iter().map(|x| { let y = rb.iter().find(|y| y["scenario"] == x["scenario"] && y["name"] == x["name"] && y["n"] == x["n"]); json!({"scenario": x["scenario"], "name": x["name"], "a": x["outcome"], "b": y.map(|y| &y["outcome"]), "diff": y.is_none_or(|y| y["outcome"] != x["outcome"])}) }).collect();
    let m = |r: &Value, p: &str| r["summary"].pointer(p).and_then(|v| v.as_f64());
    let nums: Vec<Value> = [("Requests per second", "/totals/rps"), ("p50 (ms)", "/totals/p50"), ("p95 (ms)", "/totals/p95"), ("p99 (ms)", "/totals/p99"), ("Jitter (ms)", "/totals/jitter"), ("Errors", "/totals/errors"), ("Mbit/s", "/totals/mbps"), ("TLS handshake (ms)", "/totals/handshake_ms"), ("Capacity (requests/s)", "/capacity"), ("Longest outage (s)", "/outage/longest_s"), ("Requests lost", "/outage/lost")]
        .iter().filter_map(|(n, p)| { let (x, y) = (m(&a, p)?, m(&b, p)?); Some(json!({"name": n, "a": x, "b": y, "pct": if x > 0.0 { Some((y - x) * 100.0 / x) } else { None }})) }).collect();
    render(&st, Some(&u), "ares_compare.html", json!({"a": a, "b": b, "rows": rows, "nums": nums, "ares": frame(&st).await?}))
}

// ----------------------------------------------------------------- reports ---

/// Everything an auditor needs of one run: the plan, the device, the numbers, each request, and what it does not prove.
async fn document(st: &AppState, id: Uuid) -> Result<Value, AppError> {
    let r = load_run(st, id).await?;
    let smp: Vec<Value> = samples(st, id).await?.iter().map(|x| json!({"t": x.0, "want": x.1, "sent": x.2, "ok": x.3, "errors": x.4, "p50": x.5, "p95": x.6, "p99": x.7, "bytes": x.8})).collect();
    let keep = |k: &str| r[k].clone();
    Ok(json!({"schema": range::REPORT, "forge": crate::state::VERSION, "run": keep("n"), "id": keep("id"), "status": keep("status"), "verdict": keep("verdict"), "reason": keep("reason"), "risk": keep("risk"),
        "plan": keep("plan"), "plan_sha256": keep("plan_sha256"), "engagement": keep("engagement"), "requested_by": keep("requested"), "approved_by": keep("approved"), "created_at": keep("created_at"), "started_at": keep("started_at"), "ended_at": keep("ended_at"),
        "device": keep("device"), "summary": keep("summary"), "log_error": keep("log_error"), "results": keep("results"), "samples": smp, "compared_with": keep("baseline_n"), "limits": limits_of(&r)}))
}

/// Said in every report: what this run cannot prove.
fn limits_of(r: &Value) -> Vec<&'static str> {
    let mut v = vec!["The traffic is synthetic and comes from one place: it shows how the control behaves, not how thousands of real users do."];
    match s(&r["plan"]["work"]["do"]) {
        "probes" => v.push("The attacks are textbook examples. Stopping them does not prove that a new or disguised attack is stopped."),
        "bot" => v.push("One browser approximates human behaviour: its mouse and keyboard are simulated. Controls that learn from many clients (machine learning) are not proven by it."),
        "load" => v.push("The figures are valid for this device, firmware, policy and size of request, and not for others."),
        "limit" => v.push("The limit was exceeded by 30 %, not by a flood: this does not measure how much attack traffic the device can take."),
        _ => {}
    }
    if r["log_error"] != "" { v.push("The log of the device could not be read during this run."); }
    if r["device"].is_null() { v.push("The version and load of the device were not read."); }
    v
}

fn run_blocks(d: &Value) -> Vec<Block> {
    let row = |a: &str, b: String| vec![a.to_string(), b];
    let p = &d["plan"];
    let mut facts = vec![row("What", "Value".into()), row("Verdict", s(&d["verdict"]).to_uppercase()), row("Asset", format!("{} ({})", s(&p["asset_name"]), s(&p["platform"]))),
        row("Address", format!("{}://{}:{} → {}", s(&p["target"]["scheme"]), s(&p["target"]["host"]), p["target"]["port"], s(&p["target"]["ip"]))), row("Engagement", s(&d["engagement"]).into()),
        row("Risk", s(&d["risk"]).into()), row("Requested by", s(&d["requested_by"]).into()), row("Approved by", d["approved_by"].as_str().unwrap_or("not needed").into()), row("Started", s(&d["started_at"]).into()), row("Ended", s(&d["ended_at"]).into()), row("Runner", s(&p["runner_name"]).into())];
    for (k, n) in [("firmware", "Firmware"), ("policy", "Policy"), ("config_rev", "Configuration revision"), ("cpu", "CPU after the test"), ("memory", "Memory after the test")] { if !d["device"][k].is_null() { facts.push(row(n, plain(&d["device"][k]))); } }
    let mut b = vec![Block::H("Result".into()), Block::P(s(&d["reason"]).into()), Block::Table { widths: vec![0.28, 0.72], rows: facts }];
    if let Some(t) = d["summary"]["totals"].as_object() {
        b.push(Block::H("Measurements".into()));
        let mut rows = vec![row("Measure", "Value".into())];
        for (k, n) in [("rps", "Requests per second"), ("p50", "p50 (ms)"), ("p95", "p95 (ms)"), ("p99", "p99 (ms)"), ("max", "Highest (ms)"), ("jitter", "Jitter (ms)"), ("sent", "Requests sent"), ("errors", "Errors"), ("new_conns", "New connections"), ("mbps", "Mbit/s"), ("handshake_ms", "TLS handshake (ms)")] { rows.push(row(n, format!("{:.1}", t.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0)))); }
        if let Some(c) = d["summary"]["capacity"].as_f64() { rows.push(row("Capacity (requests per second)", format!("{c:.0}"))); }
        b.push(Block::Table { widths: vec![0.5, 0.5], rows });
        let col = |k: &str| d["samples"].as_array().into_iter().flatten().filter_map(|x| x[k].as_f64()).collect::<Vec<_>>();
        b.push(Block::Line { title: "Good answers per second".into(), unit: "per second".into(), points: thin(col("ok")) });
        b.push(Block::Line { title: "p95 latency".into(), unit: "ms".into(), points: thin(col("p95")) });
    }
    if let Some(f) = d["summary"]["facts"].as_object().filter(|f| !f.is_empty()) {
        b.push(Block::H("Details".into()));
        b.push(Block::Table { widths: vec![0.28, 0.72], rows: std::iter::once(row("What", "Value".into())).chain(f.iter().map(|(k, v)| row(&k.replace('_', " "), plain(v)))).collect() });
    }
    if let Some(r) = d["results"].as_array().filter(|r| !r.is_empty()) {
        b.push(Block::H("Every request".into()));
        b.push(Block::Table { widths: vec![0.16, 0.32, 0.12, 0.1, 0.12, 0.18], rows: std::iter::once(["Scenario", "Request", "Technique", "HTTP", "Arrived", "Outcome"].map(String::from).to_vec())
            .chain(r.iter().map(|x| vec![s(&x["scenario"]).into(), s(&x["name"]).into(), s(&x["technique"]).into(), x["code"].to_string(), match x["arrived"].as_bool() { Some(true) => "yes", Some(false) => "no", None => "unknown" }.into(), s(&x["outcome"]).replace('_', " ")])).collect() });
    }
    b.push(Block::H("What this does not prove".into()));
    b.extend(d["limits"].as_array().into_iter().flatten().map(|l| Block::P(format!("• {}", s(l)))));
    b
}
fn plain(v: &Value) -> String { match v { Value::String(s) => s.clone(), Value::Null => "—".into(), Value::Object(m) => m.iter().map(|(k, v)| format!("{}: {}", k.replace('_', " "), plain(v))).collect::<Vec<_>>().join(", "), Value::Array(a) => a.iter().map(plain).collect::<Vec<_>>().join(", "), v => v.to_string() } }

fn file(name: &str, mime: &'static str, body: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, mime.to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response()
}
/// A cell that a spreadsheet could take for a formula is made text.
fn csv(rows: &[Vec<String>]) -> Vec<u8> {
    rows.iter().map(|r| r.iter().map(|c| { let c = if c.starts_with(['=', '+', '-', '@', '\t', '\r']) && c.parse::<f64>().is_err() { format!("'{c}") } else { c.clone() }; format!("\"{}\"", c.replace('"', "\"\"")) }).collect::<Vec<_>>().join(",") + "\r\n").collect::<String>().into_bytes()
}

pub async fn export(State(st): State<AppState>, jar: CookieJar, Path((id, fmt)): Path<(String, String)>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let d = document(&st, id).await?;
    if !["done", "stopped", "failed", "rejected", "expired"].contains(&s(&d["status"])) { return Ok(flash(&format!("/ares/runs/{id}"), "it has not ended yet")); }
    let name = format!("ares-{}", d["run"]);
    let out = match fmt.as_str() {
        "json" => {
            let key = match crate::packages::signing_key(&st).await { Ok(k) => k, Err(e) => return Ok(flash(&format!("/ares/runs/{id}"), &shown(&e))) };
            file(&format!("{name}.json"), "application/json", serde_json::to_vec_pretty(&forge_core::package::seal(d, &key))?)
        }
        "pdf" => file(&format!("{name}.pdf"), "application/pdf", pdf::write(&format!("ARES test #{} — {}", d["run"], s(&d["plan"]["title"])), &format!("FORGE {} · plan {}", crate::state::VERSION, &s(&d["plan_sha256"])[..16]), &run_blocks(&d))),
        "csv" => {
            let list = |k: &str, cols: &[&str]| std::iter::once(cols.iter().map(|c| c.to_string()).collect()).chain(d[k].as_array().into_iter().flatten().map(|x| cols.iter().map(|c| plain(&x[*c])).collect())).collect::<Vec<Vec<String>>>();
            let results = d["results"].as_array().is_some_and(|r| !r.is_empty());
            file(&format!("{name}.csv"), "text/csv; charset=utf-8", csv(&if results { list("results", &["n", "scenario", "technique", "name", "attack", "sent", "code", "ms", "arrived", "outcome", "request"]) } else { list("samples", &["t", "want", "sent", "ok", "errors", "p50", "p95", "p99", "bytes"]) }))
        }
        _ => return Err(AppError::not_found()),
    };
    audit::log(&st.db, Some(u.id), "user", "ares.export", "range_run", &id.to_string(), json!({"format": fmt})).await?;
    Ok(out)
}

/// Summary of a period or of one launch of a campaign, on the page and as PDF.
pub async fn report(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let days = field(&q, "days").parse::<i32>().unwrap_or(30).clamp(1, 366);
    let batch = field(&q, "batch");
    let rows: Value = sqlx::query_scalar(&list_sql(&format!("{RUN_ROW} WHERE r.status IN ('done','stopped','failed') AND CASE WHEN $1='' THEN r.created_at > now() - make_interval(days => $2) ELSE r.batch::text=$1 END ORDER BY a.name, r.n LIMIT 1000"))).bind(batch).bind(days).fetch_one(&st.db).await?;
    let all = rows.as_array().cloned().unwrap_or_default();
    let n = |v: &str| all.iter().filter(|r| r["verdict"] == v).count();
    let cover = range::coverage(&st).await?;
    let (proven, open) = (cover.iter().filter(|c| c["verdict"] == "passed" && c["stale"] == "").count(), cover.iter().filter(|c| c["verdict"] == "failed").count());
    let what = if batch.is_empty() { format!("last {days} days") } else { all.first().map_or("campaign".into(), |r| format!("campaign {}", s(&r["campaign"]))) };
    let head = format!("{} tests: {} passed, {} failed, {} inconclusive; {} got worse than before. Protection proven for {proven} of {} pairs of asset and check; {open} not protected.", all.len(), n("passed"), n("failed"), n("inconclusive"), all.iter().filter(|r| r["regression"] == true).count(), cover.len());
    if field(&q, "format") == "pdf" {
        let mut b = vec![Block::P(head), Block::H("Tests".into()), Block::Table { widths: vec![0.07, 0.22, 0.2, 0.13, 0.38], rows: std::iter::once(["#", "Test", "Asset", "Verdict", "Reason"].map(String::from).to_vec())
            .chain(all.iter().map(|r| vec![r["n"].to_string(), s(&r["title"]).into(), s(&r["asset"]).into(), s(&r["verdict"]).into(), s(&r["reason"]).into()])).collect() }, Block::H("Proven protection by check".into())];
        b.push(Block::Table { widths: vec![0.3, 0.16, 0.16, 0.38], rows: std::iter::once(["Asset", "Check", "Result", "Validity"].map(String::from).to_vec()).chain(cover.iter().map(|c| vec![s(&c["asset"]).into(), s(&c["check"]).into(), s(&c["verdict"]).into(), if c["stale"] == "" { format!("tested {}", s(&c["at"]).get(..10).unwrap_or("")) } else { format!("to be repeated: {}", s(&c["stale"])) }])).collect() });
        return Ok(file("ares-summary.pdf", "application/pdf", pdf::write(&format!("ARES summary — {what}"), &format!("FORGE {} · {}", crate::state::VERSION, chrono::Utc::now().format("%Y-%m-%d %H:%M UTC")), &b)));
    }
    render(&st, Some(&u), "ares_report.html", json!({"rows": rows, "head": head, "what": what, "days": days, "batch": batch, "cover": cover, "ares": frame(&st).await?}))
}

// --------------------------------------------------------------- campaigns ---

pub async fn campaigns(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT c.*, u.username, (SELECT coalesce(json_agg(b ORDER BY b.at DESC),'[]') FROM (SELECT batch, min(created_at) AS at, count(*) AS n, count(*) FILTER (WHERE verdict='passed') AS passed, count(*) FILTER (WHERE verdict='failed') AS failed, count(*) FILTER (WHERE verdict='inconclusive') AS inconclusive, bool_or(regression) AS worse
        FROM range_runs WHERE campaign_id=c.id GROUP BY batch ORDER BY 2 DESC LIMIT 5) b) AS batches FROM range_campaigns c LEFT JOIN users u ON u.id=c.created_by ORDER BY c.enabled DESC, c.name").await?;
    let names = list(&st.db, "SELECT id, name FROM range_assets").await?;
    let mut rows = rows;
    for c in rows.as_array_mut().into_iter().flatten() {
        c["tests"] = serde_json::from_value::<Vec<Ask>>(c["items"].clone()).unwrap_or_default().iter().map(|a| json!({"title": if a.title.is_empty() { range::title(&a.work) } else { a.title.clone() }, "risk": core::risk(&a.work, &a.limits),
            "asset": names.as_array().into_iter().flatten().find(|n| n["id"] == json!(a.asset)).map(|n| n["name"].clone())})).collect();
    }
    render(&st, Some(&u), "ares_campaigns.html", json!({"rows": rows, "assets": list(&st.db, "SELECT id, name, base_url FROM range_assets WHERE enabled ORDER BY name").await?, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

/// The nightly watch: every scenario and, on HTTPS, the TLS checks. Very little traffic.
fn watch_items(asset: Uuid, https: bool) -> Vec<Ask> {
    let one = |title: &str, work| Ask { asset, runner: None, title: title.into(), work, limits: range::limits(), stop_if: range::stop_if() };
    let mut v = vec![one("Nightly watch: security checks", Work::Probes { scenarios: core::catalogue().iter().map(|s| s.slug.to_string()).collect() })];
    if https { v.push(one("Nightly watch: TLS", Work::Tls)); }
    v
}

pub async fn campaign_create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.run").await?;
    let name = field(&f, "name").trim();
    if !(3..=80).contains(&name.len()) { return Ok(flash("/ares/campaigns", "name: 3 to 80 characters")); }
    let schedule = match field(&f, "schedule") { s @ ("daily" | "weekly") => s, _ => "manual" };
    let hour = field(&f, "hour").parse::<i16>().ok().filter(|h| (0..24).contains(h)).unwrap_or(2);
    let items = match Uuid::parse_str(field(&f, "watch")) { Ok(a) => { let a = range::asset(&st, a).await?; watch_items(a.id, a.base_url.starts_with("https://")) } Err(_) => vec![] };
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO range_campaigns(id,name,items,schedule,hour,stop_on_fail,next_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(id).bind(name).bind(json!(items)).bind(schedule).bind(hour)
        .bind(field(&f, "stop_on_fail") == "on").bind(range::next_at(schedule, hour as u32, chrono::Utc::now())).bind(u.id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ares.campaign_created", "range_campaign", &id.to_string(), json!({"name": name, "schedule": schedule, "tests": items.len()})).await?;
    Ok(flash("/ares/campaigns", if items.is_empty() { "created: prepare a test and add it from its plan" } else { "created" }))
}

/// `do`: add (a test from its plan), remove (one test), launch, toggle.
pub async fn campaign_do(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.run").await?;
    let id = if id == "add" { uuid(field(&f, "campaign"))? } else { uuid(&id)? };
    let mut tx = st.db.begin().await?;
    let (items, schedule, hour): (Value, String, i16) = sqlx::query_as("SELECT items, schedule, hour FROM range_campaigns WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?.ok_or_else(AppError::not_found)?;
    let mut items: Vec<Ask> = serde_json::from_value(items)?;
    let act = field(&f, "do");
    match act {
        "add" => {
            let ask: Ask = serde_json::from_str(field(&f, "ask")).map_err(|_| AppError::bad("bad request"))?;
            if items.len() >= 40 { return Ok(flash("/ares/campaigns", "at most 40 tests in a campaign")); }
            if schedule != "manual" && core::risk(&ask.work, &ask.limits) == "R2" { return Ok(flash("/ares/campaigns", "a test that needs approval (R2) cannot run by schedule: use a campaign that is started by hand")); }
            items.push(ask);
        }
        "remove" => { let n = field(&f, "n").parse::<usize>().unwrap_or(usize::MAX); if n < items.len() { items.remove(n); } }
        "launch" => {
            drop(tx);
            return Ok(match range::launch(&st, id, Some(u.id)).await {
                Ok((batch, n, e)) if e.is_empty() => flash(&format!("/ares/runs?batch={batch}"), &format!("{n} test(s) started")),
                Ok((_, n, e)) => flash("/ares/campaigns", &format!("{n} started; not started: {}", e.join(" · "))),
                Err(e) => flash("/ares/campaigns", &shown(&e)),
            });
        }
        "toggle" => { sqlx::query("UPDATE range_campaigns SET enabled=NOT enabled, next_at=$2 WHERE id=$1").bind(id).bind(range::next_at(&schedule, hour as u32, chrono::Utc::now())).execute(&mut *tx).await?; }
        _ => return Err(AppError::bad("bad action")),
    }
    sqlx::query("UPDATE range_campaigns SET items=$2 WHERE id=$1").bind(id).bind(json!(items)).execute(&mut *tx).await?;
    tx.commit().await?;
    audit::log(&st.db, Some(u.id), "user", &format!("ares.campaign_{act}"), "range_campaign", &id.to_string(), json!({"tests": items.len()})).await?;
    Ok(flash("/ares/campaigns", "saved"))
}

// ----------------------------------------------------- scenarios, captures ---

pub async fn scenarios(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    render(&st, Some(&u), "ares_scenarios.html", json!({"rows": core::catalogue(), "sha": core::catalogue_sha256(), "ares": frame(&st).await?}))
}

pub async fn captures(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT c.id, c.name, c.bytes, c.created_at, c.summary, u.username FROM range_captures c LEFT JOIN users u ON u.id=c.created_by ORDER BY c.created_at DESC LIMIT 200").await?;
    let pick = |k: &str| rows.as_array().into_iter().flatten().find(|r| r["id"] == json!(q.get(k))).cloned();
    let curves = |r: &Value| { let v = |k: &str| r["summary"][k].as_array().into_iter().flatten().filter_map(|x| x.as_f64()).collect::<Vec<_>>();
        vec![chart(&format!("{} per second", s(&r["summary"]["curve_of"])), "per second", "s", &thin(v("curve"))), chart("Volume", "Mbit/s", "s", &thin(v("mbps_curve")))] };
    let (a, b) = (pick("id"), pick("with"));
    render(&st, Some(&u), "ares_captures.html", json!({"charts": a.as_ref().map(curves), "charts_b": b.as_ref().map(curves), "a": a, "b": b, "rows": rows, "ares": frame(&st).await?, "msg": q.get("msg")}))
}

/// The file is read in memory and thrown away: only the summary is stored.
pub async fn capture_upload(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Query(q): Query<Form>, body: Bytes) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(h.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or(""))?;
    u.need("range.run")?;
    let name: String = field(&q, "name").chars().filter(|c| !c.is_control()).take(120).collect();
    let (sha, bytes) = (crate::auth::sha256_bytes(&body), body.len() as i64);
    let sum = match tokio::task::spawn_blocking(move || forge_core::pcap::summary(&body)).await? { Ok(s) => s, Err(e) => return Err(AppError::bad(shown(&e))) };
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO range_captures(id,name,sha256,bytes,summary,created_by) VALUES($1,$2,$3,$4,$5,$6)").bind(id).bind(&name).bind(&sha).bind(bytes).bind(sum).bind(u.id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ares.capture", "range_capture", &id.to_string(), json!({"name": name, "sha256": sha, "bytes": bytes})).await?;
    Ok(Json(json!({"go": format!("/ares/captures?id={id}")})).into_response())
}

// ----------------------------------------------------------------- runners ---

async fn runners_page(st: &AppState, u: &auth::User, token: Option<(String, String)>, msg: Option<String>) -> R {
    let rows = list(&st.db, "SELECT w.id, w.name, w.enabled, w.last_seen, w.info, w.created_at, coalesce(w.last_seen > now() - interval '30 seconds', false) AS online, (SELECT count(*) FROM range_runs WHERE runner_id=w.id) AS runs FROM range_runners w ORDER BY w.enabled DESC, w.name").await?;
    let veyrs = list(&st.db, "SELECT id, name FROM integrations WHERE kind='veyrs' AND enabled").await?;
    render(st, Some(u), "ares_runners.html", json!({"rows": rows, "token": token.as_ref().map(|t| &t.1), "name": token.as_ref().map(|t| &t.0), "key": range::public_key(st).await?, "url": st.cfg.base_url, "veyrs": veyrs, "catalogue": core::catalogue_sha256(), "ares": frame(st).await?, "msg": msg}))
}
pub async fn runners(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need("range.runners")?;
    runners_page(&st, &u, None, q.get("msg").cloned()).await
}
pub async fn runner_add(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.runners").await?;
    match range::register(&st, field(&f, "name"), u.id).await {
        // Shown in this answer only, never in a URL.
        Ok(t) => runners_page(&st, &u, Some((field(&f, "name").trim().to_ascii_lowercase(), t)), None).await,
        Err(e) => Ok(flash("/ares/runners", &shown(&e))),
    }
}
pub async fn runner_toggle(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = guard(&st, &jar, &f, "range.runners").await?;
    let id = uuid(&id)?;
    let on: bool = sqlx::query_scalar("UPDATE range_runners SET enabled=NOT enabled WHERE id=$1 RETURNING enabled").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "ares.runner_toggle", "range_runner", &id.to_string(), json!({"enabled": on})).await?;
    Ok(flash("/ares/runners", if on { "runner enabled" } else { "runner disabled: its token no longer works" }))
}
