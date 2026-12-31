//! ARES on the server: what may be tested, the signed order a runner collects, the permission it has to
//! renew every second, and the verdict. FORGE itself never sends test traffic. Pure rules: `forge_core::ares`.
//!
//! run: awaiting_approval → queued → running → collecting → done; or stopped, failed, rejected, expired.
//! Nothing here ever puts a run back: a test that ended is repeated only by asking for a new one.

use crate::proxy::AUTHORISED;
use crate::state::AppState;
use crate::audit;
use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use forge_core::ares::{self as core, Fault, Limits, Logged, Order, Outcome, Report, Sample, Shot, Signed, StopIf, Target, Verdict, Work};
use forge_core::scope;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use uuid::Uuid;

pub const ENABLED: &str = "ares.enabled";
/// Schema of a signed run report.
pub const REPORT: &str = "forge.ares-report/1";
/// Proof older than this has to be repeated.
const PROOF_DAYS: i32 = 90;
const ORDER_KEY: &str = "ares.order_key";
/// The device writes its log late: it is read this many times, 12 s apart, before a missing row counts.
const MAX_CHECKS: i32 = 5;
const CHECK_GAP_S: f64 = 12.0;
/// A runner that has not renewed for this long is gone (it stopped sending long before: 5 s).
const LEASE_DEAD_S: f64 = 20.0;
const QUEUE_MIN: i32 = 30;
const APPROVAL_H: i32 = 24;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub async fn enabled(st: &AppState) -> bool { crate::state::setting(&st.db, ENABLED).await == Some(json!(true)) }

/// The key that signs orders. It signs nothing else, and the runners have its public half.
pub async fn order_key(st: &AppState) -> Result<SigningKey> {
    if crate::state::setting(&st.db, ORDER_KEY).await.is_none() {
        let k = forge_core::package::generate_key();
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO NOTHING").bind(ORDER_KEY)
            .bind(json!(B64.encode(st.sbox.seal(&k.to_bytes())))).execute(&st.db).await?;
    }
    let v = crate::state::setting(&st.db, ORDER_KEY).await.context("the order key was not stored")?;
    let raw = st.sbox.open(&B64.decode(v.as_str().unwrap_or(""))?)?;
    Ok(SigningKey::from_bytes(&raw.as_slice().try_into().context("the order key is damaged")?))
}
pub async fn public_key(st: &AppState) -> Result<String> { Ok(B64.encode(order_key(st).await?.verifying_key().as_bytes())) }

// ------------------------------------------------------------------ assets ---

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Asset {
    pub id: Uuid, pub engagement_id: Uuid, pub name: String, pub base_url: String, pub direct_url: String, pub servers: Vec<String>,
    pub platform: String, pub must_block: bool, pub log_source: String, pub integration_id: Option<Uuid>, pub appliance: String, pub policy: String,
    pub known_rps: Option<i32>, pub openapi: Option<Value>, pub enabled: bool,
}
pub async fn asset(st: &AppState, id: Uuid) -> Result<Asset> {
    sqlx::query_as("SELECT id, engagement_id, name, base_url, direct_url, servers, platform, must_block, log_source, integration_id, appliance, policy, known_rps, openapi, enabled FROM range_assets WHERE id=$1")
        .bind(id).fetch_optional(&st.db).await?.context("unknown asset")
}

/// scheme://host[:port], nothing else.
pub fn parse_url(s: &str) -> Result<(String, String, u16)> {
    let (scheme, rest) = s.trim().trim_end_matches('/').split_once("://").context("write the address as http://host:port")?;
    let default = match scheme { "http" => 80, "https" => 443, "tcp" => 9100, "udp" => 9101, "dns" => 53, _ => bail!("the address must start with http://, https://, tcp://, udp:// or dns://") };
    let (host, port) = match rest.strip_prefix('[') {
        Some(r) => { let (h, p) = r.split_once(']').context("bad IPv6 address")?; (h, p.strip_prefix(':')) }
        None => match rest.split_once(':') { Some((h, p)) => (h, Some(p)), None => (rest, None) },
    };
    let port = port.map_or(Ok(default), |p| p.parse::<u16>().ok().filter(|p| *p > 0).context("bad port"))?;
    ensure!(core::valid_host(host), "write only the address and the port: no path, no user");
    Ok((scheme.into(), host.to_ascii_lowercase(), port))
}

/// The address is worked out once, here; the order carries it and the runner never resolves the name.
pub async fn resolve(url: &str) -> Result<Target> {
    let (scheme, host, port) = parse_url(url)?;
    let mut all: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port)).await.with_context(|| format!("{host} does not resolve"))?.map(|a| a.ip().to_canonical()).collect();
    all.sort(); // IPv4 first, and the same choice every time
    Ok(Target { scheme, ip: *all.first().with_context(|| format!("{host} has no address"))?, host, port })
}

/// Is this destination allowed by its engagement, now? The same answer for ARES and for the research PoC.
pub async fn in_scope(st: &AppState, engagement: Uuid, host: &str, ip: &str, port: u16) -> Result<std::result::Result<(), String>> {
    let row: Option<(String, bool, bool)> = sqlx::query_as(&format!("SELECT status, {AUTHORISED}, scope_by_name FROM engagements WHERE id=$1")).bind(engagement).fetch_optional(&st.db).await?;
    Ok(match row {
        None => Err("the engagement does not exist".into()),
        Some((s, _, _)) if s != "active" => Err(format!("the engagement is {s}")),
        Some((_, false, _)) => Err("the engagement is not authorised, or its authorisation expired".into()),
        Some((_, _, by_name)) => scope::decide_destination(&crate::proxy::rules(st, engagement).await?, host, ip, port, by_name),
    })
}

// -------------------------------------------------------------------- plan ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ask {
    pub asset: Uuid,
    #[serde(default)] pub runner: Option<Uuid>,
    #[serde(default)] pub title: String,
    pub work: Work,
    #[serde(default = "limits")] pub limits: Limits,
    #[serde(default = "stop_if")] pub stop_if: StopIf,
}
/// About 2 % of what a small virtual FortiWeb was measured to take.
pub fn limits() -> Limits { Limits { rps: 50, conns: 10, secs: 60, bytes: 100 << 20 } }
pub fn stop_if() -> StopIf { StopIf { error_pct: 5.0, p95_ms: 1000.0 } }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub title: String,
    pub engagement: Uuid, pub asset: Uuid, pub asset_name: String, pub platform: String,
    pub must_block: bool, pub log_source: String, pub integration: Option<Uuid>, pub appliance: String, pub policy: String,
    pub runner: Uuid, pub runner_name: String,
    pub target: Target, pub direct: Option<Target>, pub servers: Vec<IpAddr>,
    pub limits: Limits, pub stop_if: StopIf, pub work: Work,
    pub risk: String,
    /// Most requests this test can send.
    pub requests: u64,
    /// Percentage of what the device is known to take.
    pub load_pct: Option<f64>,
}
impl Plan {
    pub fn sha256(&self) -> String { hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default())) }
    /// The same question asked to the same asset.
    fn test_key(&self) -> String { hex::encode(Sha256::digest(json!([self.asset, self.work, self.limits.rps, self.limits.conns, self.limits.secs]).to_string())) }
}

fn requests(w: &Work, l: &Limits) -> u64 {
    let of = |s: &[String]| s.iter().filter_map(|s| core::scenario(s)).map(|s| s.probes.len() as u64).sum::<u64>();
    match w {
        Work::Probes { scenarios } => of(scenarios),
        Work::Load { load, scenarios, .. } => of(scenarios) + (0..l.secs).map(|t| if load.curve.is_empty() { load.profile.rate(l.rps, t, l.secs) } else { load.curve[t as usize % load.curve.len()] } as u64).sum::<u64>(),
        Work::Tls => 60,
        Work::Limit { limit, window_s, .. } => { let (a, b) = core::limit_plan(*limit, *window_s); (a + b + 1) as u64 * (window_s * 3).clamp(6, 60) as u64 }
        Work::Bot { .. } => 49,
        Work::Api { endpoints } => core::api_probes(endpoints).len() as u64,
        Work::Tcp | Work::Udp | Work::Dns { .. } => l.rps as u64 * l.secs as u64,
    }
}

fn check(name: &str, r: std::result::Result<String, String>) -> Value {
    let (ok, detail) = match r { Ok(d) => (true, d), Err(d) => (false, d) };
    json!({"name": name, "ok": ok, "detail": detail})
}

/// The first barrier, with the reason of each answer. Used when a test is planned, and again when its order is handed out.
pub async fn barrier(st: &AppState, p: &Plan) -> Result<Vec<Value>> {
    let mut c = vec![check("ARES is switched on", if enabled(st).await { Ok(String::new()) } else { Err("an administrator switches it on in ARES › Runners".into()) })];
    let a = asset(st, p.asset).await?;
    c.push(check("The asset is enabled", if a.enabled { Ok(a.name) } else { Err("it was disabled".into()) }));
    for (what, t) in std::iter::once(("Target", &p.target)).chain(p.direct.iter().map(|d| ("Direct address", d))) {
        let r = if core::is_private(t.ip) { in_scope(st, p.engagement, &t.host, &t.ip.to_string(), t.port).await? } else { Err(format!("{} is not a private address: ARES only tests private networks", t.ip)) };
        c.push(check(&format!("{what} in scope"), r.map(|_| format!("{} → {}:{}", t.host, t.ip, t.port))));
    }
    let port = p.direct.as_ref().map_or(p.target.port, |d| d.port);
    let mut servers = p.servers.clone();
    if let Work::Load { fault: Some(f), .. } = &p.work { if !servers.contains(&f.server) { servers.push(f.server) } }
    for ip in servers {
        let r = if core::is_private(ip) { in_scope(st, p.engagement, &ip.to_string(), "", port).await? } else { Err(format!("{ip} is not a private address")) };
        c.push(check("Server in scope", r.map(|_| ip.to_string())));
    }
    c.push(check("Within the ceilings", p.limits.check().and_then(|_| core::check_work(&p.work, &p.limits)).map(|_| format!("{} requests/s, {} connections, {} s", p.limits.rps, p.limits.conns, p.limits.secs)).map_err(|e| format!("{e:#}"))));
    let run: Option<(bool, bool, Value)> = sqlx::query_as("SELECT enabled, coalesce(last_seen > now() - interval '30 seconds', false), info FROM range_runners WHERE id=$1").bind(p.runner).fetch_optional(&st.db).await?;
    c.push(check("The runner is ready", match run {
        None | Some((false, _, _)) => Err("it was revoked".into()),
        Some((_, false, _)) => Err("it has not called for more than 30 seconds: is it running?".into()),
        Some((_, _, i)) => {
            let nets: Vec<String> = serde_json::from_value(i["networks"].clone()).unwrap_or_default();
            let max: Option<Limits> = serde_json::from_value(i["limits"].clone()).ok();
            if i["catalogue"] != json!(core::catalogue_sha256()) { Err(format!("its version ({}) has another scenario catalogue: update it", i["version"].as_str().unwrap_or("?"))) }
            else if let Err(e) = core::allowed_address(p.target.ip, &nets) { Err(format!("{e:#}")) }
            else if max.is_some_and(|m| !p.limits.within(&m)) { Err("the test goes over the ceilings set on the runner".into()) }
            else if matches!(p.work, Work::Bot { .. }) && i["browser"] != true { Err("it has no Chromium: use the runner image with a browser".into()) }
            else { Ok(p.runner_name.clone()) }
        }
    }));
    Ok(c)
}

fn matches_scheme(w: &Work, scheme: &str) -> Result<()> {
    let ok = match w { Work::Tcp => scheme == "tcp", Work::Udp => scheme == "udp", Work::Dns { .. } => scheme == "dns", Work::Tls => scheme == "https", _ => scheme == "http" || scheme == "https" };
    ensure!(ok, "a {} test does not fit an asset with a {scheme}:// address", w.kind());
    Ok(())
}

/// Works everything out and sends nothing.
pub async fn preview(st: &AppState, ask: &Ask) -> Result<(Plan, Vec<Value>)> {
    let a = asset(st, ask.asset).await?;
    let target = resolve(&a.base_url).await?;
    // Nobody chose one: the first that is online and may send to this asset. By name, so that the same preview starts the same plan.
    let runners: Vec<(Uuid, String, Value)> = sqlx::query_as("SELECT id, name, info FROM range_runners WHERE enabled AND ($1::uuid IS NULL OR id=$1) ORDER BY coalesce(last_seen > now() - interval '30 seconds', false) DESC, name").bind(ask.runner).fetch_all(&st.db).await?;
    let reaches = |i: &Value| core::allowed_address(target.ip, &serde_json::from_value::<Vec<String>>(i["networks"].clone()).unwrap_or_default()).is_ok();
    let (runner, runner_name, _) = runners.iter().find(|r| reaches(&r.2)).or(runners.first()).cloned().context("there is no runner: register one in ARES › Runners")?;
    matches_scheme(&ask.work, &target.scheme)?;
    let direct = if a.direct_url.is_empty() { None } else { Some(resolve(&a.direct_url).await?) };
    let servers = a.servers.iter().map(|s| s.parse().with_context(|| format!("server {s}"))).collect::<Result<Vec<IpAddr>>>()?;
    let peak = match &ask.work { Work::Limit { limit, window_s, .. } => core::limit_plan(*limit, *window_s).1, Work::Load { .. } | Work::Tcp | Work::Udp | Work::Dns { .. } => ask.limits.rps, _ => 10 };
    let p = Plan {
        title: if ask.title.trim().is_empty() { title(&ask.work) } else { ask.title.trim().chars().take(120).collect() },
        engagement: a.engagement_id, asset: a.id, asset_name: a.name.clone(), platform: a.platform, must_block: a.must_block, log_source: a.log_source,
        integration: a.integration_id, appliance: a.appliance, policy: a.policy, runner, runner_name, target, direct, servers,
        risk: core::risk(&ask.work, &ask.limits).into(), requests: requests(&ask.work, &ask.limits),
        load_pct: a.known_rps.filter(|k| *k > 0).map(|k| peak as f64 * 100.0 / k as f64),
        limits: ask.limits, stop_if: ask.stop_if.clone(), work: ask.work.clone(),
    };
    let c = barrier(st, &p).await?;
    Ok((p, c))
}

pub fn title(w: &Work) -> String {
    match w {
        Work::Probes { scenarios } if scenarios.len() == 1 => core::scenario(&scenarios[0]).map_or("Security checks".into(), |s| s.title.into()),
        Work::Probes { scenarios } => format!("Security checks ({} scenarios)", scenarios.len()),
        Work::Load { fault: Some(_), .. } => "Failure of a server under load".into(),
        Work::Load { load, scenarios, .. } if scenarios.is_empty() => format!("Load, {}", serde_json::to_value(load.profile).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()),
        Work::Load { .. } => "Detection under load".into(),
        Work::Tls => "TLS".into(),
        Work::Limit { .. } => "Rate limit".into(),
        Work::Bot { .. } => "Bot mitigation".into(),
        Work::Api { .. } => "API contract".into(),
        Work::Tcp => "TCP".into(), Work::Udp => "UDP".into(), Work::Dns { .. } => "DNS".into(),
    }
}

pub fn failed_checks(c: &[Value]) -> Vec<String> {
    c.iter().filter(|x| x["ok"] != true).map(|x| format!("{}: {}", x["name"].as_str().unwrap_or(""), x["detail"].as_str().unwrap_or(""))).collect()
}

/// `seen` = hash of the plan the person read. If anything changed since, it is shown again instead of started.
pub async fn create(st: &AppState, ask: &Ask, seen: Option<&str>, user: Uuid, campaign: Option<(Uuid, Uuid)>) -> Result<Uuid> {
    let (p, checks) = preview(st, ask).await?;
    let (sha, bad) = (p.sha256(), failed_checks(&checks));
    if !bad.is_empty() {
        audit::log(&st.db, Some(user), "user", "ares.refused", "range_asset", &p.asset.to_string(), json!({"plan": sha, "checks": bad})).await?;
        bail!("not started. {}", bad.join(". "));
    }
    if seen.is_some_and(|s| s != sha) { bail!("something changed since the preview (address, asset or ceilings): look at it again"); }
    let (id, status) = (Uuid::new_v4(), if p.risk == "R2" { "awaiting_approval" } else { "queued" });
    let marker = format!("ar{}", &Uuid::new_v4().simple().to_string()[..14]);
    let key = p.test_key();
    let base: Option<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs WHERE test_key=$1 AND status='done' ORDER BY n DESC LIMIT 1").bind(&key).fetch_optional(&st.db).await?;
    sqlx::query("INSERT INTO range_runs(id,engagement_id,asset_id,runner_id,campaign_id,batch,plan,plan_sha256,test_key,marker,risk,status,requested_by,baseline_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
        .bind(id).bind(p.engagement).bind(p.asset).bind(p.runner).bind(campaign.map(|c| c.0)).bind(campaign.map(|c| c.1)).bind(json!(p)).bind(&sha).bind(&key).bind(marker)
        .bind(&p.risk).bind(status).bind(user).bind(base).execute(&st.db).await?;
    audit::log(&st.db, Some(user), "user", "ares.requested", "range_run", &id.to_string(), json!({"title": p.title, "plan": sha, "risk": p.risk, "target": p.target, "limits": p.limits, "runner": p.runner_name, "campaign": campaign.map(|c| c.0)})).await?;
    Ok(id)
}

pub async fn decide(st: &AppState, id: Uuid, user: Uuid, approve: bool, seen: &str) -> Result<()> {
    let row: Option<(Uuid, String, String)> = sqlx::query_as("SELECT requested_by, plan_sha256, status FROM range_runs WHERE id=$1").bind(id).fetch_optional(&st.db).await?;
    let (by, sha, status) = row.context("unknown run")?;
    ensure!(status == "awaiting_approval", "this test is not waiting for approval");
    if by == user && approve {
        audit::log(&st.db, Some(user), "user", "ares.approve_refused", "range_run", &id.to_string(), json!({"reason": "own request"})).await?;
        bail!("another person has to approve it: you asked for it");
    }
    ensure!(sha == seen, "the plan is not the one you were looking at: reload the page");
    let q = if approve { "UPDATE range_runs SET status='queued', approved_by=$2, approved_at=now() WHERE id=$1 AND status='awaiting_approval'" }
        else { "UPDATE range_runs SET status='rejected', reason='rejected by the approver', approved_at=now(), ended_at=now() WHERE id=$1 AND status='awaiting_approval' AND $2::uuid IS NOT NULL" };
    ensure!(sqlx::query(q).bind(id).bind(user).execute(&st.db).await?.rows_affected() == 1, "somebody else decided first");
    audit::log(&st.db, Some(user), "user", if approve { "ares.approved" } else { "ares.rejected" }, "range_run", &id.to_string(), json!({"plan": sha})).await?;
    Ok(())
}

/// `id` None = everything. What is waiting ends now; what is running loses its permission at the next renewal (1 s).
pub async fn stop(st: &AppState, id: Option<Uuid>, user: Option<Uuid>, why: &str) -> Result<u64> {
    let a = sqlx::query("UPDATE range_runs SET status='stopped', reason=$2, verdict='inconclusive', ended_at=now() WHERE ($1::uuid IS NULL OR id=$1) AND status IN ('awaiting_approval','queued')")
        .bind(id).bind(why).execute(&st.db).await?.rows_affected();
    let b = sqlx::query("UPDATE range_runs SET stop_wanted=$2 WHERE ($1::uuid IS NULL OR id=$1) AND status='running' AND stop_wanted=''").bind(id).bind(why).execute(&st.db).await?.rows_affected();
    if a + b > 0 || id.is_none() {
        audit::log(&st.db, user, if user.is_some() { "user" } else { "system" }, if id.is_some() { "ares.stop" } else { "ares.stop_all" }, "range_run", &id.map(|i| i.to_string()).unwrap_or_default(), json!({"reason": why, "waiting": a, "running": b})).await?;
    }
    Ok(a + b)
}

// ----------------------------------------------------------- the runner side ---

/// `ares_<first 12 of the id>_<secret>`; FORGE keeps only the hash.
pub async fn register(st: &AppState, name: &str, user: Uuid) -> Result<String> {
    let name = name.trim().to_ascii_lowercase();
    ensure!((3..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "name: 3 to 40 letters, digits or dashes");
    let (id, secret) = (Uuid::new_v4(), crate::auth::random_hex(24));
    let n = sqlx::query("INSERT INTO range_runners(id,name,token_hash,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(name) DO NOTHING").bind(id).bind(&name).bind(crate::auth::sha256(&secret)).bind(user).execute(&st.db).await?.rows_affected();
    ensure!(n == 1, "there is already a runner with that name");
    audit::log(&st.db, Some(user), "user", "ares.runner_registered", "range_runner", &id.to_string(), json!({"name": name})).await?;
    Ok(format!("ares_{}_{secret}", id.simple()))
}

pub async fn runner_of(st: &AppState, token: &str) -> Option<(Uuid, String)> {
    let (id, secret) = token.strip_prefix("ares_")?.split_once('_')?;
    let id = Uuid::parse_str(id).ok()?;
    let (hash, name): (String, String) = sqlx::query_as("SELECT token_hash, name FROM range_runners WHERE id=$1 AND enabled").bind(id).fetch_optional(&st.db).await.ok()??;
    crate::auth::ct_eq(&hash, &crate::auth::sha256(secret)).then_some((id, name))
}

/// End a run that did not reach a result.
async fn end(st: &AppState, id: Uuid, status: &str, why: &str) -> Result<()> {
    let n = sqlx::query("UPDATE range_runs SET status=$2, reason=$3, verdict='inconclusive', ended_at=now() WHERE id=$1 AND status IN ('awaiting_approval','queued','running','collecting')")
        .bind(id).bind(status).bind(why).execute(&st.db).await?.rows_affected();
    if n == 1 { audit::log(&st.db, None, "system", &format!("ares.{status}"), "range_run", &id.to_string(), json!({"reason": why})).await?; }
    Ok(())
}

/// The runner asks for work. Everything is checked again: minutes may have passed since the plan was made.
pub async fn claim(st: &AppState, runner: Uuid, info: &Value) -> Result<Option<Signed>> {
    let keep = json!({"version": info["version"], "networks": info["networks"], "limits": info["limits"], "catalogue": info["catalogue"], "browser": info["browser"], "sources": info["sources"], "log": info["log"]});
    sqlx::query("UPDATE range_runners SET last_seen=now(), info=$2 WHERE id=$1").bind(runner).bind(keep).execute(&st.db).await?;
    // A runner that asks is not running anything: whatever FORGE still believes it is doing was lost.
    let lost: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs WHERE runner_id=$1 AND status='running'").bind(runner).fetch_all(&st.db).await?;
    for id in lost { end(st, id, "stopped", "the runner restarted during the test; it is never sent again by itself").await?; }
    let got: Option<(Uuid, Value, String, String, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "UPDATE range_runs SET status='running', started_at=now(), lease_at=now() WHERE id=(SELECT id FROM range_runs WHERE status='queued' AND runner_id=$1 ORDER BY n FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, plan, plan_sha256, marker, campaign_id, batch").bind(runner).fetch_optional(&st.db).await?;
    let Some((id, plan, sha, marker, campaign, batch)) = got else { return Ok(None) };
    let p: Plan = serde_json::from_value(plan).context("unreadable plan")?;
    if let (Some(c), Some(b)) = (campaign, batch) {
        let cut: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM range_campaigns WHERE id=$1 AND stop_on_fail) AND EXISTS(SELECT 1 FROM range_runs WHERE batch=$2 AND verdict='failed')").bind(c).bind(b).fetch_one(&st.db).await?;
        if cut { end(st, id, "stopped", "an earlier test of the campaign failed").await?; return Ok(None); }
    }
    let mut bad = failed_checks(&barrier(st, &p).await?);
    match resolve(&asset(st, p.asset).await?.base_url).await {
        Ok(t) if t == p.target => {}
        Ok(t) => bad.push(format!("the address changed since it was planned: {} → {}", p.target.ip, t.ip)),
        Err(e) => bad.push(format!("{e:#}")),
    }
    if !bad.is_empty() { end(st, id, "failed", &format!("not sent. {}", bad.join(". "))).await?; return Ok(None); }
    let now = chrono::Utc::now().timestamp();
    let order = Order { v: 1, run: id.to_string(), runner: p.runner_name.clone(), issued: now, expires: now + core::ORDER_TTL_S, marker, target: p.target, direct: p.direct, servers: p.servers,
        limits: p.limits, stop_if: p.stop_if, work: p.work, catalogue: core::catalogue_sha256() };
    let signed = core::sign(&order, &order_key(st).await?)?;
    audit::log(&st.db, None, "system", "ares.order_signed", "range_run", &id.to_string(), json!({"plan": sha, "runner": p.runner_name, "target": order.target, "limits": order.limits, "expires": order.expires})).await?;
    Ok(Some(signed))
}

/// Renewal, once a second. `Err(why)` = stop now.
pub async fn lease(st: &AppState, runner: Uuid, run: Uuid, samples: Vec<Sample>) -> Result<std::result::Result<(), String>> {
    let row: Option<(String, bool)> = sqlx::query_as(&format!(
        "UPDATE range_runs r SET lease_at=now() FROM engagements e WHERE r.id=$1 AND r.runner_id=$2 AND r.status='running' AND e.id=r.engagement_id RETURNING r.stop_wanted, (e.status='active' AND {AUTHORISED})"))
        .bind(run).bind(runner).fetch_optional(&st.db).await?;
    sqlx::query("UPDATE range_runners SET last_seen=now() WHERE id=$1").bind(runner).execute(&st.db).await?;
    let Some((stop, live)) = row else { return Ok(Err("FORGE already ended this run".into())) };
    store_samples(st, run, &samples).await?;
    Ok(if !stop.is_empty() { Err(stop) } else if !live { Err("the engagement was closed, or its authorisation ended".into()) } else if !enabled(st).await { Err("ARES was switched off".into()) } else { Ok(()) })
}

async fn store_samples(st: &AppState, run: Uuid, samples: &[Sample]) -> Result<()> {
    if samples.is_empty() { return Ok(()); }
    ensure!(samples.len() <= core::ENDURANCE_SECS as usize + 60, "too many samples");
    sqlx::query("INSERT INTO range_samples(run_id,t,want,sent,ok,errors,p50,p95,p99,bytes) SELECT $1, x.t, x.want, x.sent, x.ok, x.errors, x.p50, x.p95, x.p99, x.bytes
        FROM jsonb_to_recordset($2) AS x(t int, want int, sent int, ok int, errors int, p50 float8, p95 float8, p99 float8, bytes bigint) ON CONFLICT DO NOTHING")
        .bind(run).bind(json!(samples)).execute(&st.db).await?;
    Ok(())
}

/// The runner refused the order: its own barrier acted.
pub async fn refused(st: &AppState, runner: Uuid, why: &str) -> Result<()> {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs WHERE runner_id=$1 AND status='running'").bind(runner).fetch_optional(&st.db).await?;
    if let Some(id) = id { end(st, id, "failed", &format!("the runner refused the order: {}", why.chars().take(400).collect::<String>())).await?; }
    Ok(())
}

/// false = this run is not waiting for a result (FORGE ended it, or it is another runner's).
pub async fn results(st: &AppState, runner: Uuid, run: Uuid, mut report: Report) -> Result<bool> {
    report.shots.truncate(2_000);
    let live: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM range_runs WHERE id=$1 AND runner_id=$2 AND status='running')").bind(run).bind(runner).fetch_one(&st.db).await?;
    if !live { return Ok(false); }
    store_samples(st, run, &report.samples).await?;
    let n = sqlx::query("UPDATE range_runs SET status='collecting', report=$3, lease_at=now() WHERE id=$1 AND runner_id=$2 AND status='running'").bind(run).bind(runner).bind(json!(report)).execute(&st.db).await?.rows_affected();
    if n == 1 { judge_later(st, run, 5.0).await?; }
    Ok(n == 1)
}

// ------------------------------------------------------------------- verdict ---

async fn judge_later(st: &AppState, run: Uuid, secs: f64) -> Result<()> {
    sqlx::query("INSERT INTO jobs(kind,payload,run_after) VALUES('ares_judge',$1, now() + make_interval(secs => $2))").bind(json!({"run_id": run})).bind(secs).execute(&st.db).await?;
    Ok(())
}

/// What the device logged about this run, and how it was: through SATOM, or from the runner's own WAF log.
async fn evidence(st: &AppState, p: &Plan, marker: &str, since: i64, r: &Report, first: bool) -> (Result<Vec<Value>, String>, Option<Value>) {
    match p.log_source.as_str() {
        "runner" => (r.log.clone().ok_or_else(|| "the runner could not read the log of the WAF (ARES_WAF_LOG)".into()), None),
        "satom" => {
            let Some(i) = p.integration else { return (Err("the asset has no SATOM pairing".into()), None) };
            // The configuration is read once: it costs the device more than the test did.
            let q = format!("forge/evidence?appliance_id={}&since={since}&marker={marker}&policy={}&config={}", crate::state::urlenc(&p.appliance), crate::state::urlenc(&p.policy), first as u8);
            match crate::satom::call(st, i, &q).await {
                Ok((200, v)) => {
                    let rows = match v["log_error"].as_str().filter(|e| !e.is_empty()) { Some(e) => Err(e.to_string()), None => Ok(v["rows"].as_array().cloned().unwrap_or_default()) };
                    (rows, Some(v["device"].clone()))
                }
                Ok((404, v)) if v["error"].is_null() => (Err("this SATOM has no /api/v1/forge/evidence (needs SATOM 4.21 or later)".into()), None),
                Ok((403, v)) if v["error"].is_null() => (Err("SATOM refused this address or this token (its list of allowed hosts, or an older SATOM)".into()), None),
                Ok((c, v)) => (Err(format!("SATOM HTTP {c}: {}", v["error"].as_str().or(v["message"].as_str()).unwrap_or(""))), None),
                Err(e) => (Err(format!("{e:#}")), None),
            }
        }
        _ => (Err("the asset has no log source".into()), None),
    }
}

/// Job `ares_judge`.
pub async fn judge(st: &AppState, run_id: &str) -> Result<()> {
    let id = Uuid::parse_str(run_id).context("fatal: bad run id")?;
    let row: Option<(Value, String, i64, Value, bool)> = sqlx::query_as("SELECT plan, marker, extract(epoch FROM started_at)::bigint - 5, report, device IS NULL FROM range_runs WHERE id=$1 AND status='collecting'").bind(id).fetch_optional(&st.db).await?;
    let Some((plan, marker, since, report, first)) = row else { return Ok(()) };
    let (p, r): (Plan, Report) = (serde_json::from_value(plan)?, serde_json::from_value(report)?);
    let (rows, device) = evidence(st, &p, &marker, since, &r, first).await;
    if let Some(d) = device { sqlx::query("UPDATE range_runs SET device=$2 || coalesce(device, '{}') WHERE id=$1 AND status='collecting'").bind(id).bind(d).execute(&st.db).await?; }
    conclude(st, id, rows).await
}

/// Separate from `judge` so that tests can feed the log.
pub async fn conclude(st: &AppState, id: Uuid, rows: Result<Vec<Value>, String>) -> Result<()> {
    let row: Option<(Value, String, Value, i32, Option<Uuid>)> = sqlx::query_as("UPDATE range_runs SET checks=checks+1 WHERE id=$1 AND status='collecting' RETURNING plan, marker, report, checks, baseline_id").bind(id).fetch_optional(&st.db).await?;
    let Some((plan, marker, report, checks, baseline)) = row else { return Ok(()) };
    let (p, r): (Plan, Report) = (serde_json::from_value(plan)?, serde_json::from_value(report)?);
    let needs_log = !r.shots.is_empty() || matches!(p.work, Work::Limit { .. });
    let mine = |s: &Shot| -> Vec<&Value> { let tag = format!("{marker}.{}", s.n); rows.iter().flatten().filter(|v| core::row_is(v, &tag)).collect() };
    let automation = r.shots.iter().any(|s| s.scenario == "bot-browser" && mine(s).into_iter().any(core::saw_automation));
    let shots: Vec<(Shot, Outcome)> = r.shots.iter().map(|s| {
        let l = if rows.is_err() { Logged::Unreadable } else { core::logged(&mine(s)) };
        let o = core::judge(s.attack, s.sent, s.arrived, s.code, l);
        (s.clone(), if automation && s.scenario == "bot-browser" && o == Outcome::FalsePositive { Outcome::Unknown } else { o })
    }).collect();
    let late = shots.iter().any(|(s, o)| !s.series && matches!(o, Outcome::Missed | Outcome::BlockedUnlogged));
    if needs_log && checks < MAX_CHECKS && p.log_source == "satom" && (rows.is_err() || late || rows.as_ref().is_ok_and(|r| r.is_empty())) {
        sqlx::query("UPDATE range_runs SET log_error=$2 WHERE id=$1 AND status='collecting'").bind(id).bind(rows.as_ref().err().cloned().unwrap_or_default()).execute(&st.db).await?;
        return judge_later(st, id, CHECK_GAP_S).await;
    }
    let mut summary = json!({"totals": r.totals, "calibration": r.calibration, "arrived": r.arrived, "share": r.share, "facts": r.facts, "count": count(&shots), "techniques": techniques(&shots, p.must_block)});
    let mut v: Vec<(Verdict, String)> = Vec::new();
    // The service degrading is a result; a person, the volume limit or a lost FORGE is an interruption, and half a
    // measurement proves nothing. Each request that was judged still counts.
    let cut = !r.stopped.is_empty() && !r.stopped.starts_with("stopped:");
    match &p.work {
        _ if cut => if !shots.is_empty() { v.push(core::verdict(&shots, p.must_block)); },
        Work::Probes { .. } | Work::Bot { .. } | Work::Api { .. } => {
            let (mut x, mut why) = core::verdict(&shots, p.must_block);
            if let (Work::Bot { .. }, Some(n), Verdict::Passed) = (&p.work, r.facts["note"].as_str(), x) { x = Verdict::Inconclusive; why = n.into(); }
            if automation {
                let note = "the device noticed that the runner's browser is automated, which is true: this does not tell how it treats people";
                let bots: Vec<_> = shots.iter().filter(|(s, _)| s.attack).cloned().collect();
                why = if x != Verdict::Inconclusive { format!("{why}; {note}") } else if bots.is_empty() { note.into() } else { format!("bots: {}; {note}", core::verdict(&bots, p.must_block).1) };
            }
            v.push((x, why));
        }
        Work::Load { fault: Some(f), .. } => { let (a, b, facts) = core::verdict_fault(&r, f); summary["outage"] = facts; v.push((a, b)); }
        Work::Load { load, scenarios, .. } => {
            if load.profile == core::Profile::Capacity { summary["capacity"] = json!(core::capacity(&r.samples, &p.stop_if)); }
            v.push(core::verdict_load(&r, &p.limits, &p.stop_if, load));
            if !scenarios.is_empty() { v.push(core::verdict(&shots, p.must_block)); }
        }
        Work::Tls => { let c = certificate(&r.facts["chain"], &p.target.host); v.push(core::verdict_tls(&r.facts, c["problem"].as_str().unwrap_or(""))); summary["certificate"] = c; if let Some(f) = summary["facts"].as_object_mut() { f.remove("chain"); } }
        Work::Limit { .. } => { let l = match &rows { Err(_) => Logged::Unreadable, Ok(r) => core::logged(&r.iter().collect::<Vec<_>>()) }; v.push(core::verdict_limit(&r.facts, l)); }
        Work::Tcp | Work::Udp | Work::Dns { .. } => v.push(match &r.totals {
            None => (Verdict::Inconclusive, "the runner sent no measurements".into()),
            Some(_) if !r.stopped.is_empty() => (Verdict::Failed, r.stopped.clone()),
            Some(t) => { let pct = t.errors as f64 * 100.0 / (t.ok + t.errors).max(1) as f64;
                (if t.ok > 0 && pct <= p.stop_if.error_pct { Verdict::Passed } else { Verdict::Failed }, format!("{:.0} per second, p95 {:.1} ms, {pct:.1} % lost", t.rps, t.p95)) }
        }),
    }
    let (mut verdict, mut why) = core::worst(v);
    if cut { why = if verdict == Verdict::Failed { format!("{}. {why}", r.stopped) } else { verdict = Verdict::Inconclusive; r.stopped.clone() }; }
    let regression = match baseline { Some(b) if verdict != Verdict::Inconclusive => worse(st, b, verdict, &shots, &summary).await?, _ => vec![] };
    summary["worse"] = json!(regression);
    let log_error = rows.as_ref().err().filter(|_| needs_log).cloned().unwrap_or_default();
    let mut tx = st.db.begin().await?;
    for (s, o) in &shots {
        let tech = core::scenario(&s.scenario).map_or("", |x| x.technique);
        sqlx::query("INSERT INTO range_results(run_id,n,scenario,technique,name,attack,sent,code,ms,arrived,outcome,request,error,log) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
            .bind(id).bind(s.n as i32).bind(&s.scenario).bind(tech).bind(&s.name).bind(s.attack).bind(s.sent).bind(s.code as i32).bind(s.ms).bind(s.arrived)
            .bind(json!(o).as_str().unwrap_or("unknown")).bind(&s.request).bind(&s.error).bind(json!(mine(s).iter().take(3).collect::<Vec<_>>())).execute(&mut *tx).await?;
    }
    let n = sqlx::query("UPDATE range_runs SET status=$2, verdict=$3, reason=$4, summary=$5, log_error=$6, regression=$7, ended_at=now() WHERE id=$1 AND status='collecting'")
        .bind(id).bind(if cut { "stopped" } else { "done" }).bind(verdict.as_str()).bind(&why).bind(&summary).bind(&log_error).bind(!regression.is_empty()).execute(&mut *tx).await?.rows_affected();
    if n == 0 { return Ok(()); }
    tx.commit().await?;
    audit::log(&st.db, None, "system", "ares.concluded", "range_run", &id.to_string(), json!({"verdict": verdict.as_str(), "reason": why, "worse_than_before": regression})).await?;
    Ok(())
}

fn count(shots: &[(Shot, Outcome)]) -> Value {
    let mut m = serde_json::Map::new();
    for (_, o) in shots { let k = json!(o).as_str().unwrap_or("").to_string(); let n = m.get(&k).and_then(|v| v.as_i64()).unwrap_or(0); m.insert(k, json!(n + 1)); }
    Value::Object(m)
}

/// Per ATT&CK technique: was it proven to be stopped? One attack that got through means no.
fn techniques(shots: &[(Shot, Outcome)], must_block: bool) -> Value {
    let mut m: std::collections::BTreeMap<&str, Vec<(Shot, Outcome)>> = Default::default();
    for (s, o) in shots { if let Some(x) = core::scenario(&s.scenario).filter(|x| !x.technique.is_empty()) { m.entry(x.technique).or_default().push((s.clone(), *o)); } }
    m.into_iter().map(|(k, v)| (k.to_string(), json!(core::verdict(&v, must_block).0))).collect::<serde_json::Map<_, _>>().into()
}

/// What got worse than in the last run of the same test: a request that was stopped and no longer is, a verdict, or more than a fifth slower.
async fn worse(st: &AppState, base: Uuid, now: Verdict, shots: &[(Shot, Outcome)], summary: &Value) -> Result<Vec<String>> {
    let Some((verdict, before)): Option<(Option<String>, Value)> = sqlx::query_as("SELECT verdict, summary FROM range_runs WHERE id=$1").bind(base).fetch_optional(&st.db).await? else { return Ok(vec![]) };
    let old: Vec<(i32, String)> = sqlx::query_as("SELECT n, outcome FROM range_results WHERE run_id=$1").bind(base).fetch_all(&st.db).await?;
    let mut out = Vec::new();
    if verdict.as_deref() == Some("passed") && now == Verdict::Failed { out.push("it passed last time".to_string()); }
    let rank = |o: &str| match o { "blocked" | "blocked_unlogged" | "passed" => 2, "detected" => 1, "missed" | "false_positive" => 0, _ => -1 };
    for (s, o) in shots.iter().filter(|(s, _)| !s.series) {
        let new = json!(o); let new = new.as_str().unwrap_or("");
        if let Some((_, was)) = old.iter().find(|(n, _)| *n == s.n as i32) {
            if rank(new) >= 0 && rank(was) > rank(new) { out.push(format!("{} · {}: {} → {}", s.scenario, s.name, was.replace('_', " "), new.replace('_', " "))); }
        }
    }
    let (a, b) = (before["totals"]["p95"].as_f64().unwrap_or(0.0), summary["totals"]["p95"].as_f64().unwrap_or(0.0));
    if a > 0.0 && b > a * 1.2 && b - a > 5.0 { out.push(format!("p95 latency: {a:.0} → {b:.0} ms")); }
    let (a, b) = (before["capacity"].as_f64().unwrap_or(0.0), summary["capacity"].as_f64().unwrap_or(0.0));
    if a > 0.0 && b < a * 0.8 { out.push(format!("capacity: {a:.0} → {b:.0} requests/s")); }
    Ok(out)
}

/// Proven protection: the last conclusive result of each check on each asset. A check is an attack technique or, when
/// the test has none, the test itself (bots, rate limit, failure of a server, TLS, API contract). `stale` says why it no
/// longer counts: another firmware or configuration since then, or it is old.
pub async fn coverage(st: &AppState) -> Result<Vec<Value>> {
    // A few names and a count: SATOM and VEYRS show this line in a table and must not cut it.
    let some = |label: &str, outcome: &str| { let a = format!("array_agg(DISTINCT x.name) FILTER (WHERE x.outcome='{outcome}')");
        format!("coalesce('; {label}: ' || array_to_string(({a})[1:5], ', ') || CASE WHEN cardinality({a}) > 5 THEN format(' and %s more', cardinality({a}) - 5) ELSE '' END, '')") };
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql(&format!(
        "SELECT DISTINCT ON (r.asset_id, t.key) r.asset_id, a.name AS asset, a.platform, a.appliance, t.key AS \"check\", t.technique, t.value AS verdict,
            CASE WHEN t.technique='' THEN r.reason ELSE (SELECT format('%s of %s blocked', count(*) FILTER (WHERE x.outcome IN ('blocked','blocked_unlogged')), count(*))
                || {} || {}
                FROM range_results x WHERE x.run_id=r.id AND x.technique=t.technique AND x.attack) END AS reason, r.id AS run_id, r.n, r.ended_at AS at, r.device->>'firmware' AS firmware, r.device->>'policy' AS policy, r.device->>'config_rev' AS config_rev, r.device->>'name' AS device,
            CASE WHEN r.ended_at < now() - interval '{PROOF_DAYS} days' THEN 'more than {PROOF_DAYS} days old'
                 WHEN d.firmware <> '' AND r.device->>'firmware' <> '' AND d.firmware <> r.device->>'firmware' THEN 'the firmware changed'
                 WHEN l.rev <> '' AND r.device->>'config_rev' <> '' AND l.rev <> r.device->>'config_rev' THEN 'the configuration changed'
                 WHEN a.updated_at > r.ended_at THEN 'the asset changed' ELSE '' END AS stale
         FROM range_runs r JOIN range_assets a ON a.id=r.asset_id AND a.enabled CROSS JOIN LATERAL (SELECT key, value, key AS technique FROM jsonb_each_text(r.summary->'techniques')
             UNION ALL SELECT r.plan->>'title', r.verdict, '' WHERE coalesce(r.summary->'techniques','{{}}')='{{}}' AND (r.plan->'work'->>'do' IN ('bot','limit','tls','api') OR r.plan->'work'->'fault'->>'kind' <> '')) t
         LEFT JOIN devices d ON d.integration_id=a.integration_id AND d.remote_id=a.appliance
         LEFT JOIN LATERAL (SELECT device->>'config_rev' AS rev FROM range_runs WHERE asset_id=a.id AND device->>'config_rev' <> '' ORDER BY n DESC LIMIT 1) l ON true
         WHERE r.status='done' AND t.value <> 'inconclusive' ORDER BY r.asset_id, t.key, r.n DESC", some("only detected", "detected"), some("not detected", "missed")))).fetch_one(&st.db).await?;
    let mut rows = rows.as_array().cloned().unwrap_or_default();
    for r in &mut rows { if let Some(t) = r["technique"].as_str().filter(|t| !t.is_empty()).map(core::technique_name) { r["check"] = t.into(); } }
    Ok(rows)
}

fn certificate(chain: &Value, host: &str) -> Value {
    use x509_parser::prelude::*;
    let Some(der) = chain[0].as_str().and_then(|s| B64.decode(s).ok()) else { return json!({"problem": "the device sent no certificate"}) };
    let Ok((_, c)) = X509Certificate::from_der(&der) else { return json!({"problem": "unreadable certificate"}) };
    let mut names: Vec<String> = c.subject_alternative_name().ok().flatten().map(|s| s.value.general_names.iter().filter_map(|n| match n {
        GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
        GeneralName::IPAddress(b) => <[u8; 4]>::try_from(*b).map(|b| IpAddr::from(b).to_string()).or_else(|_| <[u8; 16]>::try_from(*b).map(|b| IpAddr::from(b).to_string())).ok(),
        _ => None }).collect()).unwrap_or_default();
    if names.is_empty() { names = c.subject().iter_common_name().filter_map(|n| n.as_str().ok()).map(|s| s.to_ascii_lowercase()).collect(); }
    let covers = |n: &String| n == host || n.strip_prefix("*.").is_some_and(|d| host.split_once('.').is_some_and(|(_, r)| r == d));
    let (now, end) = (chrono::Utc::now().timestamp(), c.validity().not_after.timestamp());
    let problem = if end < now { "the certificate expired".to_string() } else if c.validity().not_before.timestamp() > now { "the certificate is not valid yet".into() }
        else if !names.iter().any(covers) { format!("the certificate is not for {host} (it says {})", if names.is_empty() { "nothing".into() } else { names.join(", ") }) } else { String::new() };
    json!({"names": names, "issuer": c.issuer().to_string(), "self_signed": c.issuer() == c.subject(), "days_left": (end - now) / 86_400, "problem": problem})
}

// ----------------------------------------------------- watch and campaigns ---

/// Every five seconds: runs whose runner vanished, requests nobody took, campaigns that are due.
pub async fn watch(st: AppState) {
    loop {
        if let Err(e) = tick(&st).await { tracing::warn!(error = %format!("{e:#}"), "ARES watch failed"); }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

pub async fn tick(st: &AppState) -> Result<()> {
    for (sql, status, why) in [
        (format!("status='running' AND lease_at < now() - interval '{LEASE_DEAD_S} seconds'"), "stopped", "the runner disappeared during the test".to_string()),
        (format!("status='queued' AND coalesce(approved_at, created_at) < now() - interval '{QUEUE_MIN} minutes' AND NOT EXISTS(SELECT 1 FROM range_runs x WHERE x.runner_id=range_runs.runner_id AND x.status IN ('running','collecting'))
            AND NOT EXISTS(SELECT 1 FROM range_runners w WHERE w.id=range_runs.runner_id AND w.last_seen > now() - interval '1 minute')"), "expired", format!("no runner took it in {QUEUE_MIN} minutes")),
        (format!("status='awaiting_approval' AND created_at < now() - interval '{APPROVAL_H} hours'"), "expired", format!("nobody approved it in {APPROVAL_H} hours")),
        // the judge job was lost
        ("status='collecting' AND lease_at < now() - interval '20 minutes'".to_string(), "failed", "the result could not be judged".to_string()),
    ] {
        let ids: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT id FROM range_runs WHERE {sql}")).fetch_all(&st.db).await?;
        for id in ids { end(st, id, status, &why).await?; }
    }
    if !enabled(st).await { return Ok(()); }
    let due: Vec<(Uuid, String, i16)> = sqlx::query_as("SELECT id, schedule, hour FROM range_campaigns WHERE enabled AND schedule<>'manual' AND next_at <= now()").fetch_all(&st.db).await?;
    for (id, schedule, hour) in due {
        // Move it on first: a failure must not launch it again every five seconds.
        sqlx::query("UPDATE range_campaigns SET next_at=$2 WHERE id=$1").bind(id).bind(next_at(&schedule, hour as u32, chrono::Utc::now())).execute(&st.db).await?;
        if let Err(e) = launch(st, id, None).await { tracing::warn!(campaign = %id, error = %format!("{e:#}"), "campaign not launched"); }
    }
    Ok(())
}

pub fn next_at(schedule: &str, hour: u32, now: chrono::DateTime<chrono::Utc>) -> Option<chrono::DateTime<chrono::Utc>> {
    let days = match schedule { "daily" => 1, "weekly" => 7, _ => return None };
    let today = now.date_naive().and_hms_opt(hour, 0, 0)?.and_utc();
    Some(if today > now { today } else { today + chrono::Duration::days(days) })
}

/// Every test of a campaign, in order, as one batch. A person's launch is theirs; the scheduler's belongs to whoever created it.
pub async fn launch(st: &AppState, id: Uuid, user: Option<Uuid>) -> Result<(Uuid, usize, Vec<String>)> {
    let (items, by): (Value, Uuid) = sqlx::query_as("SELECT items, created_by FROM range_campaigns WHERE id=$1 AND enabled").bind(id).fetch_optional(&st.db).await?.context("unknown or disabled campaign")?;
    // The rights of its owner count at the time it runs, not at the time it was written.
    let may: Option<(String, Vec<String>)> = sqlx::query_as("SELECT role, permissions FROM users WHERE id=$1 AND active").bind(user.unwrap_or(by)).fetch_optional(&st.db).await?;
    ensure!(may.is_some_and(|(r, p)| r == "admin" || p.iter().any(|x| x == "range.run")), "whoever created the campaign can no longer run tests");
    let (batch, mut n, mut errors) = (Uuid::new_v4(), 0, Vec::new());
    for ask in serde_json::from_value::<Vec<Ask>>(items)? {
        match create(st, &ask, None, user.unwrap_or(by), Some((id, batch))).await { Ok(_) => n += 1, Err(e) => errors.push(format!("{e:#}")) }
    }
    sqlx::query("UPDATE range_campaigns SET last_at=now(), last_error=$2 WHERE id=$1").bind(id).bind(errors.join(" · ")).execute(&st.db).await?;
    Ok((batch, n, errors))
}

/// After a restart of FORGE: a test that was running is over. The runner stopped by itself 5 s after losing contact.
pub async fn recover(st: &AppState) -> Result<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs WHERE status='running'").fetch_all(&st.db).await?;
    for id in ids { end(st, id, "stopped", "FORGE restarted during the test; start a new one to repeat it").await?; }
    // A result that had already arrived is judged; it sends nothing.
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs r WHERE status='collecting' AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.kind='ares_judge' AND j.status='queued' AND j.payload->>'run_id'=r.id::text)").fetch_all(&st.db).await?;
    for id in ids { judge_later(st, id, 1.0).await?; }
    Ok(())
}

/// A simulated fault is only possible on a server the asset lists.
pub fn check_fault(a: &Asset, f: &Fault) -> Result<()> {
    ensure!(a.servers.iter().any(|s| s.parse::<IpAddr>().is_ok_and(|s| s == f.server)), "choose one of the servers of the asset");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(parse_url("https://App.Lab").unwrap(), ("https".into(), "app.lab".into(), 443));
        assert_eq!(parse_url("http://[fd00::5]:8080/").unwrap(), ("http".into(), "fd00::5".into(), 8080));
        assert_eq!(parse_url("dns://192.0.2.1").unwrap().2, 53);
        for bad in ["app.lab", "ftp://a", "http://a/b", "http://u@a", "http://a:0", "http://a:x", "http://", "http://a?b"] { assert!(parse_url(bad).is_err(), "{bad}"); }
    }
    #[test]
    fn schedules() {
        let t = |s: &str| s.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
        assert_eq!(next_at("daily", 2, t("2026-12-29T01:00:00Z")), Some(t("2026-12-29T02:00:00Z")));
        assert_eq!(next_at("daily", 2, t("2026-12-29T02:00:00Z")), Some(t("2026-12-30T02:00:00Z")), "not twice in the same second");
        assert_eq!(next_at("weekly", 2, t("2026-12-29T03:00:00Z")), Some(t("2027-01-05T02:00:00Z")));
        assert_eq!(next_at("manual", 2, t("2026-12-29T03:00:00Z")), None);
    }
}
