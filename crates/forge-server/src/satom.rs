//! Optional SATOM integration (FORGE side), built ONLY on SATOM's verified API:
//!   GET /api/v1/ping        -> token identity: owner, scopes, capabilities, product
//!   GET /api/v1/appliances  -> device inventory incl. verbatim firmware string
//! (SATOM repo app/api_v1/routes.py; Bearer `fmk_<id>_<secret>` tokens, read scope).
//!
//! Pairing = inspect (TLS validated by WebPKI + leaf fingerprint shown) ->
//! administrator confirms identity/scopes -> token stored encrypted, fingerprint
//! pinned. FORGE never needs SATOM to run: failures only change the integration
//! state.
//!
//! Deployment goes the OTHER way and FORGE stays read-only: SATOM pulls signed
//! packages (`/api/v1/packages*`, pinned signing keys) and pushes them to its
//! FortiWebs. FORGE reads back what SATOM did:
//!   GET /api/v1/forge/deployments -> imports/deploys per FortiWeb (SATOM 4.20+,
//!   read capability `forge`; a 403/404 is recorded, never fails the sync).
//!   GET /api/v1/forge/ips -> what the IPS of each FortiGate does with each CVE
//!   (crate::ips); the detail of a device is read again only when its `revision` moves.
//!   GET /api/v1/forge/signatures -> Fortinet's own signatures on every device
//!   (crate::vendor_signatures); a catalogue is read once, however many devices have it.
//! Each item's `verdict` (SATOM 4.20+: verified = written and re-read, failed =
//! refused/mismatch/unverified, rolled back) feeds `packages::ingest_deployments`:
//! a verified deploy is what FORGE releases (`/api/v1/packages/releases`).

use crate::fortiweb::tls_fingerprint;
use crate::state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub struct Inspect {
    pub base_url: String,
    pub host: String,
    pub fingerprint: String,
    pub identity: Value,
}

pub fn parse_base(url: &str) -> Result<(String, String)> {
    let u = url.trim().trim_end_matches('/');
    let rest = u.strip_prefix("https://").context("fatal: SATOM URL must be https://")?;
    let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_string();
    if host.is_empty() || rest.contains('/') { bail!("fatal: use the SATOM base URL only, e.g. https://satom.example.com"); }
    Ok((u.to_string(), host))
}

/// The pin must describe the service FORGE talks to, whatever its port.
pub fn port_of(base: &str) -> u16 { base.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(443) }

async fn get(st: &AppState, base: &str, token: &str, path: &str) -> Result<(u16, Value, u128)> {
    let t0 = Instant::now();
    let r = st.http().get(format!("{base}/api/v1/{path}")).bearer_auth(token).timeout(Duration::from_secs(if path.starts_with("forge/evidence") || path.starts_with("forge/ips") || path.starts_with("forge/signatures") { 60 } else { 20 })).send().await
        .map_err(|e| if e.is_connect() || format!("{e:?}").contains("certificate") { anyhow::anyhow!("TLS/connection error: {e}") } else { e.into() })?;
    let code = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(json!({}));
    Ok((code, v, t0.elapsed().as_millis()))
}

pub async fn inspect(st: &AppState, url: &str, token: &str) -> Result<Inspect> {
    let (base, host) = parse_base(url)?;
    if !token.starts_with("fmk_") { bail!("fatal: expected a SATOM API token (fmk_…)"); }
    let fingerprint = tls_fingerprint(&host, port_of(&base)).await?;
    let (code, v, _) = get(st, &base, token, "ping").await?;
    match code {
        200 => {}
        401 | 403 => bail!("authentication failed (HTTP {code}): token invalid, revoked or its owner lacks permission"),
        c => bail!("unexpected HTTP {c} from /api/v1/ping"),
    }
    if v["ok"] != json!(true) { bail!("ping did not return ok"); }
    let scopes: Vec<String> = v["scopes"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    if scopes.iter().any(|s| s == "admin") {
        bail!("refused: this token has the SATOM 'admin' scope. Issue a read-scoped token for FORGE (least privilege)");
    }
    Ok(Inspect { base_url: base, host, fingerprint, identity: v })
}

pub async fn confirm(st: &AppState, insp: &Inspect, token: &str, name: &str, user: Uuid) -> Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO integrations(id,kind,name,base_url,token_enc,tls_fingerprint,remote_identity,state,created_by) VALUES($1,'satom',$2,$3,$4,$5,$6,'connected',$7)
                 ON CONFLICT(kind,base_url) DO UPDATE SET token_enc=EXCLUDED.token_enc, tls_fingerprint=EXCLUDED.tls_fingerprint, remote_identity=EXCLUDED.remote_identity,
                 state='connected', enabled=true, name=EXCLUDED.name, last_error=''")
        .bind(id).bind(name).bind(&insp.base_url).bind(st.sbox.seal(token.as_bytes())).bind(&insp.fingerprint).bind(&insp.identity).bind(user)
        .execute(&st.db).await?;
    let id: Uuid = sqlx::query_scalar("SELECT id FROM integrations WHERE kind='satom' AND base_url=$1").bind(&insp.base_url).fetch_one(&st.db).await?;
    crate::audit::log(&st.db, Some(user), "user", "integration.paired", "integration", &id.to_string(),
        json!({"base_url": insp.base_url, "fingerprint": insp.fingerprint, "token_public_id": insp.identity["token"], "scopes": insp.identity["scopes"], "product": insp.identity["product"]})).await?;
    crate::jobs::enqueue(st, "satom_sync", json!({"integration_id": id})).await?;
    Ok(id)
}

async fn set_state(st: &AppState, id: Uuid, state: &str, err: &str) -> Result<()> {
    sqlx::query("UPDATE integrations SET state=$2, last_error=$3 WHERE id=$1").bind(id).bind(state).bind(err).execute(&st.db).await?;
    Ok(())
}

pub async fn sync(st: &AppState, id: &str) -> Result<()> {
    let id = Uuid::parse_str(id).context("fatal: bad id")?;
    let (base, token_enc, pinned, enabled): (String, Option<Vec<u8>>, String, bool) =
        sqlx::query_as("SELECT base_url, token_enc, tls_fingerprint, enabled FROM integrations WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    let Some(token_enc) = token_enc.filter(|_| enabled) else { return Ok(()); };
    let token = st.sbox.open_string(&token_enc)?;
    let (_, host) = parse_base(&base)?;
    match tls_fingerprint(&host, port_of(&base)).await {
        Ok(fp) if fp == pinned => {}
        Ok(fp) => { set_state(st, id, "trust_error", &format!("certificate changed: pinned {pinned}, now {fp}. Re-authorize to accept the new certificate.")).await?; bail!("fatal: SATOM certificate fingerprint changed"); }
        Err(e) => { set_state(st, id, "degraded", &format!("{e:#}")).await?; return Err(e); }
    }
    let (code, v, ms) = match get(st, &base, &token, "appliances").await {
        Ok(x) => x,
        Err(e) => { set_state(st, id, "degraded", &format!("{e:#}")).await?; return Err(e); }
    };
    if code == 401 || code == 403 { set_state(st, id, "auth_failed", &format!("HTTP {code}: token revoked or permission removed in SATOM")).await?; bail!("fatal: SATOM auth failed"); }
    if code != 200 { set_state(st, id, "degraded", &format!("HTTP {code}")).await?; bail!("SATOM HTTP {code}"); }
    let items = v["appliances"].as_array().cloned().unwrap_or_default();
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE devices SET present=false WHERE integration_id=$1").bind(id).execute(&mut *tx).await?;
    for a in &items {
        let fca: Option<String> = a["firmware_checked_at"].as_str().map(String::from);
        sqlx::query("INSERT INTO devices(id,integration_id,remote_id,name,kind,host,model,firmware,firmware_checked_at,status,present,synced_at,raw)
                     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::timestamptz,$10,true,now(),$11)
                     ON CONFLICT(integration_id,remote_id) DO UPDATE SET name=EXCLUDED.name, kind=EXCLUDED.kind, host=EXCLUDED.host, model=EXCLUDED.model,
                       firmware=EXCLUDED.firmware, firmware_checked_at=EXCLUDED.firmware_checked_at, status=EXCLUDED.status, present=true, synced_at=now(), raw=EXCLUDED.raw")
            .bind(Uuid::new_v4()).bind(id).bind(a["id"].to_string()).bind(a["name"].as_str().unwrap_or(""))
            .bind(a["kind"].as_str().unwrap_or("")).bind(a["host"].as_str().unwrap_or("")).bind(a["model"].as_str().unwrap_or(""))
            .bind(a["firmware"].as_str().unwrap_or("")).bind(fca).bind(a["status"].as_str().unwrap_or("")).bind(a)
            .execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE integrations SET state='connected', last_error='', last_ok_at=now(), last_latency_ms=$2 WHERE id=$1").bind(id).bind(ms as i32).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::audit::log(&st.db, None, "integration", "integration.sync", "integration", &id.to_string(), json!({"devices": items.len(), "latency_ms": ms})).await?;
    // Optional: an older SATOM (404) or a token without the `forge` capability (403) only loses this view.
    let (items, err) = match get(st, &base, &token, "forge/deployments").await {
        Ok((200, v, _)) => (Some(v["items"].clone()), String::new()),
        Ok((404, _, _)) => (None, "this SATOM has no /api/v1/forge/deployments (needs SATOM 4.20 or later)".to_string()),
        Ok((code @ (401 | 403), v, _)) => (None, format!("HTTP {code}: the SATOM token cannot read FORGE deployments (grant the read capability 'forge' or leave the token unrestricted): {}", v["detail"].as_str().or(v["message"].as_str()).unwrap_or(""))),
        Ok((code, _, _)) => (None, format!("HTTP {code} on /api/v1/forge/deployments")),
        Err(e) => (None, format!("{e:#}")),
    };
    sqlx::query("UPDATE integrations SET deployments=COALESCE($2, deployments), deployments_at=CASE WHEN $2 IS NULL THEN deployments_at ELSE now() END, deployments_error=$3 WHERE id=$1")
        .bind(id).bind(&items).bind(&err).execute(&st.db).await?;
    if let Some(items) = &items {
        let name: String = sqlx::query_scalar("SELECT name FROM integrations WHERE id=$1").bind(id).fetch_one(&st.db).await?;
        crate::packages::ingest_deployments(st, id, &name, items).await?;
    }
    let err = match ips_sync(st, id, &base, &token).await { Ok(()) => String::new(), Err(e) => format!("{e:#}") };
    let sigs = match signatures_sync(st, id, &base, &token).await { Ok(()) => String::new(), Err(e) => format!("{e:#}") };
    sqlx::query("UPDATE integrations SET ips_error=$2, signatures_error=$3 WHERE id=$1").bind(id).bind(&err).bind(&sigs).execute(&st.db).await?;
    Ok(())
}

/// The IPS of the FortiGates. Like the deployments, an older SATOM or a narrower token only loses this view.
async fn ips_sync(st: &AppState, id: Uuid, base: &str, token: &str) -> Result<()> {
    let (code, v, _) = get(st, base, token, "forge/ips").await?;
    match code {
        200 => {}
        404 => bail!("this SATOM does not read the IPS of the FortiGates yet: update it"),
        401 | 403 => bail!("HTTP {code}: the SATOM token cannot read the IPS (grant the read capability 'forge' or leave the token unrestricted)"),
        c => bail!("HTTP {c} on /api/v1/forge/ips"),
    }
    let items = v["items"].as_array().cloned().unwrap_or_default();
    for item in &items {
        let detail = if crate::ips::revision(st, id, item).await? == item["revision"].as_str().unwrap_or("") { None } else {
            let (code, d, _) = get(st, base, token, &format!("forge/ips?appliance_id={}", item["appliance_id"])).await?;
            if code != 200 || !d["cves"].is_object() { bail!("HTTP {code} on /api/v1/forge/ips?appliance_id={}", item["appliance_id"]); }
            Some(d)
        };
        crate::ips::store(st, id, item, detail.as_ref()).await?;
    }
    crate::ips::forget(st, id, &items).await
}

/// Fortinet's signatures on every device. An older SATOM or a narrower token only loses this view.
async fn signatures_sync(st: &AppState, id: Uuid, base: &str, token: &str) -> Result<()> {
    let (code, v, _) = get(st, base, token, "forge/signatures").await?;
    match code {
        200 => {}
        404 => bail!("this SATOM does not hand over the signatures of the devices yet: update it"),
        401 | 403 => bail!("HTTP {code}: the SATOM token cannot read the signatures (grant the read capability 'forge' or leave the token unrestricted)"),
        c => bail!("HTTP {c} on /api/v1/forge/signatures"),
    }
    let items = v["items"].as_array().cloned().unwrap_or_default();
    for item in &items {
        let cat = item["catalogue"].as_str().unwrap_or("");
        if cat.is_empty() || crate::vendor_signatures::has(st, cat).await? { continue; }
        let (code, d, _) = get(st, base, token, &format!("forge/signatures?catalogue={cat}")).await?;
        if code != 200 || d["signatures"].as_array().is_none_or(|a| a.is_empty()) { bail!("HTTP {code}: no signatures for {}", item["name"]); }
        crate::vendor_signatures::store(st, cat, &d["signatures"]).await?;
    }
    crate::vendor_signatures::devices_of(st, id, &items).await
}

/// One read call to a paired SATOM, with the same pinned-certificate check as the sync
/// (used by the research PoC to read the FortiWeb attack log through SATOM).
pub async fn call(st: &AppState, id: Uuid, path: &str) -> Result<(u16, Value)> {
    let (base, token_enc, pinned, enabled): (String, Option<Vec<u8>>, String, bool) =
        sqlx::query_as("SELECT base_url, token_enc, tls_fingerprint, enabled FROM integrations WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    let Some(token_enc) = token_enc.filter(|_| enabled) else { bail!("the SATOM pairing is disabled or has no token") };
    let (_, host) = parse_base(&base)?;
    let fp = tls_fingerprint(&host, port_of(&base)).await?;
    if fp != pinned { bail!("SATOM certificate changed (pinned {pinned}, now {fp}): re-authorize the pairing"); }
    let (code, v, _) = get(st, &base, &st.sbox.open_string(&token_enc)?, path).await?;
    Ok((code, v))
}

/// What every paired SATOM last reported for one package (newest sync per SATOM).
pub async fn deployments_for(st: &AppState, sha256: &str) -> Result<Value> {
    let rows: Value = sqlx::query_scalar(
        "SELECT coalesce(json_agg(r),'[]') FROM (
           SELECT i.name AS satom, i.base_url, i.deployments_at, i.deployments_error,
                  coalesce((SELECT json_agg(d) FROM jsonb_array_elements(coalesce(i.deployments,'[]'::jsonb)) d WHERE d->>'package_sha256'=$1),'[]') AS items
           FROM integrations i WHERE i.kind='satom' AND i.enabled ORDER BY i.name) r")
        .bind(sha256).fetch_one(&st.db).await?;
    Ok(rows)
}

/// `slug|firmware` pairs FORGE releases for one package (a SATOM verified the deploy).
pub async fn released_for(st: &AppState, sha256: &str) -> Result<Vec<String>> {
    // a revoked package releases nothing (same rule as packages::releases)
    Ok(sqlx::query_scalar("SELECT DISTINCT signature_slug || '|' || firmware FROM fortiweb_verifications WHERE package_sha256=$1 AND verdict='verified'
                           AND NOT EXISTS (SELECT 1 FROM packages p WHERE p.sha256=$1 AND p.revoked_at IS NOT NULL)")
        .bind(sha256).fetch_all(&st.db).await?)
}
