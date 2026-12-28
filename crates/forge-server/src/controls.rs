//! Device controls (`forge.control/1`) on the server: which firmwares they render for, their validation run,
//! the catalogue page and the threat feeds a FortiGate reads.

use crate::auth;
use crate::fortiweb::{self, Lab};
use crate::state::{field, flash, list, render, shown, to, AppError, AppState, Form, R};
use crate::{audit, jobs};
use anyhow::{Context, Result};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use base64::Engine as _;
use forge_core::controls::{self, Control, Request};
use forge_core::metrics::{summarize, Outcome, Summary};
use forge_core::signature::Action;
use serde_json::{json, Value};
use uuid::Uuid;

/// Firmwares to render for: every build of that product in a paired SATOM or in the lab, plus each captured
/// version none of them covers.
pub async fn firmwares(st: &AppState, product: &str) -> Result<Vec<String>> {
    let mut v: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT d.firmware FROM devices d JOIN integrations i ON i.id=d.integration_id AND i.enabled
         WHERE d.present AND d.kind=$1 AND d.firmware<>'' ORDER BY 1").bind(product).fetch_all(&st.db).await?;
    if product == "fortiweb" {
        for l in fortiweb::lab_configs(st).await { if let Some(f) = l["firmware"].as_str() { if !v.iter().any(|x| x == f) { v.push(f.to_string()); } } }
    }
    for cap in controls::versions(product) {
        if !v.iter().any(|f| controls::version_of(f).as_deref() == Some(cap)) { v.push(cap.to_string()); }
    }
    Ok(v)
}

/// One rendering per firmware. Basis: `measured` = a lab device of that build stored this version of it;
/// `schema` = every field exists in the configuration schema captured from that version; `candidate` = checked
/// against the closest captured version.
pub async fn renderings(st: &AppState, c: &Control, sig: Uuid, version: i32, slug: &str, rule_id: i32) -> Result<Vec<Value>> {
    let measured: Vec<String> = sqlx::query_scalar("SELECT DISTINCT firmware FROM compat_results WHERE signature_id=$1 AND version=$2 AND check_kind='device_accept' AND ok")
        .bind(sig).bind(version).fetch_all(&st.db).await?;
    let mut out = Vec::new();
    for fw in firmwares(st, &c.product).await? {
        let r = c.render(slug, rule_id, &fw, &st.cfg.base_url);
        let exact = controls::version_of(&fw).and_then(|v| controls::schema_for(&c.product, &v)).is_some_and(|(_, e)| e);
        let basis = if measured.contains(&fw) { "measured" } else if exact { "schema" } else { "candidate" };
        out.push(json!({"engine": r.engine, "firmware": fw, "basis": basis, "exportable": r.exportable(), "payload": r.payload, "text": r.text, "warnings": r.warnings, "unsupported": r.unsupported}));
    }
    Ok(out)
}

/// A canonical signature on FortiGate: as an IPS signature and as a WAF-profile signature, per firmware.
pub async fn fortigate_renderings(st: &AppState, sig: &forge_core::signature::Signature, slug: &str, rule_id: i32) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for fw in firmwares(st, "fortigate").await? {
        let exact = controls::version_of(&fw).and_then(|v| controls::schema_for("fortigate", &v)).is_some_and(|(_, e)| e);
        for r in [forge_core::adapters::fortigate_ips(sig, slug, rule_id, &fw), forge_core::adapters::fortigate_waf(sig, slug, rule_id, &fw)] {
            out.push(json!({"engine": r.engine.as_str(), "firmware": fw, "basis": if exact { "schema" } else { "candidate" }, "exportable": r.exportable(),
                "payload": if r.exportable() { r.payload } else { None }, "text": r.text, "warnings": r.warnings, "unsupported": r.unsupported}));
        }
    }
    Ok(out)
}

// -------------------------------------------------------------- validation ---

/// What a FortiGate would do with one test request, for controls that hold F-SBID signatures.
/// `None` when no signature can be decided from an HTTP request (another protocol, a TCP flag…).
fn simulate(ips: &[controls::Ips], c: &Value) -> Option<bool> {
    let s = |k: &str| c[k].as_str().unwrap_or_default();
    let headers = c["headers"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect();
    let raw = if s("method") == "RAW" { hex::decode(s("body").split_whitespace().collect::<String>()).ok()? } else { s("body").as_bytes().to_vec() };
    let rq = Request { method: s("method"), path: s("path"), query: s("query"), headers, body: &raw };
    let times = c["repeat"].as_u64().unwrap_or(1);
    let answers: Vec<_> = ips.iter().map(|i| i.matches(&rq).map(|hit| hit && times >= i.rate)).collect();
    if answers.iter().any(|a| matches!(a, Ok(true))) { return Some(true); }
    (!answers.is_empty() && answers.iter().all(|a| a.is_ok())).then_some(false)
}

/// One validation run of a control. Passes when it fits a captured schema, no lab device refused it, and no
/// judged request got the wrong answer. `summary.basis` says what was really checked.
pub async fn validate(st: &AppState, sig: Uuid, version: i32, doc: &Value, rule_id: i32, slug: &str) -> Result<(bool, Summary, Value, Value, String)> {
    let c = Control::from_json(doc).map_err(|e| anyhow::anyhow!("fatal: stored control invalid: {e:?}"))?;
    let (mut basis, mut evidence, mut outcomes, mut ok) = (Vec::<String>::new(), Vec::<Value>::new(), Vec::<Outcome>::new(), true);
    let fits: Vec<&str> = controls::versions(&c.product).into_iter().filter(|v| c.check_version(v).is_empty()).collect();
    basis.push(format!("schema: every field exists in {} {}", c.product, fits.join(", ")));
    let cases = fortiweb::cases(st, sig).await?;
    let blocks = c.action == Action::Block;

    let ips = c.ips();
    if !ips.is_empty() && blocks {
        let assumed: std::collections::BTreeSet<&String> = ips.iter().flat_map(|i| &i.assumed).collect();
        for k in &cases {
            let Some(blocked) = simulate(&ips, k) else { continue };
            let expect = k["expect_block"] == json!(true);
            outcomes.push(Outcome { expect_block: expect, blocked, ms: 0.0 });
            evidence.push(json!({"case_id": k["id"], "name": k["name"], "kind": k["kind"], "expect_block": expect, "http_code": "—", "blocked": blocked, "where": "FORGE's F-SBID simulator", "ms": 0,
                "outcome": match (expect, blocked) { (true, true) => "TP", (false, false) => "TN", (false, true) => "FP", (true, false) => "FN" }}));
        }
        let blind: std::collections::BTreeSet<&String> = ips.iter().flat_map(|i| &i.blind).collect();
        if evidence.is_empty() && !blind.is_empty() { basis.push(format!("no simulation: {} cannot be decided from an HTTP request", blind.into_iter().cloned().collect::<Vec<_>>().join(", "))); }
        else {
            basis.push(format!("simulated by FORGE, not by a FortiGate, on {} requests", evidence.len()));
            if !assumed.is_empty() { basis.push(format!("the simulator takes these as met: {}", assumed.into_iter().cloned().collect::<Vec<_>>().join(", "))); }
            // The attack must be proven, or the run says nothing about it.
            ok &= summarize(&outcomes).passes();
        }
    }
    if c.product == "fortiweb" {
        let needs = c.needs();
        let labs = fortiweb::lab_configs(st).await;
        if labs.is_empty() { basis.push("no lab FortiWeb configured: not written to any device".into()); }
        for cfg in &labs {
            let lab = Lab::open(st, cfg).await?;
            let fw = lab.firmware().await?;
            let r = c.render(&format!("pt-{slug}"), rule_id, &fw, &st.cfg.base_url);
            let Some((objects, attach)) = r.payload.as_ref().and_then(controls::install_plan) else {
                basis.push(format!("{fw}: does not exist in this version ({})", r.unsupported.join("; ")));
                continue;
            };
            if !needs.is_empty() {
                basis.push(format!("{fw}: not written, it needs {} from the operator", needs.join(", ")));
                continue;
            }
            let t = fortiweb::trial(&lab, &objects, &attach, &cases, blocks).await?;
            // An unlicensed FortiWeb-VM takes no entry at all in some tables: that says nothing about the control.
            if !t.installed && t.steps.iter().any(|s| s["error"].to_string().contains("maximum number of entries")) {
                basis.push(format!("{fw}: not judged, this device has no room for one more entry (its licence or size)"));
                continue;
            }
            fortiweb::record(st, sig, version, &lab, &fw, &t).await?;
            ok &= t.installed;
            basis.push(match (t.installed, t.no_traffic.as_str()) {
                (false, _) => format!("{fw}: REFUSED — {}", t.steps.iter().filter(|s| s["ok"] != json!(true)).map(|s| format!("{}: {}", s["step"].as_str().unwrap_or(""), s["error"])).collect::<Vec<_>>().join("; ")),
                (true, "") => format!("{fw}: stored exactly as sent, traffic judged on {} requests", t.outcomes.len()),
                (true, why) => format!("{fw}: stored exactly as sent; no traffic ({why})"),
            });
            if t.no_traffic.is_empty() { ok &= summarize(&t.outcomes).passes(); }
            outcomes.extend(t.outcomes);
            evidence.extend(t.evidence);
        }
    } else if ips.is_empty() || c.product != "fortigate" {
        basis.push(format!("not written to a {}: FORGE has no lab device of that product; SATOM re-reads it when it installs it", c.product));
    }
    if ok && fits.is_empty() { ok = false; }
    let s = summarize(&outcomes);
    ok &= s.fp == 0 && s.fn_ == 0;
    let text = c.cli(&c.objects);
    Ok((ok, s, json!(basis), Value::Array(evidence), text))
}

// --------------------------------------------------------------- catalogue ---

/// Every kind for the pages and the AI context: what it is for, how sure FORGE is of it, and its fields.
pub fn view(k: &controls::Kind) -> Value {
    json!({"kind": k.kind, "product": k.product, "title": k.title, "mode": k.mode, "use": k.use_, "native": k.native, "warnings": k.warnings, "since": k.since, "plan": k.plan, "cwe": k.cwe,
        "collections": k.objects.iter().chain(k.setting().iter()).map(|o| o.collection.clone()).collect::<Vec<_>>()})
}

pub async fn catalogue(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let (p, cve) = (field(&q, "product"), field(&q, "cve"));
    let rows: Vec<Value> = controls::kinds().iter().filter(|k| p.is_empty() || k.product == p).map(view).collect();
    let versions: Vec<Value> = ["fortigate", "fortiweb", "fortiadc"].iter().map(|p| json!({"product": p, "versions": controls::versions(p)})).collect();
    render(&st, Some(&u), "controls.html", json!({"rows": rows, "product": p, "cve": cve, "versions": versions}))
}

/// The draft and field reference `/signatures/new?kind=…&cve=…` opens with.
pub fn draft(kind: &str, cve: &str) -> Option<(Value, Vec<Value>, Value)> {
    let k = controls::kind(kind).filter(|k| k.writes())?;
    let refs: Vec<String> = if cve.is_empty() { vec![] } else { vec![cve.to_string()] };
    let doc = controls::template(k, &format!("{}{}{}", cve, if cve.is_empty() { "" } else { ": " }, k.title).chars().take(120).collect::<String>(), &refs);
    let mut seen: Vec<&str> = vec![];
    let mut fields = Vec::new();
    for o in k.objects.iter().chain(k.setting().iter()) {
        if seen.contains(&o.collection.as_str()) { continue; }
        seen.push(&o.collection);
        fields.extend(controls::fields(&k.product, &o.collection).into_iter().map(|(c, f)| json!({"collection": c, "fields": f})));
    }
    Some((doc, fields, view(k)))
}

// ------------------------------------------------------------- threat feeds ---

pub const FEEDS: [(&str, &str); 4] = [("address", "IP addresses"), ("domain", "Domains"), ("category", "URLs"), ("malware", "File hashes")];

/// One line of a feed exactly as a FortiGate reads it, or why not.
fn feed_value(kind: &str, raw: &str) -> Result<String, String> {
    let v = raw.trim();
    let host = |h: &str| h.len() <= 253 && h.contains('.') && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let ip = |s: &str| s.parse::<std::net::IpAddr>().ok();
    let ok = match kind {
        "address" => match (v.split_once('/'), v.split_once('-')) {
            (Some((a, n)), _) => ip(a).zip(n.parse::<u8>().ok()).is_some_and(|(a, n)| n >= if a.is_ipv4() { 8 } else { 16 } && n <= if a.is_ipv4() { 32 } else { 128 }),
            (_, Some((a, b))) => ip(a).zip(ip(b)).is_some_and(|(a, b)| a.is_ipv4() == b.is_ipv4() && a <= b),
            _ => ip(v).is_some(),
        },
        "domain" => host(v.strip_prefix("*.").unwrap_or(v)),
        "category" => v.len() <= 1000 && v.bytes().all(|b| b.is_ascii_graphic()) && host(v.rsplit("://").next().unwrap_or("").split(['/', ':', '?']).next().unwrap_or("").trim_start_matches("*.")),
        "malware" => matches!(v.len(), 32 | 40 | 64) && v.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => false,
    };
    if ok { Ok(if kind == "category" { v.to_string() } else { v.to_lowercase() }) } else {
        Err(format!("\"{}\" is not valid here: {}", v.chars().take(60).collect::<String>(), match kind { "address" => "an IP, a range a-b or a network (/8 or smaller)", "domain" => "a domain such as bad.example or *.bad.example", "category" => "a URL without spaces", _ => "an MD5, SHA-1 or SHA-256 hash" }))
    }
}

pub async fn feeds(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT f.id, f.kind, f.value, f.reason, f.created_at, f.expires_at, f.expires_at IS NOT NULL AND f.expires_at <= now() AS expired, u.username, r.id AS case_id, r.title AS case_title
        FROM feed_entries f LEFT JOIN users u ON u.id=f.created_by LEFT JOIN research_cases r ON r.id=f.research_case_id ORDER BY f.kind, f.created_at DESC").await?;
    let cases = list(&st.db, "SELECT id, title FROM research_cases WHERE status<>'closed' ORDER BY updated_at DESC").await?;
    let kinds: Vec<Value> = FEEDS.iter().map(|(k, t)| json!({"kind": k, "title": t, "url": format!("{}/feeds/{k}.txt", st.cfg.base_url.trim_end_matches('/'))})).collect();
    render(&st, Some(&u), "feeds.html", json!({"rows": rows, "cases": cases, "kinds": kinds, "msg": q.get("msg")}))
}

pub async fn feed_add(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(field(&f, "csrf"))?;
    u.need("signatures.edit")?;
    let (kind, reason) = (field(&f, "kind"), field(&f, "reason").trim());
    if reason.len() < 5 { return Ok(flash("/feeds", "say why these are blocked (5 characters or more)")); }
    let mut values = Vec::new();
    for l in field(&f, "values").lines().filter(|l| !l.trim().is_empty()) {
        match feed_value(kind, l) { Ok(v) => values.push(v), Err(e) => return Ok(flash("/feeds", &format!("nothing was added: {e}"))) }
    }
    if values.is_empty() || values.len() > 5000 { return Ok(flash("/feeds", "1 to 5000 lines")); }
    let days = field(&f, "days").trim().parse::<i32>().ok().filter(|d| (1..=3650).contains(d));
    let n = sqlx::query("INSERT INTO feed_entries(kind,value,reason,research_case_id,created_by,expires_at) SELECT $1, v, $3, $4, $5, now() + make_interval(days => $6) FROM unnest($2::text[]) v
        ON CONFLICT (kind,value) DO UPDATE SET reason=EXCLUDED.reason, research_case_id=EXCLUDED.research_case_id, expires_at=EXCLUDED.expires_at")
        .bind(kind).bind({ let mut v = values; v.sort(); v.dedup(); v }).bind(reason).bind(Uuid::parse_str(field(&f, "case_id")).ok()).bind(u.id).bind(days).execute(&st.db).await?.rows_affected();
    audit::log(&st.db, Some(u.id), "user", "feed.add", "feed", kind, json!({"entries": n, "reason": reason, "days": days})).await?;
    Ok(flash("/feeds", &format!("{n} entries in the feed; a FortiGate reads them on its next refresh")))
}

pub async fn feed_delete(State(st): State<AppState>, jar: CookieJar, Path(id): Path<i64>, AxForm(f): AxForm<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(field(&f, "csrf"))?;
    u.need("signatures.edit")?;
    let gone: Option<(String, String)> = sqlx::query_as("DELETE FROM feed_entries WHERE id=$1 RETURNING kind, value").bind(id).fetch_optional(&st.db).await?;
    if let Some((kind, value)) = &gone { audit::log(&st.db, Some(u.id), "user", "feed.delete", "feed", kind, json!({"value": value})).await?; }
    Ok(flash("/feeds", if gone.is_some() { "entry removed" } else { "it was already gone" }))
}

/// `GET /feeds/<kind>.txt` — what a FortiGate external connector reads: one value per line. It sends
/// username + password; the password is a FORGE API key (a Bearer key works too).
pub async fn feed_text(State(st): State<AppState>, Path(file): Path<String>, h: HeaderMap) -> R {
    let kind = file.strip_suffix(".txt").filter(|k| FEEDS.iter().any(|(f, _)| f == k)).ok_or_else(AppError::not_found)?.to_string();
    let mut as_bearer = h.clone();
    let basic = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()).and_then(|b| String::from_utf8(b).ok());
    if let Some(key) = basic.as_deref().and_then(|b| b.split_once(':')).and_then(|(_, p)| format!("Bearer {p}").parse().ok()) { as_bearer.insert(header::AUTHORIZATION, key); }
    if auth::from_token(&st, &as_bearer).await.is_none() {
        return Ok((StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Basic realm=\"FORGE feeds\"")], "a FORGE API key is required\n").into_response());
    }
    let rows: Vec<String> = sqlx::query_scalar("SELECT value FROM feed_entries WHERE kind=$1 AND (expires_at IS NULL OR expires_at > now()) ORDER BY value").bind(&kind).fetch_all(&st.db).await?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], rows.iter().map(|r| format!("{r}\n")).collect::<String>()).into_response())
}

// ------------------------------------------------------------------- lab ---

/// Queue the validation of a control (its engine is its product).
pub async fn request(st: &AppState, sig: Uuid, version: i32, product: &str, user: Uuid) -> Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO validation_runs(id,signature_id,version,engine,requested_by) VALUES($1,$2,$3,$4,$5)")
        .bind(id).bind(sig).bind(version).bind(product).bind(user).execute(&st.db).await?;
    jobs::enqueue(st, "validate", json!({"run_id": id})).await?;
    Ok(id)
}

pub async fn lab_remove(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(field(&f, "csrf"))?;
    u.need_admin()?;
    let host = field(&f, "host");
    let left: Vec<Value> = fortiweb::lab_configs(&st).await.into_iter().filter(|l| l["host"] != json!(host)).collect();
    crate::state::set_setting(&st.db, "lab.fortiweb", json!(left)).await.context("saving").map_err(|e| AppError::bad(shown(&e)))?;
    audit::log(&st.db, Some(u.id), "user", "lab.fortiweb.remove", "lab", host, json!({})).await?;
    Ok(to("/settings/lab"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_feed_only_takes_lines_a_fortigate_reads() {
        for (k, v) in [("address", "203.0.113.7"), ("address", "203.0.113.0/24"), ("address", "203.0.113.1-203.0.113.9"), ("address", "2001:db8::/32"),
            ("domain", "*.Bad.example"), ("category", "https://bad.example/a?b=1"), ("malware", "d41d8cd98f00b204e9800998ecf8427e")] { assert!(feed_value(k, v).is_ok(), "{k} {v}"); }
        for (k, v) in [("address", "0.0.0.0/0"), ("address", "10.20.30.9-10.20.30.1"), ("address", "bad.example"), ("domain", "bad"), ("domain", "a b.example"),
            ("category", "https:///x"), ("category", "bad.example/a b"), ("malware", "xyz"), ("other", "1")] { assert!(feed_value(k, v).is_err(), "{k} {v}"); }
        assert_eq!(feed_value("domain", " *.Bad.example ").unwrap(), "*.bad.example");
    }
    #[test]
    fn a_rate_needs_its_repetitions_and_a_raw_case_is_a_packet() {
        let ips = |k: &str| Control::from_json(&draft(k, "").unwrap().0).unwrap().ips();
        let login = |n: i32| json!({"method": "POST", "path": "/login", "query": "", "headers": {}, "body": "u=a", "repeat": n});
        assert_eq!((simulate(&ips("fgt-ips-rate"), &login(1)), simulate(&ips("fgt-ips-rate"), &login(20))), (Some(false), Some(true)));
        let raw = |b: &str| json!({"method": "RAW", "path": "/", "query": "", "headers": {}, "body": b});
        assert_eq!((simulate(&ips("fgt-ips-binary"), &raw("01 02 00 00 20 00")), simulate(&ips("fgt-ips-binary"), &raw("01 02 00 00 00 20"))), (Some(true), Some(false)));
    }
    #[test]
    fn every_kind_that_forge_writes_opens_as_a_valid_draft() {
        for k in controls::kinds().iter().filter(|k| k.writes()) {
            let (doc, fields, _) = draft(&k.kind, "CVE-2026-12345").unwrap();
            assert!(Control::from_json(&doc).is_ok(), "{}: {:?}", k.kind, Control::from_json(&doc).err());
            assert!(!fields.is_empty(), "{}", k.kind);
        }
        assert!(draft("fgt-dos", "").is_none(), "a recommendation has nothing to write");
    }
}
