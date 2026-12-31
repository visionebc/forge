//! FortiWeb LAB device: per-build capability probe and device-acceptance test.
//!
//! "SATOM is the secret weapon" — SATOM knows the custom-signature STRUCTURE
//! (wire-confirmed fields, see capability.rs) but not the per-build LIMITS. This
//! module measures them on a lab FortiWeb: it writes `forge-probe-*` objects via
//! REST, reads them back (a 200 is not proof: FortiWeb silently ignores/truncates
//! some writes), records accept/reject, and always deletes what it created.
//! It is meant for LAB devices only; production changes go through SATOM.
//!
//! `trial` installs a whole control (any object of `forge.control/1`) under test names, binds it to the
//! bench policy, sends the corpus through the FortiWeb, and puts everything back.

use crate::state::{setting, AppState};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use forge_core::capability::{self, Engine, Profile, CONSTRUCTS};
use forge_core::controls::{Attach, Object};
use forge_core::metrics::{summarize, Outcome};
use serde_json::{json, Map, Value};
use std::time::Duration;
use uuid::Uuid;

pub struct Lab {
    pub host: String,
    /// Published address of the bench policy (`http://10.20.30.115:8088`); empty = no traffic tests.
    pub url: String,
    /// Name shared by the bench's signature policy, protection profile and server policy.
    pub bench: String,
    auth: String,
    client: reqwest::Client,
}

/// One device change at a time: the job workers run in parallel and share the bench.
static BENCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The configured lab FortiWebs. Before 0.25.0 the setting held one object.
pub async fn lab_configs(st: &AppState) -> Vec<Value> {
    match setting(&st.db, "lab.fortiweb").await {
        Some(Value::Array(a)) => a,
        Some(v) if v.is_object() => vec![v],
        _ => vec![],
    }
}

/// The same, without the sealed password.
pub async fn lab_views(st: &AppState) -> Vec<Value> {
    lab_configs(st).await.into_iter().map(|mut v| { v.as_object_mut().map(|o| o.remove("password_enc")); v }).collect()
}

fn safe_host(h: &str) -> bool {
    !h.is_empty() && h.len() < 254 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

/// SHA-256 fingerprint of the server's leaf certificate (via openssl).
pub async fn tls_fingerprint(host: &str, port: u16) -> Result<String> {
    if !safe_host(host) { bail!("fatal: invalid host"); }
    let script = format!("openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256");
    let out = tokio::time::timeout(Duration::from_secs(15), tokio::process::Command::new("bash").arg("-c").arg(script).output()).await??;
    let s = String::from_utf8_lossy(&out.stdout);
    let fp = s.trim().rsplit('=').next().unwrap_or("").to_string();
    if fp.len() < 64 { bail!("could not read TLS certificate from {host}:{port}"); }
    Ok(fp)
}

/// Accepts exactly one certificate, on the very connection that carries the password: a device certificate is
/// usually self-signed, so its fingerprint is the identity. The handshake signature is still checked, which
/// proves the other end holds the key and did not just replay the certificate.
#[derive(Debug)]
struct Pinned { sha256: String, provider: std::sync::Arc<rustls::crypto::CryptoProvider> }

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, leaf: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>,
                          _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if crate::auth::sha256_bytes(leaf) == self.sha256 { Ok(rustls::client::danger::ServerCertVerified::assertion()) }
        else { Err(rustls::Error::General("the certificate is not the one confirmed for this device".into())) }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.provider.signature_verification_algorithms.supported_schemes() }
}

/// `fingerprint` as openssl prints it (AA:BB:…) or as plain hex.
fn pinned_tls(fingerprint: &str) -> Result<rustls::ClientConfig> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let pin = Pinned { sha256: fingerprint.replace(':', "").to_ascii_lowercase(), provider: provider.clone() };
    Ok(rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?
        .dangerous().with_custom_certificate_verifier(std::sync::Arc::new(pin)).with_no_client_auth())
}

impl Lab {
    pub async fn open(st: &AppState, cfg: &Value) -> Result<Self> {
        let host = cfg["host"].as_str().unwrap_or_default().to_string();
        let user = cfg["username"].as_str().unwrap_or_default();
        let pw = st.sbox.open_string(&B64.decode(cfg["password_enc"].as_str().unwrap_or_default())?)?;
        let pinned = cfg["fingerprint"].as_str().unwrap_or_default();
        let live = tls_fingerprint(&host, 443).await?;
        if live != pinned {
            bail!("fatal: lab FortiWeb TLS fingerprint changed (pinned {pinned}, now {live}); re-confirm the lab device");
        }
        let auth = B64.encode(json!({"username": user, "password": pw, "vdom": cfg["vdom"].as_str().unwrap_or("root")}).to_string());
        let client = reqwest::Client::builder().use_preconfigured_tls(pinned_tls(pinned)?).timeout(Duration::from_secs(20)).build()?;
        let text = |k: &str| cfg[k].as_str().unwrap_or_default().trim_end_matches('/').to_string();
        Ok(Self { host, url: text("url"), bench: text("bench"), auth, client })
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        let url = format!("https://{}/api/v2.0/{path}", self.host);
        let mut rq = self.client.request(method, &url).header("Authorization", &self.auth).header("Accept", "application/json");
        if let Some(b) = body { rq = rq.json(&b); }
        let resp = rq.send().await?;
        let code = resp.status().as_u16();
        let txt = resp.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&txt).unwrap_or(json!({"raw": txt.chars().take(300).collect::<String>()}));
        Ok((code, v))
    }

    fn ok(code: u16, v: &Value) -> bool {
        (200..300).contains(&code) && v["results"]["errcode"].as_i64().map(|e| e >= 0).unwrap_or(true)
    }

    pub async fn firmware(&self) -> Result<String> {
        let (c, v) = self.call(reqwest::Method::GET, "system/status.systemstatus", None).await?;
        if c != 200 { bail!("status call failed: HTTP {c}"); }
        Ok(v["results"]["firmwareVersion"].as_str().context("no firmwareVersion")?.to_string())
    }

    async fn delete_rule(&self, name: &str) {
        let _ = self.call(reqwest::Method::DELETE, &format!("cmdb/waf/custom-protection-rule?mkey={name}"), None).await;
    }

    pub async fn cleanup(&self, prefix: &str) -> Result<usize> {
        let (_, v) = self.call(reqwest::Method::GET, "cmdb/waf/custom-protection-rule", None).await?;
        let mut n = 0;
        for r in v["results"].as_array().cloned().unwrap_or_default() {
            if let Some(name) = r["name"].as_str() {
                if name.starts_with(prefix) { self.delete_rule(name).await; n += 1; }
            }
        }
        Ok(n)
    }

    async fn create_rule(&self, name: &str, direction: &str, action: &str, severity: &str) -> Result<(bool, Value)> {
        let (c, v) = self.call(reqwest::Method::POST, "cmdb/waf/custom-protection-rule",
            Some(json!({"data": {"name": name, "type": direction, "action": action, "severity": severity}}))).await?;
        Ok((Self::ok(c, &v), json!({"http": c, "resp": v["results"]})))
    }

    /// Add one condition and verify by readback that the device stored EXACTLY it.
    async fn add_condition(&self, rule: &str, cond: &Value) -> Result<(bool, Value)> {
        let (c, v) = self.call(reqwest::Method::POST, &format!("cmdb/waf/custom-protection-rule/meet-condition?mkey={rule}"), Some(json!({"data": cond}))).await?;
        if !Self::ok(c, &v) {
            return Ok((false, json!({"http": c, "resp": v["results"]})));
        }
        let (_, rb) = self.call(reqwest::Method::GET, &format!("cmdb/waf/custom-protection-rule/meet-condition?mkey={rule}"), None).await?;
        let rows = rb["results"].as_array().cloned().unwrap_or_default();
        let want = cond.as_object().cloned().unwrap_or_default();
        let stored = rows.iter().any(|r| differences(&want, r).is_empty());
        Ok((stored, json!({"http": c, "readback_rows": rows.len(), "stored_exact": stored})))
    }

    /// Accept test for a single expression on a fresh rule.
    async fn accepts(&self, tag: &str, target: &str, expr: &str, log: &mut Vec<Value>) -> Result<bool> {
        self.accepts_condition(tag, json!({"operator": "RE", "request-target": target, "expression": expr, "case-sensitive": "enable"}), log).await
    }

    async fn accepts_condition(&self, tag: &str, cond: Value, log: &mut Vec<Value>) -> Result<bool> {
        let name = format!("forge-probe-{tag}");
        self.delete_rule(&name).await;
        let side = if cond.get("response-target").is_some() { "response" } else { "request" };
        let (ok, ev) = self.create_rule(&name, side, "alert", "Low").await?;
        if !ok { log.push(json!({"step": tag, "create": ev})); bail!("cannot create probe rule: {ev}"); }
        let (acc, ev) = self.add_condition(&name, &cond).await?;
        self.delete_rule(&name).await;
        log.push(json!({"step": tag, "target": cond[format!("{side}-target")], "expr_len": cond["expression"].as_str().map(str::len), "accepted": acc, "detail": ev}));
        Ok(acc)
    }

    async fn read(&self, path: &str) -> Result<Value> {
        Ok(self.call(reqwest::Method::GET, path, None).await?.1["results"].take())
    }

    async fn write(&self, method: reqwest::Method, path: &str, data: Value) -> Result<(), Value> {
        match self.call(method, path, Some(json!({"data": data}))).await {
            Ok((c, v)) if Self::ok(c, &v) => Ok(()),
            Ok((c, v)) => Err(json!({"http": c, "resp": v["results"]})),
            Err(e) => Err(json!({"error": format!("{e:#}")})),
        }
    }

    async fn delete(&self, o: &Object) {
        let _ = self.call(reqwest::Method::DELETE, &format!("cmdb/{}?mkey={}", o.collection, o.name), None).await;
    }

    /// Write one object with its rows, then read it back: every field must be stored exactly as sent.
    async fn install(&self, o: &Object) -> Result<Vec<Value>> {
        let mut steps = Vec::new();
        let mut step = |what: String, r: Result<(), Value>| {
            let ok = r.is_ok();
            steps.push(json!({"step": what, "ok": ok, "error": r.err()}));
            ok
        };
        if let Some(t) = &o.text {
            // Without the vdom parameter the device answers -90 and keeps nothing.
            if !step(format!("{} text", o.collection), self.write(reqwest::Method::PUT, &format!("policy/policy.scripting.text?vdom=root&name={}", o.name), json!({"text": t})).await) { return Ok(steps); }
        }
        let mut data = o.fields.clone();
        data.insert("name".into(), json!(o.name));
        if !step(format!("{} create", o.collection), self.write(reqwest::Method::POST, &format!("cmdb/{}", o.collection), Value::Object(data)).await) { return Ok(steps); }
        let path = format!("cmdb/{}?mkey={}", o.collection, o.name);
        let got = match self.read(&path).await? { Value::Array(a) => a.into_iter().find(|r| r["name"] == json!(o.name)).unwrap_or_default(), v => v };
        let d = differences(&o.fields, &got);
        step(format!("{} re-read", o.collection), if d.is_empty() { Ok(()) } else { Err(Value::Object(d)) });
        for (table, rows) in &o.children {
            let path = format!("cmdb/{}/{table}?mkey={}", o.collection, o.name);
            for r in rows { step(format!("{table} add"), self.write(reqwest::Method::POST, &path, json!(r)).await); }
            let got = match self.read(&path).await? { Value::Array(a) => a, Value::Null => vec![], v => vec![v] };
            for r in rows {
                let d = got.iter().map(|g| differences(r, g)).min_by_key(Map::len).unwrap_or_else(|| r.clone());
                step(format!("{table} re-read"), if d.is_empty() { Ok(()) } else { Err(Value::Object(d)) });
            }
        }
        Ok(steps)
    }
}

/// Fields the device did not keep as sent. Multi-value options come back in another order and with a trailing space.
fn differences(want: &Map<String, Value>, got: &Value) -> Map<String, Value> {
    let text = |v: &Value| v.as_str().map(str::to_string).unwrap_or_else(|| if v.is_null() { String::new() } else { v.to_string() });
    let tokens = |s: &str| { let mut t: Vec<String> = s.split_whitespace().map(str::to_string).collect(); t.sort(); t };
    want.iter().filter(|(k, w)| {
        let (w, g) = (text(w), text(&got[k.as_str()]));
        w != g && (matches!(k.as_str(), "expression" | "name") || tokens(&w) != tokens(&g))
    }).map(|(k, w)| (k.clone(), json!({"sent": w, "device": got[k.as_str()]}))).collect()
}

// ------------------------------------------------------------------- trial ---

pub struct Trial {
    /// The device stored every object exactly as sent.
    pub installed: bool,
    pub steps: Vec<Value>,
    /// Why no traffic was judged; empty when it was.
    pub no_traffic: String,
    pub outcomes: Vec<Outcome>,
    pub evidence: Vec<Value>,
}

impl Trial {
    pub fn detail(&self, lab: &Lab) -> Value {
        json!({"device": lab.host, "installed": self.installed, "steps": self.steps, "no_traffic": self.no_traffic,
            "traffic": if self.no_traffic.is_empty() { serde_json::to_value(summarize(&self.outcomes)).unwrap_or_default() } else { Value::Null }, "cases": self.evidence})
    }
}

/// `alert_deny` instead of `block-period`: a trial must not leave FORGE's own address blocked.
fn without_ban(m: &Map<String, Value>) -> Map<String, Value> {
    m.iter().map(|(k, v)| (k.clone(), if v == "block-period" { json!("alert_deny") } else { v.clone() })).collect()
}

/// Status, seconds and body of one request through the bench: status 0 when the connection was cut (a FortiWeb resets some requests).
async fn request(url: &str, c: &Value) -> Result<(u16, f64, Vec<u8>)> {
    use tokio::io::AsyncWriteExt;
    let s = |k: &str| c[k].as_str().unwrap_or_default();
    let target = format!("{url}{}{}{}", s("path"), if s("query").is_empty() { "" } else { "?" }, s("query"));
    let mut a: Vec<String> = ["-s", "-g", "--path-as-is", "-w", "\n%{http_code} %{time_total}", "--max-time", "6", "-X", s("method")].iter().map(|x| x.to_string()).collect();
    let headers = c["headers"].as_object();
    for (k, v) in headers.into_iter().flatten() { a.extend(["-H".into(), format!("{k}: {}", v.as_str().unwrap_or(""))]); }
    // curl would call any body a form: only the case says what it is.
    if !headers.is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("content-type"))) { a.extend(["-H".into(), "Content-Type:".into()]); }
    let body = s("body");
    if !body.is_empty() { a.extend(["-H".into(), "Expect:".into(), "--data-binary".into(), "@-".into()]); }
    a.extend(["--".into(), target]);
    let mut p = tokio::process::Command::new("curl").args(&a).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true).spawn()?;
    if let Some(mut i) = p.stdin.take() { let _ = i.write_all(body.as_bytes()).await; }
    let out = p.wait_with_output().await?;
    let cut = out.stdout.iter().rposition(|b| *b == b'\n').unwrap_or(0);
    let t = String::from_utf8_lossy(&out.stdout[cut..]).to_string();
    let mut it = t.split_whitespace();
    Ok((it.next().and_then(|x| x.parse().ok()).unwrap_or(0), it.next().and_then(|x| x.parse().ok()).unwrap_or(0.0), out.stdout[..cut].to_vec()))
}

/// The nth request of a repeated case: `{n}` is its number, two digits, so an attack that tries values can be written.
fn nth(c: &Value, n: i64) -> Value {
    let mut c = c.clone();
    for k in ["path", "query", "body"] { if let Some(s) = c[k].as_str().filter(|s| s.contains("{n}")) { c[k] = json!(s.replace("{n}", &format!("{n:02}"))); } }
    c
}

/// A case with `repeat` sends its request that many times and keeps the last answer (rate controls).
async fn answer(url: &str, c: &Value) -> Result<(u16, f64, Vec<u8>)> {
    let mut last = (0, 0.0, vec![]);
    for n in 0..c["repeat"].as_i64().unwrap_or(1).clamp(1, 100) { last = request(url, &nth(c, n)).await?; }
    Ok(last)
}

/// Install a control on a lab FortiWeb, bind it to the bench, run the corpus, and undo all of it.
/// "Blocked" = the answer differs from the one the same request gets without the control (its status; also its body for a rewrite and for an application that answers an error).
/// `judge` = the control blocks (an alert-only one is only installed).
pub async fn trial(lab: &Lab, objects: &[Object], attach: &[Attach], cases: &[Value], judge: bool) -> Result<Trial> {
    let _turn = BENCH.lock().await;
    let objects: Vec<Object> = objects.iter().cloned().map(|mut o| {
        o.fields = without_ban(&o.fields);
        for rows in o.children.values_mut() { for r in rows { *r = without_ban(r); } }
        o
    }).collect();
    for o in objects.iter().rev() { lab.delete(o).await; }
    let mut t = Trial { installed: true, steps: vec![], no_traffic: String::new(), outcomes: vec![], evidence: vec![] };
    let mut undo: Vec<(String, Value)> = vec![];
    let res = drive(lab, &objects, attach, cases, judge, &mut t, &mut undo).await;
    for (path, before) in undo.iter().rev() {
        if let Err(e) = lab.write(reqwest::Method::PUT, path, before.clone()).await { t.steps.push(json!({"step": format!("restore {path}"), "ok": false, "error": e})); }
    }
    for o in objects.iter().rev() { lab.delete(o).await; }
    res.map(|_| t)
}

async fn drive(lab: &Lab, objects: &[Object], attach: &[Attach], cases: &[Value], judge: bool, t: &mut Trial, undo: &mut Vec<(String, Value)>) -> Result<()> {
    for o in objects {
        t.steps.extend(lab.install(o).await?);
        t.installed = t.steps.iter().all(|s| s["ok"] == json!(true));
        if !t.installed { t.no_traffic = "the device did not store the control".into(); return Ok(()); }
    }
    t.no_traffic = if !judge { "alert-only: nothing to block" } else if lab.url.is_empty() || lab.bench.is_empty() { "this lab device has no bench policy (Settings › Lab devices)" }
        else if attach.is_empty() { "this control is not bound to a policy" } else if cases.is_empty() { "no test cases" } else { "" }.into();
    if !t.no_traffic.is_empty() { return Ok(()); }
    if objects.is_empty() {
        // A setting only changes how the profile's signature policy inspects, and the bench's own one is empty on purpose.
        let a = &attach[0];
        let path = format!("cmdb/{}?mkey={}", a.collection, lab.bench);
        undo.push((path.clone(), json!({"signature-rule": lab.read(&path).await?["signature-rule"].as_str().unwrap_or_default()})));
        lab.write(reqwest::Method::PUT, &path, json!({"signature-rule": "Standard Protection"})).await.map_err(|e| anyhow::anyhow!("bench signature policy: {e}"))?;
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    let mut before = Vec::new();
    // A rewrite does its work without refusing the request, and an application that answers an error looks like a
    // block: there the body tells, as long as the application gives the same one twice.
    let rewrites = objects.iter().any(|o| o.collection.starts_with("waf/url-rewrite"));
    for c in cases {
        let (code, _, body) = answer(&lab.url, c).await?;
        let steady = (rewrites || code >= 400) && request(&lab.url, &nth(c, c["repeat"].as_i64().unwrap_or(1) - 1)).await?.2 == body;
        before.push((code, steady.then_some(body)));
    }
    if before.iter().all(|c| c.0 == 0) { bail!("the bench at {} does not answer", lab.url); }
    for a in attach {
        let path = format!("cmdb/{}?mkey={}", a.collection, lab.bench);
        let now = lab.read(&path).await?;
        let mut new = a.set.as_ref().and_then(Value::as_object).cloned().unwrap_or_default();
        if !new.contains_key(&a.field) {
            let ours = objects.iter().rev().find(|o| a.container.as_ref().is_none_or(|c| *c == o.collection)).context("nothing to bind")?;
            new.insert(a.field.clone(), json!(ours.name));
        }
        let old: Map<String, Value> = new.keys().map(|k| (k.clone(), now[k.as_str()].as_str().map(|s| json!(s.trim())).unwrap_or(json!("")))).collect();
        undo.push((path.clone(), Value::Object(old)));
        let r = lab.write(reqwest::Method::PUT, &path, json!(new)).await;
        let kept = differences(&new, &lab.read(&path).await?);
        let ok = r.is_ok() && kept.is_empty();
        t.steps.push(json!({"step": format!("bind {}", a.field), "ok": ok, "error": r.err().or((!ok).then(|| Value::Object(kept)))}));
        if !ok { t.installed = false; t.no_traffic = "the device did not bind the control".into(); return Ok(()); }
    }
    // Measured: a FortiWeb needs up to 4 s to apply a changed profile.
    tokio::time::sleep(Duration::from_secs(4)).await;
    for (c, (base, was)) in cases.iter().zip(before) {
        let (code, secs, body) = answer(&lab.url, c).await?;
        let expect = c["expect_block"] == json!(true);
        let ms = (secs * 1e6).round() / 1e3;
        let mut row = json!({"case_id": c["id"], "name": c["name"], "kind": c["kind"], "expect_block": expect, "http_code": code, "without": base, "where": format!("FortiWeb {}", lab.host), "ms": ms});
        let changed = was.is_some_and(|w| w != body);
        if base == 0 || expect && base >= 400 && base == code && !changed {
            // Something else on the path already refuses it: this control was not what decided.
            row["outcome"] = json!("NOT_JUDGED");
            row["note"] = json!(format!("answered {base} without the control too"));
        } else {
            let blocked = code != base || changed;
            row["blocked"] = json!(blocked);
            row["outcome"] = json!(match (expect, blocked) { (true, true) => "TP", (false, false) => "TN", (false, true) => "FP", (true, false) => "FN" });
            t.outcomes.push(Outcome { expect_block: expect, blocked, ms });
        }
        t.evidence.push(row);
    }
    Ok(())
}

/// The corpus of one signature or control plus the benign baseline, attacks first.
pub async fn cases(st: &AppState, sig: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT row_to_json(t) FROM (SELECT id, name, kind, method, path, query, headers, body, expect_block, repeat FROM test_cases
        WHERE signature_id=$1 OR corpus='benign-baseline' ORDER BY expect_block DESC, name) t").bind(sig).fetch_all(&st.db).await?)
}

/// Record one lab trial: what the device stored, and what the traffic did.
pub async fn record(st: &AppState, sig: Uuid, version: i32, lab: &Lab, fw: &str, t: &Trial) -> Result<()> {
    let detail = t.detail(lab);
    let traffic = t.no_traffic.is_empty().then(|| summarize(&t.outcomes)).map(|s| s.fp == 0 && s.fn_ == 0 && s.tp > 0);
    for (kind, ok) in [("device_accept", Some(t.installed)), ("device_traffic", traffic)] {
        let Some(ok) = ok else { continue };
        sqlx::query("INSERT INTO compat_results(id,signature_id,version,engine,firmware,check_kind,ok,detail) VALUES($1,$2,$3,'fortiweb',$4,$5,$6,$7)")
            .bind(Uuid::new_v4()).bind(sig).bind(version).bind(fw).bind(kind).bind(ok).bind(&detail).execute(&st.db).await?;
    }
    Ok(())
}

/// Measure every configured lab FortiWeb.
pub async fn probe(st: &AppState) -> Result<()> {
    let labs = lab_configs(st).await;
    if labs.is_empty() { bail!("fatal: no lab FortiWeb configured (Settings › Lab devices)"); }
    let mut bad = Vec::new();
    for cfg in &labs {
        if let Err(e) = probe_one(st, cfg).await { bad.push(format!("{}: {e:#}", cfg["host"].as_str().unwrap_or_default())); }
    }
    if bad.is_empty() { Ok(()) } else { bail!("{}", bad.join(" · ")) }
}

/// Measure the per-build limits and store an exact-firmware profile.
async fn probe_one(st: &AppState, cfg: &Value) -> Result<()> {
    let _turn = BENCH.lock().await;
    let lab = Lab::open(st, cfg).await?;
    let fw = lab.firmware().await?;
    let mut log: Vec<Value> = vec![json!({"step": "firmware", "value": fw})];
    lab.cleanup("forge-probe-").await?;

    // 1. regex length: exponential search, then binary search on the boundary.
    let mut ok_len = 0usize;
    let mut bad_len: Option<usize> = None;
    let mut l = 64usize;
    while l <= 65536 {
        if lab.accepts(&format!("len{l}"), "ARGS_VALUE", &"a".repeat(l), &mut log).await? { ok_len = l; l *= 4; } else { bad_len = Some(l); break; }
    }
    if let Some(mut hi) = bad_len {
        let mut lo = ok_len;
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if lab.accepts(&format!("len{mid}"), "ARGS_VALUE", &"a".repeat(mid), &mut log).await? { lo = mid } else { hi = mid }
        }
        ok_len = lo;
    }
    // 2. regex constructs accepted by the configuration parser.
    let mut constructs = std::collections::BTreeMap::new();
    for (k, sample) in CONSTRUCTS {
        constructs.insert(k.to_string(), lab.accepts(&format!("c-{}", k.replace('_', "-")), "ARGS_VALUE", sample, &mut log).await?);
    }
    // 3. request targets the build accepts.
    let mut native = Vec::new();
    for t in capability::FORTIWEB_768_REQUEST_TARGETS {
        if lab.accepts(&format!("t-{}", t.to_lowercase().replace('_', "-")), t, "forgeprobe", &mut log).await? { native.push(t.to_string()); }
    }
    for t in capability::FORTIWEB_NUMERIC_TARGETS {
        if lab.accepts_condition(&format!("n-{}", t.to_lowercase().replace('_', "-")), json!({"operator": "GT", "request-target": t, "threshold": 1000}), &mut log).await? { native.push(t.to_string()); }
    }
    if lab.accepts_condition("n-response-code", json!({"operator": "EQ", "response-target": "RESPONSE_CODE", "threshold": 200}), &mut log).await? { native.push("RESPONSE_CODE".into()); }
    native.extend(capability::FORTIWEB_768_RESPONSE_TARGETS.iter().map(|s| s.to_string()));
    // 4. max conditions on one rule (cap 64).
    let name = "forge-probe-maxcond";
    lab.delete_rule(name).await;
    lab.create_rule(name, "request", "alert", "Low").await?;
    let mut max_c = 0;
    for i in 1..=64 {
        let (acc, _) = lab.add_condition(name, &json!({"operator": "RE", "request-target": "ARGS_VALUE", "expression": format!("forgeprobe{i}"), "case-sensitive": "enable"})).await?;
        if acc { max_c = i } else { break }
    }
    lab.delete_rule(name).await;
    log.push(json!({"step": "max_conditions", "value": max_c, "capped_at_64": max_c == 64}));
    let left = lab.cleanup("forge-probe-").await?;
    log.push(json!({"step": "cleanup", "leftover_deleted": left}));

    let base = capability::builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).unwrap().0;
    let mut notes = base.notes.clone();
    notes.retain(|n| !n.starts_with("Regex length limit"));
    notes.push(format!("Measured on lab device {} by write+readback. Constructs = accepted by the CONFIG parser, not proof of match semantics.", lab.host));
    if bad_len.is_none() { notes.push(format!("No length rejection up to {ok_len}: limit >= {ok_len}.")); }
    if max_c == 64 { notes.push("Condition count probe capped at 64.".into()); }
    let profile = Profile { firmware: fw.clone(), regex_max_len: Some(ok_len), max_conditions: Some(max_c), regex_constructs: constructs, native_targets: native, notes, ..base };
    sqlx::query("INSERT INTO capability_profiles(id,engine,firmware,profile,source_kind,provenance,evidence) VALUES($1,'fortiweb',$2,$3,'probe',$4,$5)
                 ON CONFLICT(engine,firmware,source_kind) DO UPDATE SET profile=EXCLUDED.profile, provenance=EXCLUDED.provenance, evidence=EXCLUDED.evidence, measured_at=now()")
        .bind(Uuid::new_v4()).bind(&fw).bind(serde_json::to_value(&profile)?).bind(format!("probe: lab FortiWeb {} (write+readback)", lab.host)).bind(Value::Array(log))
        .execute(&st.db).await?;
    crate::audit::log(&st.db, None, "system", "capability.probe", "capability_profile", &fw, json!({"regex_max_len": ok_len, "max_conditions": max_c})).await?;
    Ok(())
}

pub async fn profile_for(st: &AppState, firmware: &str) -> Result<Option<Profile>> {
    let v: Option<Value> = sqlx::query_scalar("SELECT profile FROM capability_profiles WHERE engine='fortiweb' AND firmware=$1 AND source_kind IN ('probe','pack','manual') ORDER BY measured_at DESC LIMIT 1")
        .bind(firmware).fetch_optional(&st.db).await?;
    Ok(v.map(serde_json::from_value).transpose()?)
}

/// Install the CURRENT version of a signature on every lab FortiWeb whose build it renders for, run its
/// corpus through the bench, then undo it.
pub async fn push_test(st: &AppState, sig_id: &str) -> Result<()> {
    let sig_id = Uuid::parse_str(sig_id).context("fatal: bad id")?;
    let (doc, version, slug): (Value, i32, String) = sqlx::query_as(
        "SELECT v.doc, s.current_version, s.slug FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
        .bind(sig_id).fetch_one(&st.db).await?;
    let sig = forge_core::signature::Signature::from_json(&doc).map_err(|e| anyhow::anyhow!("fatal: invalid stored doc {e:?}"))?;
    let labs = lab_configs(st).await;
    if labs.is_empty() { bail!("fatal: no lab FortiWeb configured (Settings › Lab devices)"); }
    let corpus = cases(st, sig_id).await?;
    let name = format!("forge-pt-{}", slug.chars().take(20).collect::<String>());
    for cfg in &labs {
        let lab = Lab::open(st, cfg).await?;
        let fw = lab.firmware().await?;
        let refused = |why: Value| Trial { installed: false, steps: vec![json!({"step": "render", "ok": false, "error": why})], no_traffic: "not installed".into(), outcomes: vec![], evidence: vec![] };
        let t = match profile_for(st, &fw).await? {
            None => refused(json!(format!("no measured profile for {fw}; run the probe first"))),
            Some(p) => {
                let r = forge_core::adapters::fortiweb(&sig, &name, &p);
                match r.payload.as_ref().filter(|_| r.exportable()).and_then(forge_core::controls::install_plan) {
                    None => refused(json!(r.unsupported)),
                    Some((objects, attach)) => trial(&lab, &objects, &attach, &corpus, sig.action == forge_core::signature::Action::Block && !sig.is_response()).await?,
                }
            }
        };
        record(st, sig_id, version, &lab, &fw, &t).await?;
        crate::audit::log(&st.db, None, "system", "fortiweb.push_test", "signature", &sig_id.to_string(), json!({"ok": t.installed, "firmware": fw})).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_repeated_case_can_number_its_requests() {
        let c = json!({"path": "/token", "query": "t=0{n}", "body": "", "repeat": 3});
        assert_eq!((nth(&c, 2)["query"].as_str(), nth(&c, 2)["path"].as_str()), (Some("t=002"), Some("/token")));
    }
    #[test]
    fn a_reordered_option_list_is_the_same_and_a_cut_expression_is_not() {
        let want = json!({"methods": "get post", "expression": "a b", "threshold": 5}).as_object().cloned().unwrap();
        assert!(differences(&want, &json!({"methods": "post get ", "expression": "a b", "threshold": "5"})).is_empty());
        assert_eq!(differences(&want, &json!({"methods": "get post", "expression": "b a", "threshold": 5})).keys().collect::<Vec<_>>(), ["expression"]);
        assert_eq!(differences(&want, &Value::Null).len(), 3);
        let safe = without_ban(json!({"action": "block-period", "severity": "High"}).as_object().unwrap());
        assert_eq!(safe["action"], "alert_deny");
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn only_the_confirmed_certificate_is_accepted() {
        let der = rustls::pki_types::CertificateDer::from(b"zz certificate".to_vec());
        let fp = crate::auth::sha256_bytes(&der).to_uppercase().as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap().to_string()).collect::<Vec<_>>().join(":");
        let pin = |f: &str| Pinned { sha256: f.replace(':', "").to_ascii_lowercase(), provider: std::sync::Arc::new(rustls::crypto::ring::default_provider()) };
        let check = |p: Pinned| p.verify_server_cert(&der, &[], &"x.example".try_into().unwrap(), &[], rustls::pki_types::UnixTime::now()).is_ok();
        assert!(check(pin(&fp)));
        assert!(!check(pin("")) && !check(pin(&fp.replace(&fp[..2], "00"))));
        assert!(pinned_tls(&fp).is_ok());
    }
}
