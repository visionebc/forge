//! Interception proxy: the single egress for the Manual Lab.
//!
//! One engagement is "active" on the proxy at a time (setting `proxy.engagement`). The mitmdump
//! addon (deployment/docker/proxy/forge_addon.py) calls `authorize` before every request and posts
//! every flow to `record`. Scope is decided here with `forge_core::scope` — the one authoritative
//! check — on the request host and the address it resolves to; the engagement chooses whether the
//! address must be listed too (`engagements.scope_by_name`).

use crate::state::{set_setting, setting, AppState};
use anyhow::Result;
use forge_core::scope::{self, Kind, Rule};
use serde_json::{json, Value};
use std::sync::OnceLock;
use uuid::Uuid;

const CA_PATH: &str = "/var/lib/forge/proxy-ca/mitmproxy-ca-cert.pem";
const BODY_CAP: usize = 64 * 1024;

/// Shared token the proxy addon presents (Docker secret). None = no proxy configured on this host.
pub fn token() -> Option<&'static str> {
    static T: OnceLock<Option<String>> = OnceLock::new();
    T.get_or_init(|| std::fs::read_to_string("/run/secrets/proxy_token").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .as_deref()
}

/// What a browser or tool must present to use the proxy: the user `forge` and this password. It is derived
/// from the shared token (the addon computes the same), so there is no second secret to store.
pub const CLIENT_USER: &str = "forge";
pub fn client_password() -> Option<String> {
    token().map(derive_client_password)
}
fn derive_client_password(token: &str) -> String {
    use hmac::Mac;
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(token.as_bytes()).expect("HMAC takes any key length");
    m.update(b"forge-proxy-client");
    hex::encode(m.finalize().into_bytes())[..32].to_string()
}

/// The port the proxy is published on (compose passes FORGE_PROXY_BIND, `address:port`).
pub fn port() -> String {
    std::env::var("FORGE_PROXY_BIND").ok().and_then(|b| b.rsplit(':').next().map(String::from)).filter(|p| !p.is_empty()).unwrap_or_else(|| "8081".into())
}

pub fn ca_cert() -> Option<Vec<u8>> {
    std::fs::read(CA_PATH).ok()
}

/// Where FORGE's own tools (Repeater, fuzzer) send, so their traffic goes through the one
/// egress and lands in the single history. The `proxy` service on the shared docker network.
pub fn upstream() -> String {
    std::env::var("FORGE_PROXY_UPSTREAM").unwrap_or_else(|_| "http://proxy:8080".into())
}

/// The engagement currently bound to the proxy, if any.
pub async fn active(st: &AppState) -> Option<Uuid> {
    setting(&st.db, "proxy.engagement").await.and_then(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok()))
}

/// SQL: the engagement is authorised now. A missing end date counts as expired.
pub const AUTHORISED: &str = "(authorised AND coalesce(authorised_until > now(), false))";

/// Bind the proxy to an engagement (must be authorised). Clears when `engagement` is None.
pub async fn set_active(st: &AppState, engagement: Option<Uuid>, user: Uuid) -> Result<()> {
    if let Some(id) = engagement {
        let ok: Option<bool> = sqlx::query_scalar(&format!("SELECT {AUTHORISED} FROM engagements WHERE id=$1 AND status='active'")).bind(id).fetch_optional(&st.db).await?;
        match ok {
            None => anyhow::bail!("engagement not found or not active"),
            Some(false) => anyhow::bail!("engagement is not authorised, or its authorisation expired: record authorisation first"),
            Some(true) => {}
        }
    }
    set_setting(&st.db, "proxy.engagement", json!(engagement.map(|u| u.to_string()))).await?;
    crate::audit::log(&st.db, Some(user), "user", if engagement.is_some() { "proxy.start" } else { "proxy.stop" }, "engagement",
        &engagement.map(|u| u.to_string()).unwrap_or_default(), json!({})).await?;
    Ok(())
}

pub async fn rules(st: &AppState, engagement: Uuid) -> Result<Vec<Rule>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as("SELECT kind, host, ports FROM scope_rules WHERE engagement_id=$1").bind(engagement).fetch_all(&st.db).await?;
    Ok(rows.into_iter().filter_map(|(k, host, ports)| Kind::parse(&k).map(|kind| Rule { kind, host, ports })).collect())
}

/// Decide whether the proxy may send this request. `ip` is empty when the name did not resolve.
/// The engagement is read every time: closing it, withdrawing its authorisation or reaching its end date stops the traffic at once.
pub async fn authorize(st: &AppState, host: &str, ip: &str, port: u16) -> Result<(bool, String)> {
    let Some(eng) = active(st).await else {
        return Ok((false, "the proxy is not started: open Manual Lab › Proxy and start a session".into()));
    };
    let by_name: Option<bool> = sqlx::query_scalar(&format!("SELECT scope_by_name FROM engagements WHERE id=$1 AND status='active' AND {AUTHORISED}"))
        .bind(eng).fetch_optional(&st.db).await?;
    let Some(by_name) = by_name else {
        return Ok((false, "the engagement on the proxy is no longer active and authorised".into()));
    };
    Ok(match scope::decide_destination(&rules(st, eng).await?, host, ip, port, by_name) {
        Ok(()) => (true, "in scope".into()),
        Err(why) => (false, why),
    })
}

/// Send one request through the proxy (the one egress), tagged `repeater`.
pub async fn repeater_send(method: &str, url: &str, headers: &str, body: &str) -> Result<Value> {
    send_via_proxy("repeater", method, url, headers, body).await
}

/// Send one tool-composed request through the proxy (the one egress), tagged with the tool so
/// the addon records it as such (repeater | fuzzer). Scope is enforced by the proxy exactly as
/// for browser traffic; an out-of-scope destination comes back as the proxy's own 403. Returns
/// what came back for display (the flow itself is recorded by the addon, so this does not touch
/// http_flows).
pub async fn send_via_proxy(tool: &str, method: &str, url: &str, headers: &str, body: &str) -> Result<Value> {
    // -x proxy: through the single egress. -k: the proxy presents its MITM cert; real TLS to the
    // target is the proxy's. -i + -w trailer: status line, headers and body as poc.rs parses them.
    let mut a: Vec<String> = vec!["-s".into(), "-S".into(), "-i".into(), "-g".into(), "-k".into(), "--path-as-is".into(),
        "--suppress-connect-headers".into(), // -i would print the proxy's answer to CONNECT as the response headers
        "-x".into(), upstream(), "-H".into(), format!("X-Forge-Tool: {tool}"),
        "-w".into(), "\n__FORGE__%{http_code} %{time_total}".into(), "--max-time".into(), "25".into(), "-X".into(), method.to_string()];
    if let Some(pw) = client_password() { a.extend(["--proxy-user".into(), format!("{CLIENT_USER}:{pw}")]); }
    for line in headers.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        // curl recomputes length; x-forge-tool is reserved for the tag above.
        if k.is_empty() || k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("x-forge-tool") { continue; }
        a.push("-H".into());
        a.push(format!("{k}: {}", v.trim()));
    }
    if !body.is_empty() {
        a.push("--data-binary".into());
        a.push(body.to_string());
    }
    a.push("--".into());
    a.push(url.to_string());
    let o = tokio::process::Command::new("curl").args(&a).output().await.map_err(|e| anyhow::anyhow!("curl missing on this host: {e}"))?;
    let raw = String::from_utf8_lossy(&o.stdout);
    let (resp, tail) = raw.rsplit_once("\n__FORGE__").unwrap_or((&raw, "000 0"));
    let (code_s, secs) = tail.trim().split_once(' ').unwrap_or((tail.trim(), "0"));
    let code: u16 = code_s.parse().unwrap_or(0);
    let (head, rbody) = resp.split_once("\r\n\r\n").unwrap_or((resp, ""));
    let (rbody, truncated) = cut(rbody);
    let err = if code == 0 { String::from_utf8_lossy(&o.stderr).trim().to_string() } else { String::new() };
    let resp_len = rbody.len();
    Ok(json!({"status": if code == 0 { Value::Null } else { json!(code) }, "headers": head.lines().collect::<Vec<_>>(),
        "body": rbody, "resp_len": resp_len, "truncated": truncated, "ms": secs.parse::<f64>().ok().map(|s| (s * 1000.0).round() as i64), "error": err}))
}

fn cut(s: &str) -> (String, bool) {
    if s.len() <= BODY_CAP {
        return (s.to_string(), false);
    }
    let mut i = BODY_CAP;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    (s[..i].to_string(), true)
}

/// Store one flow posted by a tool. Bound to the active engagement at the time of the call.
pub async fn record(st: &AppState, f: &Value) -> Result<()> {
    let eng = active(st).await;
    let s = |k: &str| f[k].as_str().unwrap_or("").to_string();
    let (req_body, req_tr) = cut(&s("req_body"));
    let (resp_body, resp_tr) = cut(&s("resp_body"));
    sqlx::query("INSERT INTO http_flows(id,engagement_id,tool,client_ip,method,scheme,host,port,path,query,req_headers,req_body,req_truncated,
                 status,resp_headers,resp_body,resp_truncated,resp_len,content_type,duration_ms,in_scope,blocked,block_reason)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)")
        .bind(Uuid::new_v4()).bind(eng).bind(f["tool"].as_str().filter(|t| ["proxy","burp","zap","repeater","fuzzer"].contains(t)).unwrap_or("proxy"))
        .bind(s("client_ip")).bind(f["method"].as_str().unwrap_or("GET")).bind(f["scheme"].as_str().unwrap_or("http"))
        .bind(s("host")).bind(f["port"].as_i64().unwrap_or(0) as i32).bind(f["path"].as_str().unwrap_or("/")).bind(s("query"))
        .bind(f["req_headers"].clone()).bind(req_body).bind(req_tr)
        .bind(f["status"].as_i64().map(|v| v as i32)).bind(f["resp_headers"].clone()).bind(resp_body).bind(resp_tr)
        .bind(f["resp_len"].as_i64().map(|v| v as i32)).bind(s("content_type")).bind(f["duration_ms"].as_i64().map(|v| v as i32))
        .bind(f["in_scope"].as_bool().unwrap_or(false)).bind(f["blocked"].as_bool().unwrap_or(false)).bind(s("block_reason"))
        .execute(&st.db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn client_password_is_the_one_the_addon_computes() {
        // same value in scripts/test-proxy-addon.py
        assert_eq!(super::derive_client_password("test-token"), "a5b1725befab0d61f97879ebd8d94800");
    }
    #[test]
    fn body_cut() {
        let big = "a".repeat(super::BODY_CAP + 10);
        let (c, tr) = super::cut(&big);
        assert!(tr && c.len() == super::BODY_CAP);
        assert_eq!(super::cut("hi"), ("hi".into(), false));
    }
}
