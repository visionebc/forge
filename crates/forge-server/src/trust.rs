//! TLS trust store (same model as VEYRS Settings › Trust store): the extra CAs every
//! outbound connection accepts, on top of the bundled public roots (webpki-roots).
//! Admin-only, installation-wide, every change audited. Used by the shared client
//! (`AppState::http()`): SATOM, VEYRS, CISA/FIRST/NVD and AI providers.
//! Only CA certificates (basicConstraints CA:TRUE) are accepted: a server's own
//! self-signed leaf is refused, as in VEYRS (re-issue it from a CA instead).

use crate::state::AppState;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;
use x509_parser::prelude::*;

pub struct Parsed {
    pub der: Vec<u8>,
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub name: String,
    pub is_ca: bool,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
}

impl Parsed {
    pub fn role(&self) -> &'static str { if self.subject == self.issuer { "root" } else { "intermediate" } }
    pub fn pem(&self) -> String {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(&self.der);
        let body: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", body.join("\n"))
    }
}

fn describe(der: &[u8]) -> Result<Parsed, String> {
    let (_, c) = X509Certificate::from_der(der).map_err(|e| format!("not an X.509 certificate: {e}"))?;
    let ts = |t: ASN1Time| chrono::DateTime::from_timestamp(t.timestamp(), 0).unwrap_or_default();
    let subject = c.subject().to_string();
    let name = c.subject().iter_common_name().next().and_then(|n| n.as_str().ok()).map(str::to_string).unwrap_or_else(|| subject.clone());
    Ok(Parsed {
        der: der.to_vec(),
        fingerprint: hex::encode(Sha256::digest(der)),
        issuer: c.issuer().to_string(),
        // Ancient roots without basicConstraints count as NOT a CA (VEYRS rule): a wrong "yes" fails at handshake time.
        is_ca: matches!(c.basic_constraints(), Ok(Some(b)) if b.value.ca),
        not_before: ts(c.validity().not_before),
        not_after: ts(c.validity().not_after),
        subject,
        name,
    })
}

/// Every certificate in a PEM bundle (pasted chain) or a single DER file.
pub fn parse(raw: &[u8]) -> Result<Vec<Parsed>, String> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() { return Err("nothing to import: paste or upload a PEM/DER certificate".into()); }
    if !trimmed.windows(10).any(|w| w == b"-----BEGIN") { return Ok(vec![describe(trimmed)?]); }
    let mut out = Vec::new();
    for p in x509_parser::pem::Pem::iter_from_buffer(trimmed) {
        let p = p.map_err(|e| format!("could not parse the PEM: {e}"))?;
        if p.label == "CERTIFICATE" { out.push(describe(&p.contents)?); }
    }
    if out.is_empty() { return Err("the PEM holds no CERTIFICATE block (private keys are never accepted here)".into()); }
    Ok(out)
}

/// Import every CA in `raw`. Idempotent per fingerprint. Returns {imported, updated, rejected}.
pub async fn import(db: &PgPool, raw: &[u8], note: &str, by: &str) -> Result<Value, String> {
    let certs = parse(raw)?;
    let (mut imported, mut updated, mut rejected) = (vec![], vec![], vec![]);
    for c in certs {
        if !c.is_ca {
            rejected.push(json!({"name": c.name, "reason": "not a CA certificate (basicConstraints CA:FALSE or absent). A server's own certificate cannot anchor a chain: import the CA that issued it."}));
            continue;
        }
        // rustls must accept it as an anchor, otherwise the client build would fail later.
        if reqwest::Certificate::from_der(&c.der).and_then(|x| reqwest::Client::builder().add_root_certificate(x).build()).is_err() {
            rejected.push(json!({"name": c.name, "reason": "the TLS library refuses this certificate as a trust anchor"}));
            continue;
        }
        let existed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM trusted_cas WHERE fingerprint=$1)").bind(&c.fingerprint).fetch_one(db).await.map_err(|e| e.to_string())?;
        // Name clash with another CA: suffix with the fingerprint prefix instead of failing the whole import.
        sqlx::query("INSERT INTO trusted_cas(id,name,pem,fingerprint,subject,issuer,role,not_before,not_after,note,added_by)
                     VALUES($1, CASE WHEN EXISTS(SELECT 1 FROM trusted_cas WHERE name=$2) THEN $2 || ' #' || left($4,8) ELSE $2 END, $3,$4,$5,$6,$7,$8,$9,$10,$11)
                     ON CONFLICT(fingerprint) DO UPDATE SET pem=EXCLUDED.pem, note=CASE WHEN EXCLUDED.note='' THEN trusted_cas.note ELSE EXCLUDED.note END")
            .bind(uuid::Uuid::new_v4()).bind(&c.name).bind(c.pem()).bind(&c.fingerprint).bind(&c.subject).bind(&c.issuer).bind(c.role())
            .bind(c.not_before).bind(c.not_after).bind(note).bind(by)
            .execute(db).await.map_err(|e| e.to_string())?;
        if existed { updated.push(c.name) } else { imported.push(c.name) }
    }
    Ok(json!({"imported": imported, "updated": updated, "rejected": rejected}))
}

// ---------------------------------------------------------- outbound proxy ---

pub const PROXY_KEY: &str = "net.proxy";
/// Always direct when "bypass private networks" is on (VEYRS default): loopback, RFC 1918, ULA, link-local.
pub const PRIVATE_BYPASS: &str = "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10";

/// Proxy URL: http(s) only, host required, no path; credentials go in their own fields.
pub fn valid_proxy_url(u: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(u.trim()).map_err(|e| format!("not a URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") { return Err("the proxy URL must start with http:// or https://".into()); }
    if url.host_str().is_none_or(|h| h.is_empty()) { return Err("the proxy URL needs a host".into()); }
    if !url.username().is_empty() || url.password().is_some() { return Err("put the proxy user name and password in their own fields, not in the URL".into()); }
    if url.path() != "/" || url.query().is_some() { return Err("the proxy URL takes scheme, host and port only".into()); }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Bypass list entries: host names (".example.com" = subdomains), IPs or CIDRs.
pub fn valid_bypass(list: &str) -> Result<Vec<String>, String> {
    let v: Vec<String> = list.split(|c: char| c == ',' || c.is_whitespace()).map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect();
    if v.len() > 200 { return Err("at most 200 bypass entries".into()); }
    if let Some(b) = v.iter().find(|e| e.len() > 253 || !e.chars().all(|c| c.is_ascii_alphanumeric() || ".-:/*_".contains(c))) { return Err(format!("bypass entry {b:?} is not a host name, IP or CIDR")); }
    Ok(v)
}

/// The proxy every outbound connection uses, from setting `net.proxy`; None = direct.
fn proxy(v: &serde_json::Value, sbox: &forge_core::secretbox::SecretBox) -> Option<reqwest::Proxy> {
    if v["enabled"] != json!(true) { return None; }
    let url = v["url"].as_str()?;
    let mut p = reqwest::Proxy::all(url).map_err(|e| tracing::error!(error = %e, "outbound proxy: bad URL, going direct")).ok()?;
    let user = v["username"].as_str().unwrap_or("");
    if !user.is_empty() {
        use base64::Engine;
        let pw = v["password_enc"].as_str().and_then(|e| base64::engine::general_purpose::STANDARD.decode(e).ok()).and_then(|b| sbox.open(&b).ok()).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
        p = p.basic_auth(user, &pw);
    }
    let mut bypass: Vec<String> = v["bypass"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
    if v["bypass_private"] != json!(false) { bypass.push(PRIVATE_BYPASS.into()); }
    // shortcut: bypass matches the host as written (name, IP literal or CIDR on literals); a NAME that resolves to a private IP still goes through the proxy — list it explicitly.
    Some(p.no_proxy(reqwest::NoProxy::from_string(&bypass.join(","))))
}

/// The shared outbound client: public roots + every enabled CA of the store + the outbound proxy.
/// A CA the TLS library refuses is skipped and logged, so FORGE always starts.
pub async fn build_client(db: &PgPool, sbox: &forge_core::secretbox::SecretBox) -> anyhow::Result<reqwest::Client> {
    let px = crate::state::setting(db, PROXY_KEY).await.and_then(|v| proxy(&v, sbox));
    let base = || {
        let b = reqwest::Client::builder().user_agent(format!("FORGE/{}", crate::state::VERSION)).timeout(Duration::from_secs(120));
        match &px { Some(p) => b.proxy(p.clone()), None => b.no_proxy() }
    };
    let pems: Vec<(String, String)> = sqlx::query_as("SELECT name, pem FROM trusted_cas WHERE enabled ORDER BY name").fetch_all(db).await.unwrap_or_default();
    let mut b = base();
    for (name, pem) in &pems {
        match reqwest::Certificate::from_pem(pem.as_bytes()) {
            Ok(c) => b = b.add_root_certificate(c),
            Err(e) => tracing::warn!(ca = %name, error = %e, "trust store: CA skipped"),
        }
    }
    match b.build() {
        Ok(c) => Ok(c),
        Err(e) => { tracing::error!(error = %e, "trust store: client with extra CAs failed, using public roots only"); Ok(base().build()?) }
    }
}

/// Rebuild the shared client after a change, so the next request already uses it.
pub async fn reload(st: &AppState) -> anyhow::Result<()> {
    let c = build_client(&st.db, &st.sbox).await?;
    *st.http.write().unwrap_or_else(|e| e.into_inner()) = c;
    Ok(())
}

pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
}

/// Connect to host:port with the CURRENT store. Any HTTP status = the chain verified.
pub async fn probe(st: &AppState, host: &str, port: u16) -> Value {
    // a bare IPv6 literal needs brackets in a URL
    let h = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    let url = format!("https://{h}:{port}/");
    match st.http().get(&url).timeout(Duration::from_secs(10)).send().await {
        Ok(r) => json!({"verified": true, "reachable": true, "detail": format!("TLS chain verified (HTTP {})", r.status().as_u16())}),
        Err(e) => {
            let mut chain = vec![e.to_string()];
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src { chain.push(s.to_string()); src = s.source(); }
            let text = chain.join(": ");
            let low = text.to_ascii_lowercase();
            let tls = low.contains("certificate") || low.contains("tls") || low.contains("handshake");
            let advice = if low.contains("unknownissuer") || low.contains("unknown issuer") { "The server's chain ends in a CA FORGE does not trust: import that root (and any intermediate the server does not send)." }
                         else if low.contains("expired") { "The server certificate expired: re-issue it. Trusting a CA cannot rescue an expired leaf." }
                         else if low.contains("not valid for name") || low.contains("notvalidforname") { "The certificate does not cover this name: use the name it was issued for." }
                         else { "" };
            json!({"verified": false, "reachable": tls, "detail": text, "advice": advice})
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgIUC5FtnkYpNmDDJXGYpPmrbJSbJsAwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSRk9SR0UgVGVzdCBSb290IENBMB4XDTI2MTIyMDE5NDM1NVoX
DTQ2MTIxNTE5NDM1NVowHTEbMBkGA1UEAwwSRk9SR0UgVGVzdCBSb290IENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsH4i+pk73iRD7qZUHCT1ODxBsY+e1l7A
6T82cZsy1YS+uQXZBVxXv/QmfrjK6pX9Lkz2wmlnWqRmWiRwAD2YeaNjMGEwHQYD
VR0OBBYEFB4PSaLToZ59dsHVCfUvLg4QTEx/MB8GA1UdIwQYMBaAFB4PSaLToZ59
dsHVCfUvLg4QTEx/MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoG
CCqGSM49BAMCA0gAMEUCIGpyZRfzipsTR+IYb9BRs/U+3/U1G+xsfaPrb+2tzlLx
AiEAifZSRUuqVqpYaqEtkO3O9mLvffqXrDbqAjl+PZMcgXA=
-----END CERTIFICATE-----
";
    pub const LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBlzCCATygAwIBAgIUOvDa23RDRcV1qMgQERUr3nO3mPYwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSRk9SR0UgVGVzdCBSb290IENBMB4XDTI2MTIyMDE5NDM1NVoX
DTQ2MTIxNTE5NDM1NVowFDESMBAGA1UEAwwJbGVhZi50ZXN0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEBzUzcU2iHqUqu94OwoczS7NYagG7K891hPROhrB+TY3d
B1zO3NzvnF3Fez3EN1l7sHzZD4PgCrXE8z60uV9Oi6NjMGEwCQYDVR0TBAIwADAU
BgNVHREEDTALgglsZWFmLnRlc3QwHQYDVR0OBBYEFEnVL0uIckJFwNfoifA/65wD
xLoYMB8GA1UdIwQYMBaAFB4PSaLToZ59dsHVCfUvLg4QTEx/MAoGCCqGSM49BAMC
A0kAMEYCIQDK8K7IFp4ysvXie92REFZNdGkaTMvTNAZZctT10Wh6CQIhALN2ag+d
tKEDFHAeBd8v2+yx5T5T/dzN5Tq26/uFjIPR
-----END CERTIFICATE-----
";

    #[test]
    fn proxy_url_and_bypass_validation() {
        assert_eq!(valid_proxy_url("http://proxy.corp:3128/").unwrap(), "http://proxy.corp:3128");
        assert!(valid_proxy_url("socks5://p:1080").is_err() && valid_proxy_url("http://u:p@p:3128").is_err() && valid_proxy_url("http://p:3128/x").is_err() && valid_proxy_url("nope").is_err());
        assert_eq!(valid_bypass(".corp.local, 10.1.0.0/16\nhost").unwrap(), vec![".corp.local", "10.1.0.0/16", "host"]);
        assert!(valid_bypass("bad host;rm").is_err());
    }

    #[test]
    fn parses_chain_der_and_refuses_garbage() {
        let both = parse(format!("{CA}{LEAF}").as_bytes()).unwrap();
        assert_eq!(both.len(), 2);
        assert!(both[0].is_ca && both[0].role() == "root" && both[0].name == "FORGE Test Root CA");
        assert!(!both[1].is_ca && both[1].role() == "intermediate");
        assert!(both[0].not_after > chrono::Utc::now());
        // DER round trip: the stored PEM parses back to the same fingerprint.
        let der = parse(both[0].pem().as_bytes()).unwrap().remove(0).der;
        assert_eq!(parse(&der).unwrap()[0].fingerprint, both[0].fingerprint);
        assert!(parse(b"").is_err() && parse(b"hello").is_err());
        assert!(parse(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_err());
        assert!(valid_host("ca.example.com") && valid_host("10.20.30.1") && !valid_host("a b") && !valid_host("x/../y"));
    }
}
