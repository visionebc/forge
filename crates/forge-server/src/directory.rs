//! External sign-in, same model as SATOM (`services/directory_auth.py` + `auth_store.py`):
//! * **LDAP** — service account finds the user's DN, then FORGE re-binds as that DN.
//! * **Active Directory** — simple bind as `user@domain`, optional confirmation under a base DN.
//! * **FortiAuthenticator / RADIUS** — Access-Request with PAP password; Access-Accept = signed in.
//!
//! Setting `auth.sources` holds the ordered list of enabled sources and their config
//! (secrets sealed with the instance secret box). A user row is PINNED to the source
//! that created it: a local account is never tried against a directory and vice versa.
//! A directory user signing in for the first time gets a local row (JIT): level operator,
//! the default permissions chosen in Settings (none = read-only), disabled until an
//! admin approves when approval is required. Trusted hosts and FORGE 2FA still apply.

use crate::state::{set_setting, setting, AppState};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

pub const KEY: &str = "auth.sources";
pub fn label(s: &str) -> &'static str {
    match s { "ldap" => "LDAP", "ad" => "Active Directory", "radius" => "FortiAuthenticator (RADIUS)", _ => "local" }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ldap {
    pub host: String,
    pub port: u16,
    pub use_ssl: bool,
    pub start_tls: bool,
    pub tls_verify: bool,
    /// LDAP only: service account that searches the user DN.
    pub bind_dn: String,
    pub bind_password_enc: String,
    pub base_dn: String,
    pub user_attr: String,
    /// AD only: UPN suffix (`user` → `user@domain`).
    pub domain: String,
    /// Extra filter ANDed to the user search, e.g. `(memberOf=cn=forge,ou=groups,dc=x)`.
    pub group_filter: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Radius {
    pub host: String,
    pub port: u16,
    pub secret_enc: String,
    pub nas_id: String,
    pub timeout_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Sources {
    /// Enabled sources, tried in this order for an UNKNOWN user name.
    pub order: Vec<String>,
    pub ldap: Ldap,
    pub ad: Ldap,
    pub radius: Radius,
    /// Operator permissions a new directory user starts with (empty = read-only).
    pub default_perms: Vec<String>,
    pub require_approval: bool,
}
/// Approval is on until an administrator turns it off: a directory must not hand out accounts by itself.
impl Default for Sources {
    fn default() -> Self {
        Self { order: vec![], ldap: Ldap::default(), ad: Ldap::default(), radius: Radius::default(), default_perms: vec![], require_approval: true }
    }
}

pub async fn load(st: &AppState) -> Sources {
    setting(&st.db, KEY).await.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default()
}
pub async fn save(st: &AppState, s: &Sources) -> anyhow::Result<()> {
    set_setting(&st.db, KEY, serde_json::to_value(s)?).await
}

pub fn seal(st: &AppState, plain: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(st.sbox.seal(plain.as_bytes()))
}
pub fn open(st: &AppState, enc: &str) -> String {
    base64::engine::general_purpose::STANDARD.decode(enc).ok().and_then(|b| st.sbox.open(&b).ok()).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default()
}

/// Settings view: config without secrets (only whether one is stored).
pub fn public(s: &Sources) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or(json!({}));
    for (k, f) in [("ldap", "bind_password_enc"), ("ad", "bind_password_enc"), ("radius", "secret_enc")] {
        let has = v[k][f].as_str().is_some_and(|x| !x.is_empty());
        v[k][f] = json!(if has { "set" } else { "" });
    }
    v
}

// ------------------------------------------------------------------- LDAP ---

/// RFC 4515 filter escaping of a user-supplied value.
pub fn escape(v: &str) -> String {
    v.chars().map(|c| if "\\*()\0".contains(c) { format!("\\{:02x}", c as u32) } else { c.to_string() }).collect()
}

async fn tls_config(st: &AppState) -> std::sync::Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let pems: Vec<String> = sqlx::query_scalar("SELECT pem FROM trusted_cas WHERE enabled").fetch_all(&st.db).await.unwrap_or_default();
    for pem in pems {
        if let Ok(c) = crate::trust::parse(pem.as_bytes()) { for x in c { let _ = roots.add(rustls::pki_types::CertificateDer::from(x.der)); } }
    }
    #[allow(deprecated)] // ring has no post-quantum KEM; LDAP binds do not need one and ring is already in the tree (reqwest).
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    std::sync::Arc::new(rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("ring supports TLS 1.2/1.3")
        .with_root_certificates(roots).with_no_client_auth())
}

async fn connect(st: &AppState, c: &Ldap) -> Result<ldap3::Ldap, String> {
    if c.host.trim().is_empty() { return Err("no host configured".into()); }
    let port = if c.port == 0 { if c.use_ssl { 636 } else { 389 } } else { c.port };
    let url = format!("{}://{}:{port}", if c.use_ssl { "ldaps" } else { "ldap" }, c.host.trim());
    let mut s = ldap3::LdapConnSettings::new().set_conn_timeout(Duration::from_secs(8)).set_starttls(c.start_tls && !c.use_ssl);
    if c.use_ssl || c.start_tls {
        s = if c.tls_verify { s.set_config(tls_config(st).await) } else { s.set_no_tls_verify(true) };
    }
    let (conn, mut ldap) = ldap3::LdapConnAsync::with_settings(s, &url).await.map_err(|e| format!("cannot reach {url}: {e}"))?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(8));
    Ok(ldap)
}

async fn bind(l: &mut ldap3::Ldap, dn: &str, pw: &str) -> Result<(), String> {
    // An empty password makes a simple bind UNAUTHENTICATED (RFC 4513 §5.1.2) and servers accept it: never send one,
    // neither for the user nor for the service account (an unreadable stored bind password decrypts to "").
    if pw.is_empty() { return Err("empty password (unauthenticated bind refused: is the stored bind password missing or unreadable?)".into()); }
    l.simple_bind(dn, pw).await.map_err(|e| e.to_string())?.success().map(|_| ()).map_err(|e| e.to_string())
}

/// Prove user/password against LDAP (kind "ldap") or Active Directory (kind "ad").
pub async fn ldap_auth(st: &AppState, kind: &str, c: &Ldap, user: &str, pw: &str) -> Result<(), String> {
    // An empty password is an UNAUTHENTICATED bind that most servers accept: never a sign-in.
    if pw.is_empty() { return Err("empty password".into()); }
    let mut l = connect(st, c).await?;
    let r = if kind == "ad" {
        let upn = if !c.domain.trim().is_empty() && !user.contains('@') && !user.contains('\\') { format!("{user}@{}", c.domain.trim()) } else { user.to_string() };
        bind(&mut l, &upn, pw).await.map_err(|e| format!("Active Directory refused the bind: {e}"))?;
        if c.base_dn.trim().is_empty() {
            if !c.group_filter.trim().is_empty() { return Err("a group filter needs a base DN".into()); }
            Ok(())
        } else {
            // Confirm the exact identity that bound (UPN when given), plus the group filter.
            let attr = if c.user_attr.is_empty() { "sAMAccountName" } else { &c.user_attr };
            let id = if user.contains('@') { format!("(userPrincipalName={})", escape(user)) } else { format!("({attr}={})", escape(user.rsplit('\\').next().unwrap_or(user))) };
            let flt = if c.group_filter.trim().is_empty() { id } else { format!("(&{id}{})", c.group_filter.trim()) };
            let (rows, _) = l.search(c.base_dn.trim(), ldap3::Scope::Subtree, &flt, vec!["1.1"]).await.map_err(|e| e.to_string())?.success().map_err(|e| e.to_string())?;
            if rows.is_empty() { Err(if c.group_filter.trim().is_empty() { "authenticated but not found under the base DN".into() } else { "authenticated but not in the required group".into() }) } else { Ok(()) }
        }
    } else {
        let attr = if c.user_attr.is_empty() { "uid" } else { &c.user_attr };
        if c.base_dn.trim().is_empty() { return Err("no base DN configured".into()); }
        let bind_pw = open(st, &c.bind_password_enc);
        if !c.bind_dn.trim().is_empty() { bind(&mut l, c.bind_dn.trim(), &bind_pw).await.map_err(|e| format!("service bind failed: {e}"))?; }
        let id = format!("({attr}={})", escape(user));
        let flt = if c.group_filter.trim().is_empty() { id } else { format!("(&{id}{})", c.group_filter.trim()) };
        let (rows, _) = l.search(c.base_dn.trim(), ldap3::Scope::Subtree, &flt, vec!["1.1"]).await.map_err(|e| e.to_string())?.success().map_err(|e| e.to_string())?;
        match rows.len() {
            0 => Err(if c.group_filter.trim().is_empty() { "user not found in the directory".into() } else { "user not found, or not in the required group".into() }),
            1 => {
                let dn = ldap3::SearchEntry::construct(rows.into_iter().next().unwrap()).dn;
                bind(&mut l, &dn, pw).await.map_err(|_| "invalid password".to_string())
            }
            n => Err(format!("{n} directory entries match this user name; refusing to guess")),
        }
    };
    let _ = l.unbind().await;
    r
}

/// Settings test without user credentials: reach the server, bind as the service account, read the base DN.
pub async fn ldap_probe(st: &AppState, c: &Ldap) -> Result<String, String> {
    let mut l = connect(st, c).await?;
    if !c.bind_dn.trim().is_empty() { bind(&mut l, c.bind_dn.trim(), &open(st, &c.bind_password_enc)).await.map_err(|e| format!("reached the server, bind failed: {e}"))?; }
    let r = if c.base_dn.trim().is_empty() { Ok("connected".to_string()) } else {
        l.search(c.base_dn.trim(), ldap3::Scope::Base, "(objectClass=*)", vec!["1.1"]).await.map_err(|e| e.to_string())?.success()
            .map(|_| "connected, base DN readable".to_string()).map_err(|e| format!("connected, but the base DN cannot be read: {e}"))
    };
    let _ = l.unbind().await;
    r
}

// ----------------------------------------------------------------- RADIUS ---

use md5::{Digest, Md5};

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts { h.update(p); }
    h.finalize().into()
}

/// RFC 2865 §5.2 User-Password hiding.
pub fn pap(secret: &[u8], ra: &[u8; 16], pw: &[u8]) -> Vec<u8> {
    let mut p = pw.to_vec();
    let pad = (16 - p.len() % 16) % 16;
    p.resize(p.len() + if p.is_empty() { 16 } else { pad }, 0);
    let mut out = Vec::with_capacity(p.len());
    let mut prev: Vec<u8> = ra.to_vec();
    for chunk in p.chunks(16) {
        let b = md5(&[secret, &prev]);
        let c: Vec<u8> = chunk.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        prev = c.clone();
        out.extend(c);
    }
    out
}

fn attr(t: u8, v: &[u8]) -> Vec<u8> {
    let mut a = vec![t, (v.len() + 2) as u8];
    a.extend_from_slice(v);
    a
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    use hmac::Mac;
    let mut m = hmac::Hmac::<Md5>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Access-Request (with Message-Authenticator, Blast-RADIUS hardening) → Ok on Access-Accept.
pub async fn radius_auth(c: &Radius, secret: &str, user: &str, pw: &str) -> Result<(), String> {
    use rand::RngCore;
    if c.host.trim().is_empty() { return Err("no RADIUS host configured".into()); }
    if secret.is_empty() { return Err("no RADIUS shared secret configured".into()); }
    if pw.is_empty() || pw.len() > 128 || user.is_empty() || user.len() > 253 { return Err("empty or oversized credentials".into()); }
    let mut ra = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut ra);
    let id = ra[0];
    let nas = if c.nas_id.is_empty() { "forge" } else { &c.nas_id };
    if nas.len() > 253 { return Err("NAS-Identifier longer than 253 bytes".into()); }
    let mut attrs = [attr(1, user.as_bytes()), attr(2, &pap(secret.as_bytes(), &ra, pw.as_bytes())), attr(32, nas.as_bytes()), attr(80, &[0u8; 16])].concat();
    let len = (20 + attrs.len()) as u16;
    let mut pkt = [&[1u8, id][..], &len.to_be_bytes(), &ra, &attrs].concat();
    let ma = hmac_md5(secret.as_bytes(), &pkt);
    let n = attrs.len();
    attrs[n - 16..].copy_from_slice(&ma);
    pkt = [&[1u8, id][..], &len.to_be_bytes(), &ra, &attrs].concat();

    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
    let port = if c.port == 0 { 1812 } else { c.port };
    sock.connect((c.host.trim(), port)).await.map_err(|e| format!("cannot resolve/reach {}:{port}: {e}", c.host.trim()))?;
    let wait = Duration::from_secs(if c.timeout_s == 0 { 5 } else { c.timeout_s.min(30) });
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        sock.send(&pkt).await.map_err(|e| e.to_string())?;
        let Ok(Ok(got)) = tokio::time::timeout(wait, sock.recv(&mut buf)).await else { continue };
        let r = &buf[..got];
        if got < 20 || r[1] != id || u16::from_be_bytes([r[2], r[3]]) as usize != got { continue; }
        // Response Authenticator = MD5(Code+ID+Length+RequestAuth+Attributes+Secret): proves the shared secret.
        if md5(&[&r[..4], &ra, &r[20..], secret.as_bytes()]) != r[4..20] { return Err("reply failed the authenticator check (wrong shared secret?)".into()); }
        let mut msg = String::new();
        let mut ma_at = None;
        let mut i = 20;
        while i + 2 <= got {
            let (t, l) = (r[i], r[i + 1] as usize);
            if l < 2 || i + l > got { break; }
            if t == 18 { msg = String::from_utf8_lossy(&r[i + 2..i + l]).to_string(); }
            if t == 80 && l == 18 { ma_at = Some(i + 2); }
            i += l;
        }
        // RFC 3579 §3.2: a reply's Message-Authenticator is HMAC-MD5 over the reply with the REQUEST authenticator
        // in place and the attribute zeroed. Checked when present (Blast-RADIUS hardening on the reply side too).
        if let Some(at) = ma_at {
            let mut z = r.to_vec();
            z[4..20].copy_from_slice(&ra);
            z[at..at + 16].fill(0);
            if hmac_md5(secret.as_bytes(), &z) != r[at..at + 16] { return Err("reply failed the Message-Authenticator check".into()); }
        }
        return match r[0] {
            2 => Ok(()),
            3 => Err(format!("access rejected{}", if msg.is_empty() { String::new() } else { format!(": {msg}") })),
            11 => Err("the server asked for a second factor (Access-Challenge): FORGE signs in with password only; use FORGE 2FA or disable the token challenge for this RADIUS client".into()),
            x => Err(format!("unexpected RADIUS reply code {x}")),
        };
    }
    Err(format!("no answer from {}:{port} (is FORGE registered as a RADIUS client with this secret?)", c.host.trim()))
}

// ----------------------------------------------------------------- policy ---

/// Bind `user` against ONE source.
pub async fn authenticate(st: &AppState, s: &Sources, source: &str, user: &str, pw: &str) -> Result<(), String> {
    if !s.order.iter().any(|o| o == source) { return Err(format!("{} sign-in is disabled", label(source))); }
    match source {
        "ldap" => ldap_auth(st, "ldap", &s.ldap, user, pw).await,
        "ad" => ldap_auth(st, "ad", &s.ad, user, pw).await,
        "radius" => radius_auth(&s.radius, &open(st, &s.radius.secret_enc), user, pw).await,
        _ => Err("unknown source".into()),
    }
}

/// Unknown user name: try every enabled source in order; returns the one that accepted.
pub async fn authenticate_any(st: &AppState, user: &str, pw: &str) -> Result<String, String> {
    let s = load(st).await;
    if s.order.is_empty() { return Err("no such local user and no directory sign-in enabled".into()); }
    let mut why = vec![];
    for src in &s.order {
        match authenticate(st, &s, src, user, pw).await {
            Ok(()) => return Ok(src.clone()),
            Err(e) => why.push(format!("{}: {e}", label(src))),
        }
    }
    Err(why.join(" · "))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn directory_users_wait_for_approval_unless_an_admin_said_otherwise() {
        assert!(Sources::default().require_approval);
        let s = |v| serde_json::from_value::<Sources>(v).unwrap().require_approval;
        assert!(s(json!({"order": ["ldap"]})), "a stored value without the field");
        assert!(!s(json!({"require_approval": false})), "the administrator's choice is kept");
    }

    #[test]
    fn escaping_and_pap_roundtrip() {
        assert_eq!(escape("a*b(c)\\"), "a\\2ab\\28c\\29\\5c");
        let ra = [7u8; 16];
        let hidden = pap(b"s3cret", &ra, b"correct horse battery");
        assert_eq!(hidden.len(), 32);
        // Reverse per RFC 2865 to prove the encoding.
        let (b1, b2) = (md5(&[b"s3cret", &ra]), md5(&[b"s3cret", &hidden[..16]]));
        let plain: Vec<u8> = hidden[..16].iter().zip(b1).map(|(x, y)| x ^ y).chain(hidden[16..].iter().zip(b2).map(|(x, y)| x ^ y)).collect();
        assert_eq!(&plain[..21], b"correct horse battery");
        assert!(plain[21..].iter().all(|b| *b == 0));
    }

    /// Minimal RADIUS server: accepts exactly user "dora" / "correct horse battery".
    pub async fn mock_radius(secret: &'static str) -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
                let q = buf[..n].to_vec();
                let ra: [u8; 16] = q[4..20].try_into().unwrap();
                let (mut user, mut pw, mut ma_ok) = (vec![], vec![], false);
                let mut i = 20;
                while i + 2 <= n {
                    let (t, l) = (q[i], q[i + 1] as usize);
                    match t {
                        1 => user = q[i + 2..i + l].to_vec(),
                        2 => { let c = &q[i + 2..i + l]; let mut prev = ra.to_vec(); for ch in c.chunks(16) { let b = md5(&[secret.as_bytes(), &prev]); pw.extend(ch.iter().zip(b).map(|(x, y)| x ^ y)); prev = ch.to_vec(); } }
                        80 => { let mut z = q.clone(); z[i + 2..i + l].fill(0); ma_ok = hmac_md5(secret.as_bytes(), &z) == q[i + 2..i + l]; }
                        _ => {}
                    }
                    i += l;
                }
                while pw.last() == Some(&0) { pw.pop(); }
                let code = if ma_ok && user == b"dora" && pw == b"correct horse battery" { 2u8 } else { 3u8 };
                let mut attrs = if code == 3 { attr(18, b"denied by mock") } else { attr(80, &[0u8; 16]) };
                let len = (20 + attrs.len()) as u16;
                if code == 2 {
                    // Accept carries a Message-Authenticator (RFC 3579: HMAC over the reply with the request authenticator)
                    let ma = hmac_md5(secret.as_bytes(), &[&[code, q[1]][..], &len.to_be_bytes(), &ra, &attrs].concat());
                    attrs[2..18].copy_from_slice(&ma);
                }
                let auth = md5(&[&[code, q[1]], &len.to_be_bytes()[..], &ra, &attrs, secret.as_bytes()]);
                let r = [&[code, q[1]][..], &len.to_be_bytes(), &auth, &attrs].concat();
                let _ = sock.send_to(&r, peer).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn radius_accept_reject_and_bad_secret() {
        let port = mock_radius("s3cret").await;
        let c = Radius { host: "127.0.0.1".into(), port, timeout_s: 2, ..Default::default() };
        radius_auth(&c, "s3cret", "dora", "correct horse battery").await.unwrap();
        let e = radius_auth(&c, "s3cret", "dora", "wrong password").await.unwrap_err();
        assert!(e.contains("rejected") && e.contains("denied by mock"), "{e}");
        // Wrong shared secret: the mock rejects (bad Message-Authenticator) and its reply fails our check.
        let e = radius_auth(&c, "other", "dora", "correct horse battery").await.unwrap_err();
        assert!(e.contains("authenticator"), "{e}");
        assert!(radius_auth(&c, "s3cret", "dora", "").await.is_err());
    }
}
