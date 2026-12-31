//! Local authentication: argon2id passwords, server-side sessions (cookie holds
//! a random token, the DB holds only its SHA-256), per-session CSRF token,
//! API tokens (`forge_<id>_<secret>`) and permission checks (level admin|operator
//! + per-user permissions, see forge_core::access).

use crate::state::{AppError, AppState};
use argon2::password_hash::{rand_core::OsRng as PwRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::http::HeaderMap;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use forge_core::access::{self, Role};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const COOKIE: &str = "forge_session";
const SESSION_HOURS: i64 = 12;

#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub role: Role,
    /// Effective permissions (admin = all; operator = granted ∩ grantable).
    pub perms: Vec<String>,
    pub csrf: String,
    /// true when authenticated by API token (no CSRF needed, scope-limited).
    pub via_token: bool,
    pub token_write: bool,
    /// AI proposals awaiting review (sidebar alert); filled for browser sessions only, 0 elsewhere.
    pub ai_pending: i64,
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn sha256(s: &str) -> String { sha256_bytes(s.as_bytes()) }
pub fn sha256_bytes(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut PwRng);
    Ok(Argon2::default().hash_password(pw.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

pub fn verify_password(hash: &str, pw: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Shown to the user as a plain bad-credentials error; the audit keeps the real reason.
pub const UNTRUSTED_HOST: &str = "source address not in the account's trusted hosts";
pub const BAD_CREDENTIALS: &str = "invalid username or password";
pub const AWAITING_APPROVAL: &str = "your directory account is known to FORGE now and waits for an administrator's approval";

/// A refused sign-in: `shown` goes to the browser, `reason` only to the audit trail.
#[derive(Debug)]
pub struct Denied {
    pub shown: &'static str,
    pub reason: String,
}
impl Denied {
    fn bad(reason: impl Into<String>) -> Self { Self { shown: BAD_CREDENTIALS, reason: reason.into() } }
}
impl From<&'static str> for Denied {
    fn from(m: &'static str) -> Self { Self { shown: m, reason: m.to_string() } }
}

pub enum Login {
    Done(String, User),
    /// Password verified, TOTP code still due: the cookie carries a pending session.
    NeedsCode(String),
    /// Local password expired (policy max age) or set by an administrator: choose a new one first.
    ChangeDue,
}

/// Wrong passwords from one address, whatever the usernames, before it has to wait like a single account does.
const PER_ADDRESS: u32 = 20;

fn throttled(st: &AppState, key: &str) -> bool {
    let mut f = st.login_fail.lock().unwrap();
    match f.get(key) {
        Some((_, t)) if t.elapsed() >= Duration::from_secs(300) => { f.remove(key); false }
        Some((n, _)) => *n >= if key.starts_with("ip:") { PER_ADDRESS } else { 5 },
        None => false,
    }
}

/// A valid argon2id hash that matches nothing: verifying against it costs what a real check costs.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$0000000000000000000000000000000000000000000";

fn record_failure(st: &AppState, key: &str) {
    let mut f = st.login_fail.lock().unwrap();
    // Bounded: names are attacker-chosen; drop entries whose 5-minute window is over before growing further.
    if f.len() >= 10_000 { f.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(300)); }
    let e = f.entry(key.to_string()).or_insert((0, Instant::now()));
    e.0 += 1;
    e.1 = Instant::now();
}

async fn new_session(st: &AppState, user: Uuid, pending: bool) -> Result<(String, String), &'static str> {
    let (token, csrf) = (random_hex(32), random_hex(24));
    let minutes = if pending { 5 } else { SESSION_HOURS as i32 * 60 };
    sqlx::query("INSERT INTO sessions(id,user_id,csrf,expires_at,mfa_pending) VALUES($1,$2,$3, now() + make_interval(mins => $4), $5)")
        .bind(sha256(&token)).bind(user).bind(&csrf).bind(minutes).bind(pending).execute(&st.db).await.map_err(|_| "database error")?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()").execute(&st.db).await.ok();
    Ok((token, csrf))
}

#[derive(sqlx::FromRow)]
struct Account {
    id: Uuid,
    password_hash: String,
    role: String,
    permissions: Vec<String>,
    totp_enabled: bool,
    trusted_hosts: Vec<String>,
    kind: String,
    auth_source: String,
    active: bool,
    display_name: String,
    password_must_change: bool,
    password_changed_at: Option<chrono::DateTime<chrono::Utc>>,
    last_login_at: Option<chrono::DateTime<chrono::Utc>>,
}

async fn account(st: &AppState, uname: &str) -> Result<Option<Account>, Denied> {
    sqlx::query_as("SELECT id, password_hash, role, permissions, totp_enabled, trusted_hosts, kind, auth_source, active, display_name, password_must_change, password_changed_at, last_login_at FROM users WHERE username=$1")
        .bind(uname).fetch_optional(&st.db).await.map_err(|_| Denied::from("database error"))
}

/// First sign-in of a directory user: local row pinned to `source`, operator, default permissions,
/// disabled when approval is required. The password stays in the directory (unusable hash here).
async fn provision(st: &AppState, uname: &str, source: &str) -> Result<(), Denied> {
    let s = crate::directory::load(st).await;
    let perms: Vec<String> = s.default_perms.iter().filter(|p| access::grantable(p)).cloned().collect();
    let n = sqlx::query("INSERT INTO users(id,username,password_hash,role,permissions,active,auth_source,created_by) VALUES($1,$2,'!directory','operator',$3,$4,$5,$6) ON CONFLICT(username) DO NOTHING")
        .bind(Uuid::new_v4()).bind(uname).bind(&perms).bind(!s.require_approval).bind(source).bind(format!("directory:{source}"))
        .execute(&st.db).await.map_err(|_| Denied::bad(format!("could not create the local row for directory user {uname}")))?.rows_affected();
    if n == 1 {
        crate::audit::log(&st.db, None, "system", "user.provision_directory", "user", uname, serde_json::json!({"source": source, "permissions": perms, "active": !s.require_approval})).await.ok();
    }
    Ok(())
}

/// Prove the credentials (local hash or the pinned directory), then account state and trusted hosts.
async fn verify(st: &AppState, uname: &str, pw: &str, ip: Option<std::net::IpAddr>) -> Result<Account, Denied> {
    let from = ip.map(|ip| format!("ip:{ip}"));
    if from.as_ref().is_some_and(|k| throttled(st, k)) { return Err("too many failed attempts; wait 5 minutes".into()); }
    let r = verify_account(st, uname, pw, ip).await;
    // A good password does not clear the address: an account of one's own must not buy more guesses.
    if let (Err(_), Some(k)) = (&r, &from) { record_failure(st, k); }
    r
}

async fn verify_account(st: &AppState, uname: &str, pw: &str, ip: Option<std::net::IpAddr>) -> Result<Account, Denied> {
    if throttled(st, uname) { return Err("too many failed attempts; wait 5 minutes".into()); }
    let mut row = account(st, uname).await?;
    // A directory user seen for the first time was just proven by authenticate_any: never ask the directory twice.
    let mut just_proven = false;
    if row.is_none() {
        let valid = uname.len() >= 3 && uname.len() <= 40 && uname.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
        let _ = verify_password(DUMMY_HASH, pw); // equal timing
        let src = if valid { crate::directory::authenticate_any(st, uname, pw).await } else { Err("no such user (name not valid for FORGE)".into()) };
        match src {
            Ok(src) => { provision(st, uname, &src).await?; row = account(st, uname).await?; just_proven = true; }
            Err(e) => { record_failure(st, uname); return Err(Denied::bad(e)); }
        }
    }
    let a = row.ok_or_else(|| Denied::bad("account vanished during sign-in"))?;
    if a.kind != "human" {
        let _ = verify_password(DUMMY_HASH, pw); // same cost as a real check: service names are not told apart by timing
        record_failure(st, uname);
        return Err(Denied::bad("service account: API keys only, no interactive sign-in"));
    }
    let ok = if just_proven { Ok(()) } else if a.auth_source == "local" {
        if verify_password(&a.password_hash, pw) { Ok(()) } else { Err("wrong password".to_string()) }
    } else {
        let s = crate::directory::load(st).await;
        crate::directory::authenticate(st, &s, &a.auth_source, uname, pw).await
    };
    if let Err(e) = ok { record_failure(st, uname); return Err(Denied::bad(e)); }
    if !a.active {
        if a.auth_source != "local" && a.last_login_at.is_none() { return Err(Denied { shown: AWAITING_APPROVAL, reason: "directory user awaiting approval".into() }); }
        record_failure(st, uname);
        return Err(Denied::bad("account disabled"));
    }
    if !crate::mfa::host_allowed(&a.trusted_hosts, ip) { record_failure(st, uname); return Err(Denied::bad(UNTRUSTED_HOST)); }
    st.login_fail.lock().unwrap().remove(uname);
    Ok(a)
}

async fn finish(st: &AppState, uname: String, a: Account) -> Result<Login, Denied> {
    if a.totp_enabled {
        let (token, _) = new_session(st, a.id, true).await?;
        return Ok(Login::NeedsCode(token));
    }
    let (token, csrf) = new_session(st, a.id, false).await?;
    sqlx::query("UPDATE users SET last_login_at=now() WHERE id=$1").bind(a.id).execute(&st.db).await.ok();
    let role = Role::parse(&a.role).unwrap_or(Role::Operator);
    Ok(Login::Done(token, User { id: a.id, username: uname, role, perms: access::effective(role, &a.permissions), csrf, via_token: false, token_write: false, ai_pending: 0 }))
}

/// Password step. Throttles after 5 failures / 5 min; refuses sources outside the
/// account's trusted hosts; with 2FA on, returns a pending session instead of a user;
/// a due local password (policy) must be changed first (`Login::ChangeDue`).
pub async fn login(st: &AppState, username: &str, pw: &str, ip: Option<std::net::IpAddr>) -> Result<Login, Denied> {
    let uname = username.trim().to_lowercase();
    let a = verify(st, &uname, pw, ip).await?;
    if a.auth_source == "local" && (a.password_must_change || crate::policy::load(&st.db).await.expired(a.password_changed_at)) {
        return Ok(Login::ChangeDue);
    }
    finish(st, uname, a).await
}

/// Expired / admin-set password: prove the current one (and the authenticator code when 2FA is on),
/// store a new one that meets the policy, end the account's other sessions, sign in.
/// Only for a password that IS due: otherwise the password alone could replace it before the 2FA step.
pub async fn change_due(st: &AppState, username: &str, current: &str, new: &str, code: &str, ip: Option<std::net::IpAddr>) -> Result<Login, Denied> {
    let uname = username.trim().to_lowercase();
    let a = verify(st, &uname, current, ip).await?;
    if a.auth_source != "local" { return Err("directory passwords are changed in the directory".into()); }
    let p = crate::policy::load(&st.db).await;
    if !(a.password_must_change || p.expired(a.password_changed_at)) {
        return Err(Denied { shown: "this password is not due for a change: sign in and change it from your profile", reason: "change not due".into() });
    }
    if new == current { return Err(Denied { shown: "the new password must differ from the current one", reason: "same password".into() }); }
    if let Err(m) = crate::policy::validate(&st.db, &p, Some(a.id), &uname, &a.display_name, new).await {
        return Err(Denied { shown: "the new password does not meet the password policy", reason: m });
    }
    if a.totp_enabled {
        let key = format!("2fa:{uname}");
        if throttled(st, &key) { return Err("too many wrong codes; wait 5 minutes".into()); }
        let (enc, last): (Option<Vec<u8>>, i64) = sqlx::query_as("SELECT totp_secret_enc, totp_last_step FROM users WHERE id=$1").bind(a.id)
            .fetch_one(&st.db).await.map_err(|_| Denied::from("database error"))?;
        let secret = enc.and_then(|e| st.sbox.open(&e).ok()).ok_or_else(|| Denied::from("two-factor secret unreadable"))?;
        let claimed = match crate::mfa::verify(&secret, code.trim(), chrono::Utc::now().timestamp() as u64, last) {
            Some(step) => sqlx::query("UPDATE users SET totp_last_step=$2 WHERE id=$1 AND totp_last_step < $2").bind(a.id).bind(step)
                .execute(&st.db).await.map_err(|_| Denied::from("database error"))?.rows_affected() == 1,
            None => false,
        };
        if !claimed { record_failure(st, &key); return Err(Denied { shown: "wrong or already used authenticator code", reason: "2fa code refused on password change".into() }); }
        st.login_fail.lock().unwrap().remove(&key);
    }
    crate::policy::set_password(&st.db, &p, a.id, new, false).await.map_err(|_| Denied::from("database error"))?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(a.id).execute(&st.db).await.ok();
    // The code (if any) was proven above: open the full session directly.
    let (token, csrf) = new_session(st, a.id, false).await?;
    sqlx::query("UPDATE users SET last_login_at=now() WHERE id=$1").bind(a.id).execute(&st.db).await.ok();
    let role = Role::parse(&a.role).unwrap_or(Role::Operator);
    Ok(Login::Done(token, User { id: a.id, username: uname, role, perms: access::effective(role, &a.permissions), csrf, via_token: false, token_write: false, ai_pending: 0 }))
}

/// Username of a pending (password-verified, code-due) session, if still valid.
pub async fn pending_user(st: &AppState, jar: &CookieJar) -> Option<String> {
    let token = jar.get(COOKIE)?.value().to_string();
    sqlx::query_scalar("SELECT u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.mfa_pending AND s.expires_at > now() AND u.active")
        .bind(sha256(&token)).fetch_optional(&st.db).await.ok()?
}

/// Code step: verifies the TOTP code of the pending session, then replaces it with
/// a fresh full session (new token). 5 wrong codes end the pending session.
pub async fn complete_mfa(st: &AppState, jar: &CookieJar, code: &str) -> Result<(String, User), &'static str> {
    let token = jar.get(COOKIE).map(|c| c.value().to_string()).ok_or("sign-in expired; enter your password again")?;
    let sid = sha256(&token);
    let row: Option<(Uuid, String, String, Vec<String>, Option<Vec<u8>>, i64)> = sqlx::query_as(
        "SELECT u.id, u.username, u.role, u.permissions, u.totp_secret_enc, u.totp_last_step FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.id=$1 AND s.mfa_pending AND s.expires_at > now() AND u.active AND u.totp_enabled")
        .bind(&sid).fetch_optional(&st.db).await.map_err(|_| "database error")?;
    let Some((id, uname, role, stored, Some(enc), last)) = row else { return Err("sign-in expired; enter your password again"); };
    let key = format!("2fa:{uname}");
    if throttled(st, &key) {
        sqlx::query("DELETE FROM sessions WHERE id=$1").bind(&sid).execute(&st.db).await.ok();
        return Err("too many wrong codes; wait 5 minutes and sign in again");
    }
    let secret = st.sbox.open(&enc).map_err(|_| "two-factor secret unreadable")?;
    let step = crate::mfa::verify(&secret, code, chrono::Utc::now().timestamp() as u64, last);
    // Claim the step atomically: one code, one sign-in, even with parallel submits.
    let claimed = match step {
        Some(step) => sqlx::query("UPDATE users SET totp_last_step=$2 WHERE id=$1 AND totp_last_step < $2").bind(id).bind(step)
            .execute(&st.db).await.map_err(|_| "database error")?.rows_affected() == 1,
        None => false,
    };
    if !claimed {
        record_failure(st, &key);
        return Err("wrong or already used code");
    }
    st.login_fail.lock().unwrap().remove(&key);
    sqlx::query("DELETE FROM sessions WHERE id=$1").bind(&sid).execute(&st.db).await.ok();
    let (token, csrf) = new_session(st, id, false).await?;
    sqlx::query("UPDATE users SET last_login_at=now() WHERE id=$1").bind(id).execute(&st.db).await.ok();
    let role = Role::parse(&role).unwrap_or(Role::Operator);
    Ok((token, User { id, username: uname, role, perms: access::effective(role, &stored), csrf, via_token: false, token_write: false, ai_pending: 0 }))
}

pub fn session_cookie(st: &AppState, token: String) -> Cookie<'static> {
    let mut c = Cookie::new(COOKIE, token);
    c.set_http_only(true);
    c.set_secure(st.cfg.cookie_secure);
    c.set_same_site(SameSite::Lax);
    c.set_path("/");
    c
}

pub async fn logout(st: &AppState, jar: &CookieJar) {
    if let Some(c) = jar.get(COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE id=$1").bind(sha256(c.value())).execute(&st.db).await.ok();
    }
}

pub async fn current(st: &AppState, jar: &CookieJar) -> Option<User> {
    let token = jar.get(COOKIE)?.value().to_string();
    let row: (Uuid, String, String, String, Vec<String>, i64) = sqlx::query_as(
        "SELECT u.id, u.username, u.role, s.csrf, u.permissions, \
         (SELECT count(*) FROM ai_tasks WHERE status='succeeded' AND review_state='pending') FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.id=$1 AND s.expires_at > now() AND NOT s.mfa_pending AND u.active")
        .bind(sha256(&token)).fetch_optional(&st.db).await.ok()??;
    let role = Role::parse(&row.2)?;
    Some(User { id: row.0, username: row.1, role, perms: access::effective(role, &row.4), csrf: row.3, via_token: false, token_write: false, ai_pending: row.5 })
}

/// Bearer token auth for /api/v1. Token: `forge_<id>_<secret>`.
pub async fn from_token(st: &AppState, headers: &HeaderMap) -> Option<User> {
    let h = headers.get("authorization")?.to_str().ok()?;
    let tok = h.strip_prefix("Bearer ")?.trim();
    let rest = tok.strip_prefix("forge_")?;
    let (id, secret) = rest.split_once('_')?;
    let row: (String, Uuid, String, String, Vec<String>, Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT t.secret_hash, u.id, u.username, u.role, t.scopes, u.permissions, u.trusted_hosts FROM api_tokens t JOIN users u ON u.id=t.user_id \
         WHERE t.id=$1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) AND u.active")
        .bind(id).fetch_optional(&st.db).await.ok()??;
    if !ct_eq(&row.0, &sha256(secret)) { return None; }
    if !crate::mfa::host_allowed(&row.6, crate::mfa::client_ip(headers)) { return None; } // a token is bound to its owner's trusted hosts
    sqlx::query("UPDATE api_tokens SET last_used_at=now() WHERE id=$1").bind(id).execute(&st.db).await.ok();
    let role = Role::parse(&row.3)?;
    Some(User { id: row.1, username: row.2, role, perms: access::effective(role, &row.5), csrf: String::new(), via_token: true, token_write: row.4.iter().any(|s| s == "write"), ai_pending: 0 })
}

pub async fn require(st: &AppState, jar: &CookieJar) -> Result<User, AppError> {
    current(st, jar).await.ok_or_else(AppError::login)
}

impl User {
    /// Holds `perm`; a read-scoped API token holds none.
    pub fn has(&self, perm: &str) -> bool {
        (!self.via_token || self.token_write) && self.perms.iter().any(|p| p == perm)
    }
    pub fn need(&self, perm: &str) -> Result<(), AppError> {
        if self.has(perm) { return Ok(()); }
        let label = access::get(perm).map(|p| p.label).unwrap_or(perm);
        Err(AppError::forbidden(format!("requires the permission {perm} ({label})")))
    }
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
    /// Settings, users and software update: admin level, browser session only.
    pub fn need_admin(&self) -> Result<(), AppError> {
        if self.is_admin() && !self.via_token { Ok(()) } else { Err(AppError::forbidden("requires the admin level")) }
    }
    pub fn actor(&self) -> forge_core::lifecycle::Actor {
        forge_core::lifecycle::Actor { edit: self.has("signatures.edit"), review: self.has("signatures.review") }
    }
    pub fn check_csrf(&self, provided: &str) -> Result<(), AppError> {
        if self.via_token || (!self.csrf.is_empty() && ct_eq(&self.csrf, provided)) { Ok(()) } else { Err(AppError::forbidden("CSRF token missing or invalid; reload the page")) }
    }
}

pub const KEY_MAX_DAYS: i64 = 3650;
pub const KEY_DEFAULT_DAYS: i64 = 365;

/// Create an API token living `days` (1..=3650, VEYRS bounds); returns the plaintext ONCE.
pub async fn create_token(st: &AppState, user: Uuid, name: &str, write: bool, days: i64) -> anyhow::Result<String> {
    anyhow::ensure!((1..=KEY_MAX_DAYS).contains(&days), "expiry must be 1 to {KEY_MAX_DAYS} days");
    let id = random_hex(6);
    let secret = random_hex(20);
    let scopes: Vec<String> = if write { vec!["read".into(), "write".into()] } else { vec!["read".into()] };
    sqlx::query("INSERT INTO api_tokens(id,name,secret_hash,user_id,scopes,expires_at) VALUES($1,$2,$3,$4,$5, now() + make_interval(days => $6))")
        .bind(&id).bind(name).bind(sha256(&secret)).bind(user).bind(&scopes).bind(days as i32).execute(&st.db).await?;
    Ok(format!("forge_{id}_{secret}"))
}
