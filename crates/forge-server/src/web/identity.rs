//! Settings › Access & Identity, 0.7.0 pages: API keys with service accounts and expiry
//! (VEYRS ApiKeyCreate: 1–3650 days, default 365), Password policy (VEYRS), and
//! Sign-in sources: LDAP / Active Directory / FortiAuthenticator RADIUS (SATOM).

use super::settings::{admin, admin_post, catalog, form_perms};
use crate::auth;
use crate::directory::{self, Sources};
use crate::state::{field, flash, list, render, AppError, AppState, Form, R};
use crate::{audit, policy};
use axum::extract::{Query, State};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};
use uuid::Uuid;

// ---------------------------------------------------------------- API keys ---

async fn tokens_ctx(st: &AppState, msg: Option<&String>, new_key: Option<Value>) -> Result<Value, AppError> {
    let rows = list(&st.db, "SELECT t.id, t.name, t.scopes, t.created_at, t.last_used_at, t.revoked_at, t.expires_at, u.username, u.kind,
        CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked' WHEN t.expires_at IS NULL THEN 'no expiry' WHEN t.expires_at < now() THEN 'expired'
             WHEN t.expires_at < now() + interval '30 days' THEN 'expiring' ELSE 'active' END AS state
        FROM api_tokens t JOIN users u ON u.id=t.user_id ORDER BY t.revoked_at IS NOT NULL, t.created_at DESC").await?;
    let accounts = list(&st.db, "SELECT id, username, kind, role, permissions, active FROM users WHERE active ORDER BY kind DESC, username").await?;
    Ok(json!({"section": "tokens", "rows": rows, "accounts": accounts, "catalog": catalog(), "msg": msg, "new_key": new_key,
        "max_days": auth::KEY_MAX_DAYS, "default_days": auth::KEY_DEFAULT_DAYS}))
}

pub async fn tokens(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let ctx = tokens_ctx(&st, q.get("msg"), None).await?;
    render(&st, Some(&u), "settings/tokens.html", ctx)
}

/// Issue a key for a NEW service account (created here, API only) or an existing account.
/// The key is rendered in this response only (never in a URL).
pub async fn key_issue(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/tokens";
    let name = field(&f, "name").trim().to_string();
    if name.len() < 2 || name.len() > 160 { return Ok(flash(back, "key name: 2 to 160 characters")); }
    let days: i64 = field(&f, "days").trim().parse().unwrap_or(0);
    if !(1..=auth::KEY_MAX_DAYS).contains(&days) { return Ok(flash(back, &format!("expiry must be 1 to {} days", auth::KEY_MAX_DAYS))); }
    let (owner_id, owner, created) = if field(&f, "account") == "new" {
        let uname = field(&f, "username").trim().to_lowercase();
        let perms = form_perms(&f);
        let id = Uuid::new_v4();
        // No usable password: a service account exists only behind its API keys.
        let r = sqlx::query("INSERT INTO users(id,username,display_name,password_hash,role,permissions,kind,created_by) VALUES($1,$2,$3,'!service','operator',$4,'service',$5)")
            .bind(id).bind(&uname).bind(field(&f, "display_name").trim()).bind(&perms).bind(&u.username).execute(&st.db).await;
        if r.is_err() { return Ok(flash(back, "could not create the service account (user name taken or invalid: a-z 0-9 . _ -, 3-40)")); }
        audit::log(&st.db, Some(u.id), "user", "user.create_service", "user", &uname, json!({"permissions": perms})).await?;
        (id, uname, true)
    } else {
        let id = crate::state::uuid(field(&f, "account"))?;
        let name: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1 AND active").bind(id).fetch_optional(&st.db).await?.ok_or_else(|| AppError::bad("pick an active account"))?;
        (id, name, false)
    };
    let write = field(&f, "write") == "on";
    let key = auth::create_token(&st, owner_id, &name, write, days).await?;
    let expires = (chrono::Utc::now() + chrono::Duration::days(days)).format("%Y-%m-%d").to_string();
    audit::log(&st.db, Some(u.id), "user", "api_token.create", "api_token", &name, json!({"owner": owner, "write": write, "expires_in_days": days, "new_service_account": created})).await?;
    let ctx = tokens_ctx(&st, None, Some(json!({"value": key, "name": name, "owner": owner, "expires": expires, "write": write}))).await?;
    render(&st, Some(&u), "settings/tokens.html", ctx)
}

// --------------------------------------------------------- password policy ---

pub async fn policy_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let p = policy::load(&st.db).await;
    let counts: Value = sqlx::query_scalar("SELECT json_build_object('local', count(*) FILTER (WHERE auth_source='local'), 'directory', count(*) FILTER (WHERE auth_source<>'local'),
        'must_change', count(*) FILTER (WHERE auth_source='local' AND password_must_change),
        'expired', count(*) FILTER (WHERE auth_source='local' AND $1 > 0 AND password_changed_at < now() - make_interval(days => $1))) FROM users WHERE kind='human' AND active")
        .bind(p.max_age_days as i32).fetch_one(&st.db).await?;
    render(&st, Some(&u), "settings/password_policy.html", json!({"section": "policy", "p": p, "rules": p.describe(), "counts": counts, "floor": policy::FLOOR, "msg": q.get("msg")}))
}

pub async fn policy_save(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let num = |k: &str| field(&f, k).trim().parse::<i64>().unwrap_or(0);
    let on = |k: &str| field(&f, k) == "on";
    let new = policy::Policy {
        min_length: num("min_length").max(0) as usize, require_upper: on("require_upper"), require_lower: on("require_lower"), require_digit: on("require_digit"),
        require_symbol: on("require_symbol"), forbid_personal: on("forbid_personal"), history: num("history").max(0) as usize, max_age_days: num("max_age_days"), warn_days: num("warn_days"),
    }.clamped();
    let before = policy::load(&st.db).await;
    policy::save(&st.db, &new).await?;
    audit::log(&st.db, Some(u.id), "user", "password_policy.update", "setting", policy::KEY, json!({"from": before, "to": new})).await?;
    Ok(flash("/settings/password-policy", "password policy saved — applies to the next password set; a max age also applies at the next sign-in"))
}

// ---------------------------------------------------------- sign-in sources ---

pub async fn sources_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let s = directory::load(&st).await;
    let users = list(&st.db, "SELECT username, auth_source, active, last_login_at, created_at FROM users WHERE auth_source <> 'local' ORDER BY active, username").await?;
    render(&st, Some(&u), "settings/auth_sources.html", json!({"section": "sources", "s": directory::public(&s), "catalog": catalog(), "users": users, "msg": q.get("msg"), "result": q.get("result")}))
}

fn ldap_from_form(f: &Form, old: &directory::Ldap, st: &AppState) -> Result<directory::Ldap, String> {
    let host = field(f, "host").trim().to_string();
    if !host.is_empty() && !crate::trust::valid_host(&host) { return Err("host: a name or an IP address".into()); }
    let gf = field(f, "group_filter").trim().to_string();
    if !gf.is_empty() && !(gf.starts_with('(') && gf.ends_with(')') && gf.matches('(').count() == gf.matches(')').count()) { return Err("group filter must be one balanced LDAP filter, e.g. (memberOf=cn=forge,ou=groups,dc=example,dc=com)".into()); }
    let pw = field(f, "bind_password");
    let bind_password_enc = if field(f, "clear_secret") == "on" { String::new() } else if pw.is_empty() { old.bind_password_enc.clone() } else { directory::seal(st, pw) };
    Ok(directory::Ldap {
        host, port: field(f, "port").trim().parse().unwrap_or(0), use_ssl: field(f, "use_ssl") == "on", start_tls: field(f, "start_tls") == "on",
        tls_verify: field(f, "tls_verify") == "on", bind_dn: field(f, "bind_dn").trim().into(), bind_password_enc, base_dn: field(f, "base_dn").trim().into(),
        user_attr: field(f, "user_attr").trim().into(), domain: field(f, "domain").trim().into(), group_filter: gf,
    })
}

/// One form per source (`which` = ldap | ad | radius) plus `general`; an empty secret field keeps the stored secret.
pub async fn sources_save(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/auth-sources";
    let mut s: Sources = directory::load(&st).await;
    let which = field(&f, "which").to_string();
    match which.as_str() {
        "ldap" | "ad" => {
            let old = if which == "ldap" { s.ldap.clone() } else { s.ad.clone() };
            let c = match ldap_from_form(&f, &old, &st) { Ok(c) => c, Err(m) => return Ok(flash(back, &m)) };
            if which == "ldap" { s.ldap = c } else { s.ad = c }
        }
        "radius" => {
            let host = field(&f, "host").trim().to_string();
            if !host.is_empty() && !crate::trust::valid_host(&host) { return Ok(flash(back, "host: a name or an IP address")); }
            let sec = field(&f, "secret");
            s.radius = directory::Radius {
                host, port: field(&f, "port").trim().parse().unwrap_or(1812), nas_id: field(&f, "nas_id").trim().chars().take(64).collect(),
                timeout_s: field(&f, "timeout_s").trim().parse().unwrap_or(5),
                secret_enc: if field(&f, "clear_secret") == "on" { String::new() } else if sec.is_empty() { s.radius.secret_enc.clone() } else { directory::seal(&st, sec) },
            };
        }
        "general" => {
            s.default_perms = form_perms(&f);
            s.require_approval = field(&f, "require_approval") == "on";
        }
        _ => return Err(AppError::bad("unknown section")),
    }
    if which != "general" {
        let host_set = match which.as_str() { "ldap" => !s.ldap.host.is_empty(), "ad" => !s.ad.host.is_empty(), _ => !s.radius.host.is_empty() && !s.radius.secret_enc.is_empty() };
        let enable = field(&f, "enabled") == "on";
        if enable && !host_set { return Ok(flash(back, &format!("{}: set the host{} before enabling it", directory::label(&which), if which == "radius" { " and the shared secret" } else { "" }))); }
        let pos: usize = field(&f, "position").trim().parse().unwrap_or(9);
        s.order.retain(|o| o != &which);
        if enable { s.order.insert(pos.saturating_sub(1).min(s.order.len()), which.clone()); }
    }
    directory::save(&st, &s).await?;
    audit::log(&st.db, Some(u.id), "user", "auth_source.update", "setting", &which, json!({"order": s.order, "config": directory::public(&s)[&which]})).await?;
    Ok(flash(back, &format!("{} saved · sign-in order: {}", if which == "general" { "defaults for new directory users".to_string() } else { directory::label(&which).to_string() },
        if s.order.is_empty() { "local accounts only".to_string() } else { s.order.iter().map(|o| directory::label(o)).collect::<Vec<_>>().join(" → ") })))
}

/// Test a source with the STORED config: with a user name + password a full sign-in proof
/// (nothing is provisioned), otherwise reachability / service bind.
pub async fn sources_test(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let s = directory::load(&st).await;
    let which = field(&f, "which").to_string();
    let (user, pw) = (field(&f, "test_user").trim().to_string(), field(&f, "test_password").to_string());
    let r: Result<String, String> = match (which.as_str(), user.is_empty()) {
        ("ldap", true) => directory::ldap_probe(&st, &s.ldap).await,
        ("ad", true) => directory::ldap_probe(&st, &s.ad).await,
        ("ldap", false) => directory::ldap_auth(&st, "ldap", &s.ldap, &user, &pw).await.map(|_| format!("{user} authenticated")),
        ("ad", false) => directory::ldap_auth(&st, "ad", &s.ad, &user, &pw).await.map(|_| format!("{user} authenticated")),
        ("radius", true) => Err("RADIUS is UDP and cannot be probed without credentials: enter a test user name and password".into()),
        ("radius", false) => directory::radius_auth(&s.radius, &directory::open(&st, &s.radius.secret_enc), &user, &pw).await.map(|_| format!("{user} accepted (Access-Accept)")),
        _ => Err("unknown source".into()),
    };
    audit::log(&st.db, Some(u.id), "user", "auth_source.test", "setting", &which, json!({"user": user, "ok": r.is_ok(), "detail": r.as_ref().map_or_else(|e| e.clone(), |o| o.clone())})).await?;
    let msg = match r { Ok(m) => format!("✓ {}: {m}", directory::label(&which)), Err(e) => format!("✗ {}: {e}", directory::label(&which)) };
    Ok(flash("/settings/auth-sources", &msg.chars().take(900).collect::<String>()))
}
