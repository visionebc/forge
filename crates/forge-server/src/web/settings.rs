//! Settings (admin level): one left menu (templates/settings/_nav.html), one
//! page per section — System › Software update, Audit trail · Access › Users,
//! Permissions, API tokens, Trusted hosts · Integrations · Lab device ·
//! AI › Providers, Agents & skills · Package signing.

use crate::auth::{self, User};
use crate::state::{shown, field, flash, list, render, setting, to, uuid, AppError, AppState, Form, R};
use crate::{audit, update};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use forge_core::access::{self, Role, PERMISSIONS};
use serde_json::{json, Value};
use uuid::Uuid;

pub(super) async fn admin(st: &AppState, jar: &CookieJar) -> Result<User, AppError> {
    let u = auth::require(st, jar).await?;
    u.need_admin()?;
    Ok(u)
}

pub(super) async fn admin_post(st: &AppState, jar: &CookieJar, f: &Form) -> Result<User, AppError> {
    let u = admin(st, jar).await?;
    u.check_csrf(field(f, "csrf"))?;
    Ok(u)
}

pub(super) fn catalog() -> Value {
    Value::Array(PERMISSIONS.iter().map(|p| json!({"key": p.key, "area": p.area, "label": p.label, "admin_only": p.admin_only, "operator_default": p.operator_default})).collect())
}

/// Grantable permissions ticked in a form (checkbox names `p_<key>`).
pub(super) fn form_perms(f: &Form) -> Vec<String> {
    PERMISSIONS.iter().filter(|p| !p.admin_only && field(f, &format!("p_{}", p.key)) == "on").map(|p| p.key.to_string()).collect()
}

pub async fn index() -> R {
    Ok(to("/settings/update"))
}

// ------------------------------------------------------------------ users ---

pub async fn users(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let rows = list(&st.db, "SELECT u.id, u.username, u.display_name, u.role, u.permissions, u.active, u.created_at, u.last_login_at, u.totp_enabled, u.trusted_hosts, u.kind, u.auth_source, u.password_must_change,
        (SELECT count(*) FROM api_tokens t WHERE t.user_id=u.id AND t.revoked_at IS NULL) AS tokens FROM users u ORDER BY u.username").await?;
    render(&st, Some(&u), "settings/users.html", json!({"section": "users", "rows": rows, "catalog": catalog(), "defaults": access::operator_defaults(), "msg": q.get("msg")}))
}

pub async fn user_add(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/users";
    let name = field(&f, "username").trim().to_lowercase();
    let Some(role) = Role::parse(field(&f, "role")) else { return Ok(flash(back, "level must be admin or operator")); };
    if field(&f, "password") != field(&f, "confirm") { return Ok(flash(back, "the two passwords differ")); }
    let pol = crate::policy::load(&st.db).await;
    if let Err(m) = crate::policy::validate(&st.db, &pol, None, &name, field(&f, "display_name"), field(&f, "password")).await { return Ok(flash(back, &m)); }
    let perms = if role == Role::Admin { vec![] } else { form_perms(&f) };
    // An admin chose this password: the owner picks their own at first sign-in.
    let r = sqlx::query("INSERT INTO users(id,username,display_name,password_hash,role,permissions,password_changed_at,password_must_change,created_by) VALUES($1,$2,$3,$4,$5,$6,now(),true,$7)")
        .bind(Uuid::new_v4()).bind(&name).bind(field(&f, "display_name").trim()).bind(auth::hash_password(field(&f, "password"))?).bind(role.as_str()).bind(&perms).bind(&u.username)
        .execute(&st.db).await;
    if r.is_err() { return Ok(flash(back, "could not create user (username taken or invalid: a-z 0-9 . _ -, 3-40)")); }
    audit::log(&st.db, Some(u.id), "user", "user.create", "user", &name, json!({"role": role.as_str(), "permissions": perms})).await?;
    Ok(flash(back, &format!("user {name} created")))
}

pub async fn user_update(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/users";
    let id = uuid(&id)?;
    let Some(role) = Role::parse(field(&f, "role")) else { return Ok(flash(back, "level must be admin or operator")); };
    if id == u.id && role != Role::Admin { return Ok(flash(back, "you cannot remove your own admin level (anti-lockout) — ask another admin")); }
    let perms = if role == Role::Admin { vec![] } else { form_perms(&f) };
    let (before_role, before_perms): (String, Vec<String>) = sqlx::query_as("SELECT role, permissions FROM users WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let name: String = sqlx::query_scalar("UPDATE users SET role=$2, permissions=$3, display_name=$4 WHERE id=$1 RETURNING username")
        .bind(id).bind(role.as_str()).bind(&perms).bind(field(&f, "display_name").trim()).fetch_one(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "user.update", "user", &name,
        json!({"role": {"from": before_role, "to": role.as_str()}, "permissions": {"from": before_perms, "to": perms}})).await?;
    Ok(flash(back, &format!("{name} saved — takes effect on their next request")))
}

pub async fn user_toggle(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let id = uuid(&id)?;
    if id == u.id { return Ok(flash("/settings/users", "you cannot deactivate yourself")); }
    let (name, active): (String, bool) = sqlx::query_as("UPDATE users SET active = NOT active WHERE id=$1 RETURNING username, active").bind(id).fetch_one(&st.db).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "user.toggle_active", "user", &name, json!({"active": active})).await?;
    Ok(flash("/settings/users", &format!("{name} {}", if active { "activated" } else { "deactivated (sessions ended)" })))
}

pub async fn user_password(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let id = uuid(&id)?;
    let (uname, display, kind, source): (String, String, String, String) = sqlx::query_as("SELECT username, display_name, kind, auth_source FROM users WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    if kind != "human" || source != "local" { return Ok(flash("/settings/users", &format!("{uname} has no local password (service account or directory user)"))); }
    let pol = crate::policy::load(&st.db).await;
    if let Err(m) = crate::policy::validate(&st.db, &pol, None, &uname, &display, field(&f, "password")).await { return Ok(flash("/settings/users", &m)); }
    let name = crate::policy::set_password(&st.db, &pol, id, field(&f, "password"), id != u.id).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "user.password_reset", "user", &name, json!({})).await?;
    Ok(flash("/settings/users", &format!("password of {name} reset; their sessions were ended")))
}

/// Lost authenticator: the admin clears the user's 2FA; they sign in with the password and can set it up again.
pub async fn user_mfa_reset(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let id = uuid(&id)?;
    let name: String = sqlx::query_scalar("UPDATE users SET totp_enabled=false, totp_secret_enc=NULL, totp_last_step=0 WHERE id=$1 RETURNING username").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "user.2fa_reset", "user", &name, json!({})).await?;
    Ok(flash("/settings/users", &format!("two-factor authentication of {name} cleared; their sessions were ended")))
}

// ---------------------------------------------------------- trusted hosts ---

pub async fn trusted_hosts(State(st): State<AppState>, jar: CookieJar, headers: HeaderMap, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let rows = list(&st.db, "SELECT id, username, role, active, trusted_hosts FROM users ORDER BY username").await?;
    let ip = crate::mfa::client_ip(&headers).map(|i| i.to_string());
    render(&st, Some(&u), "settings/trusted_hosts.html", json!({"section": "trusted", "rows": rows, "client_ip": ip, "max": crate::mfa::MAX_TRUSTED_HOSTS, "msg": q.get("msg")}))
}

pub async fn trusted_hosts_save(State(st): State<AppState>, jar: CookieJar, headers: HeaderMap, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/trusted-hosts";
    let id = uuid(&id)?;
    let hosts = match crate::mfa::parse_host_list(field(&f, "hosts")) { Ok(h) => h, Err(m) => return Ok(flash(back, &m)) };
    if id == u.id && !crate::mfa::host_allowed(&hosts, crate::mfa::client_ip(&headers)) {
        return Ok(flash(back, "refused: that list does not include the address you are connected from (anti-lockout)"));
    }
    let before: Vec<String> = sqlx::query_scalar("SELECT trusted_hosts FROM users WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let name: String = sqlx::query_scalar("UPDATE users SET trusted_hosts=$2 WHERE id=$1 RETURNING username").bind(id).bind(&hosts).fetch_one(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "user.trusted_hosts", "user", &name, json!({"from": before, "to": hosts})).await?;
    Ok(flash(back, &format!("{name}: {}", if hosts.is_empty() { "any source allowed".to_string() } else { format!("{} trusted host(s) — applies from the next sign-in and to API tokens now", hosts.len()) })))
}

pub async fn permissions(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = admin(&st, &jar).await?;
    let holders = list(&st.db, "SELECT p AS key, count(*) AS n FROM users, unnest(permissions) p WHERE active AND role='operator' GROUP BY 1").await?;
    let counts = list(&st.db, "SELECT role, count(*) AS n FROM users WHERE active GROUP BY 1").await?;
    render(&st, Some(&u), "settings/permissions.html", json!({"section": "permissions", "catalog": catalog(), "holders": holders, "counts": counts}))
}

// ------------------------------------------------------ AI / lab / signing ---

pub async fn ai(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let providers = list(&st.db, "SELECT id, name, kind, base_url, model, hosted, enabled, is_default, timeout_s, capabilities, last_ok_at, last_error, api_key_enc IS NOT NULL AS has_key, token_url, client_id FROM ai_providers ORDER BY is_default DESC, name").await?;
    let allow_hosted = setting(&st.db, "ai.allow_hosted").await.and_then(|v| v.as_bool()).unwrap_or(false);
    render(&st, Some(&u), "settings/ai.html", json!({"section": "ai", "providers": providers, "allow_hosted": allow_hosted, "msg": q.get("msg")}))
}

pub async fn lab(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let labs = crate::fortiweb::lab_views(&st).await;
    render(&st, Some(&u), "settings/lab.html", json!({"section": "lab", "labs": labs, "msg": q.get("msg")}))
}

pub async fn signing(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let keys = list(&st.db, "SELECT k.key_id, k.active, k.created_at, k.revoked_at, k.revoked_reason, encode(k.public_key,'base64') AS public_key_b64,
        (SELECT count(*) FROM packages p WHERE p.key_id=k.key_id AND p.revoked_at IS NULL) AS packages FROM signing_keys k ORDER BY k.created_at DESC").await?;
    let problem = crate::packages::signing_key(&st).await.err().map(|e| shown(&e));
    render(&st, Some(&u), "settings/signing.html", json!({"section": "signing", "keys": keys, "problem": problem, "msg": q.get("msg")}))
}

pub async fn signing_rotate(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let kid = crate::packages::rotate_key(&st, u.id).await?;
    Ok(flash("/settings/signing", &format!("signing key {kid} created: pin it in SATOM now (Settings › Connected products — FORGE packages › Save and pin signing keys)")))
}

pub async fn signing_revoke(State(st): State<AppState>, jar: CookieJar, Path(kid): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/signing";
    let reason = field(&f, "reason").trim();
    if reason.len() < 5 { return Ok(flash(back, "a revocation reason is required")); }
    Ok(flash(back, &match crate::packages::revoke_key(&st, &kid, reason, field(&f, "resign") == "on", u.id).await {
        Ok((n, again)) => format!("signing key {kid} revoked: {n} package(s) revoked, {again} signed again with the active key. Pin the keys again in SATOM"),
        Err(e) => shown(&e),
    }))
}

// --------------------------------------------------------- software update ---

fn busy(st: &AppState) -> Option<String> {
    // A run cut short (the server lost power) stays "running" for ever: after an hour it no longer blocks.
    let fresh = |s: &Value| s["updated_at"].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).is_none_or(|t| (chrono::Utc::now() - t.to_utc()).num_minutes() < 60);
    update::recent(&st.cfg, 10).into_iter().find(|s| matches!(s["state"].as_str(), Some("queued" | "running")) && fresh(s)).and_then(|s| s["id"].as_str().map(String::from))
}

pub async fn update_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let cfg = &st.cfg;
    let keys = match update::read_keys(std::path::Path::new(update::KEYS_FILE), true) {
        Ok(k) => json!({"ok": true, "ids": k.iter().map(update::key_id).collect::<Vec<_>>()}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    };
    let runner = update::runner(cfg);
    let mut staged = Vec::new();
    if let Ok(rd) = std::fs::read_dir(update::staging_dir(cfg)) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if !update::valid_name(&n) { continue; }
            let md = e.metadata().ok();
            let pf = std::fs::read(update::staging_dir(cfg).join(format!("{n}.preflight.json"))).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            staged.push(json!({"name": n, "size_mb": md.as_ref().map(|m| format!("{:.1}", m.len() as f64 / 1048576.0)),
                "uploaded": md.and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()), "preflight": pf}));
        }
    }
    staged.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    let bin = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let watch = q.get("watch").filter(|w| update::valid_id(w)).cloned().or_else(|| busy(&st));
    render(&st, Some(&u), "settings/update.html", json!({"section": "update", "docker": crate::state::in_docker(), "host": host, "bin": bin, "keys": keys, "runner": runner,
        "staged": staged, "recent": update::recent(cfg, 20), "watch": watch, "msg": q.get("msg")}))
}

const MAX_PACKAGE: usize = 512 * 1024 * 1024;

/// Raw-body upload (JS `fetch`, header X-CSRF-Token, `?name=<package file>`). The body is read after the permission check.
pub async fn update_upload(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Query(q): Query<Form>, body: Body) -> R {
    let u = admin(&st, &jar).await?;
    u.check_csrf(h.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or(""))?;
    let name = field(&q, "name").to_string();
    if !update::valid_name(&name) { return Err(AppError::bad("the file must be forge-docker-<version>.tar (Docker) or forge-update-<version>.tar.gz")); }
    // shortcut: held in memory (a package is about 150 MB, the container has 3 GB); write it in pieces if packages grow.
    let body = axum::body::to_bytes(body, MAX_PACKAGE).await.map_err(|_| AppError::bad("upload cut short, or larger than 512 MB"))?;
    if body.len() < 1024 { return Err(AppError::bad("empty or truncated upload")); }
    let dir = update::staging_dir(&st.cfg);
    let tmp = dir.join(format!(".upload-{}", auth::random_hex(6)));
    tokio::fs::write(&tmp, &body).await?;
    tokio::fs::rename(&tmp, dir.join(&name)).await?;
    let cfg = st.cfg.clone();
    let n2 = name.clone();
    let pf = tokio::task::spawn_blocking(move || update::preflight(&cfg, &n2, false)).await?;
    update::write_json(&dir.join(format!("{name}.preflight.json")), &pf)?;
    audit::log(&st.db, Some(u.id), "user", "update.upload", "update_package", &name, json!({"bytes": body.len(), "can_apply": pf["can_apply"], "version": pf["manifest"]["version"]})).await?;
    Ok(Json(json!({"ok": true, "name": name, "preflight": pf})).into_response())
}

pub async fn update_apply(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    u.need("system.update")?;
    let back = "/settings/update";
    let name = field(&f, "name").to_string();
    if let Some(id) = busy(&st) { return Ok(flash(&format!("{back}?watch={id}"), "an update is already queued or running")); }
    let allow = field(&f, "allow_downgrade") == "on";
    let cfg = st.cfg.clone();
    let n2 = name.clone();
    let pf = tokio::task::spawn_blocking(move || update::preflight(&cfg, &n2, allow)).await?;
    if update::valid_name(&name) { update::write_json(&update::staging_dir(&st.cfg).join(format!("{name}.preflight.json")), &pf)?; }
    if pf["can_apply"] != json!(true) {
        let why = pf["checks"].as_array().and_then(|c| c.iter().find(|c| c["ok"] != json!(true))).map(|c| format!("{}: {}", c["label"].as_str().unwrap_or(""), c["detail"].as_str().unwrap_or(""))).unwrap_or_default();
        return Ok(flash(back, &format!("not applied — {why}")));
    }
    if crate::state::in_docker() && update::runner(&st.cfg) != "active" { return Ok(flash(back, "not applied — the update service is not installed: run sudo ./setup.sh in the folder of FORGE on the server")); }
    let id = update::enqueue(&st.cfg, &name, allow, &u.username)?;
    audit::log(&st.db, Some(u.id), "user", "update.apply", "update_package", &name, json!({"request": id, "allow_downgrade": allow, "version": pf["manifest"]["version"], "kind": pf["kind"]})).await?;
    Ok(to(&format!("{back}?watch={id}")))
}

pub async fn update_delete(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let name = field(&f, "name");
    if !update::valid_name(name) { return Err(AppError::bad("bad name")); }
    let dir = update::staging_dir(&st.cfg);
    let _ = std::fs::remove_file(dir.join(name));
    let _ = std::fs::remove_file(dir.join(format!("{name}.preflight.json")));
    audit::log(&st.db, Some(u.id), "user", "update.delete_staged", "update_package", name, json!({})).await?;
    Ok(flash("/settings/update", &format!("{name} removed from staging")))
}

pub async fn update_status(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    admin(&st, &jar).await?;
    match update::read_status(&st.cfg, &id) {
        Some(v) => Ok(Json(v).into_response()),
        None => Ok((StatusCode::NOT_FOUND, Json(json!({"error": "unknown update id"}))).into_response()),
    }
}

// ------------------------------------------------------------ trust store ---

pub async fn trust_store(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let rows = list(&st.db, "SELECT id, name, role, subject, issuer, fingerprint, not_before, not_after, enabled, note, added_by, created_at,
        CASE WHEN not_after < now() THEN 'expired' WHEN not_before > now() THEN 'not yet valid' WHEN not_after < now() + interval '30 days' THEN 'expiring' ELSE 'valid' END AS state
        FROM trusted_cas ORDER BY role DESC, name").await?;
    render(&st, Some(&u), "settings/trust_store.html", json!({"section": "trust", "rows": rows, "msg": q.get("msg")}))
}

pub async fn trust_import(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/trust-store";
    let r = match crate::trust::import(&st.db, field(&f, "pem").as_bytes(), field(&f, "note").trim(), &u.username).await { Ok(r) => r, Err(m) => return Ok(flash(back, &m)) };
    audit::log(&st.db, Some(u.id), "user", "trust_store.import", "trusted_ca", "", r.clone()).await?;
    crate::trust::reload(&st).await?;
    let names = |k: &str| r[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    let rej: Vec<String> = r["rejected"].as_array().into_iter().flatten().map(|x| format!("{}: {}", x["name"].as_str().unwrap_or(""), x["reason"].as_str().unwrap_or(""))).collect();
    let mut msg = vec![];
    if !names("imported").is_empty() { msg.push(format!("imported {}", names("imported"))); }
    if !names("updated").is_empty() { msg.push(format!("already present (refreshed) {}", names("updated"))); }
    if !rej.is_empty() { msg.push(format!("refused {}", rej.join("; "))); }
    Ok(flash(back, &msg.join(" · ")))
}

pub async fn trust_toggle(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let (name, on): (String, bool) = sqlx::query_as("UPDATE trusted_cas SET enabled = NOT enabled WHERE id=$1 RETURNING name, enabled").bind(uuid(&id)?).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "trust_store.update", "trusted_ca", &name, json!({"enabled": on})).await?;
    crate::trust::reload(&st).await?;
    Ok(flash("/settings/trust-store", &format!("{name} {}", if on { "enabled" } else { "disabled — outbound connections no longer trust it" })))
}

pub async fn trust_delete(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let (name, fp, subject): (String, String, String) = sqlx::query_as("DELETE FROM trusted_cas WHERE id=$1 RETURNING name, fingerprint, subject").bind(uuid(&id)?).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "trust_store.delete", "trusted_ca", &name, json!({"fingerprint": fp, "subject": subject})).await?;
    crate::trust::reload(&st).await?;
    Ok(flash("/settings/trust-store", &format!("{name} removed from the trust store")))
}

pub async fn trust_probe(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/trust-store";
    let host = field(&f, "host").trim().to_string();
    let port: u16 = field(&f, "port").trim().parse().unwrap_or(443);
    if !crate::trust::valid_host(&host) || port == 0 { return Ok(flash(back, "enter a host name or IP address and a port")); }
    let r = crate::trust::probe(&st, &host, port).await;
    // A probe opens a connection to an address the admin chose: leave a trace.
    audit::log(&st.db, Some(u.id), "user", "trust_store.probe", "host", &format!("{host}:{port}"), r.clone()).await?;
    let verdict = if r["verified"] == json!(true) { "✓ trusted" } else { "✗ not trusted" };
    Ok(flash(back, &format!("{host}:{port} — {verdict}: {} {}", r["detail"].as_str().unwrap_or(""), r["advice"].as_str().unwrap_or("")).trim().chars().take(900).collect::<String>()))
}
