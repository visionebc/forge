//! Settings › System, 0.7.0 pages: Outbound proxy and Diagnostics (VEYRS), Web
//! certificate (upload; installed by the root runner) and Backup (encrypted, collected by SATOM).

use super::settings::{admin, admin_post};
use crate::state::{shown, field, flash, render, set_setting, setting, AppState, Form, R};
use crate::{audit, backup, trust, webtls};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Json};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use base64::Engine;
use serde_json::json;

// ------------------------------------------------------------ outbound proxy ---

pub async fn proxy_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let v = setting(&st.db, trust::PROXY_KEY).await.unwrap_or(json!({}));
    let view = json!({"enabled": v["enabled"] == json!(true), "url": v["url"], "username": v["username"], "has_password": v["password_enc"].as_str().is_some_and(|s| !s.is_empty()),
        "bypass": v["bypass"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n")).unwrap_or_default(), "bypass_private": v["bypass_private"] != json!(false)});
    let env: Vec<String> = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy"].iter().filter(|k| std::env::var(k).is_ok()).map(|k| k.to_string()).collect();
    render(&st, Some(&u), "settings/proxy.html", json!({"section": "proxy", "p": view, "private": trust::PRIVATE_BYPASS, "env": env, "test_url": crate::cve::feed_url(&st, "nvd").await, "msg": q.get("msg")}))
}

pub async fn proxy_save(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/proxy";
    let old = setting(&st.db, trust::PROXY_KEY).await.unwrap_or(json!({}));
    let enabled = field(&f, "enabled") == "on";
    let url = field(&f, "url").trim();
    let url = if url.is_empty() && !enabled { String::new() } else { match trust::valid_proxy_url(url) { Ok(u) => u, Err(m) => return Ok(flash(back, &m)) } };
    let bypass = match trust::valid_bypass(field(&f, "bypass")) { Ok(b) => b, Err(m) => return Ok(flash(back, &m)) };
    let user = field(&f, "username").trim();
    let pw = field(&f, "password");
    let password_enc = if field(&f, "clear_password") == "on" || user.is_empty() { String::new() }
        else if pw.is_empty() { old["password_enc"].as_str().unwrap_or("").to_string() }
        else { base64::engine::general_purpose::STANDARD.encode(st.sbox.seal(pw.as_bytes())) };
    let v = json!({"enabled": enabled, "url": url, "username": user, "password_enc": password_enc, "bypass": bypass, "bypass_private": field(&f, "bypass_private") == "on"});
    set_setting(&st.db, trust::PROXY_KEY, v.clone()).await?;
    trust::reload(&st).await?;
    let mut shown = v.clone();
    shown["password_enc"] = json!(if password_enc.is_empty() { "" } else { "set" });
    audit::log(&st.db, Some(u.id), "user", "proxy.update", "setting", trust::PROXY_KEY, shown).await?;
    Ok(flash(back, if enabled { "outbound proxy saved — the next outbound connection uses it (no restart)" } else { "outbound proxy off — FORGE connects directly" }))
}

pub async fn proxy_test(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let url = field(&f, "url").trim().to_string();
    let parsed = reqwest::Url::parse(&url).ok().filter(|x| x.scheme() == "https" || x.scheme() == "http");
    if parsed.is_none() { return Ok(flash("/settings/proxy", "test URL: an http(s) address")); }
    let t0 = std::time::Instant::now();
    let r = st.http().get(&url).timeout(std::time::Duration::from_secs(20)).send().await;
    let (ok, detail) = match r { Ok(r) => (true, format!("HTTP {} in {} ms", r.status().as_u16(), t0.elapsed().as_millis())), Err(e) => (false, format!("{e}: {}", std::error::Error::source(&e).map(|s| s.to_string()).unwrap_or_default())) };
    audit::log(&st.db, Some(u.id), "user", "proxy.test", "url", &url, json!({"ok": ok, "detail": detail})).await?;
    Ok(flash("/settings/proxy", &format!("{} {url} — {detail}", if ok { "✓" } else { "✗" }).chars().take(900).collect::<String>()))
}

// --------------------------------------------------------------- diagnostics ---

pub async fn diagnostics(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let net = field(&q, "net") == "1";
    let checks = crate::diag::run(&st, net).await;
    let count = |s: &str| checks.iter().filter(|c| c["status"] == s).count();
    let summary = json!({"ok": count("ok"), "warn": count("warn"), "fail": count("fail"), "info": count("info")});
    if field(&q, "format") == "json" { return Ok(Json(json!({"version": crate::state::VERSION, "summary": summary, "checks": checks})).into_response()); }
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    render(&st, Some(&u), "settings/diagnostics.html", json!({"section": "diagnostics", "checks": checks, "summary": summary, "net": net, "host": host, "at": chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()}))
}

// ----------------------------------------------------------- web certificate ---

pub async fn webcert_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let runner = crate::state::runner_state("forge-tls.path");
    render(&st, Some(&u), "settings/web_cert.html", json!({"section": "webcert", "installed": webtls::installed(), "recent": webtls::recent(&st.cfg, 10), "runner": runner, "msg": q.get("msg"), "watch": q.get("watch")}))
}

pub async fn webcert_upload(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/web-cert";
    if crate::state::runner_state("forge-tls.path") == "docker" { return Ok(flash(back, "not installed — in Docker, the certificate is the pair of files in the stack's TLS directory")); }
    let (cert, key) = (field(&f, "cert"), field(&f, "key"));
    let info = match webtls::check(cert, key) { Ok(i) => i, Err(m) => return Ok(flash(back, &m)) };
    let id = webtls::enqueue(&st.cfg, cert, key, &u.username)?;
    audit::log(&st.db, Some(u.id), "user", "web_cert.upload", "web_cert", &id, info.clone()).await?;
    Ok(flash(&format!("{back}?watch={id}"), &format!("{} queued — the root runner checks the key, installs it and reloads nginx", info["name"].as_str().unwrap_or(""))))
}

pub async fn webcert_status(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    admin(&st, &jar).await?;
    match webtls::recent(&st.cfg, 50).into_iter().find(|s| s["id"] == json!(id)) {
        Some(v) => Ok(Json(v).into_response()),
        None => Ok((StatusCode::NOT_FOUND, Json(json!({"error": "unknown request"}))).into_response()),
    }
}

// -------------------------------------------------------------------- backup ---

pub async fn backup_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = admin(&st, &jar).await?;
    let keys = crate::state::list(&st.db, "SELECT t.id, t.name, t.expires_at, t.last_used_at, u.username FROM api_tokens t JOIN users u ON u.id=t.user_id
        WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) AND 'write' = ANY(t.scopes) AND u.active AND (u.role='admin' OR 'system.backup' = ANY(u.permissions)) ORDER BY t.created_at DESC").await?;
    let services = crate::state::list(&st.db, "SELECT u.id::text AS id, u.username, count(t.id) FILTER (WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())) AS live_keys
        FROM users u LEFT JOIN api_tokens t ON t.user_id=u.id WHERE u.kind='service' AND u.active GROUP BY u.id, u.username ORDER BY u.username").await?;
    let satom = setting(&st.db, backup::SATOM_KEY).await.unwrap_or(json!({}));
    render(&st, Some(&u), "settings/backup.html", json!({"section": "backup", "has_pass": backup::passphrase(&st).await.is_some(), "last": setting(&st.db, backup::LAST_KEY).await,
        "keys": keys, "services": services, "satom_enabled": satom["enabled"] == json!(true), "satom_user": satom["user_id"],
        "min": backup::MIN_PASSPHRASE, "base_url": st.cfg.base_url, "msg": q.get("msg")}))
}

/// FORGE-side switch: allow (or stop) SATOM collecting backups with one service account's key.
pub async fn backup_satom(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/backup";
    let enabled = field(&f, "enabled") == "on";
    let Ok(uid) = field(&f, "user_id").parse::<uuid::Uuid>() else {
        if enabled { return Ok(flash(back, "choose the service account whose key SATOM uses")); }
        set_setting(&st.db, backup::SATOM_KEY, json!({"enabled": false})).await?;
        audit::log(&st.db, Some(u.id), "user", "backup.satom_disabled", "setting", backup::SATOM_KEY, json!({})).await?;
        return Ok(flash(back, "SATOM can no longer collect backups"));
    };
    // Switching OFF never depends on the account (it may have been deactivated since): only switching on checks it.
    let name: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id=$1 AND kind='service' AND (active OR NOT $2)").bind(uid).bind(enabled).fetch_optional(&st.db).await?;
    let Some(name) = name else { return Ok(flash(back, "that is not an active service account")); };
    if enabled && backup::passphrase(&st).await.is_none() { return Ok(flash(back, "set the backup passphrase first (card 1)")); }
    set_setting(&st.db, backup::SATOM_KEY, json!({"enabled": enabled, "user_id": uid.to_string()})).await?;
    audit::log(&st.db, Some(u.id), "user", if enabled { "backup.satom_enabled" } else { "backup.satom_disabled" }, "user", &name, json!({})).await?;
    Ok(flash(back, &if enabled { format!("SATOM may now collect backups with the keys of {name}; turn on the schedule in SATOM") } else { "SATOM can no longer collect backups".into() }))
}

pub async fn backup_passphrase(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let back = "/settings/backup";
    if field(&f, "passphrase") != field(&f, "confirm") { return Ok(flash(back, "the two passphrases differ")); }
    let had = backup::passphrase(&st).await.is_some();
    if let Err(e) = backup::set_passphrase(&st, field(&f, "passphrase")).await { return Ok(flash(back, &e.to_string())); }
    audit::log(&st.db, Some(u.id), "user", if had { "backup.passphrase_changed" } else { "backup.passphrase_set" }, "setting", backup::PASS_KEY, json!({})).await?;
    Ok(flash(back, "backup passphrase saved — store it in your password vault: without it no backup can be restored"))
}

/// Browser download of a fresh encrypted backup (same file SATOM collects).
pub async fn backup_download(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = admin_post(&st, &jar, &f).await?;
    let (name, body) = match backup::create(&st, "web", &u.username).await { Ok(x) => x, Err(e) => return Ok(flash("/settings/backup", &format!("backup failed: {}", shown(&e)))) };
    audit::log(&st.db, Some(u.id), "user", "backup.download", "backup", &name, json!({"bytes": body.len(), "via": "web"})).await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response())
}
