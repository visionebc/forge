//! Shared application state, error type and small SQL/HTML helpers.

use crate::auth::User;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use forge_core::secretbox::SecretBox;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub bind: String,
    pub database_url: String,
    pub data_dir: PathBuf,
    pub secret_key_file: PathBuf,
    pub templates_dir: PathBuf,
    pub static_dir: PathBuf,
    pub docs_dir: PathBuf,
    pub repo_dir: PathBuf,
    #[serde(default = "yes")]
    pub cookie_secure: bool,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_modsec")]
    pub lab_modsec_image: String,
    #[serde(default = "default_coraza")]
    pub lab_coraza_image: String,
    #[serde(default = "yes")]
    pub workers: bool,
    /// Names or addresses of the web servers in front of FORGE (loopback always counts). Only they may say
    /// who the client is (X-Real-IP).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}
fn yes() -> bool { true }
fn default_base_url() -> String { "https://forge.example.com".into() }
fn default_modsec() -> String { "owasp/modsecurity:nginx-alpine".into() }
fn default_coraza() -> String { "forge/coraza-caddy:local".into() }

impl Config {
    pub fn load() -> anyhow::Result<Self> {
        let path = std::env::var("FORGE_CONFIG").unwrap_or_else(|_| "/etc/forge/forge.toml".into());
        let txt = std::fs::read_to_string(&path).map_err(|e| anyhow::anyhow!("reading {path}: {e}"))?;
        Ok(toml::from_str(&txt)?)
    }
}

pub fn in_docker() -> bool { std::path::Path::new("/.dockerenv").exists() }

/// State of a root runner unit (`systemctl is-active`), or "docker" inside a container: there is no systemd
/// there and nginx is its own service. Software updates have a runner on the host: see `update::runner`.
pub fn runner_state(unit: &str) -> String {
    if in_docker() { return "docker".into(); }
    std::process::Command::new("systemctl").args(["is-active", unit]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into())
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub cfg: Arc<Config>,
    pub tpl: Arc<minijinja::Environment<'static>>,
    pub sbox: Arc<SecretBox>,
    /// Shared outbound client; rebuilt in place when the trust store changes (`trust::reload`).
    pub http: Arc<std::sync::RwLock<reqwest::Client>>,
    pub login_fail: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

impl AppState {
    pub fn http(&self) -> reqwest::Client { self.http.read().unwrap_or_else(|e| e.into_inner()).clone() }
}

// ------------------------------------------------------------------ errors ---

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub msg: String,
}

impl AppError {
    pub fn new(status: StatusCode, msg: impl Into<String>) -> Self { Self { status, msg: msg.into() } }
    pub fn bad(msg: impl Into<String>) -> Self { Self::new(StatusCode::BAD_REQUEST, msg) }
    pub fn forbidden(msg: impl Into<String>) -> Self { Self::new(StatusCode::FORBIDDEN, msg) }
    pub fn not_found() -> Self { Self::new(StatusCode::NOT_FOUND, "not found") }
    pub fn login() -> Self { Self::new(StatusCode::SEE_OTHER, "/login") }
}

/// The text of an error an operator may read. Messages FORGE wrote pass; a database error (table and column
/// names, SQL) goes to the log only.
pub fn shown(e: &anyhow::Error) -> String {
    let Some(db) = e.chain().find_map(|c| c.downcast_ref::<sqlx::Error>()) else { return forge_core::redact::redact(&format!("{e:#}")).0 };
    if db.as_database_error().is_some_and(|d| d.is_unique_violation()) { return "one with that name already exists".into(); }
    tracing::error!(error = %format!("{e:#}"), "internal error");
    "internal error (see server log)".into()
}

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        let e = e.into();
        tracing::error!(error = %format!("{e:#}"), "internal error");
        AppError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error (see server log)")
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if self.status == StatusCode::SEE_OTHER {
            return Redirect::to(&self.msg).into_response();
        }
        let body = format!(
            "<!doctype html><meta charset=utf-8><title>FORGE · {0}</title><link rel=stylesheet href=/static/forge.css>\
             <div class='err-page'><h1>{0}</h1><p>{1}</p><a href='javascript:history.back()'>← back</a> · <a href='/'>dashboard</a></div>",
            self.status.as_u16(), html_escape(&self.msg));
        (self.status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
    }
}

#[cfg(test)]
#[test]
fn database_errors_stay_in_the_log() {
    assert_eq!(shown(&anyhow::anyhow!("select at least one approved signature")), "select at least one approved signature");
    let e = anyhow::Error::from(sqlx::Error::ColumnNotFound("private_key_enc".into())).context("building");
    assert_eq!(shown(&e), "internal error (see server log)");
}

pub type R = Result<Response, AppError>;

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

// --------------------------------------------------------------------- SQL ---

/// Wrap a SELECT so it returns ONE json array (empty array when no rows).
pub fn list_sql(sql: &str) -> String {
    format!("SELECT coalesce(json_agg(t), '[]'::json) FROM ({sql}) t")
}
/// Wrap a SELECT so it returns one json object per row (use with fetch_optional).
pub fn one_sql(sql: &str) -> String {
    format!("SELECT row_to_json(t) FROM ({sql}) t")
}

pub async fn list(db: &PgPool, sql: &str) -> Result<Value, AppError> {
    Ok(sqlx::query_scalar::<_, Value>(&list_sql(sql)).fetch_one(db).await?)
}

pub fn uuid(s: &str) -> Result<uuid::Uuid, AppError> {
    uuid::Uuid::parse_str(s).map_err(|_| AppError::not_found())
}

pub async fn setting(db: &PgPool, key: &str) -> Option<Value> {
    sqlx::query_scalar::<_, Value>("SELECT value FROM settings WHERE key=$1").bind(key).fetch_optional(db).await.ok().flatten()
}
pub async fn set_setting(db: &PgPool, key: &str, v: Value) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value")
        .bind(key).bind(v).execute(db).await?;
    Ok(())
}

// -------------------------------------------------------------------- HTML ---

pub fn render(st: &AppState, user: Option<&User>, name: &str, mut ctx: Value) -> R {
    static SCREENS: std::sync::OnceLock<HashMap<String, Value>> = std::sync::OnceLock::new();
    let help = SCREENS.get_or_init(|| crate::docs::screens(&st.cfg.docs_dir)).get(name);
    if let Value::Object(m) = &mut ctx {
        m.insert("help".into(), json!(help));
        m.insert("version".into(), json!(VERSION));
        m.insert("year".into(), json!(chrono::Utc::now().format("%Y").to_string()));
        if let Some(u) = user {
            m.insert("me".into(), json!({"id": u.id, "username": u.username, "role": u.role.as_str(), "perms": u.perms, "is_admin": u.is_admin(), "ai_pending": u.ai_pending}));
            m.insert("csrf".into(), json!(u.csrf));
        }
    }
    let t = st.tpl.get_template(name)?;
    let mut html = t.render(ctx)?;
    if help.is_some() { html = html.replacen("</h1>", HELP_BUTTON, 1); }
    Ok(Html(html).into_response())
}
/// Opens the `#help` popover of base.html. It is added here, so that no page can be left without it.
const HELP_BUTTON: &str = " <button type=\"button\" class=\"f-help-btn\" popovertarget=\"help\" popovertargetaction=\"show\" aria-label=\"What is this screen?\"><i class=\"bi bi-info-circle\" aria-hidden=\"true\"></i></button></h1>";

pub fn to(path: &str) -> Response {
    Redirect::to(path).into_response()
}

/// Redirect back with a flash message in the query string (escaped by templates).
pub fn flash(path: &str, msg: &str) -> Response {
    Redirect::to(&notice(path, "msg", msg)).into_response()
}

/// The text travels in the URL with a seal made by this process: `web::unsealed_notices` drops any other,
/// so a link cannot make FORGE show somebody else's words.
pub fn notice(path: &str, key: &str, text: &str) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}{key}={}&seal={}", urlenc(text), seal(text))
}
pub fn seal(text: &str) -> String {
    static KEY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| crate::auth::random_hex(32));
    crate::auth::sha256(&format!("{}{text}", *KEY))[..24].to_string()
}

pub fn urlenc(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

pub type Form = HashMap<String, String>;

/// Current list filters as a query string (without page/msg), for pagination links.
pub fn keep_qs(q: &Form) -> String {
    let mut kv: Vec<_> = q.iter().filter(|(k, v)| !v.is_empty() && k.as_str() != "page" && k.as_str() != "msg").map(|(k, v)| format!("{}={}", urlenc(k), urlenc(v))).collect();
    kv.sort();
    kv.join("&")
}

pub fn field<'a>(f: &'a Form, k: &str) -> &'a str {
    f.get(k).map(|s| s.as_str()).unwrap_or("")
}
