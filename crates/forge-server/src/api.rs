//! Versioned JSON API (/api/v1). Auth: `Authorization: Bearer forge_<id>_<secret>`
//! (read or read+write scope, never above the owner's permissions) or a browser
//! session (POST then needs `X-CSRF-Token`). Errors: {"error": "..."}.

use crate::auth::{self, User};
use crate::state::{shown, list, AppState};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

type ApiR = Result<Response, (StatusCode, Json<Value>)>;

fn err(code: StatusCode, m: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({"error": m})))
}
fn ise<E: std::fmt::Display>(e: E) -> (StatusCode, Json<Value>) {
    tracing::error!(error = %e, "api error");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn who(st: &AppState, jar: &CookieJar, h: &HeaderMap, perm: Option<&str>) -> Result<User, (StatusCode, Json<Value>)> {
    let u = match auth::from_token(st, h).await {
        Some(u) => u,
        None => {
            let u = auth::current(st, jar).await.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "authentication required"))?;
            if perm.is_some() {
                let t = h.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
                u.check_csrf(t).map_err(|_| err(StatusCode::FORBIDDEN, "X-CSRF-Token required for session-authenticated writes"))?;
            }
            u
        }
    };
    if let Some(p) = perm { if !u.has(p) { return Err(err(StatusCode::FORBIDDEN, &format!("write scope and the {p} permission required"))); } }
    Ok(u)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/cves", get(cves))
        .route("/api/v1/cves/{id}", get(cve))
        .route("/api/v1/signatures", get(signatures))
        .route("/api/v1/signatures/{id}", get(signature))
        .route("/api/v1/packages", get(packages))
        .route("/api/v1/packages/{id}", get(package))
        .route("/api/v1/packages/verify", post(verify))
        .route("/api/v1/packages/keys", get(package_keys))
        .route("/api/v1/packages/releases", get(package_releases))
        .route("/api/v1/coverage", get(coverage))
        .route("/api/v1/findings", post(finding))
        .route("/api/v1/system/backup", get(system_backup))
        .route("/api/v1/proxy/authorize", post(proxy_authorize))
        .route("/api/v1/proxy/flow", post(proxy_flow))
}

/// Shared-secret auth for the interception proxy's addon (Docker secret `proxy_token`).
fn proxy_auth(h: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    let want = crate::proxy::token().ok_or_else(|| err(StatusCode::NOT_FOUND, "proxy not configured"))?;
    let got = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer ")).unwrap_or("");
    if auth::ct_eq(got, want) { Ok(()) } else { Err(err(StatusCode::UNAUTHORIZED, "bad proxy token")) }
}

async fn proxy_authorize(State(st): State<AppState>, h: HeaderMap, Json(b): Json<Value>) -> ApiR {
    proxy_auth(&h)?;
    let host = b["host"].as_str().unwrap_or("");
    let ip = b["ip"].as_str().unwrap_or("");
    let port = b["port"].as_u64().unwrap_or(0) as u16;
    let (allow, reason) = crate::proxy::authorize(&st, host, ip, port).await.map_err(ise)?;
    Ok(Json(json!({"allow": allow, "reason": reason})).into_response())
}

async fn proxy_flow(State(st): State<AppState>, h: HeaderMap, Json(b): Json<Value>) -> ApiR {
    proxy_auth(&h)?;
    crate::proxy::record(&st, &b).await.map_err(ise)?;
    Ok(Json(json!({"ok": true})).into_response())
}

async fn health(State(st): State<AppState>) -> impl IntoResponse {
    let db = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.db).await.is_ok();
    let jobs: Value = sqlx::query_scalar("SELECT json_build_object('queued', count(*) FILTER (WHERE status='queued'), 'running', count(*) FILTER (WHERE status='running'), 'failed_24h', count(*) FILTER (WHERE status='failed' AND updated_at > now()-interval '24h')) FROM jobs")
        .fetch_one(&st.db).await.unwrap_or(json!(null));
    (if db { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE }, Json(json!({"status": if db { "ok" } else { "degraded" }, "version": crate::state::VERSION, "database": db, "jobs": jobs})))
}

async fn openapi() -> impl IntoResponse {
    let p = |summary: &str, scope: &str| json!({"summary": summary, "security": [{"bearer": [scope]}], "responses": {"200": {"description": "OK"}, "401": {"description": "unauthenticated"}, "403": {"description": "forbidden"}}});
    Json(json!({
        "openapi": "3.0.3",
        "info": {"title": "FORGE API", "version": crate::state::VERSION, "description": "Firewall Optimization, Research & Generation Engine. Bearer token: forge_<id>_<secret>."},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/api/v1/health": {"get": {"summary": "Liveness + DB + job queue", "responses": {"200": {"description": "OK"}}}},
            "/api/v1/cves": {"get": p("List CVEs (?q=&kev=1&class=&limit<=500&offset=)", "read")},
            "/api/v1/cves/{id}": {"get": p("CVE with provenance, history and coverage", "read")},
            "/api/v1/signatures": {"get": p("Signatures (current version, state)", "read")},
            "/api/v1/signatures/{id}": {"get": p("Signature with versions, validation runs, reviews", "read")},
            "/api/v1/packages": {"get": p("Packages", "read")},
            "/api/v1/packages/{id}": {"get": p("Signed package envelope", "read")},
            "/api/v1/packages/verify": {"post": p("Verify an envelope (body = envelope JSON)", "read")},
            "/api/v1/packages/keys": {"get": p("Package-signing public keys (ed25519, base64) that consumers such as SATOM pin", "read")},
            "/api/v1/packages/releases": {"get": p("Signed forge.release/1 envelope: (package, signature, exact FortiWeb build) a paired SATOM verified on a device; valid 24 h", "read")},
            "/api/v1/system/backup": {"get": p("Encrypted FORGE backup (FORGEBK1: XChaCha20-Poly1305, Argon2id passphrase). Write scope + system.backup, or the service account SATOM is allowed to collect with (any scope)", "read")},
            "/api/v1/coverage": {"get": p("Protection coverage records", "read")},
            "/api/v1/findings": {"post": p("Optional Pentest intake: {title, summary, cves[], evidence, source_ref}; header Idempotency-Key recommended", "write")}
        }
    }))
}

async fn cves(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100).clamp(1, 500);
    let offset: i64 = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0).max(0);
    let g = |k: &str| q.get(k).cloned().unwrap_or_default();
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, vendor, product, cvss_score, cvss_version, cvss_vector, epss, epss_percentile, kev, kev_date_added, kev_due_date, cwes, mitigation_class, mitigation_confidence, mitigation_source, sources, updated_at FROM cves
        WHERE ($1='' OR id ILIKE '%'||$1||'%' OR vendor ILIKE '%'||$1||'%' OR product ILIKE '%'||$1||'%') AND ($2='' OR kev=($2='1')) AND ($3='' OR mitigation_class=$3) ORDER BY epss DESC NULLS LAST, id LIMIT $4 OFFSET $5"))
        .bind(g("q")).bind(g("kev")).bind(g("class")).bind(limit).bind(offset).fetch_one(&st.db).await.map_err(ise)?;
    Ok(Json(json!({"items": rows, "limit": limit, "offset": offset})).into_response())
}

async fn cve(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Path(id): Path<String>) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let c: Option<Value> = sqlx::query_scalar(&crate::state::one_sql("SELECT c.*, (SELECT coalesce(json_agg(x),'[]') FROM (SELECT changed_at, old, new FROM cve_history WHERE cve_id=c.id ORDER BY id DESC LIMIT 50) x) AS history,
        (SELECT coalesce(json_agg(x),'[]') FROM (SELECT scope, state, evidence, updated_at FROM coverage WHERE cve_id=c.id) x) AS coverage FROM cves c WHERE c.id=$1"))
        .bind(&id).fetch_optional(&st.db).await.map_err(ise)?;
    c.map(|v| Json(v).into_response()).ok_or_else(|| err(StatusCode::NOT_FOUND, "not found"))
}

async fn signatures(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let rows = list(&st.db, "SELECT s.id, s.slug, s.rule_id, s.state, s.current_version, v.doc, s.updated_at FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version ORDER BY s.slug")
        .await.map_err(|e| ise(e.msg))?;
    Ok(Json(json!({"items": rows})).into_response())
}

async fn signature(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Path(id): Path<String>) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let id = Uuid::parse_str(&id).map_err(|_| err(StatusCode::NOT_FOUND, "not found"))?;
    let v: Option<Value> = sqlx::query_scalar(&crate::state::one_sql("SELECT s.*,
        (SELECT coalesce(json_agg(x ORDER BY x.version DESC),'[]') FROM (SELECT version, doc, author_kind, change_note, created_at FROM signature_versions WHERE signature_id=s.id) x) AS versions,
        (SELECT coalesce(json_agg(x),'[]') FROM (SELECT id, version, engine, status, summary, image_id, finished_at FROM validation_runs WHERE signature_id=s.id ORDER BY created_at DESC) x) AS validation_runs,
        (SELECT coalesce(json_agg(x),'[]') FROM (SELECT version, decision, comment, at FROM reviews WHERE signature_id=s.id) x) AS reviews,
        (SELECT coalesce(json_agg(x),'[]') FROM (SELECT version, engine, firmware, check_kind, ok, at FROM compat_results WHERE signature_id=s.id) x) AS compatibility
        FROM signatures s WHERE s.id=$1")).bind(id).fetch_optional(&st.db).await.map_err(ise)?;
    v.map(|v| Json(v).into_response()).ok_or_else(|| err(StatusCode::NOT_FOUND, "not found"))
}

async fn package_keys(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let rows: Vec<(String, Vec<u8>, bool, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT key_id, public_key, active, created_at FROM signing_keys WHERE revoked_at IS NULL ORDER BY created_at").fetch_all(&st.db).await.map_err(ise)?;
    use base64::Engine as _;
    let items: Vec<Value> = rows.into_iter().map(|(k, pk, a, t)| json!({"key_id": k, "alg": "ed25519",
        "public_key_b64": base64::engine::general_purpose::STANDARD.encode(pk), "active": a, "created_at": t})).collect();
    Ok(Json(json!({"items": items})).into_response())
}
async fn package_releases(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    who(&st, &jar, &h, None).await?;
    Ok(Json(crate::packages::releases(&st).await.map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &shown(&e)))?).into_response())
}

async fn packages(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let rows = list(&st.db, "SELECT id, name, version, sha256, key_id, created_at, revoked_at, revoked_reason FROM packages ORDER BY created_at DESC").await.map_err(|e| ise(e.msg))?;
    Ok(Json(json!({"items": rows})).into_response())
}

async fn package(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Path(id): Path<String>) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let id = Uuid::parse_str(&id).map_err(|_| err(StatusCode::NOT_FOUND, "not found"))?;
    let v: Option<Value> = sqlx::query_scalar("SELECT envelope FROM packages WHERE id=$1").bind(id).fetch_optional(&st.db).await.map_err(ise)?;
    v.map(|v| Json(v).into_response()).ok_or_else(|| err(StatusCode::NOT_FOUND, "not found"))
}

async fn verify(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Json(env): Json<Value>) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let v = crate::packages::verify(&st, &env).await.map_err(ise)?;
    Ok(Json(v).into_response())
}

async fn coverage(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    who(&st, &jar, &h, None).await?;
    let rows = list(&st.db, "SELECT c.cve_id, c.scope, c.state, s.slug AS signature, p.name AS package, c.evidence, c.updated_at FROM coverage c LEFT JOIN signatures s ON s.id=c.signature_id LEFT JOIN packages p ON p.id=c.package_id ORDER BY c.updated_at DESC")
        .await.map_err(|e| ise(e.msg))?;
    Ok(Json(json!({"items": rows, "states": crate::web::COVERAGE_STATES})).into_response())
}

/// Optional Pentest -> FORGE intake: creates a research case (source pentest-finding).
async fn finding(State(st): State<AppState>, jar: CookieJar, h: HeaderMap, Json(b): Json<Value>) -> ApiR {
    let u = who(&st, &jar, &h, Some("research.edit")).await?;
    let title = b["title"].as_str().unwrap_or("").trim();
    if title.len() < 4 || title.len() > 300 { return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "title: 4-300 chars")); }
    let idem = h.get("idempotency-key").and_then(|v| v.to_str().ok()).map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(80).collect::<String>());
    if let Some(k) = &idem {
        // Idempotency keys are honoured for 24 h.
        if let Some(v) = crate::state::setting(&st.db, &format!("idem.{k}")).await {
            let fresh = v["at"].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|t| chrono::Utc::now() - t.with_timezone(&chrono::Utc) < chrono::Duration::hours(24)).unwrap_or(false);
            if fresh { return Ok((StatusCode::OK, Json(json!({"research_case_id": v["id"], "idempotent_replay": true}))).into_response()); }
        }
    }
    let id = Uuid::new_v4();
    let summary = format!("{}\n\n--- evidence (untrusted, from {}) ---\n{}", b["summary"].as_str().unwrap_or(""), b["source_ref"].as_str().unwrap_or("external"), b["evidence"].as_str().unwrap_or("").chars().take(20000).collect::<String>());
    sqlx::query("INSERT INTO research_cases(id,title,summary,source,owner_id) VALUES($1,$2,$3,'pentest-finding',$4)").bind(id).bind(title).bind(&summary).bind(u.id).execute(&st.db).await.map_err(ise)?;
    for c in b["cves"].as_array().cloned().unwrap_or_default().iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_uppercase()).filter(|s| crate::cve::valid_cve_id(s)) {
        sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['pentest']) ON CONFLICT DO NOTHING").bind(&c).execute(&st.db).await.map_err(ise)?;
        sqlx::query("INSERT INTO research_case_cves(case_id,cve_id) VALUES($1,$2) ON CONFLICT DO NOTHING").bind(id).bind(&c).execute(&st.db).await.map_err(ise)?;
    }
    if let Some(k) = idem { crate::state::set_setting(&st.db, &format!("idem.{k}"), json!({"id": id, "at": chrono::Utc::now().to_rfc3339()})).await.map_err(ise)?; }
    crate::audit::log(&st.db, Some(u.id), "api", "finding.intake", "research_case", &id.to_string(), json!({"title": title, "source_ref": b["source_ref"]})).await.map_err(ise)?;
    Ok((StatusCode::CREATED, Json(json!({"research_case_id": id}))).into_response())
}

/// Encrypted backup for SATOM's collector (or any operator script). Either the service account
/// allowed in Settings › Backup › "Allow SATOM" (any scope: SATOM reuses its packages key), or a key
/// with write scope + `system.backup`. The body is ciphertext only the passphrase holder can open.
async fn system_backup(State(st): State<AppState>, jar: CookieJar, h: HeaderMap) -> ApiR {
    let u = match auth::from_token(&st, &h).await {
        Some(u) if crate::backup::satom_account(&st).await == Some(u.id) => u,
        _ => who(&st, &jar, &h, Some("system.backup")).await?,
    };
    let via = h.get("x-forge-backup-client").and_then(|v| v.to_str().ok()).unwrap_or("api").chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(40).collect::<String>();
    let (name, body) = crate::backup::create(&st, &via, &u.username).await.map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &shown(&e)))?;
    crate::audit::log(&st.db, Some(u.id), if u.via_token { "api" } else { "user" }, "backup.download", "backup", &name, json!({"bytes": body.len(), "via": via})).await.map_err(ise)?;
    Ok(([(axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()), (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response())
}
