use crate::auth::{self, User};
use crate::state::{shown, field, flash, keep_qs, list, notice, render, set_setting, setting, to, uuid, AppError, AppState, Form, R};
use crate::{ai, audit, docs, jobs, satom};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};
use uuid::Uuid;

async fn post_guard(st: &AppState, jar: &CookieJar, f: &Form) -> Result<User, AppError> {
    let u = auth::require(st, jar).await?;
    u.check_csrf(field(f, "csrf"))?;
    Ok(u)
}

pub async fn healthz(State(st): State<AppState>) -> impl IntoResponse {
    let db = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.db).await.is_ok();
    let code = if db { axum::http::StatusCode::OK } else { axum::http::StatusCode::SERVICE_UNAVAILABLE };
    (code, Json(json!({"status": if db { "ok" } else { "degraded" }, "service": "forge", "version": crate::state::VERSION, "database": db})))
}

// ------------------------------------------------------------------- auth ---

pub async fn login_form(State(st): State<AppState>, Query(q): Query<Form>) -> R {
    render(&st, None, "login.html", json!({"err": q.get("err")}))
}

pub async fn login(State(st): State<AppState>, jar: CookieJar, headers: HeaderMap, AxForm(f): AxForm<Form>) -> R {
    let ip = crate::mfa::client_ip(&headers);
    let r = auth::login(&st, field(&f, "username"), field(&f, "password"), ip).await;
    login_outcome(&st, jar, field(&f, "username"), ip, r, "auth.login").await
}

/// Shared tail of the password and the expired-password forms.
async fn login_outcome(st: &AppState, jar: CookieJar, username: &str, ip: Option<std::net::IpAddr>, r: Result<auth::Login, auth::Denied>, action: &str) -> R {
    let uname: String = username.trim().to_lowercase().chars().take(40).collect();
    match r {
        Ok(auth::Login::Done(token, u)) => {
            audit::log(&st.db, Some(u.id), "user", action, "user", &u.username, json!({"ip": ip})).await?;
            Ok((jar.add(auth::session_cookie(st, token)), to("/")).into_response())
        }
        Ok(auth::Login::NeedsCode(token)) => {
            if action != "auth.login" { audit::log(&st.db, None, "user", action, "user", &uname, json!({"ip": ip, "2fa_next": true})).await?; }
            Ok((jar.add(auth::session_cookie(st, token)), to("/login/2fa")).into_response())
        }
        Ok(auth::Login::ChangeDue) => {
            audit::log(&st.db, None, "user", "auth.password_change_due", "user", &uname, json!({"ip": ip})).await?;
            Ok(to(&format!("/login/password?u={}", crate::state::urlenc(&uname))))
        }
        Err(d) => {
            audit::log(&st.db, None, "user", "auth.login_failed", "user", &uname, json!({"reason": d.reason, "ip": ip})).await?;
            let back = if action == "auth.password_changed_due" { format!("/login/password?u={}", crate::state::urlenc(&uname)) } else { "/login".to_string() };
            Ok(to(&notice(&back, "err", d.shown)))
        }
    }
}

pub async fn login_password_form(State(st): State<AppState>, Query(q): Query<Form>) -> R {
    let rules = crate::policy::load(&st.db).await.describe();
    render(&st, None, "login.html", json!({"change": true, "pending": q.get("u"), "rules": rules, "err": q.get("err")}))
}

pub async fn login_password(State(st): State<AppState>, jar: CookieJar, headers: HeaderMap, AxForm(f): AxForm<Form>) -> R {
    let ip = crate::mfa::client_ip(&headers);
    if field(&f, "new") != field(&f, "confirm") {
        return Ok(to(&notice(&format!("/login/password?u={}", crate::state::urlenc(field(&f, "username"))), "err", "the two new passwords differ")));
    }
    let r = auth::change_due(&st, field(&f, "username"), field(&f, "current"), field(&f, "new"), field(&f, "code"), ip).await;
    login_outcome(&st, jar, field(&f, "username"), ip, r, "auth.password_changed_due").await
}

pub async fn login_code_form(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let Some(user) = auth::pending_user(&st, &jar).await else { return Ok(to("/login")) };
    render(&st, None, "login.html", json!({"mfa": true, "pending": user, "err": q.get("err")}))
}

pub async fn login_code(State(st): State<AppState>, jar: CookieJar, headers: HeaderMap, AxForm(f): AxForm<Form>) -> R {
    let ip = crate::mfa::client_ip(&headers);
    let pending = auth::pending_user(&st, &jar).await.unwrap_or_default();
    match auth::complete_mfa(&st, &jar, field(&f, "code")).await {
        Ok((token, u)) => {
            audit::log(&st.db, Some(u.id), "user", "auth.login", "user", &u.username, json!({"ip": ip, "2fa": true})).await?;
            Ok((jar.add(auth::session_cookie(&st, token)), to("/")).into_response())
        }
        Err(m) => {
            audit::log(&st.db, None, "user", "auth.2fa_failed", "user", &pending, json!({"reason": m, "ip": ip})).await?;
            let back = if auth::pending_user(&st, &jar).await.is_some() { "/login/2fa" } else { "/login" };
            Ok(to(&notice(back, "err", m)))
        }
    }
}

pub async fn logout(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    auth::logout(&st, &jar).await;
    audit::log(&st.db, Some(u.id), "user", "auth.logout", "user", &u.username, json!({})).await?;
    Ok((jar.remove(axum_extra::extract::cookie::Cookie::from(auth::COOKIE)), to("/login")).into_response())
}

pub async fn password_change(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let (hash, source, display): (String, String, String) = sqlx::query_as("SELECT password_hash, auth_source, display_name FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    if source != "local" { return Ok(flash("/account", "your password lives in the directory: change it there")); }
    if !auth::verify_password(&hash, field(&f, "current")) { return Ok(flash("/account", "current password is wrong")); }
    if field(&f, "new") == field(&f, "current") { return Ok(flash("/account", "the new password must differ from the current one")); }
    let p = crate::policy::load(&st.db).await;
    if let Err(m) = crate::policy::validate(&st.db, &p, Some(u.id), &u.username, &display, field(&f, "new")).await { return Ok(flash("/account", &m)); }
    crate::policy::set_password(&st.db, &p, u.id, field(&f, "new"), false).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(u.id).execute(&st.db).await?;
    let keys = if field(&f, "revoke_keys") == "on" {
        sqlx::query("UPDATE api_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL").bind(u.id).execute(&st.db).await?.rows_affected()
    } else { 0 };
    audit::log(&st.db, Some(u.id), "user", "auth.password_changed", "user", &u.username, json!({"api_keys_revoked": keys})).await?;
    Ok(to("/login"))
}

// -------------------------------------------------------------- dashboard ---

pub async fn dashboard(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let db = &st.db;
    let counts: Value = sqlx::query_scalar("SELECT json_build_object(
        'cves', (SELECT count(*) FROM cves), 'kev', (SELECT count(*) FROM cves WHERE kev), 'nvd', (SELECT count(*) FROM cves WHERE nvd_fetched_at IS NOT NULL),
        'new_7d', (SELECT count(*) FROM cves WHERE kev_date_added >= current_date - 7),
        'cases_open', (SELECT count(*) FROM research_cases WHERE status <> 'closed'),
        'signatures', (SELECT count(*) FROM signatures), 'pending', (SELECT count(*) FROM signatures WHERE state='pending_approval'),
        'packages', (SELECT count(*) FROM packages WHERE revoked_at IS NULL), 'revoked', (SELECT count(*) FROM packages WHERE revoked_at IS NOT NULL),
        'runs_passed', (SELECT count(*) FROM validation_runs WHERE status='passed'), 'runs_failed', (SELECT count(*) FROM validation_runs WHERE status='failed'),
        'runs_error', (SELECT count(*) FROM validation_runs WHERE status='error'),
        'ai_review', (SELECT count(*) FROM ai_tasks WHERE status='succeeded' AND review_state='pending'),
        'ai_running', (SELECT count(*) FROM ai_tasks WHERE status IN ('queued','running')),
        'jobs_failed', (SELECT count(*) FROM jobs WHERE status='failed' AND updated_at > now() - interval '24 hours'),
        'jobs_active', (SELECT count(*) FROM jobs WHERE status IN ('queued','running')),
        'profiles_measured', (SELECT count(*) FROM capability_profiles WHERE source_kind='probe'),
        'devices', (SELECT count(*) FROM devices WHERE present), 'coverage_verified', (SELECT count(*) FROM coverage WHERE state='verified_by_test'))")
        .fetch_one(db).await?;
    let by_class = list(db, "SELECT mitigation_class AS k, count(*) AS n FROM cves GROUP BY 1 ORDER BY 2 DESC").await?;
    let by_state = list(db, "SELECT state AS k, count(*) AS n FROM signatures GROUP BY 1 ORDER BY 2 DESC").await?;
    let by_vendor = list(db, "SELECT vendor AS k, count(*) AS n FROM cves WHERE kev GROUP BY 1 ORDER BY 2 DESC LIMIT 8").await?;
    let fp_trend = list(db, "SELECT to_char(date_trunc('day', finished_at),'YYYY-MM-DD') AS d, sum((summary->>'fp')::int) AS fp, sum((summary->>'fn_')::int) AS fn, count(*) AS runs FROM validation_runs WHERE status IN ('passed','failed') GROUP BY 1 ORDER BY 1 DESC LIMIT 14").await?;
    let top = list(db, "SELECT id, vendor, product, epss, cvss_score, mitigation_class, kev_date_added FROM cves WHERE kev ORDER BY epss DESC NULLS LAST LIMIT 8").await?;
    let syncs = list(db, "SELECT DISTINCT ON (source) source, finished_at, ok, summary FROM source_syncs ORDER BY source, started_at DESC").await?;
    let integ = list(db, "SELECT name, state, last_ok_at FROM integrations").await?;
    let recent = list(db, "SELECT a.at, a.actor_kind, u.username, a.action, a.target_type, a.target_id FROM audit_log a LEFT JOIN users u ON u.id=a.actor_user_id ORDER BY a.id DESC LIMIT 10").await?;
    let lab: Value = list(db, "SELECT count(*) AS lab_runs, coalesce(round(avg((summary->>'p95_ms')::numeric),3),0) AS avg_p95 FROM validation_runs WHERE finished_at > now() - interval '7 days' AND status IN ('passed','failed')").await?;
    render(&st, Some(&u), "dashboard.html", json!({"c": counts, "by_class": by_class, "by_state": by_state, "by_vendor": by_vendor, "fp_trend": fp_trend, "top": top, "syncs": syncs, "integrations": integ, "recent": recent, "lab": lab[0]}))
}

// ------------------------------------------------------------------- CVEs ---

pub async fn cves(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let qs = field(&q, "q").trim().to_string();
    let kev = field(&q, "kev").to_string();
    let class = field(&q, "class").to_string();
    let sort = match field(&q, "sort") { "cvss" => "cvss_score DESC NULLS LAST", "added" => "kev_date_added DESC NULLS LAST", "id" => "id DESC", _ => "epss DESC NULLS LAST" };
    let page: i64 = field(&q, "page").parse().unwrap_or(1).max(1);
    // Column filters ride in ONE jsonb bind; numbers are parsed here so a tampered URL can't make the cast fail.
    let f = json!({"id": field(&q, "f_id"), "vendor": field(&q, "f_vendor"), "desc": field(&q, "f_desc"), "nvd": field(&q, "f_nvd"),
        "cvss": field(&q, "f_cvss").parse::<f64>().ok(), "epss": field(&q, "f_epss").parse::<f64>().ok()});
    let wh = "($1 = '' OR id ILIKE '%'||$1||'%' OR vendor ILIKE '%'||$1||'%' OR product ILIKE '%'||$1||'%' OR description ILIKE '%'||$1||'%')
        AND ($2 = '' OR kev = ($2 = '1')) AND ($3 = '' OR mitigation_class = $3)
        AND ($4->>'id' = '' OR id ILIKE '%'||($4->>'id')||'%')
        AND ($4->>'vendor' = '' OR vendor ILIKE '%'||($4->>'vendor')||'%' OR product ILIKE '%'||($4->>'vendor')||'%')
        AND ($4->>'desc' = '' OR description ILIKE '%'||($4->>'desc')||'%')
        AND ($4->>'nvd' = '' OR (nvd_fetched_at IS NOT NULL) = ($4->>'nvd' = '1'))
        AND ($4->>'cvss' IS NULL OR cvss_score >= ($4->>'cvss')::numeric)
        AND ($4->>'epss' IS NULL OR epss >= ($4->>'epss')::numeric)";
    let sql = format!("SELECT id, vendor, product, left(description, 180) AS description, cvss_score, cvss_version, epss, epss_percentile, kev, kev_date_added, mitigation_class, mitigation_confidence, nvd_fetched_at IS NOT NULL AS nvd
        FROM cves WHERE {wh} ORDER BY {sort} LIMIT 50 OFFSET $5");
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql(&sql)).bind(&qs).bind(&kev).bind(&class).bind(&f).bind((page - 1) * 50).fetch_one(&st.db).await?;
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM cves WHERE {wh}"))
        .bind(&qs).bind(&kev).bind(&class).bind(&f).fetch_one(&st.db).await?;
    let syncs = list(&st.db, "SELECT DISTINCT ON (source) source, started_at, finished_at, ok, summary, url FROM source_syncs ORDER BY source, started_at DESC").await?;
    let vendors: Value = sqlx::query_scalar("SELECT coalesce(json_agg(DISTINCT vendor ORDER BY vendor), '[]') FROM cves WHERE vendor <> ''").fetch_one(&st.db).await?;
    render(&st, Some(&u), "cves.html", json!({"rows": rows, "total": total, "page": page, "pages": (total + 49) / 50, "q": q, "qs": keep_qs(&q), "vendors": vendors, "syncs": syncs, "msg": q.get("msg")}))
}

pub async fn cve(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let row: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT * FROM cves WHERE id=$1")).bind(&id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let hist: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT changed_at, old, new FROM cve_history WHERE cve_id=$1 ORDER BY id DESC LIMIT 20")).bind(&id).fetch_one(&st.db).await?;
    let cases: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT r.id, r.title, r.status FROM research_case_cves rc JOIN research_cases r ON r.id=rc.case_id WHERE rc.cve_id=$1")).bind(&id).fetch_one(&st.db).await?;
    let cov: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT scope, state, evidence, updated_at FROM coverage WHERE cve_id=$1")).bind(&id).fetch_one(&st.db).await?;
    let tasks = ai_tasks_for(&st, "cve", &id).await?;
    let raw: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar("SELECT fetched_at FROM cve_raw WHERE cve_id=$1 AND source='nvd'").bind(&id).fetch_optional(&st.db).await?;
    let cwes: Vec<String> = serde_json::from_value(row["cwes"].clone()).unwrap_or_default();
    let ips = crate::ips::for_cve(&st, &id).await?;
    // Switching on Fortinet's own signature is no answer when no FortiGate has one.
    let vendor = ips.is_empty() || ips.iter().any(|d| d["state"] != "absent");
    let suggested: Vec<Value> = forge_core::controls::suggest(&cwes).into_iter().filter(|k| vendor || k.kind != "fgt-ips-vendor").map(crate::controls::view).collect();
    render(&st, Some(&u), "cve.html", json!({"c": row, "ips": ips, "fortinet": crate::vendor_signatures::for_cve(&st, &id).await?, "suggested": suggested, "history": hist, "cases": cases, "coverage": cov, "tasks": tasks, "agents": agent_list(), "raw_at": raw, "msg": q.get("msg")}))
}

pub async fn cves_refresh(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("cves.manage")?;
    let kind = match field(&f, "source") { "epss" => "epss_sync", "nvd" => "nvd_enrich", _ => "kev_sync" };
    let r = jobs::enqueue_once(&st, kind, json!({"limit": 40})).await?;
    audit::log(&st.db, Some(u.id), "user", "cve.refresh", "job", kind, json!({})).await?;
    Ok(flash("/cves", if r.is_some() { "refresh queued — see Jobs" } else { "a refresh of that source is already running" }))
}

pub async fn cve_import(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("cves.manage")?;
    let id = field(&f, "cve").trim().to_uppercase();
    if !crate::cve::valid_cve_id(&id) { return Ok(flash("/cves", "invalid CVE id (CVE-YYYY-NNNN)")); }
    sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['manual']) ON CONFLICT DO NOTHING").bind(&id).execute(&st.db).await?;
    jobs::enqueue(&st, "nvd_fetch", json!({"cve": id})).await?;
    audit::log(&st.db, Some(u.id), "user", "cve.import", "cve", &id, json!({})).await?;
    Ok(flash(&format!("/cves/{id}"), "NVD fetch queued (public API is rate-limited: ~7 s per CVE)"))
}

pub async fn cve_nvd(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("cves.manage")?;
    jobs::enqueue(&st, "nvd_fetch", json!({"cve": id})).await?;
    audit::log(&st.db, Some(u.id), "user", "cve.nvd_refresh_requested", "cve", &id, json!({})).await?;
    Ok(flash(&format!("/cves/{id}"), "NVD refresh queued"))
}

pub async fn cve_classify(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("cves.manage")?;
    let class = field(&f, "class");
    if class == "heuristic" {
        sqlx::query("UPDATE cves SET mitigation_source='heuristic' WHERE id=$1").bind(&id).execute(&st.db).await?;
        crate::cve::reclassify(&st).await?;
    } else {
        let ok = ["waf_mitigable", "ips_mitigable", "application_layer", "vendor_patch", "configuration", "not_network_mitigable", "research_required"].contains(&class);
        if !ok || field(&f, "evidence").trim().len() < 10 { return Ok(flash(&format!("/cves/{id}"), "choose a class and give at least 10 characters of evidence")); }
        sqlx::query("UPDATE cves SET mitigation_class=$2, mitigation_confidence=$3, mitigation_evidence=$4, mitigation_source='human' WHERE id=$1")
            .bind(&id).bind(class).bind(field(&f, "confidence")).bind(format!("{} (by {})", field(&f, "evidence").trim(), u.username)).execute(&st.db).await?;
    }
    audit::log(&st.db, Some(u.id), "user", "cve.classify", "cve", &id, json!({"class": class})).await?;
    Ok(flash(&format!("/cves/{id}"), "classification saved"))
}

// --------------------------------------------------------------- research ---

/// Research case states; `poc` and `checked` are only set by `crate::poc`.
pub const RESEARCH_STATES: [&str; 7] = ["open", "analysis", "reproduction", "mitigation", "poc", "checked", "closed"];

pub async fn research_list(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let active_only: bool = sqlx::query_scalar("SELECT coalesce((prefs->>'research.active_only')::boolean, false) FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    // Column filters ride in ONE jsonb bind (same pattern as /cves).
    let f = json!({"title": field(&q, "f_title"), "status": field(&q, "f_status"), "conf": field(&q, "f_conf"), "cve": field(&q, "f_cve"),
        "source": field(&q, "f_source"), "owner": field(&q, "f_owner"), "review": field(&q, "f_review"), "active": active_only});
    let sql = "SELECT * FROM (SELECT r.id, r.title, r.status, r.confidence, r.source, r.updated_at, u.username AS owner,
        (SELECT string_agg(cve_id, ', ') FROM research_case_cves WHERE case_id=r.id) AS cves,
        (SELECT count(*) FROM signatures WHERE research_case_id=r.id) AS sigs,
        (SELECT count(*) FROM ai_tasks a WHERE a.subject_type='research' AND a.subject_id=r.id::text AND a.status='succeeded' AND a.review_state='pending') AS review_pending,
        (SELECT count(*) FROM ai_tasks a WHERE a.subject_type='research' AND a.subject_id=r.id::text AND a.review_state IN ('accepted','rejected')) AS review_done
        FROM research_cases r LEFT JOIN users u ON u.id=r.owner_id) x
        WHERE ($1->>'title' = '' OR title ILIKE '%'||($1->>'title')||'%')
        AND ($1->>'status' = '' OR status = $1->>'status') AND ($1->>'conf' = '' OR confidence = $1->>'conf')
        AND ($1->>'cve' = '' OR cves ILIKE '%'||($1->>'cve')||'%')
        AND ($1->>'source' = '' OR source = $1->>'source') AND ($1->>'owner' = '' OR owner = $1->>'owner')
        AND ($1->>'review' = '' OR ($1->>'review' = 'pending' AND review_pending > 0)
             OR ($1->>'review' = 'done' AND review_pending = 0 AND review_done > 0) OR ($1->>'review' = 'none' AND review_pending + review_done = 0))
        AND (NOT ($1->>'active')::boolean OR status <> 'closed')
        ORDER BY updated_at DESC";
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql(sql)).bind(&f).fetch_one(&st.db).await?;
    let vals: Value = sqlx::query_scalar("SELECT json_build_object(
        'source', (SELECT coalesce(json_agg(DISTINCT source ORDER BY source), '[]') FROM research_cases),
        'owner', (SELECT coalesce(json_agg(DISTINCT u.username ORDER BY u.username), '[]') FROM research_cases r JOIN users u ON u.id=r.owner_id))").fetch_one(&st.db).await?;
    render(&st, Some(&u), "research_list.html", json!({"rows": rows, "q": q, "qs": keep_qs(&q), "vals": vals, "active_only": active_only, "msg": q.get("msg"), "cve": q.get("cve")}))
}

/// Research list "active only" switch, saved on the user's profile (`users.prefs`).
pub async fn research_prefs(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let on = field(&f, "active_only") == "1";
    sqlx::query("UPDATE users SET prefs = prefs || jsonb_build_object('research.active_only', $2::boolean) WHERE id=$1").bind(u.id).bind(on).execute(&st.db).await?;
    // Back to the same filtered list; the target is always /research, only the query string comes from the form.
    let qs = field(&f, "qs");
    let qs = if qs.bytes().all(|b| b.is_ascii_alphanumeric() || b"%=&._~-".contains(&b)) { qs } else { "" }; // keep_qs output only
    Ok(to(&if qs.is_empty() { "/research".to_string() } else { format!("/research?{qs}") }))
}

pub async fn research_create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("research.edit")?;
    let title = field(&f, "title").trim();
    if title.len() < 4 { return Ok(flash("/research", "title too short")); }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO research_cases(id,title,summary,owner_id) VALUES($1,$2,$3,$4)").bind(id).bind(title).bind(field(&f, "summary")).bind(u.id).execute(&st.db).await?;
    for c in field(&f, "cves").split([',', ' ', '\n']).map(|s| s.trim().to_uppercase()).filter(|s| crate::cve::valid_cve_id(s)) {
        sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['manual']) ON CONFLICT DO NOTHING").bind(&c).execute(&st.db).await?;
        sqlx::query("INSERT INTO research_case_cves(case_id,cve_id) VALUES($1,$2) ON CONFLICT DO NOTHING").bind(id).bind(&c).execute(&st.db).await?;
    }
    audit::log(&st.db, Some(u.id), "user", "research.create", "research_case", &id.to_string(), json!({"title": title})).await?;
    Ok(to(&format!("/research/{id}")))
}

pub async fn research(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let case: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT r.*, u.username AS owner FROM research_cases r LEFT JOIN users u ON u.id=r.owner_id WHERE r.id=$1"))
        .bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let cves: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT c.id, c.cvss_score, c.epss, c.kev, c.mitigation_class, left(c.description,160) AS description FROM research_case_cves rc JOIN cves c ON c.id=rc.cve_id WHERE rc.case_id=$1")).bind(id).fetch_one(&st.db).await?;
    let notes: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT n.author_kind, n.body, n.created_at, n.ai_task_id, u.username FROM research_notes n LEFT JOIN users u ON u.id=n.author_user_id WHERE n.case_id=$1 ORDER BY n.created_at DESC")).bind(id).fetch_one(&st.db).await?;
    let sigs: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, slug, state, current_version FROM signatures WHERE research_case_id=$1")).bind(id).fetch_one(&st.db).await?;
    let tasks = ai_tasks_for(&st, "research", &id.to_string()).await?;
    let (poc_runs, poc_targets) = (crate::poc::runs(&st, id).await?, crate::poc::targets(&st).await?);
    render(&st, Some(&u), "research.html", json!({"r": case, "cves": cves, "notes": notes, "sigs": sigs, "tasks": tasks, "agents": agent_list(), "msg": q.get("msg"),
        "poc_assets": list(&st.db, "SELECT a.name, a.base_url, d.name AS device FROM range_assets a LEFT JOIN devices d ON d.integration_id=a.integration_id AND d.remote_id=a.appliance WHERE a.enabled AND a.base_url LIKE 'http%' ORDER BY a.name").await?,
        "poc_runs": poc_runs, "poc_targets": poc_targets}))
}

pub async fn research_update(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("research.edit")?;
    let id = uuid(&id)?;
    let status = field(&f, "status");
    let conf = field(&f, "confidence");
    if !RESEARCH_STATES.contains(&status) || !["unknown", "low", "medium", "high"].contains(&conf) { return Err(AppError::bad("bad status/confidence")); }
    // poc/checked are set by the PoC only; closed = the approval of a checked case (/close), or an admin closing without PoC.
    let current: String = sqlx::query_scalar("SELECT status FROM research_cases WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    // A refused status change keeps the current status; the other edits of the same submit are still saved.
    let refused = if status == current { None }
        else if current == "poc" { Some("a PoC is running: the status changes when SATOM's attack log answers") }
        else if ["poc", "checked"].contains(&status) { Some("poc and checked are set by running the PoC, not by hand") }
        else if status == "closed" && !u.is_admin() { Some("closing needs a checked case and Approve & close (research.close)") }
        else { None };
    let status = if refused.is_some() { current.as_str() } else { status };
    if status == "closed" && current != "closed" { audit::log(&st.db, Some(u.id), "user", "research.closed_without_poc", "research_case", &id.to_string(), json!({"from": current})).await?; }
    sqlx::query("UPDATE research_cases SET status=$2, confidence=$3, summary=$4, root_cause=$5, preconditions=$6, affected_versions=$7, mitigation_feasibility=$8, updated_at=now() WHERE id=$1")
        .bind(id).bind(status).bind(conf).bind(field(&f, "summary")).bind(field(&f, "root_cause")).bind(field(&f, "preconditions")).bind(field(&f, "affected_versions")).bind(field(&f, "mitigation_feasibility"))
        .execute(&st.db).await?;
    for c in field(&f, "add_cves").split([',', ' ', '\n']).map(|s| s.trim().to_uppercase()).filter(|s| crate::cve::valid_cve_id(s)) {
        sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['manual']) ON CONFLICT DO NOTHING").bind(&c).execute(&st.db).await?;
        sqlx::query("INSERT INTO research_case_cves(case_id,cve_id) VALUES($1,$2) ON CONFLICT DO NOTHING").bind(id).bind(&c).execute(&st.db).await?;
    }
    audit::log(&st.db, Some(u.id), "user", "research.update", "research_case", &id.to_string(), json!({"status": status, "status_refused": refused})).await?;
    Ok(flash(&format!("/research/{id}"), &refused.map(|r| format!("saved, but the status was not changed: {r}")).unwrap_or_else(|| "saved".into())))
}

pub async fn research_note(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("research.edit")?;
    let id = uuid(&id)?;
    let body = field(&f, "body").trim();
    if body.is_empty() { return Ok(flash(&format!("/research/{id}"), "empty note")); }
    sqlx::query("INSERT INTO research_notes(id,case_id,author_kind,author_user_id,body) VALUES($1,$2,'human',$3,$4)").bind(Uuid::new_v4()).bind(id).bind(u.id).bind(body).execute(&st.db).await?;
    sqlx::query("UPDATE research_cases SET updated_at=now() WHERE id=$1").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "research.note", "research_case", &id.to_string(), json!({"chars": body.chars().count()})).await?;
    Ok(to(&format!("/research/{id}")))
}

// --------------------------------------------------------------- coverage ---

pub const COVERAGE_STATES: [&str; 8] = ["unknown", "patched", "mitigated_compensating", "signature_installed", "signature_enabled", "attached_to_policy", "traffic_covered", "verified_by_test"];

pub async fn coverage(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT c.*, s.slug, p.name AS package, u.username FROM coverage c LEFT JOIN signatures s ON s.id=c.signature_id LEFT JOIN packages p ON p.id=c.package_id LEFT JOIN users u ON u.id=c.updated_by ORDER BY c.updated_at DESC").await?;
    let sigs = list(&st.db, "SELECT id, slug FROM signatures ORDER BY slug").await?;
    let pkgs = list(&st.db, "SELECT id, name, version FROM packages WHERE revoked_at IS NULL ORDER BY created_at DESC").await?;
    let summary = list(&st.db, "SELECT state, count(*) AS n FROM coverage GROUP BY 1").await?;
    render(&st, Some(&u), "coverage.html", json!({"rows": rows, "sigs": sigs, "pkgs": pkgs, "states": COVERAGE_STATES, "summary": summary, "msg": q.get("msg"), "cve": q.get("cve")}))
}

pub async fn coverage_set(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("coverage.edit")?;
    let cve = field(&f, "cve").trim().to_uppercase();
    let state = field(&f, "state");
    let evidence = field(&f, "evidence").trim();
    if !crate::cve::valid_cve_id(&cve) || !COVERAGE_STATES.contains(&state) { return Ok(flash("/coverage", "invalid CVE or state")); }
    if state != "unknown" && evidence.len() < 10 { return Ok(flash("/coverage", "evidence (≥10 chars) is required for any state other than unknown")); }
    if state == "verified_by_test" && !evidence.contains("run") { return Ok(flash("/coverage", "verified_by_test needs a validation/test run reference in the evidence")); }
    let sig = Uuid::parse_str(field(&f, "signature_id")).ok();
    let pkg = Uuid::parse_str(field(&f, "package_id")).ok();
    let scope = if field(&f, "scope").trim().is_empty() { "global".to_string() } else { field(&f, "scope").trim().to_string() };
    sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['manual']) ON CONFLICT DO NOTHING").bind(&cve).execute(&st.db).await?;
    sqlx::query("INSERT INTO coverage(id,cve_id,scope,state,signature_id,package_id,evidence,updated_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT(cve_id,scope) DO UPDATE SET state=EXCLUDED.state, signature_id=EXCLUDED.signature_id, package_id=EXCLUDED.package_id, evidence=EXCLUDED.evidence, updated_by=EXCLUDED.updated_by, updated_at=now()")
        .bind(Uuid::new_v4()).bind(&cve).bind(&scope).bind(state).bind(sig).bind(pkg).bind(evidence).bind(u.id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "coverage.set", "cve", &cve, json!({"scope": scope, "state": state})).await?;
    Ok(flash("/coverage", "coverage recorded"))
}

// --------------------------------------------------------------------- AI ---

pub fn agent_list() -> Value {
    Value::Array(crate::agents::AGENTS.iter().map(|a| json!({"slug": a.slug, "name": a.name, "summary": a.summary, "output": a.output, "permissions": a.permissions, "skills": a.skills, "prompt": a.prompt, "hash": crate::agents::prompt_hash(a)})).collect())
}

pub async fn ai_tasks_for(st: &AppState, t: &str, id: &str) -> Result<Value, AppError> {
    Ok(sqlx::query_scalar(&crate::state::list_sql("SELECT t.id, t.agent_slug, t.status, t.review_state, t.model, t.provider_name, t.created_at, t.error, u.username FROM ai_tasks t LEFT JOIN users u ON u.id=t.initiated_by WHERE subject_type=$1 AND subject_id=$2 ORDER BY t.created_at DESC LIMIT 20"))
        .bind(t).bind(id).fetch_one(&st.db).await?)
}

/// Settings › AI › Agents & skills (admin level; providers live on Settings › AI › Providers).
pub async fn ai(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    let tasks = list(&st.db, "SELECT t.id, t.agent_slug, t.subject_type, t.subject_id, t.status, t.review_state, t.provider_name, t.model, t.duration_ms, t.prompt_tokens, t.completion_tokens, t.created_at, u.username FROM ai_tasks t LEFT JOIN users u ON u.id=t.initiated_by ORDER BY t.created_at DESC LIMIT 50").await?;
    let usage = list(&st.db, "SELECT provider_name, model, count(*) AS tasks, sum(prompt_tokens) AS prompt_tokens, sum(completion_tokens) AS completion_tokens, round(avg(duration_ms)) AS avg_ms,
        sum(CASE WHEN review_state='accepted' THEN 1 ELSE 0 END) AS accepted, sum(CASE WHEN review_state='rejected' THEN 1 ELSE 0 END) AS rejected
        FROM ai_tasks WHERE status='succeeded' GROUP BY 1,2 ORDER BY 3 DESC").await?;
    render(&st, Some(&u), "ai.html", json!({"section": "agents", "tasks": tasks, "usage": usage, "agents": agent_list(), "policy": crate::agents::POLICY, "msg": q.get("msg")}))
}

/// AI review queue: every finished proposal nobody accepted or rejected yet. Any signed-in
/// user sees it (the task list itself is admin-only); Accept/Reject on the task page needs `ai.run`.
pub async fn ai_review_queue(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT t.id, t.agent_slug, t.subject_type, t.subject_id, t.parent_task_id, t.artifact_issues, t.finished_at, u.username,
        CASE t.subject_type WHEN 'research' THEN (SELECT title FROM research_cases WHERE id::text=t.subject_id)
                            WHEN 'signature' THEN (SELECT slug FROM signatures WHERE id::text=t.subject_id) ELSE t.subject_id END AS subject_label
        FROM ai_tasks t LEFT JOIN users u ON u.id=t.initiated_by
        WHERE t.status='succeeded' AND t.review_state='pending' ORDER BY t.finished_at NULLS LAST, t.created_at").await?;
    render(&st, Some(&u), "ai_review.html", json!({"rows": rows}))
}

pub async fn ai_provider_add(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let kind = field(&f, "kind");
    let base = field(&f, "base_url").trim().trim_end_matches('/');
    if !["ollama", "openai", "anthropic"].contains(&kind) || !(base.starts_with("http://") || base.starts_with("https://")) || field(&f, "name").trim().is_empty() || field(&f, "model").trim().is_empty() {
        return Ok(flash("/settings/ai", "name, kind, http(s) base URL and model are required"));
    }
    let key = field(&f, "api_key").trim();
    let opt = |n: &str| Some(field(&f, n).trim().to_string()).filter(|v| !v.is_empty());
    let (token_url, client_id, scope) = (opt("token_url"), opt("client_id"), opt("scope"));
    if (token_url.is_some() || client_id.is_some())
        && (kind != "openai" || key.is_empty() || client_id.is_none() || !token_url.as_deref().is_some_and(|t| t.starts_with("http://") || t.starts_with("https://"))) {
        return Ok(flash("/settings/ai", "OAuth 2.0 needs an OpenAI-compatible provider, an http(s) token URL, the client ID and the client secret"));
    }
    let key_enc = if key.is_empty() { None } else { Some(st.sbox.seal(key.as_bytes())) };
    let id = Uuid::new_v4();
    let first: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM ai_providers)").fetch_one(&st.db).await?;
    sqlx::query("INSERT INTO ai_providers(id,name,kind,base_url,model,api_key_enc,hosted,timeout_s,is_default,token_url,client_id,scope) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(id).bind(field(&f, "name").trim()).bind(kind).bind(base).bind(field(&f, "model").trim()).bind(key_enc)
        .bind(field(&f, "hosted") == "on").bind(field(&f, "timeout_s").parse::<i32>().unwrap_or(180).clamp(5, 900)).bind(first).bind(&token_url).bind(&client_id).bind(&scope)
        .execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ai.provider.add", "ai_provider", &id.to_string(), json!({"name": field(&f, "name"), "kind": kind, "base_url": base, "model": field(&f, "model"), "hosted": field(&f, "hosted") == "on", "key_set": !key.is_empty(), "token_url": token_url})).await?;
    Ok(flash("/settings/ai", "provider added — run Test connection"))
}

pub async fn ai_provider_test(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let id = uuid(&id)?;
    let m = match ai::test_provider(&st, id).await { Ok(c) => format!("connection OK ({} models, {} ms){}", c["models"].as_array().map(|a| a.len()).unwrap_or(0), c["latency_ms"],
            c["base_url_found"].as_str().map(|u| format!(". The Base URL answered 404: FORGE saved the address that works, {u}")).unwrap_or_default()), Err(e) => format!("test failed: {}", forge_core::redact::redact(&format!("{e:#}")).0) };
    audit::log(&st.db, Some(u.id), "user", "ai.provider.test", "ai_provider", &id.to_string(), json!({"result": m})).await?;
    Ok(flash("/settings/ai", &m))
}

pub async fn ai_provider_default(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let id = uuid(&id)?;
    sqlx::query("UPDATE ai_providers SET is_default = (id=$1)").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ai.provider.default", "ai_provider", &id.to_string(), json!({})).await?;
    Ok(flash("/settings/ai", "default provider changed"))
}

pub async fn ai_provider_delete(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let id = uuid(&id)?;
    sqlx::query("DELETE FROM ai_providers WHERE id=$1").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ai.provider.delete", "ai_provider", &id.to_string(), json!({})).await?;
    Ok(flash("/settings/ai", "provider deleted (its secret is gone with it)"))
}

pub async fn ai_settings(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let allow = field(&f, "allow_hosted") == "on";
    set_setting(&st.db, "ai.allow_hosted", json!(allow)).await?;
    audit::log(&st.db, Some(u.id), "user", "ai.settings", "setting", "ai.allow_hosted", json!({"value": allow})).await?;
    Ok(flash("/settings/ai", "AI data policy saved"))
}

pub async fn ai_run(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?;
    let (t, id) = (field(&f, "subject_type"), field(&f, "subject_id"));
    let back = match t { "cve" => format!("/cves/{id}"), "research" => format!("/research/{id}"), "signature" => format!("/signatures/{id}"), "range_run" => format!("/ares/runs/{id}"), _ => return Err(AppError::bad("bad subject")) };
    let provider = Uuid::parse_str(field(&f, "provider_id")).ok();
    match ai::create_task(&st, field(&f, "agent"), t, id, field(&f, "instruction").trim(), u.id, provider, None).await {
        Ok(tid) => Ok(to(&format!("/ai/tasks/{tid}"))),
        Err(e) => Ok(flash(&back, &shown(&e))),
    }
}

pub async fn ai_task(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let t: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT t.*, u.username, r.username AS reviewer FROM ai_tasks t LEFT JOIN users u ON u.id=t.initiated_by LEFT JOIN users r ON r.id=t.reviewed_by WHERE t.id=$1"))
        .bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let children: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, agent_slug, status, review_state FROM ai_tasks WHERE parent_task_id=$1 ORDER BY created_at")).bind(id).fetch_one(&st.db).await?;
    let agent = crate::agents::get(t["agent_slug"].as_str().unwrap_or_default()).map(|a| json!({"name": a.name, "output": a.output, "permissions": a.permissions}));
    let artifact_pretty = t.get("artifact").filter(|v| !v.is_null()).map(|v| serde_json::to_string_pretty(v).unwrap_or_default());
    render(&st, Some(&u), "ai_task.html", json!({"t": t, "children": children, "agent": agent, "artifact_pretty": artifact_pretty, "msg": q.get("msg")}))
}

pub async fn ai_cancel(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?;
    let id = uuid(&id)?;
    sqlx::query("UPDATE ai_tasks SET status='cancelled', finished_at=now() WHERE id=$1 AND status IN ('queued','running')").bind(id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "ai.task.cancel", "ai_task", &id.to_string(), json!({})).await?;
    Ok(to(&format!("/ai/tasks/{id}")))
}

/// Human review of an AI proposal. Accepting turns it into a DRAFT artifact
/// authored by the accepting human; lifecycle gates still apply afterwards.
pub async fn ai_review(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?;
    let id = uuid(&id)?;
    let back = format!("/ai/tasks/{id}");
    let (agent, subject_type, subject_id, status, review, artifact, issues, output): (String, String, String, String, String, Option<Value>, Value, String) =
        sqlx::query_as("SELECT agent_slug, subject_type, subject_id, status, review_state, artifact, artifact_issues, output FROM ai_tasks WHERE id=$1").bind(id).fetch_one(&st.db).await?;
    if status != "succeeded" || review != "pending" { return Ok(flash(&back, "only succeeded, unreviewed tasks can be reviewed")); }
    let decision = field(&f, "decision");
    if decision == "reject" {
        let n = sqlx::query("UPDATE ai_tasks SET review_state='rejected', reviewed_by=$2, reviewed_at=now() WHERE id=$1 AND review_state='pending'").bind(id).bind(u.id).execute(&st.db).await?.rows_affected();
        if n == 0 { return Ok(flash(&back, "someone else reviewed this task meanwhile")); }
        audit::log(&st.db, Some(u.id), "user", "ai.task.rejected", "ai_task", &id.to_string(), json!({"reason": field(&f, "reason")})).await?;
        return Ok(flash(&back, "rejected"));
    }
    if issues.as_array().map(|a| !a.is_empty()).unwrap_or(false) { return Ok(flash(&back, "cannot accept: the artifact has validation issues — reject it or re-run")); }
    let a = crate::agents::get(&agent).ok_or_else(|| AppError::bad("agent gone"))?;
    if !matches!((a.output, subject_type.as_str()), ("note", _) | ("signature", _) | ("tests", "signature") | ("plan", _)) {
        return Ok(flash(&back, "this output type cannot be applied to this subject"));
    }
    // Claim the review first: two reviewers accepting at once must not apply the proposal twice.
    let n = sqlx::query("UPDATE ai_tasks SET review_state='accepted', reviewed_by=$2, reviewed_at=now() WHERE id=$1 AND review_state='pending'").bind(id).bind(u.id).execute(&st.db).await?.rows_affected();
    if n == 0 { return Ok(flash(&back, "someone else reviewed this task meanwhile")); }
    let applied: Result<Value, AppError> = async {
    let mut effect = json!({});
    match (a.output, subject_type.as_str()) {
        ("note", "research") => {
            let case = uuid(&subject_id)?;
            sqlx::query("INSERT INTO research_notes(id,case_id,author_kind,author_user_id,ai_task_id,body) VALUES($1,$2,'ai-accepted',$3,$4,$5)")
                .bind(Uuid::new_v4()).bind(case).bind(u.id).bind(id).bind(format!("[{}] {}", a.name, output)).execute(&st.db).await?;
            effect = json!({"research_note": case});
        }
        ("note", _) => {}
        ("signature", "signature") => {
            let sid = uuid(&subject_id)?;
            let v = crate::web::sig::new_version(&st, sid, artifact.clone().unwrap_or_default(), &u, "ai-accepted", Some(id), &format!("AI proposal by {} accepted", a.name)).await
                .map_err(|e| AppError::bad(shown(&e)))?;
            effect = json!({"signature": sid, "version": v});
        }
        ("signature", st_type) => {
            let slug = field(&f, "slug").trim().to_lowercase();
            let case = if st_type == "research" { Uuid::parse_str(&subject_id).ok() } else { None };
            let sid = crate::web::sig::create_signature(&st, &slug, artifact.clone().unwrap_or_default(), &u, "ai-accepted", Some(id), case, "generated").await
                .map_err(|e| AppError::bad(shown(&e)))?;
            effect = json!({"signature": sid});
        }
        ("tests", "signature") => {
            let sid = uuid(&subject_id)?;
            let mut n = 0;
            for t in artifact.clone().unwrap_or_default().as_array().cloned().unwrap_or_default() {
                sqlx::query("INSERT INTO test_cases(id,signature_id,name,kind,method,path,query,headers,body,expect_block,author_kind,created_by,repeat) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'ai-accepted',$11,$12)")
                    .bind(Uuid::new_v4()).bind(sid).bind(t["name"].as_str().unwrap_or("ai case")).bind(t["kind"].as_str().unwrap_or("positive"))
                    .bind(t["method"].as_str().unwrap_or("GET")).bind(t["path"].as_str().unwrap_or("/")).bind(t["query"].as_str().unwrap_or(""))
                    .bind(if t["headers"].is_object() { t["headers"].clone() } else { json!({}) }).bind(t["body"].as_str().unwrap_or("")).bind(t["expect_block"].as_bool().unwrap_or(true)).bind(u.id).bind(t["repeat"].as_i64().unwrap_or(1) as i32)
                    .execute(&st.db).await?;
                n += 1;
            }
            effect = json!({"test_cases_added": n});
        }
        ("plan", _) => {
            let mut kids = Vec::new();
            for t in artifact.clone().unwrap_or_default()["tasks"].as_array().cloned().unwrap_or_default() {
                let instr = format!("Delegated by ATLAS (task {id}). Objective: {}. Acceptance: {}", t["objective"].as_str().unwrap_or(""), t["acceptance"].as_str().unwrap_or(""));
                kids.push(ai::create_task(&st, t["agent"].as_str().unwrap_or(""), &subject_type, &subject_id, &instr, u.id, None, Some(id)).await?);
            }
            effect = json!({"delegated": kids});
        }
        _ => {}
    }
    Ok(effect)
    }.await;
    let effect = match applied {
        Ok(e) => e,
        Err(e) => {
            // nothing was applied: give the task back to the queue
            sqlx::query("UPDATE ai_tasks SET review_state='pending', reviewed_by=NULL, reviewed_at=NULL WHERE id=$1").bind(id).execute(&st.db).await?;
            return Err(e);
        }
    };
    audit::log(&st.db, Some(u.id), "user", "ai.task.accepted", "ai_task", &id.to_string(), effect).await?;
    Ok(flash(&back, "accepted"))
}

// ----------------------------------------------------------- integrations ---

pub async fn integrations(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    let rows = list(&st.db, "SELECT id, kind, name, base_url, tls_fingerprint, remote_identity, state, enabled, last_ok_at, last_error, last_latency_ms, created_at, token_enc IS NOT NULL AS has_token FROM integrations WHERE kind='satom' ORDER BY created_at").await?;
    let devices = list(&st.db, "SELECT d.name, d.kind, d.host, d.model, d.firmware, d.firmware_checked_at, d.status, d.present, d.synced_at, i.name AS integration,
        EXISTS(SELECT 1 FROM capability_profiles p WHERE p.engine='fortiweb' AND p.firmware=d.firmware AND p.source_kind IN ('probe','pack','manual')) AS measured
        FROM devices d JOIN integrations i ON i.id=d.integration_id ORDER BY d.present DESC, d.kind, d.name").await?;
    let pending = setting(&st.db, &format!("pairing.{}", u.id)).await;
    render(&st, Some(&u), "settings/integrations.html", json!({"section": "integrations", "rows": rows, "devices": devices, "pending": pending, "msg": q.get("msg")}))
}

pub async fn satom_inspect(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    match satom::inspect(&st, field(&f, "url"), field(&f, "token").trim()).await {
        Ok(i) => {
            set_setting(&st.db, &format!("pairing.{}", u.id), json!({"base_url": i.base_url, "host": i.host, "fingerprint": i.fingerprint, "identity": i.identity,
                "token_enc": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, st.sbox.seal(field(&f, "token").trim().as_bytes())),
                "name": if field(&f, "name").trim().is_empty() { "SATOM" } else { field(&f, "name").trim() }, "expires": (chrono::Utc::now() + chrono::Duration::minutes(10)).to_rfc3339()})).await?;
            audit::log(&st.db, Some(u.id), "user", "integration.pairing_inspected", "integration", &i.base_url, json!({"fingerprint": i.fingerprint, "scopes": i.identity["scopes"]})).await?;
            Ok(flash("/settings/integrations", "SATOM answered — review identity, certificate and scopes, then confirm"))
        }
        Err(e) => Ok(flash("/settings/integrations", &format!("pairing failed: {}", shown(&e)))),
    }
}

pub async fn satom_confirm(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let key = format!("pairing.{}", u.id);
    let Some(p) = setting(&st.db, &key).await else { return Ok(flash("/settings/integrations", "no pending pairing")); };
    sqlx::query("DELETE FROM settings WHERE key=$1").bind(&key).execute(&st.db).await?;
    if field(&f, "decision") != "confirm" { return Ok(flash("/settings/integrations", "pairing cancelled")); }
    let exp = p["expires"].as_str().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    if exp.map(|e| e < chrono::Utc::now()).unwrap_or(true) { return Ok(flash("/settings/integrations", "pairing request expired (10 min) — inspect again")); }
    let token = st.sbox.open_string(&base64::Engine::decode(&base64::engine::general_purpose::STANDARD, p["token_enc"].as_str().unwrap_or(""))?)?;
    // Re-verify the certificate between inspect and confirm.
    let live = crate::fortiweb::tls_fingerprint(p["host"].as_str().unwrap_or(""), satom::port_of(p["base_url"].as_str().unwrap_or(""))).await?;
    if live != p["fingerprint"].as_str().unwrap_or("") { return Ok(flash("/settings/integrations", "certificate changed since inspection — aborted")); }
    let insp = satom::Inspect { base_url: p["base_url"].as_str().unwrap_or("").into(), host: p["host"].as_str().unwrap_or("").into(), fingerprint: live, identity: p["identity"].clone() };
    satom::confirm(&st, &insp, &token, p["name"].as_str().unwrap_or("SATOM"), u.id).await?;
    Ok(flash("/settings/integrations", "connected — first inventory sync queued"))
}

const VEYRS_PAGE: &str = "/settings/integrations/veyrs";

/// Settings › Integrations › VEYRS: CVE source mode + VEYRS connection + recent CVE syncs.
pub async fn veyrs_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    let conn = list(&st.db, "SELECT id, name, base_url, remote_identity, state, enabled, last_ok_at, last_error, created_at FROM integrations WHERE kind='veyrs' AND enabled AND token_enc IS NOT NULL ORDER BY created_at DESC LIMIT 1").await?;
    let syncs = list(&st.db, "SELECT source, url, ok, started_at, finished_at, summary FROM source_syncs ORDER BY id DESC LIMIT 10").await?;
    let mut feeds = Vec::new();
    for (name, _, default) in crate::cve::FEEDS { feeds.push(json!({"name": name, "url": crate::cve::feed_url(&st, name).await, "default": default})); }
    render(&st, Some(&u), "settings/veyrs.html", json!({"section": "veyrs", "conn": conn.get(0), "source": crate::veyrs::source(&st).await, "feeds": feeds, "nvd_key_set": crate::cve::nvd_api_key(&st).await.is_some(), "syncs": syncs, "msg": q.get("msg")}))
}

pub async fn veyrs_connect(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    match crate::veyrs::connect(&st, field(&f, "url"), field(&f, "token").trim(), Some(u.id)).await {
        Ok(_) => Ok(flash(VEYRS_PAGE, "VEYRS connected — choose “Via VEYRS” under CVE source to let VEYRS collect for FORGE")),
        Err(e) => Ok(flash(VEYRS_PAGE, &format!("VEYRS connection failed: {}", shown(&e)))),
    }
}

pub async fn veyrs_source(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let new = field(&f, "source");
    if new != "direct" && new != "veyrs" { return Ok(flash(VEYRS_PAGE, "invalid CVE source")); }
    if new == "veyrs" && crate::veyrs::connection(&st).await?.is_none() { return Ok(flash(VEYRS_PAGE, "connect VEYRS first")); }
    let mut urls = json!({});
    if new == "direct" {
        // Empty field = official default. Validate all before saving any.
        let mut chosen = Vec::new();
        for (name, key, default) in crate::cve::FEEDS {
            let v = field(&f, &format!("{name}_url")).trim().trim_end_matches('/').to_string();
            let v = if v.is_empty() { default.to_string() } else { v };
            let ok = reqwest::Url::parse(&v).map(|x| x.scheme() == "https" && x.host_str().is_some()).unwrap_or(false);
            if !ok { return Ok(flash(VEYRS_PAGE, &format!("{} URL must be a full https:// URL", name.to_uppercase()))); }
            chosen.push((key, v));
        }
        // NVD API key: empty = keep the stored one, "clear" ticked = remove it.
        let k = field(&f, "nvd_api_key").trim().to_string();
        let clear = field(&f, "nvd_api_key_clear") == "1";
        if !k.is_empty() && !crate::cve::valid_nvd_key(&k) { return Ok(flash(VEYRS_PAGE, "NVD API key: expected the key NVD e-mailed you (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")); }
        for (key, v) in chosen { crate::state::set_setting(&st.db, key, json!(v)).await?; urls[key] = json!(v); }
        if !k.is_empty() {
            crate::state::set_setting(&st.db, crate::cve::NVD_KEY, json!(crate::directory::seal(&st, &k))).await?;
            urls["nvd_api_key"] = json!("set");
        } else if clear {
            crate::state::set_setting(&st.db, crate::cve::NVD_KEY, json!("")).await?;
            urls["nvd_api_key"] = json!("cleared");
        }
    }
    let old = crate::veyrs::source(&st).await;
    crate::state::set_setting(&st.db, crate::veyrs::SOURCE_KEY, json!(new)).await?;
    audit::log(&st.db, Some(u.id), "user", "cve.source.changed", "setting", crate::veyrs::SOURCE_KEY, json!({"from": old, "to": new, "urls": urls})).await?;
    jobs::enqueue_once(&st, "kev_sync", json!({})).await?;
    Ok(flash(VEYRS_PAGE, if new == "veyrs" { "CVE source: via VEYRS — sync queued" } else { "CVE source: direct feeds (CISA KEV, FIRST EPSS, NVD) — sync queued" }))
}

pub async fn integration_sync(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let id = uuid(&id)?;
    let kind: String = sqlx::query_scalar("SELECT kind FROM integrations WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "integration.sync_requested", "integration", &id.to_string(), json!({"kind": kind})).await?;
    if kind == "veyrs" { jobs::enqueue_once(&st, "kev_sync", json!({})).await?; return Ok(flash(VEYRS_PAGE, "CVE sync queued")); }
    jobs::enqueue(&st, "satom_sync", json!({"integration_id": id})).await?;
    Ok(flash("/settings/integrations", "sync queued"))
}

pub async fn integration_revoke(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let id = uuid(&id)?;
    let kind: String = sqlx::query_scalar("UPDATE integrations SET token_enc=NULL, enabled=false, state='disconnected' WHERE id=$1 RETURNING kind").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "integration.revoked", "integration", &id.to_string(), json!({"kind": kind})).await?;
    if kind == "veyrs" {
        if crate::veyrs::source(&st).await == "veyrs" {
            crate::state::set_setting(&st.db, crate::veyrs::SOURCE_KEY, json!("direct")).await?;
            audit::log(&st.db, Some(u.id), "user", "cve.source.changed", "setting", crate::veyrs::SOURCE_KEY, json!({"from": "veyrs", "to": "direct", "reason": "veyrs disconnected"})).await?;
        }
        return Ok(flash(VEYRS_PAGE, "VEYRS disconnected and key erased in FORGE; CVE source is direct feeds. Also revoke the key in VEYRS (Administration → API keys)."));
    }
    Ok(flash("/settings/integrations", "disconnected and token erased in FORGE. Also revoke the token in SATOM (Settings → API tokens): SATOM has no revocation API."))
}

// ------------------------------------------------------- audit/jobs/admin ---

/// Settings › System › Audit trail (admin level).
pub async fn audit(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    let filter = field(&q, "q").to_string();
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT a.id, a.at, a.actor_kind, u.username, a.action, a.target_type, a.target_id, a.detail FROM audit_log a LEFT JOIN users u ON u.id=a.actor_user_id
        WHERE ($1='' OR a.action ILIKE '%'||$1||'%' OR a.target_id ILIKE '%'||$1||'%' OR u.username ILIKE '%'||$1||'%') ORDER BY a.id DESC LIMIT 300"))
        .bind(&filter).fetch_one(&st.db).await?;
    render(&st, Some(&u), "audit.html", json!({"section": "audit", "rows": rows, "q": filter, "chain": crate::audit::verify(&st.db).await?}))
}

pub async fn jobs(State(st): State<AppState>, jar: CookieJar) -> R {
    let u = auth::require(&st, &jar).await?;
    // What a job carries and why it failed can name devices and people: administrators only.
    let cols = if u.is_admin() { "payload, last_error" } else { "NULL AS payload, NULL AS last_error" };
    let rows = list(&st.db, &format!("SELECT id, kind, status, attempts, max_attempts, run_after, created_at, updated_at, {cols} FROM jobs ORDER BY id DESC LIMIT 200")).await?;
    render(&st, Some(&u), "jobs.html", json!({"rows": rows}))
}

/// Profile (every user): my password and my API tokens.
pub async fn account(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    account_view(st, jar, q.get("msg").cloned(), None).await
}

/// `new_token` comes only from token_add's own response: a query string could make the page "show" any text as a token.
async fn account_view(st: AppState, jar: CookieJar, msg: Option<String>, new_token: Option<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let tokens: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT t.id, t.name, t.scopes, t.created_at, t.last_used_at, t.revoked_at, t.expires_at, t.expires_at < now() AS expired, u.username FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.user_id=$1 ORDER BY t.created_at DESC"))
        .bind(u.id).fetch_one(&st.db).await?;
    let perms: Vec<Value> = u.perms.iter().map(|k| json!({"key": k, "label": forge_core::access::get(k).map(|p| p.label).unwrap_or("")})).collect();
    let (enabled, enc, hosts, source, changed): (bool, Option<Vec<u8>>, Vec<String>, String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as("SELECT totp_enabled, totp_secret_enc, trusted_hosts, auth_source, password_changed_at FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    let pol = crate::policy::load(&st.db).await;
    let expires = changed.filter(|_| pol.max_age_days > 0).map(|c| c + chrono::Duration::days(pol.max_age_days));
    let pw = json!({"expires": expires.map(|e| e.format("%Y-%m-%d").to_string()), "warn": expires.is_some_and(|e| e < chrono::Utc::now() + chrono::Duration::days(pol.warn_days))});
    // Setup in progress: secret stored but not confirmed yet -> show QR + key.
    let setup = match (&enc, enabled) {
        (Some(e), false) => st.sbox.open(e).ok().map(|k| { let uri = crate::mfa::otpauth_uri(&u.username, &k); json!({"key": crate::mfa::base32(&k), "qr": crate::mfa::qr_svg(&uri)}) }),
        _ => None,
    };
    render(&st, Some(&u), "account.html", json!({"tokens": tokens, "perms": perms, "msg": msg, "new_token": new_token,
        "mfa": {"enabled": enabled, "setup": setup}, "trusted_hosts": hosts, "auth_source": source, "auth_label": crate::directory::label(&source), "rules": pol.describe(), "pw": pw}))
}

pub async fn mfa_setup(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    if u.via_token { return Err(AppError::forbidden("browser session only")); }
    let n = sqlx::query("UPDATE users SET totp_secret_enc=$2 WHERE id=$1 AND NOT totp_enabled").bind(u.id).bind(st.sbox.seal(&crate::mfa::new_secret())).execute(&st.db).await?.rows_affected();
    if n == 0 { return Ok(flash("/account#2fa", "two-factor authentication is already on")); }
    audit::log(&st.db, Some(u.id), "user", "auth.2fa_setup_started", "user", &u.username, json!({})).await?;
    Ok(to("/account#2fa"))
}

pub async fn mfa_enable(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let (enabled, enc): (bool, Option<Vec<u8>>) = sqlx::query_as("SELECT totp_enabled, totp_secret_enc FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    let (false, Some(enc)) = (enabled, enc) else { return Ok(flash("/account#2fa", "start the setup first")) };
    let key = st.sbox.open(&enc)?;
    let Some(step) = crate::mfa::verify(&key, field(&f, "code"), chrono::Utc::now().timestamp() as u64, 0) else {
        return Ok(flash("/account#2fa", "that code does not match — check the phone's clock and try the current code"));
    };
    sqlx::query("UPDATE users SET totp_enabled=true, totp_last_step=$2 WHERE id=$1").bind(u.id).bind(step).execute(&st.db).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND id <> $2").bind(u.id).bind(auth::sha256(jar.get(auth::COOKIE).map(|c| c.value()).unwrap_or(""))).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "auth.2fa_enabled", "user", &u.username, json!({})).await?;
    Ok(flash("/account#2fa", "two-factor authentication is on; your other sessions were ended"))
}

pub async fn mfa_disable(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let (hash, enabled, enc, last, source): (String, bool, Option<Vec<u8>>, i64, String) = sqlx::query_as("SELECT password_hash, totp_enabled, totp_secret_enc, totp_last_step, auth_source FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    if !enabled {
        // cancelling an unconfirmed setup needs nothing more than the session
        sqlx::query("UPDATE users SET totp_secret_enc=NULL WHERE id=$1 AND NOT totp_enabled").bind(u.id).execute(&st.db).await?;
        return Ok(flash("/account#2fa", "setup cancelled"));
    }
    // Local accounts confirm with the password AND a code; directory accounts have no local password: the code alone.
    if source == "local" && !auth::verify_password(&hash, field(&f, "current")) { return Ok(flash("/account#2fa", "current password is wrong")); }
    let key = enc.and_then(|e| st.sbox.open(&e).ok()).unwrap_or_default();
    if crate::mfa::verify(&key, field(&f, "code"), chrono::Utc::now().timestamp() as u64, last).is_none() { return Ok(flash("/account#2fa", "wrong or already used code")); }
    sqlx::query("UPDATE users SET totp_enabled=false, totp_secret_enc=NULL, totp_last_step=0 WHERE id=$1").bind(u.id).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "auth.2fa_disabled", "user", &u.username, json!({})).await?;
    Ok(flash("/account#2fa", "two-factor authentication is off"))
}

pub async fn token_add(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let name = field(&f, "name").trim();
    if name.is_empty() { return Ok(flash("/account", "token name required")); }
    let write = field(&f, "write") == "on" && !u.perms.is_empty();
    let days: i64 = field(&f, "days").trim().parse().unwrap_or(auth::KEY_DEFAULT_DAYS);
    if !(1..=auth::KEY_MAX_DAYS).contains(&days) { return Ok(flash("/account", &format!("expiry must be 1 to {} days", auth::KEY_MAX_DAYS))); }
    let tok = auth::create_token(&st, u.id, name, write, days).await?;
    audit::log(&st.db, Some(u.id), "user", "api_token.create", "api_token", name, json!({"write": write, "expires_in_days": days})).await?;
    // Shown in this response only: a token in a redirect URL lands in proxy logs and history (SEC finding).
    account_view(st, jar, None, Some(tok)).await
}

pub async fn token_revoke(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let n = sqlx::query("UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL AND (user_id=$2 OR $3)").bind(&id).bind(u.id).bind(u.is_admin()).execute(&st.db).await?.rows_affected();
    audit::log(&st.db, Some(u.id), "user", "api_token.revoke", "api_token", &id, json!({"affected": n})).await?;
    let back = if field(&f, "back") == "/settings/tokens" && u.is_admin() { "/settings/tokens" } else { "/account" };
    Ok(flash(back, "token revoked"))
}

// ------------------------------------------------------------------- docs ---

pub async fn doc(State(st): State<AppState>, jar: CookieJar, Path(slug): Path<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let slug = slug.trim_end_matches(".md").to_string();   // links written for GitHub
    if !docs::safe_slug(&slug) { return Err(AppError::not_found()); }
    let path = if slug == "CHANGELOG" { st.cfg.repo_dir.join("CHANGELOG.md") } else { st.cfg.docs_dir.join(format!("{slug}.md")) };
    let md = std::fs::read_to_string(path).map_err(|_| AppError::not_found())?;
    let title = md.lines().find(|l| l.starts_with("# ")).map(|l| l[2..].to_string()).unwrap_or(slug.clone());
    let toc: Vec<Value> = md.lines().filter(|l| l.starts_with("## ")).map(|l| { let t = l[3..].trim().replace('`', ""); json!({"text": t, "id": docs::slugify(&t)}) }).collect();
    render(&st, Some(&u), "doc.html", json!({"dsec": slug, "slug": slug, "title": title, "html": docs::render_markdown(&md), "toc": toc, "all": docs::list_docs(&st.cfg.docs_dir)}))
}

pub async fn docs_ref(State(st): State<AppState>, jar: CookieJar, Path(kind): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let filter = field(&q, "q").to_lowercase();
    let root = &st.cfg.repo_dir;
    let (title, rows): (&str, Vec<Value>) = match kind.as_str() {
        "code" => ("Code reference — every fn/struct/enum/trait/const with file:line and textual call sites", docs::symbols(root)),
        "endpoints" => ("Endpoint inventory — generated from the router source", docs::endpoints(root)),
        "tests" => ("Test inventory — every #[test] / #[tokio::test]", docs::tests(root)),
        "schema" => {
            let v: Value = list(&st.db, "SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, c.column_default,
                (SELECT ccu.table_name||'.'||ccu.column_name FROM information_schema.key_column_usage k JOIN information_schema.referential_constraints rc ON rc.constraint_name=k.constraint_name
                 JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name=rc.unique_constraint_name WHERE k.table_name=c.table_name AND k.column_name=c.column_name LIMIT 1) AS references
                FROM information_schema.columns c WHERE c.table_schema='public' ORDER BY c.table_name, c.ordinal_position").await?;
            ("Database schema — live from information_schema", v.as_array().cloned().unwrap_or_default())
        }
        _ => return Err(AppError::not_found()),
    };
    let rows: Vec<Value> = if filter.is_empty() { rows } else { rows.into_iter().filter(|r| r.to_string().to_lowercase().contains(&filter)).collect() };
    let n = rows.len();
    render(&st, Some(&u), "docs_ref.html", json!({"kind": kind, "title": title, "rows": rows, "q": filter, "n": n}))
}
