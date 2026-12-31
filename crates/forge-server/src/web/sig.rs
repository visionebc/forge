use crate::auth::{self, User};
use crate::state::{shown, field, flash, list, render, set_setting, to, uuid, AppError, AppState, Form, R};
use crate::{audit, jobs, lab, packages};
use anyhow::{bail, Context};
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use forge_core::adapters;
use forge_core::capability::{Engine, Profile};
use forge_core::controls::{self, Control};
use forge_core::lifecycle::{self, State as LState};
use forge_core::signature::Signature;
use serde_json::{json, Value};
use uuid::Uuid;

async fn post_guard(st: &AppState, jar: &CookieJar, f: &Form) -> Result<User, AppError> {
    let u = auth::require(st, jar).await?;
    u.check_csrf(field(f, "csrf"))?;
    Ok(u)
}

pub const EXAMPLE: &str = r#"{
  "schema": "forge.signature/1",
  "name": "Example: path traversal in file parameter",
  "description": "Blocks ../ sequences in the 'file' argument after URL decoding.",
  "severity": "high",
  "action": "block",
  "conditions": [
    {"target": "args_values", "operator": "rx", "value": "(?:\\.\\./|\\.\\.\\\\)", "transforms": ["url_decode"], "case_insensitive": false}
  ],
  "references": ["CWE-22"],
  "false_positive_notes": "Legitimate values never contain ../ ; relative links in prose are not sent as arguments."
}"#;

fn slug_ok(s: &str) -> bool {
    (3..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The document in its normal form, or every problem it has. Both schemas: signature and device control.
fn checked(doc: &Value) -> anyhow::Result<Value> {
    controls::check_doc(doc).map_err(|e| anyhow::anyhow!("document invalid: {}", e.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join("; ")))
}

pub async fn create_signature(st: &AppState, slug: &str, doc: Value, u: &User, kind: &str, ai_task: Option<Uuid>, case: Option<Uuid>, state: &str) -> anyhow::Result<Uuid> {
    if !slug_ok(slug) { bail!("slug must be 3-40 chars of a-z, 0-9, -"); }
    let doc = checked(&doc)?;
    let id = Uuid::new_v4();
    let mut tx = st.db.begin().await?;
    sqlx::query("INSERT INTO signatures(id,slug,state,research_case_id,created_by) VALUES($1,$2,$3,$4,$5)").bind(id).bind(slug).bind(state).bind(case).bind(u.id)
        .execute(&mut *tx).await.context("slug already exists?")?;
    sqlx::query("INSERT INTO signature_versions(signature_id,version,doc,author_id,author_kind,ai_task_id,change_note) VALUES($1,1,$2,$3,$4,$5,'initial version')")
        .bind(id).bind(&doc).bind(u.id).bind(kind).bind(ai_task).execute(&mut *tx).await?;
    tx.commit().await?;
    audit::log(&st.db, Some(u.id), "user", "signature.create", "signature", &id.to_string(), json!({"slug": slug, "author_kind": kind, "ai_task": ai_task})).await?;
    Ok(id)
}

/// New version = new draft. Earlier validation/approval stays attached to the old version.
pub async fn new_version(st: &AppState, sid: Uuid, doc: Value, u: &User, kind: &str, ai_task: Option<Uuid>, note: &str) -> anyhow::Result<i32> {
    let doc = checked(&doc)?;
    // Lock the row for the whole transaction: a SELECT ... FOR UPDATE on the pool releases the lock at once (SEC-016).
    let mut tx = st.db.begin().await?;
    let (state, cur): (String, i32) = sqlx::query_as("SELECT state, current_version FROM signatures WHERE id=$1 FOR UPDATE").bind(sid).fetch_one(&mut *tx).await?;
    let from = LState::parse(&state).context("bad state")?;
    if !lifecycle::can_edit(from) { bail!("revoked signatures are frozen"); }
    let v = cur + 1;
    sqlx::query("INSERT INTO signature_versions(signature_id,version,doc,author_id,author_kind,ai_task_id,change_note) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(sid).bind(v).bind(&doc).bind(u.id).bind(kind).bind(ai_task).bind(note).execute(&mut *tx).await?;
    sqlx::query("UPDATE signatures SET current_version=$2, state='draft', updated_at=now() WHERE id=$1").bind(sid).bind(v).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO signature_transitions(signature_id,version,from_state,to_state,actor_id,actor_kind,reason) VALUES($1,$2,$3,'draft',$4,'user',$5)")
        .bind(sid).bind(v).bind(&state).bind(u.id).bind(format!("new version {v}: {note}")).execute(&mut *tx).await?;
    tx.commit().await?;
    audit::log(&st.db, Some(u.id), "user", "signature.new_version", "signature", &sid.to_string(), json!({"version": v, "author_kind": kind})).await?;
    Ok(v)
}

pub async fn list_page(st: &AppState) -> Result<Value, AppError> {
    list(&st.db, "SELECT s.id, s.slug, s.state, s.current_version, s.rule_id, s.updated_at, v.doc->>'name' AS name, v.doc->>'severity' AS severity, coalesce(v.doc->>'product','canonical') AS product, coalesce(v.doc->>'kind','') AS control, v.author_kind,
        (SELECT status FROM validation_runs r WHERE r.signature_id=s.id AND r.version=s.current_version ORDER BY created_at DESC LIMIT 1) AS last_run
        FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version ORDER BY s.updated_at DESC").await
}

pub async fn list_sigs(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list_page(&st).await?;
    render(&st, Some(&u), "signatures.html", json!({"rows": rows, "msg": q.get("msg"), "states": LState::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>()}))
}

pub async fn new_form(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let cases = list(&st.db, "SELECT id, title FROM research_cases WHERE status<>'closed' ORDER BY updated_at DESC").await?;
    // /controls and a CVE page open the form with a control's draft.
    let draft = crate::controls::draft(field(&q, "kind"), field(&q, "cve"));
    let (example, fields, control) = match draft {
        Some((d, f, k)) => (serde_json::to_string_pretty(&d)?, json!(f), k),
        None => (EXAMPLE.to_string(), json!([]), Value::Null),
    };
    render(&st, Some(&u), "signature_new.html", json!({"example": example, "fields": fields, "control": control, "cases": cases, "msg": q.get("msg"), "case": q.get("case")}))
}

pub async fn create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.edit")?;
    let doc: Value = match serde_json::from_str(field(&f, "doc")) { Ok(v) => v, Err(e) => return Ok(flash("/signatures/new", &format!("JSON error: {e}"))) };
    let case = Uuid::parse_str(field(&f, "case_id")).ok();
    match create_signature(&st, field(&f, "slug").trim(), doc, &u, "human", None, case, "draft").await {
        Ok(id) => Ok(to(&format!("/signatures/{id}"))),
        Err(e) => Ok(flash("/signatures/new", &shown(&e))),
    }
}

fn allowed_transitions(from: LState, u: &User, is_author: bool) -> Vec<&'static str> {
    LState::ALL.iter().filter(|t| lifecycle::check(from, **t, Some(u.actor()), is_author).is_ok()).map(|t| t.as_str()).collect()
}

pub async fn detail(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let s: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT s.*, u.username AS creator, rc.title AS case_title FROM signatures s LEFT JOIN users u ON u.id=s.created_by LEFT JOIN research_cases rc ON rc.id=s.research_case_id WHERE s.id=$1"))
        .bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let ver = s["current_version"].as_i64().unwrap_or(1) as i32;
    let cur: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT v.*, u.username AS author FROM signature_versions v LEFT JOIN users u ON u.id=v.author_id WHERE v.signature_id=$1 AND v.version=$2"))
        .bind(id).bind(ver).fetch_one(&st.db).await?;
    let versions: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT v.version, v.author_kind, v.change_note, v.created_at, u.username FROM signature_versions v LEFT JOIN users u ON u.id=v.author_id WHERE v.signature_id=$1 ORDER BY v.version DESC")).bind(id).fetch_one(&st.db).await?;
    let transitions: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT t.*, u.username FROM signature_transitions t LEFT JOIN users u ON u.id=t.actor_id WHERE t.signature_id=$1 ORDER BY t.id DESC LIMIT 30")).bind(id).fetch_one(&st.db).await?;
    let runs: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, version, engine, status, summary, error, created_at, finished_at FROM validation_runs WHERE signature_id=$1 ORDER BY created_at DESC LIMIT 20")).bind(id).fetch_one(&st.db).await?;
    let cases: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, name, kind, method, path, query, body, headers, expect_block, repeat, author_kind FROM test_cases WHERE signature_id=$1 ORDER BY expect_block DESC, name")).bind(id).fetch_one(&st.db).await?;
    let reviews: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT r.version, r.decision, r.comment, r.at, u.username FROM reviews r JOIN users u ON u.id=r.reviewer_id WHERE r.signature_id=$1 ORDER BY r.at DESC")).bind(id).fetch_one(&st.db).await?;
    let compat: Value = sqlx::query_scalar(&crate::state::list_sql("SELECT version, engine, firmware, check_kind, ok, detail, at FROM compat_results WHERE signature_id=$1 ORDER BY at DESC LIMIT 10")).bind(id).fetch_one(&st.db).await?;
    let baseline_n: i64 = sqlx::query_scalar("SELECT count(*) FROM test_cases WHERE corpus='benign-baseline'").fetch_one(&st.db).await?;
    let mut renderings = Vec::new();
    let mut issues = Vec::new();
    let slug = s["slug"].as_str().unwrap_or_default();
    let mut control = Value::Null;
    if controls::is_control(&cur["doc"]) {
        match Control::from_json(&cur["doc"]) {
            Ok(c) => {
                renderings = crate::controls::renderings(&st, &c, id, ver, slug, s["rule_id"].as_i64().unwrap_or(0) as i32).await?;
                control = controls::kind(&c.kind).map(crate::controls::view).unwrap_or_default();
                control["needs"] = json!(c.needs());
            }
            Err(e) => issues = e.iter().map(|i| format!("{}: {}", i.path, i.message)).collect(),
        }
    } else { match Signature::from_json(&cur["doc"]) {
        Ok(sig) => {
            let rid = s["rule_id"].as_i64().unwrap_or(0) as u32;
            for e in [Engine::Modsecurity, Engine::Coraza] { renderings.push(serde_json::to_value(adapters::seclang(&sig, e, rid, &format!("forge/{slug}/v{ver}")))?); }
            let profiles: Vec<Value> = sqlx::query_scalar("SELECT profile FROM capability_profiles WHERE engine='fortiweb' ORDER BY source_kind='builtin', measured_at DESC").fetch_all(&st.db).await?;
            for p in profiles {
                if let Ok(p) = serde_json::from_value::<Profile>(p) {
                    renderings.push(serde_json::to_value(adapters::fortiweb(&sig, &format!("forge-{}", slug.chars().take(28).collect::<String>()), &p))?);
                }
            }
            renderings.extend(crate::controls::fortigate_renderings(&st, &sig, slug, s["rule_id"].as_i64().unwrap_or(0) as i32).await?);
        }
        Err(e) => issues = e.iter().map(|i| format!("{}: {}", i.path, i.message)).collect(),
    } }
    let state = LState::parse(s["state"].as_str().unwrap_or("draft")).unwrap_or(LState::Draft);
    let is_author = cur["author_id"].as_str() == Some(&u.id.to_string());
    let tasks = crate::web::pages::ai_tasks_for(&st, "signature", &id.to_string()).await?;
    let doc_pretty = serde_json::to_string_pretty(&cur["doc"]).unwrap_or_default();
    render(&st, Some(&u), "signature.html", json!({"s": s, "cur": cur, "doc_pretty": doc_pretty, "versions": versions, "transitions": transitions, "runs": runs, "cases": cases,
        "reviews": reviews, "compat": compat, "renderings": renderings, "control": control, "issues": issues, "allowed": allowed_transitions(state, &u, is_author), "is_author": is_author,
        "baseline_n": baseline_n, "tasks": tasks, "agents": crate::web::pages::agent_list(), "msg": q.get("msg")}))
}

pub async fn edit(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.edit")?;
    let id = uuid(&id)?;
    let back = format!("/signatures/{id}");
    let doc: Value = match serde_json::from_str(field(&f, "doc")) { Ok(v) => v, Err(e) => return Ok(flash(&back, &format!("JSON error: {e}"))) };
    match new_version(&st, id, doc, &u, "human", None, field(&f, "note").trim()).await {
        Ok(v) => Ok(flash(&back, &format!("version {v} saved as draft"))),
        Err(e) => Ok(flash(&back, &shown(&e))),
    }
}

const CHANGED: &str = "somebody changed this signature while you were looking at it: reload the page";

/// Moves a signature only if it is still in the state and version that were checked.
async fn move_state(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, id: Uuid, version: i32, from: &str, to: LState) -> Result<bool, AppError> {
    Ok(sqlx::query("UPDATE signatures SET state=$4, updated_at=now() WHERE id=$1 AND current_version=$2 AND state=$3")
        .bind(id).bind(version).bind(from).bind(to.as_str()).execute(&mut **tx).await?.rows_affected() == 1)
}

pub async fn transition(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let id = uuid(&id)?;
    let back = format!("/signatures/{id}");
    let to_s = LState::parse(field(&f, "to")).ok_or_else(|| AppError::bad("bad state"))?;
    let (state, ver, author): (String, i32, Option<Uuid>) = sqlx::query_as("SELECT s.state, s.current_version, v.author_id FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
        .bind(id).fetch_one(&st.db).await?;
    let from = LState::parse(&state).unwrap_or(LState::Draft);
    if to_s == LState::Approved { return Ok(flash(&back, "approval is done through the review form")); }
    if let Err(m) = lifecycle::check(from, to_s, Some(u.actor()), author == Some(u.id)) { return Ok(flash(&back, &m)); }
    if to_s == LState::PendingApproval {
        let passed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM validation_runs WHERE signature_id=$1 AND version=$2 AND status='passed')").bind(id).bind(ver).fetch_one(&st.db).await?;
        if !passed { return Ok(flash(&back, "release gate: the current version needs a passed validation run first")); }
    }
    let mut tx = st.db.begin().await?;
    if !move_state(&mut tx, id, ver, &state, to_s).await? { return Ok(flash(&back, CHANGED)); }
    sqlx::query("INSERT INTO signature_transitions(signature_id,version,from_state,to_state,actor_id,actor_kind,reason) VALUES($1,$2,$3,$4,$5,'user',$6)")
        .bind(id).bind(ver).bind(from.as_str()).bind(to_s.as_str()).bind(u.id).bind(field(&f, "reason")).execute(&mut *tx).await?;
    tx.commit().await?;
    audit::log(&st.db, Some(u.id), "user", "signature.transition", "signature", &id.to_string(), json!({"from": from.as_str(), "to": to_s.as_str(), "version": ver})).await?;
    Ok(flash(&back, &format!("{} → {}", from.as_str(), to_s.as_str())))
}

pub async fn review(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.review")?;
    let id = uuid(&id)?;
    let back = format!("/signatures/{id}");
    let decision = field(&f, "decision");
    let (state, ver, author): (String, i32, Option<Uuid>) = sqlx::query_as("SELECT s.state, s.current_version, v.author_id FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
        .bind(id).fetch_one(&st.db).await?;
    let from = LState::parse(&state).unwrap_or(LState::Draft);
    let to_s = match decision { "approve" => LState::Approved, "reject" => LState::Draft, _ => return Err(AppError::bad("bad decision")) };
    if let Err(m) = lifecycle::check(from, to_s, Some(u.actor()), author == Some(u.id)) { return Ok(flash(&back, &m)); }
    if decision == "reject" && field(&f, "comment").trim().len() < 5 { return Ok(flash(&back, "a rejection needs a comment")); }
    let mut tx = st.db.begin().await?;
    if !move_state(&mut tx, id, ver, &state, to_s).await? { return Ok(flash(&back, CHANGED)); }
    sqlx::query("INSERT INTO reviews(id,signature_id,version,reviewer_id,decision,comment) VALUES($1,$2,$3,$4,$5,$6)").bind(Uuid::new_v4()).bind(id).bind(ver).bind(u.id).bind(decision).bind(field(&f, "comment")).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO signature_transitions(signature_id,version,from_state,to_state,actor_id,actor_kind,reason) VALUES($1,$2,$3,$4,$5,'user',$6)")
        .bind(id).bind(ver).bind(from.as_str()).bind(to_s.as_str()).bind(u.id).bind(format!("review: {decision}")).execute(&mut *tx).await?;
    tx.commit().await?;
    audit::log(&st.db, Some(u.id), "user", "signature.review", "signature", &id.to_string(), json!({"decision": decision, "version": ver})).await?;
    Ok(flash(&back, &format!("review recorded: {decision}")))
}

pub async fn validate(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.validate")?;
    let id = uuid(&id)?;
    let (ver, product): (i32, Option<String>) = sqlx::query_as("SELECT s.current_version, CASE WHEN v.doc->>'schema'=$2 THEN v.doc->>'product' END FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
        .bind(id).bind(controls::SCHEMA_VERSION).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    if let Some(p) = product {
        let rid = crate::controls::request(&st, id, ver, &p, u.id).await?;
        audit::log(&st.db, Some(u.id), "user", "validation.request", "validation_run", &rid.to_string(), json!({"signature": id, "engine": p})).await?;
        return Ok(to(&format!("/runs/{rid}")));
    }
    let engine = Engine::parse(field(&f, "engine")).filter(|e| matches!(e, Engine::Modsecurity | Engine::Coraza)).ok_or_else(|| AppError::bad("engine must be modsecurity or coraza"))?;
    let rid = lab::request(&st, id, engine, u.id).await?;
    audit::log(&st.db, Some(u.id), "user", "validation.request", "validation_run", &rid.to_string(), json!({"signature": id, "engine": engine.as_str()})).await?;
    Ok(to(&format!("/runs/{rid}")))
}

pub async fn push_test(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.validate")?;
    let id = uuid(&id)?;
    jobs::enqueue(&st, "fortiweb_push_test", json!({"signature_id": id})).await?;
    audit::log(&st.db, Some(u.id), "user", "fortiweb.push_test.request", "signature", &id.to_string(), json!({})).await?;
    Ok(flash(&format!("/signatures/{id}"), "lab FortiWeb test queued (result appears under Compatibility)"))
}

pub async fn add_case(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.edit")?;
    let id = uuid(&id)?;
    let back = format!("/signatures/{id}");
    let kind = field(&f, "kind");
    let method = field(&f, "method").to_uppercase();
    let path = field(&f, "path");
    if !["positive", "negative", "evasion", "regression"].contains(&kind) || !path.starts_with('/') || method.len() < 3 || field(&f, "name").trim().is_empty() {
        return Ok(flash(&back, "name, kind, method and a path starting with / are required"));
    }
    if method == "RAW" && !hex::decode(field(&f, "body").split_whitespace().collect::<String>()).is_ok_and(|b| !b.is_empty()) { return Ok(flash(&back, "a RAW case is one packet: its bytes in hexadecimal go in the body")); }
    let headers: Value = if field(&f, "headers").trim().is_empty() { json!({}) } else {
        match serde_json::from_str::<Value>(field(&f, "headers")) { Ok(v) if v.is_object() => v, _ => return Ok(flash(&back, "headers must be a JSON object")) }
    };
    let expect = match field(&f, "expect_block") { "1" => true, "0" => false, _ => kind != "negative" };
    let repeat = match field(&f, "repeat").trim() { "" => 1, n => match n.parse::<i32>() { Ok(n) if (1..=100).contains(&n) => n, _ => return Ok(flash(&back, "repeat is a number from 1 to 100")) } };
    sqlx::query("INSERT INTO test_cases(id,signature_id,name,kind,method,path,query,headers,body,expect_block,created_by,repeat) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(Uuid::new_v4()).bind(id).bind(field(&f, "name").trim()).bind(kind).bind(&method).bind(path).bind(field(&f, "query").trim_start_matches('?')).bind(headers).bind(field(&f, "body")).bind(expect).bind(u.id).bind(repeat)
        .execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "test_case.add", "signature", &id.to_string(), json!({"name": field(&f, "name"), "kind": kind})).await?;
    Ok(flash(&back, "test case added"))
}

pub async fn delete_case(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("signatures.edit")?;
    let id = uuid(&id)?;
    let sig: Option<Option<Uuid>> = sqlx::query_scalar("DELETE FROM test_cases WHERE id=$1 AND corpus <> 'benign-baseline' RETURNING signature_id").bind(id).fetch_optional(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "test_case.delete", "test_case", &id.to_string(), json!({})).await?;
    Ok(match sig.flatten() { Some(s) => flash(&format!("/signatures/{s}"), "test case deleted"), None => to("/corpus") })
}

pub async fn render_rule(State(st): State<AppState>, jar: CookieJar, Path((id, engine)): Path<(String, String)>) -> R {
    let _u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let (doc, slug, ver, rid): (Value, String, i32, i32) = sqlx::query_as("SELECT v.doc, s.slug, s.current_version, s.rule_id FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
        .bind(id).fetch_one(&st.db).await?;
    if controls::is_control(&doc) {
        // Its text for one firmware: /render/<version>, the CLI an operator pastes.
        let c = Control::from_json(&doc).map_err(|_| AppError::bad("invalid control"))?;
        let r = c.render(&slug, rid, &engine, &st.cfg.base_url);
        if !r.exportable() { return Err(AppError::bad(format!("not exportable: {}", r.unsupported.join("; ")))); }
        let body = format!("# FORGE {slug} v{ver} — {} {engine} (only APPROVED/PUBLISHED versions are for production)\n{}", c.product, r.text);
        return Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"forge-control.txt\"")], body).into_response());
    }
    let sig = Signature::from_json(&doc).map_err(|_| AppError::bad("invalid signature"))?;
    let e = Engine::parse(&engine).filter(|e| matches!(e, Engine::Modsecurity | Engine::Coraza)).ok_or_else(AppError::not_found)?;
    let r = adapters::seclang(&sig, e, rid as u32, &format!("forge/{slug}/v{ver}"));
    if !r.exportable() { return Err(AppError::bad(format!("not exportable: {}", r.unsupported.join("; ")))); }
    let body = format!("# FORGE {slug} v{ver} — {} (state: see FORGE; only APPROVED/PUBLISHED versions are for production)\n{}", e.as_str(), r.text);
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"forge-rule.conf\"")], body).into_response())
}

pub async fn corpus(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let f = json!({"corpus": field(&q, "f_corpus"), "sig": field(&q, "f_sig"), "name": field(&q, "f_name"), "kind": field(&q, "f_kind"),
        "req": field(&q, "f_req"), "expect": field(&q, "f_expect"), "author": field(&q, "f_author")});
    let sql = "SELECT t.id, t.corpus, t.name, t.kind, t.method, t.path, t.query, t.body, t.expect_block, t.author_kind, s.slug, s.id AS sig_id FROM test_cases t LEFT JOIN signatures s ON s.id=t.signature_id
        WHERE ($1->>'corpus' = '' OR t.corpus = $1->>'corpus')
        AND ($1->>'sig' = '' OR ($1->>'sig' = '-' AND s.slug IS NULL) OR s.slug = $1->>'sig')
        AND ($1->>'name' = '' OR t.name ILIKE '%'||($1->>'name')||'%')
        AND ($1->>'kind' = '' OR t.kind = $1->>'kind')
        AND ($1->>'req' = '' OR concat_ws(' ', t.method, t.path, t.query, t.body) ILIKE '%'||($1->>'req')||'%')
        AND ($1->>'expect' = '' OR t.expect_block = ($1->>'expect' = 'block'))
        AND ($1->>'author' = '' OR t.author_kind = $1->>'author')
        ORDER BY t.corpus, s.slug NULLS FIRST, t.name";
    let rows: Value = sqlx::query_scalar(&crate::state::list_sql(sql)).bind(&f).fetch_one(&st.db).await?;
    let vals: Value = sqlx::query_scalar("SELECT json_build_object(
        'corpus', (SELECT coalesce(json_agg(DISTINCT corpus ORDER BY corpus), '[]') FROM test_cases),
        'kind', (SELECT coalesce(json_agg(DISTINCT kind ORDER BY kind), '[]') FROM test_cases),
        'author', (SELECT coalesce(json_agg(DISTINCT author_kind ORDER BY author_kind), '[]') FROM test_cases),
        'sig', (SELECT coalesce(json_agg(DISTINCT s.slug ORDER BY s.slug), '[]') FROM test_cases t JOIN signatures s ON s.id=t.signature_id))")
        .fetch_one(&st.db).await?;
    render(&st, Some(&u), "corpus.html", json!({"rows": rows, "qs": crate::state::keep_qs(&q), "q": q, "vals": vals}))
}

pub async fn run(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let r: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT r.*, s.slug, u.username FROM validation_runs r JOIN signatures s ON s.id=r.signature_id LEFT JOIN users u ON u.id=r.requested_by WHERE r.id=$1"))
        .bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    render(&st, Some(&u), "run.html", json!({"r": r}))
}

// ------------------------------------------------------------ capabilities ---

pub async fn capabilities(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT id, engine, firmware, source_kind, provenance, measured_at, profile->'regex_max_len' AS regex_max_len, profile->'max_conditions' AS max_conditions, jsonb_array_length(evidence) AS evidence_n FROM capability_profiles ORDER BY engine, source_kind='builtin' DESC, measured_at DESC").await?;
    let labs = crate::fortiweb::lab_views(&st).await;
    let probe_jobs = list(&st.db, "SELECT id, status, attempts, last_error, updated_at FROM jobs WHERE kind='fortiweb_probe' ORDER BY id DESC LIMIT 5").await?;
    render(&st, Some(&u), "capabilities.html", json!({"rows": rows, "labs": labs, "probe_jobs": probe_jobs, "msg": q.get("msg")}))
}

pub async fn capability(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let p: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT * FROM capability_profiles WHERE id=$1")).bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let pretty = serde_json::to_string_pretty(&p["profile"]).unwrap_or_default();
    render(&st, Some(&u), "capability.html", json!({"p": p, "pretty": pretty}))
}

pub async fn probe(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("lab.probe")?;
    let r = jobs::enqueue_once(&st, "fortiweb_probe", json!({})).await?;
    audit::log(&st.db, Some(u.id), "user", "capability.probe.request", "lab", "fortiweb", json!({})).await?;
    Ok(flash("/capabilities", if r.is_some() { "probe queued: writes forge-probe-* objects on the LAB device and deletes them" } else { "a probe is already running" }))
}

pub async fn lab_config(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let host = field(&f, "host").trim().to_string();
    match configure_lab(&st, &host, field(&f, "username").trim(), field(&f, "password"), field(&f, "vdom"), field(&f, "url").trim(), field(&f, "bench").trim()).await {
        Ok(fp) => {
            audit::log(&st.db, Some(u.id), "user", "lab.fortiweb.configure", "lab", &host, json!({"fingerprint": fp})).await?;
            Ok(flash("/settings/lab", &format!("lab device saved; TLS fingerprint pinned: {fp}")))
        }
        Err(e) => Ok(flash("/settings/lab", &shown(&e))),
    }
}

/// Add or replace (same host) one lab FortiWeb; it is saved only after the device answered with these credentials.
pub async fn configure_lab(st: &AppState, host: &str, user: &str, pw: &str, vdom: &str, url: &str, bench: &str) -> anyhow::Result<String> {
    if user.is_empty() || pw.is_empty() { bail!("username and password are required"); }
    if url.is_empty() != bench.is_empty() { bail!("the bench needs both: its address and the name of its policy"); }
    if !url.is_empty() && !(url.starts_with("http://") || url.starts_with("https://")) { bail!("the bench address starts with http:// or https://"); }
    if !bench.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) { bail!("bench policy name: letters, digits, - _ ."); }
    let fp = crate::fortiweb::tls_fingerprint(host, 443).await?;
    let mut cfg = json!({"host": host, "username": user, "vdom": if vdom.is_empty() { "root" } else { vdom }, "url": url, "bench": bench,
        "password_enc": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, st.sbox.seal(pw.as_bytes())), "fingerprint": fp, "configured_at": chrono::Utc::now().to_rfc3339()});
    cfg["firmware"] = json!(crate::fortiweb::Lab::open(st, &cfg).await?.firmware().await.context("credentials rejected or REST API unreachable")?);
    let mut all: Vec<Value> = crate::fortiweb::lab_configs(st).await.into_iter().filter(|l| l["host"] != json!(host)).collect();
    all.push(cfg);
    set_setting(&st.db, "lab.fortiweb", json!(all)).await?;
    Ok(fp)
}

// ----------------------------------------------------------------- packages ---

pub async fn packages(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    let rows = list(&st.db, "SELECT p.id, p.name, p.version, p.sha256, p.key_id, p.created_at, p.revoked_at, p.revoked_reason, u.username, jsonb_array_length(p.envelope->'manifest'->'signatures') AS n FROM packages p LEFT JOIN users u ON u.id=p.created_by ORDER BY p.created_at DESC").await?;
    let approved = list(&st.db, "SELECT s.id, s.slug, s.current_version, v.doc->>'name' AS name, s.state FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.state IN ('approved','published') ORDER BY s.slug").await?;
    render(&st, Some(&u), "packages.html", json!({"rows": rows, "approved": approved, "msg": q.get("msg"), "verify": q.get("verify")}))
}

pub async fn package_build(State(st): State<AppState>, jar: CookieJar, body: String) -> R {
    // Multiple checkboxes with the same name: parse the urlencoded body manually.
    let pairs: Vec<(String, String)> = body.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (dec(k), dec(v))).collect();
    let f: Form = pairs.iter().cloned().collect();
    let u = post_guard(&st, &jar, &f).await?;
    u.need("packages.manage")?;
    let ids: Vec<Uuid> = pairs.iter().filter(|(k, _)| k == "sig").filter_map(|(_, v)| Uuid::parse_str(v).ok()).collect();
    let name = field(&f, "name").trim();
    let version = field(&f, "version").trim();
    if name.is_empty() || version.is_empty() { return Ok(flash("/packages", "name and version are required")); }
    match packages::build(&st, name, version, &ids, u.id, &u.username).await {
        Ok(id) => Ok(to(&format!("/packages/{id}"))),
        Err(e) => Ok(flash("/packages", &shown(&e))),
    }
}

fn dec(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => { out.push(h * 16 + l); i += 2; }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub async fn package(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let p: Value = sqlx::query_scalar(&crate::state::one_sql("SELECT p.*, u.username FROM packages p LEFT JOIN users u ON u.id=p.created_by WHERE p.id=$1")).bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    let verdict = packages::verify(&st, &p["envelope"]).await?;
    let manifest_pretty = serde_json::to_string_pretty(&p["envelope"]["manifest"]).unwrap_or_default();
    let satom = crate::satom::deployments_for(&st, p["sha256"].as_str().unwrap_or_default()).await?;
    let released = crate::satom::released_for(&st, p["sha256"].as_str().unwrap_or_default()).await?;
    render(&st, Some(&u), "package.html", json!({"p": p, "verdict": verdict, "manifest_pretty": manifest_pretty, "satom": satom, "released": released}))
}

pub async fn package_download(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>) -> R {
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let (env, name, version): (Value, String, String) = sqlx::query_as("SELECT envelope, name, version FROM packages WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
    audit::log(&st.db, Some(u.id), "user", "package.download", "package", &id.to_string(), json!({})).await?;
    let fname: String = format!("{name}-{version}.forgepkg.json").chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
    Ok(([(header::CONTENT_TYPE, "application/json".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\""))], serde_json::to_string_pretty(&env).unwrap_or_default()).into_response())
}

pub async fn package_revoke(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("packages.manage")?;
    let id = uuid(&id)?;
    let reason = field(&f, "reason").trim();
    if reason.len() < 5 { return Ok(flash(&format!("/packages/{id}"), "a revocation reason is required")); }
    sqlx::query("UPDATE packages SET revoked_at=now(), revoked_reason=$2 WHERE id=$1 AND revoked_at IS NULL").bind(id).bind(reason).execute(&st.db).await?;
    audit::log(&st.db, Some(u.id), "user", "package.revoke", "package", &id.to_string(), json!({"reason": reason})).await?;
    Ok(flash("/packages", "package revoked"))
}

pub async fn package_verify(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    let env: Value = match serde_json::from_str(field(&f, "envelope")) { Ok(v) => v, Err(e) => return Ok(flash("/packages", &format!("not JSON: {e}"))) };
    let v = packages::verify(&st, &env).await?;
    audit::log(&st.db, Some(u.id), "user", "package.verify", "package", env["sha256"].as_str().unwrap_or(""), v.clone()).await?;
    let msg = if v["valid"] == json!(true) { format!("VALID — signed by trusted key {}", v["key_id"].as_str().unwrap_or("")) } else { format!("INVALID — {}", v["reason"].as_str().unwrap_or("")) };
    Ok(flash("/packages", &msg))
}
