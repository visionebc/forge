//! /ai/chat — talk to ATLAS (see crate::chat). Chats are private to their owner.
//! Settings › AI › ATLAS chat (admin) picks the chat autonomy.

use crate::auth::{self, User};
use crate::chat::{self, Autonomy};
use crate::knowledge;
use crate::state::{field, flash, render, set_setting, to, uuid, AppError, AppState, Form, R};
use axum::extract::{Path, Query, State};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;
use serde_json::json;
use uuid::Uuid;

/// Longest operator message accepted.
const MAX_MSG: usize = 8000;

async fn post_guard(st: &AppState, jar: &CookieJar, f: &Form) -> Result<User, AppError> {
    let u = auth::require(st, jar).await?;
    u.check_csrf(field(f, "csrf"))?;
    Ok(u)
}

async fn page(st: &AppState, u: &User, chat_id: Option<Uuid>, msg: Option<&String>) -> R {
    let chats: serde_json::Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, title, updated_at FROM ai_chats WHERE user_id=$1 ORDER BY updated_at DESC LIMIT 50"))
        .bind(u.id).fetch_one(&st.db).await?;
    let (chat, messages, pending) = match chat_id {
        Some(id) => {
            let c: serde_json::Value = sqlx::query_scalar(&crate::state::one_sql("SELECT id, title, created_at FROM ai_chats WHERE id=$1 AND user_id=$2"))
                .bind(id).bind(u.id).fetch_optional(&st.db).await?.ok_or_else(AppError::not_found)?;
            let m: serde_json::Value = sqlx::query_scalar(&crate::state::list_sql("SELECT id, role, body, status, actions, autonomy, provider_name, model, duration_ms, sources, created_at FROM ai_chat_messages WHERE chat_id=$1 ORDER BY id"))
                .bind(id).fetch_one(&st.db).await?;
            let pending = m.as_array().map(|a| a.iter().any(|x| x["status"] == "pending")).unwrap_or(false);
            (c, m, pending)
        }
        None => (json!(null), json!([]), false),
    };
    render(st, Some(u), "ai_chat.html", json!({"chats": chats, "chat": chat, "messages": messages, "pending": pending,
        "autonomy": chat::autonomy(&st.db).await.as_str(), "can_run": u.has("ai.run"), "msg": msg}))
}

pub async fn index(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    page(&st, &u, None, q.get("msg")).await
}

pub async fn show(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    page(&st, &u, Some(uuid(&id)?), q.get("msg")).await
}

/// Store the operator's message plus a pending ATLAS answer and queue the job that fills it — one transaction,
/// with the chat row locked: two quick posts cannot both pass the "still answering" check, and a pending answer
/// never exists without its job.
async fn send(st: &AppState, u: &User, chat: Uuid, text: &str) -> R {
    let mut tx = st.db.begin().await?;
    let owned: Option<Uuid> = sqlx::query_scalar("SELECT id FROM ai_chats WHERE id=$1 AND user_id=$2 FOR UPDATE").bind(chat).bind(u.id).fetch_optional(&mut *tx).await?;
    if owned.is_none() { return Err(AppError::not_found()); }
    let busy: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ai_chat_messages WHERE chat_id=$1 AND status='pending')").bind(chat).fetch_one(&mut *tx).await?;
    if busy { return Ok(flash(&format!("/ai/chat/{chat}"), "ATLAS is still answering the previous message")); }
    sqlx::query("INSERT INTO ai_chat_messages(chat_id, role, body) VALUES($1,'user',$2)").bind(chat).bind(text).execute(&mut *tx).await?;
    let mid: i64 = sqlx::query_scalar("INSERT INTO ai_chat_messages(chat_id, role, status) VALUES($1,'atlas','pending') RETURNING id").bind(chat).fetch_one(&mut *tx).await?;
    sqlx::query("UPDATE ai_chats SET updated_at=now() WHERE id=$1").bind(chat).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO jobs(kind,payload) VALUES('ai_chat',$1)").bind(json!({"message_id": mid})).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::audit::log(&st.db, Some(u.id), "user", "ai.chat.message", "ai_chat", &chat.to_string(), json!({"chars": text.chars().count(), "prompt_hash": chat::prompt_hash()})).await?;
    Ok(to(&format!("/ai/chat/{chat}#end")))
}

fn message(f: &Form) -> Result<String, &'static str> {
    let t = field(f, "message").trim();
    if t.is_empty() { return Err("write a message"); }
    if t.chars().count() > MAX_MSG { return Err("message too long (8000 characters max)"); }
    Ok(t.to_string())
}

pub async fn create(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?;
    let text = match message(&f) { Ok(t) => t, Err(e) => return Ok(flash("/ai/chat", e)) };
    let id = Uuid::new_v4();
    let title: String = text.lines().next().unwrap_or("").chars().take(60).collect();
    sqlx::query("INSERT INTO ai_chats(id, user_id, title) VALUES($1,$2,$3)").bind(id).bind(u.id).bind(&title).execute(&st.db).await?;
    send(&st, &u, id, &text).await
}

pub async fn post(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?;
    let id = uuid(&id)?;
    let back = format!("/ai/chat/{id}");
    match message(&f) { Ok(t) => send(&st, &u, id, &t).await, Err(e) => Ok(flash(&back, e)) }
}

pub async fn action(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need("ai.run")?; // the chat is an ai.run feature end to end
    let id = uuid(&id)?;
    let back = format!("/ai/chat/{id}");
    let (Ok(mid), Ok(idx)) = (field(&f, "message_id").parse::<i64>(), field(&f, "idx").parse::<usize>()) else { return Err(AppError::bad("bad action")) };
    let m = match chat::decide(&st, id, u.id, &u.perms, mid, idx, field(&f, "decision") == "run", false).await {
        Ok(m) => format!("action {m}"),
        Err(e) => forge_core::redact::redact(&format!("{e:#}")).0,
    };
    Ok(flash(&format!("{back}#m{mid}"), &m))
}

/// Settings › AI › ATLAS chat.
pub async fn settings(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    let modes: Vec<&str> = Autonomy::ALL.iter().map(|m| m.as_str()).collect();
    render(&st, Some(&u), "settings/ai_chat.html", json!({"section": "chat", "autonomy": chat::autonomy(&st.db).await.as_str(), "modes": modes,
        "max_actions": chat::MAX_ACTIONS, "auto_per_hour": chat::AUTO_PER_HOUR, "msg": q.get("msg")}))
}

/// Settings › AI › Knowledge base (RAG): what ATLAS consults, how, and its embedding model.
pub async fn knowledge_page(State(st): State<AppState>, jar: CookieJar, Query(q): Query<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.need_admin()?;
    render(&st, Some(&u), "settings/ai_knowledge.html", json!({"section": "rag", "kb": knowledge::status(&st).await?,
        "providers": crate::state::list(&st.db, "SELECT id, name FROM ai_providers WHERE enabled AND kind<>'anthropic' ORDER BY name").await?, "msg": q.get("msg")}))
}

pub async fn settings_save(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let Some(m) = Autonomy::parse(field(&f, "autonomy")) else { return Ok(flash("/settings/ai/chat", "pick one of the three modes")) };
    let before = chat::autonomy(&st.db).await;
    set_setting(&st.db, chat::KEY, json!(m.as_str())).await?;
    crate::audit::log(&st.db, Some(u.id), "user", "ai.chat.autonomy", "setting", chat::KEY, json!({"from": before.as_str(), "to": m.as_str()})).await?;
    Ok(flash("/settings/ai/chat", "ATLAS chat autonomy saved"))
}

/// POST /settings/ai/knowledge: who turns text into vectors for ATLAS's knowledge base; saving also re-indexes.
pub async fn knowledge_save(State(st): State<AppState>, jar: CookieJar, AxForm(f): AxForm<Form>) -> R {
    let u = post_guard(&st, &jar, &f).await?;
    u.need_admin()?;
    let model = field(&f, "model").trim();
    if model.is_empty() || model.len() > 200 { return Ok(flash("/settings/ai/knowledge", "write the embedding model")); }
    let provider = Uuid::parse_str(field(&f, "provider")).ok();
    let v = json!({"provider": provider, "model": model});
    set_setting(&st.db, knowledge::KEY, v.clone()).await?;
    crate::audit::log(&st.db, Some(u.id), "user", "ai.knowledge.save", "setting", knowledge::KEY, v).await?;
    crate::jobs::enqueue_once(&st, "knowledge_index", json!({})).await?;
    Ok(flash("/settings/ai/knowledge", "Knowledge base saved; indexing now"))
}
