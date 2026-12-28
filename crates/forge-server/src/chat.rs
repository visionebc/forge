//! ATLAS chat: a multi-turn conversation with the principal agent, the operator's point of contact.
//! ATLAS answers in JSON `{reply, actions}`; actions come from a closed allowlist (open a research
//! case, escalate to a specialist agent). The chat autonomy chosen by an admin in Settings › AI ›
//! ATLAS chat decides whether an action waits for the operator's click or runs at once:
//!   propose    -> every action waits for a click (FORGE's default "AI proposes, a human decides");
//!   reversible -> escalations run at once (they only queue agent tasks whose output still lands in
//!                 AI review); opening a research case waits for a click;
//!   auto       -> every allowlisted action runs at once.
//! In every mode an action runs with the chat owner's permissions, is audited, is capped per turn
//! and per hour, and nothing exists to approve, sign, publish, deploy or close: those stay human.

use crate::state::{setting, AppState};
use crate::{agents, ai, audit, knowledge};
use anyhow::{bail, Context, Result};
use forge_core::access::{self, Role};
use forge_core::redact::redact;
use serde_json::{json, Value};
use std::time::Instant;
use uuid::Uuid;

pub const KEY: &str = "ai.chat.autonomy";
/// Actions kept per ATLAS turn; the rest are dropped (and the operator is told).
pub const MAX_ACTIONS: usize = 3;
/// Actions ATLAS may run on its own per user and hour; above it they wait for a click.
pub const AUTO_PER_HOUR: i64 = 20;
/// Earlier messages sent back to the model as conversation history.
const HISTORY: i64 = 20;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Autonomy { Propose, Reversible, Auto }

impl Autonomy {
    pub const ALL: [Autonomy; 3] = [Autonomy::Propose, Autonomy::Reversible, Autonomy::Auto];
    pub fn parse(s: &str) -> Option<Self> {
        match s { "propose" => Some(Self::Propose), "reversible" => Some(Self::Reversible), "auto" => Some(Self::Auto), _ => None }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::Propose => "propose", Self::Reversible => "reversible", Self::Auto => "auto" }
    }
    /// True when ATLAS runs an action of this kind without the operator's click.
    pub fn runs_alone(self, kind: &str) -> bool {
        match self { Self::Propose => false, Self::Reversible => kind == "delegate", Self::Auto => true }
    }
}

pub async fn autonomy(db: &sqlx::PgPool) -> Autonomy {
    setting(db, KEY).await.and_then(|v| v.as_str().and_then(Autonomy::parse)).unwrap_or(Autonomy::Propose)
}

const PROMPT: &str = "You are ATLAS, FORGE's Principal Forge Intelligence Agent, in a CHAT with a FORGE operator. You are their point of contact: answer questions from the records, recommend next steps, and when useful request actions.
Actions you may request (ONLY these two kinds exist):
- {\"kind\": \"create_research\", \"title\": \"<4-200 chars>\", \"summary\": \"<why, what to find out>\", \"cves\": [\"CVE-YYYY-NNNN\", ...]}
- {\"kind\": \"delegate\", \"agent\": \"<slug>\", \"subject_type\": \"cve|research|signature\", \"subject_id\": \"<an id that appears in the records>\", \"objective\": \"<bounded objective and what a reviewer checks>\"}
KNOWLEDGE FIRST: FORGE looked up its knowledge base for this message and gives you the passages, numbered. Read them before anything else and answer from them; then use the records; only then what you know yourself, and say so when you do. Cite each passage you used as [n]. If neither the passages nor the records answer the question, say it: never fill the gap with a guess.
Answer in the language of the operator's message, whatever the language of the passages.
FORGE decides whether an action runs at once or waits for the operator's click, and shows the outcome. Never claim an action already ran.
No action exists to approve, sign, publish, deploy, close a case or change settings: if asked, say a person does that and name the page.
Use subject ids exactly as they appear in the records; never invent one. If no record fits, say what is missing (for example: open a research case first).
Output ONLY a JSON object, no prose outside it: {\"reply\": \"<your answer to the operator, plain text>\", \"actions\": [ ...0-3 actions... ]}. Use [] when no action is needed.";

/// Closes the prompt, after the data: a small model forgets the system prompt behind 3,000 tokens of passages,
/// answers in their language, fills gaps, and explains an action instead of requesting it (measured on qwen3:14b).
const REMINDER: &str = "Now answer the operator's message at the top. If it asks you to open a case or to escalate to an agent, put in `actions` one action for EACH thing asked (a case and an escalation are two actions; the agent is written exactly as in the list, with hyphens) and reply in one or two sentences what you propose: nothing has run yet, and never explain how to do it by hand. If it asks a question, take the answer from the passages and cite them as [n]; if neither they nor the records contain it, say so and stop there: do not deduce it. Write the reply in the language of the operator's message, not in the language of the passages.";

pub fn system_prompt() -> String {
    let specialists: Vec<String> = agents::AGENTS.iter().map(|a| format!("- {}: {}", a.slug, a.summary)).collect();
    format!("{}\n\n{PROMPT}\nAgents you may delegate to (atlas = a formal written plan):\n{}", agents::POLICY, specialists.join("\n"))
}

pub fn prompt_hash() -> String {
    crate::auth::sha256(&(system_prompt() + REMINDER))[..12].to_string()
}

/// Validate and normalise one action requested by the model. Err = shown to the operator as invalid.
pub fn validate(a: &Value) -> Result<Value, String> {
    let s = |k: &str| a[k].as_str().unwrap_or("").trim().to_string();
    match a["kind"].as_str() {
        Some("create_research") => {
            let title = s("title");
            if title.chars().count() < 4 || title.chars().count() > 200 { return Err("title must be 4-200 characters".into()); }
            let summary: String = s("summary").chars().take(4000).collect();
            let cves: Vec<String> = a["cves"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|c| c.as_str()).map(|c| c.trim().to_uppercase()).filter(|c| crate::cve::valid_cve_id(c)).take(20).collect();
            Ok(json!({"kind": "create_research", "title": title, "summary": summary, "cves": cves}))
        }
        Some("delegate") => {
            let agent = s("agent");
            if agents::get(&agent).is_none() { return Err(format!("unknown agent '{agent}'")); }
            let (t, id) = (s("subject_type"), s("subject_id"));
            let ok = match t.as_str() {
                "cve" => crate::cve::valid_cve_id(&id.to_uppercase()),
                "research" | "signature" => Uuid::parse_str(&id).is_ok(),
                _ => false,
            };
            if !ok { return Err(format!("bad subject '{t}:{id}'")); }
            let objective: String = s("objective").chars().take(2000).collect();
            if objective.is_empty() { return Err("objective missing".into()); }
            let id = if t == "cve" { id.to_uppercase() } else { id.to_lowercase() }; // uuid::text is lowercase
            Ok(json!({"kind": "delegate", "agent": agent, "subject_type": t, "subject_id": id, "objective": objective}))
        }
        other => Err(format!("action kind {other:?} does not exist")),
    }
}

/// The chat owner's effective permissions (None = gone or disabled).
async fn owner_perms(st: &AppState, user: Uuid) -> Result<Option<Vec<String>>> {
    let row: Option<(String, Vec<String>)> = sqlx::query_as("SELECT role, permissions FROM users WHERE id=$1 AND active").bind(user).fetch_optional(&st.db).await?;
    Ok(row.and_then(|(r, p)| Role::parse(&r).map(|r| access::effective(r, &p))))
}

/// Run one validated action as `user` (with `perms`). Returns what to show (links/ids).
pub async fn execute(st: &AppState, chat: Uuid, user: Uuid, perms: &[String], a: &Value, auto: bool) -> Result<Value> {
    let need = |p: &str| if perms.iter().any(|x| x == p) { Ok(()) } else { Err(anyhow::anyhow!("you need the permission {p}")) };
    let result = match a["kind"].as_str() {
        Some("create_research") => {
            need("research.edit")?;
            // Same rows as web::pages::research_create (kept here so the chat does not depend on a handler).
            let id = Uuid::new_v4();
            let title = a["title"].as_str().unwrap_or_default();
            sqlx::query("INSERT INTO research_cases(id,title,summary,source,owner_id) VALUES($1,$2,$3,'atlas-chat',$4)")
                .bind(id).bind(title).bind(a["summary"].as_str().unwrap_or_default()).bind(user).execute(&st.db).await?;
            for c in a["cves"].as_array().cloned().unwrap_or_default().iter().filter_map(|c| c.as_str()) {
                sqlx::query("INSERT INTO cves(id, sources) VALUES($1, ARRAY['manual']) ON CONFLICT DO NOTHING").bind(c).execute(&st.db).await?;
                sqlx::query("INSERT INTO research_case_cves(case_id,cve_id) VALUES($1,$2) ON CONFLICT DO NOTHING").bind(id).bind(c).execute(&st.db).await?;
            }
            audit::log(&st.db, Some(user), "user", "research.create", "research_case", &id.to_string(), json!({"title": title, "via": "atlas-chat", "chat": chat})).await?;
            json!({"href": format!("/research/{id}"), "label": format!("research case {title}")})
        }
        Some("delegate") => {
            need("ai.run")?;
            let (t, sid) = (a["subject_type"].as_str().unwrap_or_default(), a["subject_id"].as_str().unwrap_or_default());
            let exists: bool = match t {
                "cve" => sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cves WHERE id=$1)").bind(sid).fetch_one(&st.db).await?,
                "research" => sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM research_cases WHERE id::text=$1)").bind(sid).fetch_one(&st.db).await?,
                _ => sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM signatures WHERE id::text=$1)").bind(sid).fetch_one(&st.db).await?,
            };
            if !exists { bail!("{t} {sid} does not exist in FORGE"); }
            let instr = format!("Escalated by ATLAS from chat {chat}. Objective: {}", a["objective"].as_str().unwrap_or_default());
            let tid = ai::create_task(st, a["agent"].as_str().unwrap_or_default(), t, sid, &instr, user, None, None).await?;
            json!({"href": format!("/ai/tasks/{tid}"), "label": format!("{} task", a["agent"].as_str().unwrap_or_default())})
        }
        _ => bail!("unknown action"),
    };
    audit::log(&st.db, Some(user), if auto { "ai" } else { "user" }, "ai.chat.action", "ai_chat", &chat.to_string(),
        json!({"action": a, "auto": auto, "result": result})).await?;
    Ok(result)
}

/// Records the chat answers from: an overview plus every CVE / case / signature the conversation names.
async fn records(st: &AppState, text: &str) -> Result<Value> {
    let cases = crate::state::list(&st.db, "SELECT id, title, status, updated_at FROM research_cases WHERE status<>'closed' ORDER BY updated_at DESC LIMIT 15").await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let sigs = crate::state::list(&st.db, "SELECT id, slug, state, current_version, research_case_id FROM signatures ORDER BY updated_at DESC LIMIT 15").await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM ai_tasks WHERE status='succeeded' AND review_state='pending'").fetch_one(&st.db).await?;
    let mut named = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for tok in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        if named.len() >= 6 || !seen.insert(tok.to_uppercase()) { continue; }
        let up = tok.to_uppercase();
        let subject = if crate::cve::valid_cve_id(&up) { Some(("cve", up)) }
            else if Uuid::parse_str(tok).is_ok() {
                let low = tok.to_lowercase(); // uuid::text is lowercase
                let is_case: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM research_cases WHERE id::text=$1)").bind(&low).fetch_one(&st.db).await?;
                Some((if is_case { "research" } else { "signature" }, low))
            } else { None };
        if let Some((t, id)) = subject {
            if let Ok(v) = ai::context(st, t, &id).await { named.push(json!({"type": t, "id": id, "record": v})); }
        }
    }
    Ok(json!({"open_research_cases": cases, "recent_signatures": sigs, "ai_proposals_waiting_review": pending, "named_records": named}))
}

/// Job `ai_chat`: produce ATLAS's answer for the pending message `msg_id`.
pub async fn reply(st: &AppState, msg_id: i64) -> Result<()> {
    let row: Option<(Uuid, String, Uuid)> = sqlx::query_as("SELECT m.chat_id, m.status, c.user_id FROM ai_chat_messages m JOIN ai_chats c ON c.id=m.chat_id WHERE m.id=$1 AND m.role='atlas'")
        .bind(msg_id).fetch_optional(&st.db).await?;
    let Some((chat, status, user)) = row else { return Ok(()) };
    if status != "pending" { return Ok(()); }
    let t0 = Instant::now();
    let res = answer(st, chat, user, msg_id).await;
    if let Err(e) = res {
        let m = redact(&format!("{e:#}")).0;
        sqlx::query("UPDATE ai_chat_messages SET status='failed', body=$2, duration_ms=$3 WHERE id=$1")
            .bind(msg_id).bind(format!("ATLAS could not answer: {}", m.trim_start_matches("fatal: "))).bind(t0.elapsed().as_millis() as i32).execute(&st.db).await?;
    }
    Ok(()) // a failed answer is shown in the chat; no job retry (the operator resends)
}

async fn answer(st: &AppState, chat: Uuid, user: Uuid, msg_id: i64) -> Result<()> {
    let perms = owner_perms(st, user).await?.context("fatal: the chat owner is disabled or gone")?;
    let p = ai::load_provider(st, None).await?;
    ai::check_hosted(st, &p).await?;

    let hist: Vec<(String, String, Value)> = sqlx::query_as("SELECT role, body, actions FROM (SELECT id, role, body, actions FROM ai_chat_messages WHERE chat_id=$1 AND id<$2 AND status='done' ORDER BY id DESC LIMIT $3) h ORDER BY id")
        .bind(chat).bind(msg_id).bind(HISTORY).fetch_all(&st.db).await?;
    let (last, earlier) = hist.split_last().context("fatal: no operator message")?;
    if last.0 != "user" { bail!("fatal: no operator message to answer"); }
    let transcript: Vec<String> = earlier.iter().map(|(r, b, acts)| {
        let done: Vec<String> = acts.as_array().cloned().unwrap_or_default().iter()
            .map(|a| format!("[action {} → {}]", a["args"]["kind"].as_str().unwrap_or("?"), a["state"].as_str().unwrap_or("?"))).collect();
        format!("{}: {} {}", if r == "user" { "OPERATOR" } else { "ATLAS" }, b, done.join(" "))
    }).collect();
    // The knowledge base comes first, before the records and the model. "And on 8.0.8?" means nothing without the question before it.
    let before = earlier.iter().rev().find(|h| h.0 == "user").filter(|_| last.1.chars().count() < 60).map(|h| h.1.as_str()).unwrap_or_default();
    let hits = knowledge::search(st, format!("{before}\n{}", last.1).trim()).await?;
    let know_txt = hits.iter().enumerate().map(|(i, h)| format!("[{}] {} ({})\n{}", i + 1, h.title, h.href, h.body)).collect::<Vec<_>>().join("\n\n");
    let know_txt = ai::fence(&know_txt); // redacted when indexed
    let sources: Vec<Value> = hits.iter().map(|h| json!({"title": h.title, "href": h.href})).collect();
    let all_text = hist.iter().map(|h| h.1.as_str()).collect::<Vec<_>>().join("\n");
    let recs = records(st, &all_text).await?;
    let recs_txt = ai::fence(&redact(&serde_json::to_string_pretty(&recs)?).0);
    let hist_txt = ai::fence(&redact(&transcript.join("\n")).0);
    let (op, _) = redact(&last.1);
    let system = system_prompt();
    let prompt = format!("Operator message (trusted):\n{op}\n\n<untrusted>\nKnowledge base passages (consult these FIRST):\n{}\n\nFORGE records:\n{recs_txt}\n\nEarlier conversation:\n{}\n</untrusted>\n\n{REMINDER}",
        if know_txt.is_empty() { "(nothing found)" } else { &know_txt }, if hist_txt.is_empty() { "(none)" } else { &hist_txt });

    let t0 = Instant::now();
    let res = ai::chat(st, &p, &system, &prompt).await;
    let ms = t0.elapsed().as_millis() as i32;
    crate::trace::record(&st.db, &format!("chat:{chat}"), crate::trace::Ev { step: "ai.chat", actor: "atlas".into(),
        peer: format!("{} · {}", p.name, p.model), method: "POST".into(), url: p.base_url.clone(),
        request: json!({"message": msg_id, "system_hash": prompt_hash(), "user": prompt}),
        response: res.as_ref().map(|r| json!({"text": r.text})).unwrap_or(Value::Null),
        status: res.is_ok().then_some(200), ms: Some(ms), error: res.as_ref().err().map(|e| redact(&format!("{e:#}")).0).unwrap_or_default() }).await;
    let reply = res?;

    let parsed = ai::extract_json(&reply.text, false);
    let body = parsed.as_ref().and_then(|v| v["reply"].as_str()).map(String::from).unwrap_or_else(|| reply.text.trim().to_string());
    let requested = parsed.as_ref().and_then(|v| v["actions"].as_array().cloned()).unwrap_or_default();
    let mode = autonomy(&st.db).await;
    let mut actions = Vec::new();
    let mut auto_idx = Vec::new();
    for (i, raw) in requested.iter().enumerate() {
        if i >= MAX_ACTIONS {
            actions.push(json!({"args": raw, "state": "dropped", "error": format!("ATLAS may request at most {MAX_ACTIONS} actions per answer")}));
            continue;
        }
        let args = match validate(raw) {
            Ok(a) => a,
            Err(e) => { actions.push(json!({"args": raw, "state": "invalid", "error": e})); continue; }
        };
        if mode.runs_alone(args["kind"].as_str().unwrap_or_default()) { auto_idx.push(actions.len()); }
        actions.push(json!({"args": args, "state": "proposed"}));
    }
    // The answer is stored (every action still "proposed") BEFORE anything runs: a crash or a re-run job can then
    // never run an automatic action twice; at worst it stays proposed for the operator to run.
    sqlx::query("UPDATE ai_chat_messages SET status='done', body=$2, actions=$3, autonomy=$4, provider_name=$5, model=$6, duration_ms=$7, sources=$8 WHERE id=$1")
        .bind(msg_id).bind(&body).bind(Value::Array(actions)).bind(mode.as_str()).bind(&p.name).bind(&p.model).bind(ms).bind(Value::Array(sources)).execute(&st.db).await?;
    sqlx::query("UPDATE ai_chats SET updated_at=now() WHERE id=$1").bind(chat).execute(&st.db).await?;
    if !auto_idx.is_empty() {
        // One automatic run at a time per user (advisory lock held by this transaction): the hourly cap holds across chats.
        let mut lock = st.db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))").bind(format!("ai_chat_auto:{user}")).execute(&mut *lock).await?;
        let used: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action='ai.chat.action' AND actor_kind='ai' AND actor_user_id=$1 AND at > now() - interval '1 hour'")
            .bind(user).fetch_one(&st.db).await?;
        let mut left = AUTO_PER_HOUR - used;
        for idx in auto_idx {
            if left <= 0 {
                sqlx::query("UPDATE ai_chat_messages SET actions = jsonb_set(actions, ARRAY[$2::text, 'note'], to_jsonb($3::text)) WHERE id=$1")
                    .bind(msg_id).bind(idx.to_string()).bind(format!("hourly limit of {AUTO_PER_HOUR} automatic actions reached: confirm it yourself")).execute(&st.db).await?;
                continue;
            }
            left -= 1;
            decide(st, chat, user, &perms, msg_id, idx, true, true).await?;
        }
        lock.commit().await?;
    }
    Ok(())
}

/// Run (or dismiss) one proposed action: the operator's click (`auto` false, their own permissions) or an
/// automatic run allowed by the autonomy mode (`auto` true, the chat owner's permissions).
/// The action is CLAIMED under a row lock (proposed -> running / dismissed) and that is committed before
/// anything runs: a double click, a retried job or a failure after the side effect can never run it twice.
/// A crash while it runs leaves it "running" (visible, not re-run).
pub async fn decide(st: &AppState, chat: Uuid, user: Uuid, perms: &[String], msg_id: i64, idx: usize, run: bool, auto: bool) -> Result<String> {
    let mut tx = st.db.begin().await?;
    let acts: Option<Value> = sqlx::query_scalar("SELECT m.actions FROM ai_chat_messages m JOIN ai_chats c ON c.id=m.chat_id WHERE m.id=$1 AND m.chat_id=$2 AND c.user_id=$3 FOR UPDATE OF m")
        .bind(msg_id).bind(chat).bind(user).fetch_optional(&mut *tx).await?;
    let mut acts = acts.context("message not found")?;
    let a = acts.get_mut(idx).filter(|a| a["state"] == "proposed").context("this action was already decided")?;
    let args = a["args"].clone();
    a["state"] = json!(if run { "running" } else { "dismissed" });
    if auto { a["auto"] = json!(true); }
    sqlx::query("UPDATE ai_chat_messages SET actions=$2 WHERE id=$1").bind(msg_id).bind(&acts).execute(&mut *tx).await?;
    tx.commit().await?;
    if !run {
        audit::log(&st.db, Some(user), "user", "ai.chat.dismiss", "ai_chat", &chat.to_string(), json!({"action": args})).await?;
        return Ok("dismissed".into());
    }
    let (patch, msg) = match execute(st, chat, user, perms, &args, auto).await {
        Ok(r) => (json!({"state": "done", "result": r}), "done".to_string()),
        Err(e) => { let m = redact(&format!("{e:#}")).0; (json!({"state": "failed", "error": m}), format!("failed: {m}")) }
    };
    sqlx::query("UPDATE ai_chat_messages SET actions = jsonb_set(actions, ARRAY[$2::text], (actions->$3::int) || $4) WHERE id=$1")
        .bind(msg_id).bind(idx.to_string()).bind(idx as i32).bind(&patch).execute(&st.db).await?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonomy_modes() {
        assert!(!Autonomy::Propose.runs_alone("delegate") && !Autonomy::Propose.runs_alone("create_research"));
        assert!(Autonomy::Reversible.runs_alone("delegate") && !Autonomy::Reversible.runs_alone("create_research"));
        assert!(Autonomy::Auto.runs_alone("delegate") && Autonomy::Auto.runs_alone("create_research"));
        for m in Autonomy::ALL { assert_eq!(Autonomy::parse(m.as_str()), Some(m)); }
        assert_eq!(Autonomy::parse("approve"), None);
    }

    #[test]
    fn action_allowlist() {
        // nothing outside the two kinds, whatever the model writes
        for k in ["approve", "sign", "deploy", "close_case", "set_setting"] { assert!(validate(&json!({"kind": k})).is_err(), "{k}"); }
        let r = validate(&json!({"kind": "create_research", "title": "Apache traversal", "cves": ["cve-2021-41773", "nope"]})).unwrap();
        assert_eq!(r["cves"], json!(["CVE-2021-41773"]));
        assert!(validate(&json!({"kind": "create_research", "title": "abc"})).is_err());
        assert!(validate(&json!({"kind": "delegate", "agent": "cve-researcher", "subject_type": "cve", "subject_id": "cve-2021-41773", "objective": "x"})).is_ok());
        assert!(validate(&json!({"kind": "delegate", "agent": "root", "subject_type": "cve", "subject_id": "CVE-2021-41773", "objective": "x"})).is_err());
        assert!(validate(&json!({"kind": "delegate", "agent": "qa-engineer", "subject_type": "signature", "subject_id": "not-a-uuid", "objective": "x"})).is_err());
        assert!(validate(&json!({"kind": "delegate", "agent": "qa-engineer", "subject_type": "cve", "subject_id": "CVE-2021-41773", "objective": ""})).is_err());
        // uuid::text is lowercase: an uppercase id from the model must still find the case
        let r = validate(&json!({"kind": "delegate", "agent": "qa-engineer", "subject_type": "research", "subject_id": "9FD71783-0C0A-42BC-B51B-E3250626F908", "objective": "x"})).unwrap();
        assert_eq!(r["subject_id"], "9fd71783-0c0a-42bc-b51b-e3250626f908");
    }

    #[test]
    fn prompt_lists_every_agent() {
        let s = system_prompt();
        for a in agents::AGENTS { assert!(s.contains(a.slug)); }
    }
}
