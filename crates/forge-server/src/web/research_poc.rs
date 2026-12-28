//! Research case PoC (run against a FortiWeb through SATOM) and the closing approval. Logic in `crate::poc`.

use crate::auth;
use crate::state::{shown, field, flash, uuid, AppState, Form, R};
use axum::extract::{Path, State};
use axum::Form as AxForm;
use axum_extra::extract::cookie::CookieJar;

pub async fn research_poc(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(field(&f, "csrf"))?;
    u.need("research.edit")?;
    u.need("signatures.validate")?; // it fires attack traffic at a real target
    let id = uuid(&id)?;
    let back = format!("/research/{id}");
    // "<integration uuid>:<SATOM import id>" — an import id is only unique within its SATOM.
    let dep = field(&f, "deployment").split_once(':').and_then(|(i, n)| Some((uuid::Uuid::parse_str(i).ok()?, n.parse::<i64>().ok()?)));
    let Some((integration, import_id)) = dep else { return Ok(flash(&back, "choose the SATOM deployment (signature on a FortiWeb) to test")); };
    let extra = match field(&f, "request").trim() {
        "" => None,
        line => match crate::poc::parse_request(line) {
            Some(r) => Some(r),
            None => return Ok(flash(&back, "request to prove: METHOD /path?query on one line (sent byte for byte), e.g. GET /cgi-bin/.%2e/.%2e/etc/passwd")),
        },
    };
    Ok(match crate::poc::start(&st, id, u.id, integration, import_id, field(&f, "target_url"), extra).await {
        Ok(_) => flash(&back, "PoC started: the case is in poc until SATOM's attack log answers (about a minute)"),
        Err(e) => flash(&back, &shown(&e)),
    })
}

pub async fn research_close(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, AxForm(f): AxForm<Form>) -> R {
    let u = auth::require(&st, &jar).await?;
    u.check_csrf(field(&f, "csrf"))?;
    u.need("research.close")?;
    let id = uuid(&id)?;
    let back = format!("/research/{id}");
    Ok(match crate::poc::close(&st, id, u.id, field(&f, "comment")).await {
        Ok(()) => flash(&back, "approved: case closed"),
        Err(e) => flash(&back, &shown(&e)),
    })
}

/// Full trace of the case: every call FORGE made for it (target through the FortiWeb, SATOM, AI) with
/// request, response, status and time, plus its jobs, AI tasks, lab runs and audit. `?format=json` = download.
pub async fn research_trace(State(st): State<AppState>, jar: CookieJar, Path(id): Path<String>, axum::extract::Query(q): axum::extract::Query<Form>) -> R {
    use axum::response::IntoResponse;
    let u = auth::require(&st, &jar).await?;
    let id = uuid(&id)?;
    let case: serde_json::Value = sqlx::query_scalar(&crate::state::one_sql("SELECT id, title, status FROM research_cases WHERE id=$1"))
        .bind(id).fetch_optional(&st.db).await?.ok_or_else(crate::state::AppError::not_found)?;
    let mut t = crate::trace::for_case(&st, id).await?;
    if q.get("format").map(String::as_str) == Some("json") {
        t["case"] = case;
        return Ok(([(axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"forge-research-{id}-trace.json\""))], axum::Json(t)).into_response());
    }
    t["r"] = case;
    crate::state::render(&st, Some(&u), "research_trace.html", t)
}
