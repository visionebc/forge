//! AI gateway with its own path and OAuth 2.0 (real PostgreSQL test DB + a mock gateway). Skipped when FORGE_TEST_CONFIG is unset.

use crate::ai;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Gw { path: String, model: String, sign_ins: usize, valid: String, foreign: usize }
type Shared = Arc<Mutex<Gw>>;

async fn gateway(State(g): State<Shared>, method: Method, uri: Uri, h: HeaderMap, body: String) -> (StatusCode, Json<Value>) {
    let mut g = g.lock().unwrap();
    if uri.path() == "/token" {
        if !(body.contains("grant_type=client_credentials") && body.contains("client_id=cid") && body.contains("client_secret=s3cret")) { return (StatusCode::UNAUTHORIZED, Json(json!({}))); }
        g.sign_ins += 1;
        g.valid = format!("tok-{}", g.sign_ins);
        return (StatusCode::OK, Json(json!({"access_token": g.valid, "expires_in": 300})));
    }
    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(format!("Bearer {}", g.valid).as_str()) { g.foreign += 1; return (StatusCode::UNAUTHORIZED, Json(json!({"error": "token"}))); }
    if method == Method::GET && uri.path() == format!("{}/models", g.path) { return (StatusCode::OK, Json(json!({"data": [{"id": g.model}]}))); }
    if uri.path() != format!("{}/chat/completions", g.path) { return (StatusCode::NOT_FOUND, Json(json!({"error": "Not Found"}))); }
    let asked: Value = serde_json::from_str(&body).unwrap();
    if asked["model"] != g.model.as_str() { return (StatusCode::NOT_FOUND, Json(json!({"message": "no such model"}))); }
    (StatusCode::OK, Json(json!({"choices": [{"message": {"content": "ready"}}]})))
}

#[tokio::test]
async fn a_gateway_with_its_own_path_and_a_client_secret() {
    let Ok(path) = std::env::var("FORGE_TEST_CONFIG") else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let cfg: crate::state::Config = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(cfg.database_url.contains("forge_test"), "refusing to run destructive tests on a non-test database");
    let st = crate::build_state(cfg).await.unwrap();
    let g: Shared = Default::default();
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = format!("http://{}", lis.local_addr().unwrap());
    let app = Router::new().fallback(gateway).with_state(g.clone());
    tokio::spawn(async move { axum::serve(lis, app).await.unwrap() });
    let id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO ai_providers(id,name,kind,base_url,model,api_key_enc,timeout_s,token_url,client_id) VALUES($1,'zz-gw','openai',$2,'m',$3,10,$4,'cid')")
        .bind(id).bind(format!("{host}/ai/m")).bind(st.sbox.seal(b"s3cret")).bind(format!("{host}/token")).execute(&st.db).await.unwrap();
    let saved = || sqlx::query_scalar::<_, String>("SELECT base_url FROM ai_providers WHERE id=$1").bind(id).fetch_one(&st.db);

    // wrong model ID: the real one is named and nothing is saved
    *g.lock().unwrap() = Gw { path: "/ai/m".into(), model: "org/M".into(), ..Default::default() };
    let e = format!("{:#}", ai::test_provider(&st, id).await.unwrap_err());
    assert!(e.contains(&format!("{host}/ai/m/chat/completions exists and offers these model IDs, use one as Model: org/M")), "{e}");
    assert_eq!(saved().await.unwrap(), format!("{host}/ai/m"));

    // no address answers: say which were asked
    g.lock().unwrap().path = "/elsewhere".into();
    let e = format!("{:#}", ai::test_provider(&st, id).await.unwrap_err());
    assert!(e.contains("returned HTTP 404: {\"error\":\"Not Found\"}") && e.contains(&format!("{host}/ai/m/openai/v1/chat/completions")), "{e}");

    // the model answers at another path: found, saved, and used by the next real call
    { let mut g = g.lock().unwrap(); g.path = "/ai/m".into(); g.model = "m".into(); }
    let caps = ai::test_provider(&st, id).await.unwrap();
    assert_eq!(caps["base_url_found"], format!("{host}/ai/m/chat/completions"));
    assert_eq!(saved().await.unwrap(), format!("{host}/ai/m/chat/completions"));
    let p = ai::load_provider(&st, Some(id)).await.unwrap();
    assert_eq!(ai::chat(&st, &p, "s", "u").await.unwrap().text, "ready");
    assert_eq!(g.lock().unwrap().sign_ins, 1, "one sign-in serves every call while the token lives");

    // the token dies early: one new sign-in, one retry; a wrong secret is an error, not a loop
    g.lock().unwrap().valid = "revoked".into();
    assert_eq!(ai::chat(&st, &p, "s", "u").await.unwrap().text, "ready");
    assert_eq!(g.lock().unwrap().sign_ins, 2);
    sqlx::query("UPDATE ai_providers SET api_key_enc=$2 WHERE id=$1").bind(id).bind(st.sbox.seal(b"wrong")).execute(&st.db).await.unwrap();
    g.lock().unwrap().valid = "revoked".into();
    let p = ai::load_provider(&st, Some(id)).await.unwrap();
    let e = format!("{:#}", ai::chat(&st, &p, "s", "u").await.err().unwrap());
    assert!(e.contains("sign-in failed") && e.contains("401") && !e.contains("wrong"), "{e}");
    sqlx::query("DELETE FROM ai_providers WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
}
