//! End-to-end HTTP tests against a real PostgreSQL test database.
//! Run with FORGE_TEST_CONFIG pointing at a config whose database is DISPOSABLE
//! (scripts/run-tests.sh uses /etc/forge/forge-test.toml -> forge_test).
//! Skipped (not failed) when FORGE_TEST_CONFIG is unset.

use crate::state::Config;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

pub(crate) async fn setup() -> Option<(Router, crate::state::AppState)> {
    let path = std::env::var("FORGE_TEST_CONFIG").ok()?;
    let _ = tracing_subscriber::fmt().with_test_writer().with_env_filter("error").try_init(); // surface 500 causes in test output
    let mut cfg: Config = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(cfg.database_url.contains("forge_test"), "refusing to run destructive tests on a non-test database");
    // dev-docker.sh mounts the live data volume: signing keys written by a test must not land there.
    cfg.data_dir = std::env::temp_dir().join("forge-http-tests");
    for d in [crate::update::staging_dir(&cfg), crate::update::requests_dir(&cfg), crate::update::status_dir(&cfg), crate::webtls::requests_dir(&cfg), crate::webtls::status_dir(&cfg)] { std::fs::create_dir_all(d).unwrap(); }
    let st = crate::build_state(cfg).await.unwrap();
    // the audit trail refuses TRUNCATE; only this disposable database may lift that
    sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only").execute(&st.db).await.unwrap();
    sqlx::query("TRUNCATE users, sessions, api_tokens, audit_log, signatures, signature_versions, signature_transitions, reviews, validation_runs, packages, signing_keys, research_cases, coverage, ai_tasks, jobs, settings, trusted_cas CASCADE")
        .execute(&st.db).await.unwrap();
    sqlx::query("ALTER TABLE audit_log ENABLE TRIGGER audit_append_only").execute(&st.db).await.unwrap();
    let researcher = vec!["cves.manage", "research.edit", "signatures.edit", "signatures.validate", "lab.probe", "coverage.edit", "ai.run"];
    for (u, r, p) in [("alice", "admin", vec![]), ("rita", "operator", researcher), ("rex", "operator", vec!["signatures.review", "packages.manage"]), ("vic", "operator", vec![])] {
        sqlx::query("INSERT INTO users(id,username,password_hash,role,permissions) VALUES($1,$2,$3,$4,$5)")
            .bind(uuid::Uuid::new_v4()).bind(u).bind(crate::auth::hash_password("correct horse battery").unwrap()).bind(r).bind(p).execute(&st.db).await.unwrap();
    }
    // requests in the tests arrive as if from nginx on the same host
    let app = crate::web::router(st.clone()).layer(axum::extract::connect_info::MockConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 1))));
    Some((app, st))
}

pub(crate) async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<(String, String)>, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).to_string();
    (status, headers, body)
}

pub(crate) async fn login(app: &Router, st: &crate::state::AppState, user: &str) -> (String, String) {
    let (s, h, _) = send(app, Request::post("/login").header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("username={user}&password=correct+horse+battery"))).unwrap()).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let cookie = h.iter().find(|(k, _)| k == "set-cookie").map(|(_, v)| v.split(';').next().unwrap().to_string()).expect("session cookie");
    let token = cookie.split_once('=').unwrap().1.to_string();
    let csrf: String = sqlx::query_scalar("SELECT csrf FROM sessions WHERE id=$1").bind(crate::auth::sha256(&token)).fetch_one(&st.db).await.unwrap();
    (cookie, csrf)
}

pub(crate) fn form(path: &str, cookie: &str, body: String) -> Request<Body> {
    Request::post(path).header("content-type", "application/x-www-form-urlencoded").header("cookie", cookie).body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn end_to_end_security_and_lifecycle() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };

    // public health, anonymous redirect, bad login
    let (s, _, b) = send(&app, Request::get("/healthz").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("\"database\":true"));
    let (s, h, _) = send(&app, Request::get("/").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/login"));
    let (s, h, _) = send(&app, Request::post("/login").header("content-type", "application/x-www-form-urlencoded").body(Body::from("username=alice&password=wrong")).unwrap()).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("err=")));
    assert!(h.iter().all(|(k, _)| k != "set-cookie"));

    // security headers
    let (_, h, _) = send(&app, Request::get("/login").body(Body::empty()).unwrap()).await;
    assert!(h.iter().any(|(k, v)| k == "content-security-policy" && v.contains("default-src 'self'")));
    assert!(h.iter().any(|(k, v)| k == "x-frame-options" && v == "DENY"));

    let (rita, rita_csrf) = login(&app, &st, "rita").await;
    let (vic, vic_csrf) = login(&app, &st, "vic").await;
    let (rex, rex_csrf) = login(&app, &st, "rex").await;

    // dashboard renders for every user
    for c in [&rita, &vic, &rex] {
        let (s, _, b) = send(&app, Request::get("/").header("cookie", c).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }

    // CSRF enforced
    let (s, _, _) = send(&app, form("/research", &rita, "title=no+csrf+case".into())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // RBAC: an operator without permissions cannot write
    let (s, _, _) = send(&app, form("/research", &vic, format!("title=viewer+case&csrf={vic_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&app, form("/research", &rita, format!("title=Research+case+one&cves=CVE-2021-44228&csrf={rita_csrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);

    // signature create (researcher) with invalid then valid doc
    let bad = r#"{"schema":"forge.signature/1","name":"x","severity":"high","action":"block","conditions":[]}"#;
    let (s, h, _) = send(&app, form("/signatures", &rita, format!("slug=bad-one&doc={}&csrf={rita_csrf}", crate::state::urlenc(bad)))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("msg=")));
    let good = r#"{"schema":"forge.signature/1","name":"Union select","severity":"high","action":"block","conditions":[{"target":"args_values","operator":"rx","value":"union\\s+select","case_insensitive":true}]}"#;
    let (s, h, _) = send(&app, form("/signatures", &rita, format!("slug=union-select&doc={}&csrf={rita_csrf}", crate::state::urlenc(good)))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
    let sid = loc.trim_start_matches("/signatures/").to_string();
    let (s, _, b) = send(&app, Request::get(&loc).header("cookie", &rita).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("SecRule ARGS"), "SecLang rendering visible");

    // release gate: cannot request approval without a passed validation
    send(&app, form(&format!("/signatures/{sid}/transition"), &rita, format!("to=pending_approval&csrf={rita_csrf}"))).await;
    let sid_u0 = uuid::Uuid::parse_str(&sid).unwrap();
    let state: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sid_u0).fetch_one(&st.db).await.unwrap();
    assert_eq!(state, "draft", "draft -> pending_approval must be refused");
    // simulate the lab result path the system would take (system gate), then the human path
    let sid_u = uuid::Uuid::parse_str(&sid).unwrap();
    sqlx::query("INSERT INTO validation_runs(id,signature_id,version,engine,status) VALUES($1,$2,1,'modsecurity','passed')").bind(uuid::Uuid::new_v4()).bind(sid_u).execute(&st.db).await.unwrap();
    crate::lab::transition_system(&st, sid_u, 1, forge_core::lifecycle::State::Testing, "test", json!({})).await.unwrap();
    crate::lab::transition_system(&st, sid_u, 1, forge_core::lifecycle::State::Validated, "test", json!({})).await.unwrap();
    let (_, _, _) = send(&app, form(&format!("/signatures/{sid}/transition"), &rita, format!("to=pending_approval&csrf={rita_csrf}"))).await;
    let state: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sid_u).fetch_one(&st.db).await.unwrap();
    assert_eq!(state, "pending_approval");

    // separation of duties: the researcher is not a reviewer; make the author an admin and check SoD
    let (s, _, _) = send(&app, form(&format!("/signatures/{sid}/review"), &rita, format!("decision=approve&csrf={rita_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE users SET role='admin' WHERE username='rita'").execute(&st.db).await.unwrap();
    let (rita2, rita2_csrf) = login(&app, &st, "rita").await;
    send(&app, form(&format!("/signatures/{sid}/review"), &rita2, format!("decision=approve&csrf={rita2_csrf}"))).await;
    let state: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sid_u).fetch_one(&st.db).await.unwrap();
    assert_eq!(state, "pending_approval", "author (even admin) must not approve own version");
    send(&app, form(&format!("/signatures/{sid}/review"), &rex, format!("decision=approve&comment=ok&csrf={rex_csrf}"))).await;
    let state: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sid_u).fetch_one(&st.db).await.unwrap();
    assert_eq!(state, "approved");

    // 0.9.0: a SATOM paired with a FortiWeb build FORGE never measured -> the package carries a candidate for it
    let cand_fw = "FortiWeb-KVM 7.4.6,build0884";
    let sat = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO integrations(id,kind,name,base_url,tls_fingerprint) VALUES($1,'satom','e2e-satom','https://satom.e2e.invalid','00')").bind(sat).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO devices(id,integration_id,remote_id,name,kind,firmware) VALUES($1,$2,'7','fw-lab','fortiweb',$3)").bind(uuid::Uuid::new_v4()).bind(sat).bind(cand_fw).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM capability_profiles WHERE engine='fortiweb' AND source_kind='pack'").execute(&st.db).await.unwrap();

    // no signing key yet -> refused, nothing published; an administrator creates it
    let (_, h, _) = send(&app, form("/packages", &rex, format!("name=test-pack&version=1.0.0&sig={sid}&csrf={rex_csrf}"))).await;
    assert!(self::loc(&h).contains("no%20active%20package-signing%20key"), "{}", self::loc(&h));
    let admin_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='alice'").fetch_one(&st.db).await.unwrap();
    crate::packages::rotate_key(&st, admin_id).await.unwrap();
    // package build (reviewer) -> published + valid signature; tamper -> invalid
    let (s, h, _) = send(&app, form("/packages", &rex, format!("name=test-pack&version=1.0.0&sig={sid}&csrf={rex_csrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{h:?}");
    let state: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sid_u).fetch_one(&st.db).await.unwrap();
    assert_eq!(state, "published");
    // the next version of the package carries what is already published
    let (_, h, _) = send(&app, form("/packages", &rex, format!("name=test-pack-next&version=1.1.0&sig={sid}&csrf={rex_csrf}"))).await;
    assert!(self::loc(&h).starts_with("/packages/"), "{}", self::loc(&h));
    let env: Value = sqlx::query_scalar("SELECT envelope FROM packages WHERE name='test-pack'").fetch_one(&st.db).await.unwrap();
    assert_eq!(crate::packages::verify(&st, &env).await.unwrap()["valid"], json!(true));
    let cand = env["manifest"]["signatures"][0]["renderings"].as_array().unwrap().iter().find(|r| r["firmware"] == cand_fw).expect("candidate rendering for the build SATOM reports");
    assert_eq!(cand["basis"], "candidate");
    let mut bad_env = env.clone();
    bad_env["manifest"]["signatures"][0]["canonical"]["action"] = json!("alert");
    assert_eq!(crate::packages::verify(&st, &bad_env).await.unwrap()["valid"], json!(false));
    // immutability rule: updates of the envelope are ignored
    sqlx::query("UPDATE packages SET envelope='{}'::jsonb WHERE name='test-pack'").execute(&st.db).await.unwrap();
    let still: Value = sqlx::query_scalar("SELECT envelope FROM packages WHERE name='test-pack'").fetch_one(&st.db).await.unwrap();
    assert_eq!(still, env);

    // API tokens: read token cannot write; write token can; idempotent replay
    let rex_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='rex'").fetch_one(&st.db).await.unwrap();
    let rita_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    let read_tok = crate::auth::create_token(&st, rex_id, "ro", false, 30).await.unwrap();
    let write_tok = crate::auth::create_token(&st, rita_id, "rw", true, 30).await.unwrap();
    let (s, _, b) = send(&app, Request::get("/api/v1/signatures").header("authorization", format!("Bearer {read_tok}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("union-select"));
    let (s, _, _) = send(&app, Request::get("/api/v1/signatures").header("authorization", "Bearer forge_nope_nope").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Consumers (SATOM) pin these: the published key must verify the envelope a read token fetches.
    let (s, _, b) = send(&app, Request::get("/api/v1/packages/keys").header("authorization", format!("Bearer {read_tok}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let keys: Value = serde_json::from_str(&b).unwrap();
    let k = keys["items"].as_array().unwrap().iter().find(|k| k["key_id"] == env["signature"]["key_id"]).expect("signing key published");
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD.decode(k["public_key_b64"].as_str().unwrap()).unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&raw.as_slice().try_into().unwrap()).unwrap();
    assert!(matches!(forge_core::package::verify(&env, &[vk]), forge_core::package::Verdict::Valid { .. }));
    let (s, _, _) = send(&app, Request::get("/api/v1/packages/keys").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // 0.9.0: SATOM's deploy verdicts -> signed releases (forge.release/1) + a learned expression limit
    let sha = env["sha256"].as_str().unwrap().to_string();
    let old_fw = "FortiWeb-KVM 7.2.0,build0100";
    let items = json!([
        {"package_sha256": sha, "signature": "union-select", "signature_version": 1, "firmware": cand_fw, "appliance": "fw-lab", "verdict": "verified", "steps": []},
        {"package_sha256": sha, "signature": "union-select", "signature_version": 1, "firmware": old_fw, "appliance": "fw-old", "verdict": "failed",
         "steps": [{"step": "condition 1", "ok": false, "mismatch": {"expression": {"sent": "a".repeat(40), "device": "a".repeat(25)}}}]},
        {"package_sha256": "f".repeat(64), "signature": "not-ours", "firmware": cand_fw, "appliance": "fw-lab", "verdict": "verified"},
        {"package_sha256": sha, "signature": "union-select", "firmware": cand_fw, "appliance": "fw-imported-only", "verdict": ""}
    ]);
    assert_eq!(crate::packages::ingest_deployments(&st, sat, "e2e-satom", &items).await.unwrap(), 2, "only our packages, only verdicts");
    let (s, _, b) = send(&app, Request::get("/api/v1/packages/releases").header("authorization", format!("Bearer {read_tok}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let rel: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(rel["manifest"]["schema"], "forge.release/1");
    let bytes = forge_core::package::canonical_bytes(&rel["manifest"]);
    assert_eq!(rel["sha256"].as_str().unwrap(), forge_core::package::sha256_hex(&bytes));
    let sig_raw = base64::engine::general_purpose::STANDARD.decode(rel["signature"]["value_b64"].as_str().unwrap()).unwrap();
    use ed25519_dalek::Verifier as _;
    vk.verify(&bytes, &ed25519_dalek::Signature::from_bytes(&sig_raw.as_slice().try_into().unwrap())).expect("release list signed with the published key");
    let rels = rel["manifest"]["items"].as_array().unwrap();
    assert_eq!(rels.len(), 1, "{rels:?}");
    assert_eq!((rels[0]["signature"].as_str(), rels[0]["firmware"].as_str(), rels[0]["verified_on"][0]["device"].as_str()), (Some("union-select"), Some(cand_fw), Some("fw-lab")));
    let learned: Value = sqlx::query_scalar("SELECT profile FROM capability_profiles WHERE engine='fortiweb' AND firmware=$1 AND source_kind='pack'").bind(old_fw).fetch_one(&st.db).await.unwrap();
    assert_eq!(learned["regex_max_len"], json!(25));
    let released = crate::satom::released_for(&st, &sha).await.unwrap();
    assert_eq!(released, vec![format!("union-select|{cand_fw}")]);
    sqlx::query("DELETE FROM capability_profiles WHERE engine='fortiweb' AND source_kind='pack'").execute(&st.db).await.unwrap();
    let (s, _, _) = send(&app, Request::get("/api/v1/packages/releases").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let finding = json!({"title": "Pentest finding: SQLi", "summary": "s", "cves": ["CVE-2023-34362"], "evidence": "GET /x?id=1 union select", "source_ref": "pentest#42"}).to_string();
    let (s, _, _) = send(&app, Request::post("/api/v1/findings").header("authorization", format!("Bearer {read_tok}")).header("content-type", "application/json").body(Body::from(finding.clone())).unwrap()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, b1) = send(&app, Request::post("/api/v1/findings").header("authorization", format!("Bearer {write_tok}")).header("idempotency-key", "k-1").header("content-type", "application/json").body(Body::from(finding.clone())).unwrap()).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, b2) = send(&app, Request::post("/api/v1/findings").header("authorization", format!("Bearer {write_tok}")).header("idempotency-key", "k-1").header("content-type", "application/json").body(Body::from(finding)).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let id1: Value = serde_json::from_str(&b1).unwrap();
    let id2: Value = serde_json::from_str(&b2).unwrap();
    assert_eq!(id1["research_case_id"], id2["research_case_id"]);

    // audit trail recorded the key actions
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action IN ('signature.create','signature.review','package.build','finding.intake','auth.login_failed')").fetch_one(&st.db).await.unwrap();
    assert!(n >= 5, "audit rows: {n}");

    // docs center + generated references render
    for p in ["/docs/MANUAL_START", "/docs/dev", "/docs/ref/endpoints", "/docs/ref/tests", "/docs/ref/schema", "/docs/search?q=signature", "/docs/search?q=login&kind=function",
              "/docs/dev/files", "/docs/dev/modules", "/docs/dev/module?name=forge-server%2Fauth", "/docs/dev/functions", "/docs/dev/functions?tested=none",
              "/docs/dev/fn?id=crates%2Fforge-server%2Fsrc%2Fauth.rs%3A%3Alogin", "/docs/dev/fn?id=crates%2Fforge-server%2Fsrc%2Fhttp_tests.rs%3A%3Asettings_users_and_permissions",
              "/docs/dev/types", "/docs/dev/callgraph", "/docs/dev/callgraph?from=crates%2Fforge-server%2Fsrc%2Fweb%2Fsettings.rs%3A%3Auser_add", "/docs/dev/endpoints",
              "/docs/dev/tables", "/docs/dev/table?name=users", "/docs/dev/permissions", "/docs/dev/processes", "/docs/dev/testing", "/docs/dev/tests", "/docs/dev/tests?category=unit",
              "/docs/dev/matrix", "/docs/dev/matrix?view=api", "/docs/dev/matrix?view=module", "/docs/dev/matrix?view=db", "/docs/dev/coverage", "/docs/dev/audit",
              "/docs/dev/dependencies", "/docs/dev/status", "/docs/dev/source?f=crates%2Fforge-server%2Fsrc%2Fauth.rs&hl=60-70", "/docs/FORGE_SECURITY_ARCHITECTURE", "/docs/FORGE_DOCKER.md", "/docs/CHANGELOG"] {
        let (s, _, b) = send(&app, Request::get(p).header("cookie", &vic).body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK, "{p}: {}", b.chars().take(300).collect::<String>());
    }
    // the source viewer serves only inventoried files
    let (s, _, _) = send(&app, Request::get("/docs/dev/source?f=..%2F..%2Fetc%2Fpasswd").header("cookie", &vic).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = send(&app, Request::get("/docs/dev/source?f=%2Fetc%2Fforge%2Fforge.toml").header("cookie", &vic).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // logout invalidates the session
    send(&app, form("/logout", &vic, format!("csrf={vic_csrf}"))).await;
    let (s, _, _) = send(&app, Request::get("/").header("cookie", &vic).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn settings_users_and_permissions() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, alice_csrf) = login(&app, &st, "alice").await;
    let (vic, _) = login(&app, &st, "vic").await;
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();

    // every Settings page renders for an admin; operators are refused; the chrome carries the Settings link only for admins
    for p in ["/settings/update", "/settings/audit", "/settings/users", "/settings/permissions", "/settings/tokens", "/settings/trusted-hosts", "/settings/trust-store", "/settings/integrations", "/settings/integrations/veyrs", "/settings/lab", "/settings/ai", "/settings/ai/agents", "/settings/ai/knowledge", "/settings/ai/chat", "/settings/signing", "/settings/password-policy", "/settings/auth-sources", "/settings/proxy", "/settings/diagnostics", "/settings/web-cert", "/settings/backup"] {
        let (s, _, b) = send(&app, get(&alice, p)).await;
        assert_eq!(s, StatusCode::OK, "{p}: {}", b.chars().take(300).collect::<String>());
        assert!(b.contains("f-settings-nav") && b.contains("f-footer"), "{p} lacks settings menu/footer");
        let (s, _, _) = send(&app, get(&vic, p)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "operator reached {p}");
    }
    let (_, _, b) = send(&app, get(&vic, "/account")).await;
    assert!(b.contains("My API tokens") && !b.contains("href=\"/settings\""), "operator profile page / no Settings link");
    assert!(b.contains("href=\"/jobs\"") && b.contains("data-theme-set=\"dark\""), "jobs icon + theme control in the chrome");
    let (s, h, _) = send(&app, get(&alice, "/audit")).await;
    assert!(s.is_redirection() && h.iter().any(|(k, v)| k == "location" && v == "/settings/audit"));
    let (s, h, _) = send(&app, get(&alice, "/admin")).await;
    assert!(s.is_redirection() && h.iter().any(|(k, v)| k == "location" && v == "/account"));

    // admin creates an operator with exactly one permission; admin-only keys in the form are ignored
    let (s, _, _) = send(&app, form("/settings/users", &alice, format!("username=olga&display_name=Olga&role=operator&password=correct+horse+battery&confirm=correct+horse+battery&p_research.edit=on&p_users.manage=on&csrf={alice_csrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (role, perms): (String, Vec<String>) = sqlx::query_as("SELECT role, permissions FROM users WHERE username='olga'").fetch_one(&st.db).await.unwrap();
    assert_eq!((role.as_str(), perms), ("operator", vec!["research.edit".to_string()]));
    // An admin-set password must be replaced at first sign-in (covered in identity_system_0_7); skip that step here.
    sqlx::query("UPDATE users SET password_must_change=false WHERE username='olga'").execute(&st.db).await.unwrap();
    let (olga, olga_csrf) = login(&app, &st, "olga").await;
    let (s, _, _) = send(&app, form("/research", &olga, format!("title=Olga+case&csrf={olga_csrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "granted permission works");
    let (s, _, _) = send(&app, form("/cves/import", &olga, format!("cve=CVE-2021-44228&csrf={olga_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "ungranted permission refused");
    let (s, _, _) = send(&app, form("/settings/users", &olga, format!("username=evil&role=admin&password=correct+horse+battery&confirm=correct+horse+battery&csrf={olga_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "operator cannot create users");

    // revoking takes effect on the next request (permissions are read per request)
    let olga_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='olga'").fetch_one(&st.db).await.unwrap();
    send(&app, form(&format!("/settings/users/{olga_id}"), &alice, format!("role=operator&display_name=Olga&csrf={alice_csrf}"))).await;
    let (s, _, _) = send(&app, form("/research", &olga, format!("title=Olga+case+2&csrf={olga_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // anti-lockout: an admin cannot drop their own level nor deactivate themselves
    let alice_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='alice'").fetch_one(&st.db).await.unwrap();
    send(&app, form(&format!("/settings/users/{alice_id}"), &alice, format!("role=operator&csrf={alice_csrf}"))).await;
    send(&app, form(&format!("/settings/users/{alice_id}/toggle"), &alice, format!("csrf={alice_csrf}"))).await;
    let (role, active): (String, bool) = sqlx::query_as("SELECT role, active FROM users WHERE id=$1").bind(alice_id).fetch_one(&st.db).await.unwrap();
    assert_eq!((role.as_str(), active), ("admin", true));

    // software update: CSRF required on upload, bad names refused, apply of an unknown package refused
    let up = |c: &str, csrf: &str, name: &str| Request::post(format!("/settings/update/upload?name={name}")).header("cookie", c).header("x-csrf-token", csrf).body(Body::from(vec![0u8; 2048])).unwrap();
    let (s, _, _) = send(&app, up(&alice, "nope", "forge-update-9.9.9.tar.gz")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&app, up(&alice, &alice_csrf, "evil.sh")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, b) = send(&app, up(&alice, &alice_csrf, "forge-update-9.9.9.tar.gz")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.contains("\"can_apply\":false"), "garbage upload must fail preflight: {b}");
    let (s, h, _) = send(&app, form("/settings/update/apply", &alice, format!("name=forge-update-9.9.9.tar.gz&csrf={alice_csrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("not%20applied")), "{h:?}");
    send(&app, form("/settings/update/delete", &alice, format!("name=forge-update-9.9.9.tar.gz&csrf={alice_csrf}"))).await;
    assert!(!crate::update::staging_dir(&st.cfg).join("forge-update-9.9.9.tar.gz").exists());
    // a request is shown as queued until the host takes it, and a second one waits for it
    let id = crate::update::enqueue(&st.cfg, "forge-docker-9.9.9.tar", false, "alice").unwrap();
    assert!(crate::update::read_status(&st.cfg, &id).is_some_and(|s| s["state"] == "queued"));
    let (s, h, b) = send(&app, get(&alice, "/settings/update")).await;
    assert!(b.contains(&format!("data-watch=\"{id}\"")) && b.contains("forge-docker-9.9.9.tar"), "{s} {h:?} {b}");
    std::fs::remove_file(crate::update::requests_dir(&st.cfg).join(format!("{id}.json"))).unwrap();
}

#[tokio::test]
async fn two_factor_and_trusted_hosts() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();
    let login_from = |user: &str, ip: &str| Request::post("/login").header("content-type", "application/x-www-form-urlencoded").header("x-real-ip", ip)
        .body(Body::from(format!("username={user}&password=correct+horse+battery"))).unwrap();
    let cookie_of = |h: &[(String, String)]| h.iter().find(|(k, _)| k == "set-cookie").map(|(_, v)| v.split(';').next().unwrap().to_string()).expect("cookie");
    let now = || chrono::Utc::now().timestamp() as u64;

    // --- 2FA: setup -> enable with a real code -> sign-in needs the code, once
    let (rita, rita_csrf) = login(&app, &st, "rita").await;
    send(&app, form("/account/2fa/setup", &rita, format!("csrf={rita_csrf}"))).await;
    let (_, _, b) = send(&app, get(&rita, "/account")).await;
    assert!(b.contains("<svg") && b.contains("totpkey"), "QR + key shown during setup");
    let enc: Vec<u8> = sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    let key = st.sbox.open(&enc).unwrap();
    let code = |step: u64| format!("{:06}", crate::mfa::code_at(&key, step));
    send(&app, form("/account/2fa/enable", &rita, format!("code=000000&csrf={rita_csrf}"))).await;
    let on: bool = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    assert!(!on, "a wrong code does not enable 2FA");
    let en_step = now() / 30 - 1;
    send(&app, form("/account/2fa/enable", &rita, format!("code={}&csrf={rita_csrf}", code(en_step)))).await;
    let on: bool = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    assert!(on);

    let (s, h, _) = send(&app, login_from("rita", "10.20.30.9")).await;
    assert!(s.is_redirection() && h.iter().any(|(k, v)| k == "location" && v == "/login/2fa"), "{h:?}");
    let pending = cookie_of(&h);
    let (s, h, _) = send(&app, get(&pending, "/")).await;
    assert!(s.is_redirection() && h.iter().any(|(k, v)| k == "location" && v == "/login"), "a pending session is not a session");
    let (s, _, b) = send(&app, get(&pending, "/login/2fa")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("one-time-code"));
    let post_code = |c: &str, code: String| Request::post("/login/2fa").header("content-type", "application/x-www-form-urlencoded").header("cookie", c).body(Body::from(format!("code={code}"))).unwrap();
    let (_, h, _) = send(&app, post_code(&pending, code(en_step))).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.starts_with("/login/2fa?err=")), "the step used to enable is spent: {h:?}");
    let good = code(now() / 30 + 1); // newest accepted step: later than anything spent above
    let (_, h, _) = send(&app, post_code(&pending, good.clone())).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/"), "{h:?}");
    let full = cookie_of(&h);
    assert_ne!(full, pending, "session token rotated after the code");
    let (s, _, _) = send(&app, get(&full, "/")).await;
    assert_eq!(s, StatusCode::OK);
    // the same code cannot open a second session
    let (_, h, _) = send(&app, login_from("rita", "10.20.30.9")).await;
    let (_, h, _) = send(&app, post_code(&cookie_of(&h), good)).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.starts_with("/login/2fa?err=")), "replay refused: {h:?}");

    // admin reset (lost device) -> password alone works again
    let (alice, alice_csrf) = login(&app, &st, "alice").await;
    let rita_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    send(&app, form(&format!("/settings/users/{rita_id}/2fa-reset"), &alice, format!("csrf={alice_csrf}"))).await;
    let (_, h, _) = send(&app, login_from("rita", "10.20.30.9")).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/"), "{h:?}");

    // --- trusted hosts: per user, at sign-in and on API tokens; anti-lockout on your own list
    send(&app, form(&format!("/settings/trusted-hosts/{rita_id}"), &alice, format!("hosts=10.9.9.0%2F24&csrf={alice_csrf}"))).await;
    let (_, h, _) = send(&app, login_from("rita", "10.20.30.9")).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.starts_with("/login?err=invalid%20username%20or%20password&seal=")), "outside: looks like bad credentials {h:?}");
    let reason: String = sqlx::query_scalar("SELECT detail->>'reason' FROM audit_log WHERE action='auth.login_failed' ORDER BY id DESC LIMIT 1").fetch_one(&st.db).await.unwrap();
    assert_eq!(reason, crate::auth::UNTRUSTED_HOST);
    let (_, h, _) = send(&app, login_from("rita", "10.9.9.5")).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/"), "inside: {h:?}");
    let tok = crate::auth::create_token(&st, rita_id, "t", false, 30).await.unwrap();
    let api = |ip: &str| Request::get("/api/v1/signatures").header("authorization", format!("Bearer {tok}")).header("x-real-ip", ip).body(Body::empty()).unwrap();
    let (s_out, _, _) = send(&app, api("10.20.30.9")).await;
    let (s_in, _, _) = send(&app, api("10.9.9.5")).await;
    assert_eq!((s_out.is_success(), s_in.is_success()), (false, true), "token bound to trusted hosts");
    // another container that writes the header itself is not nginx
    let mut forged = api("10.9.9.5");
    forged.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([172, 30, 10, 9], 4000))));
    assert!(!send(&app, forged).await.0.is_success(), "X-Real-IP from anyone but the web server is ignored");
    send(&app, form(&format!("/settings/trusted-hosts/{rita_id}"), &alice, format!("hosts=nonsense&csrf={alice_csrf}"))).await;
    let kept: Vec<String> = sqlx::query_scalar("SELECT trusted_hosts FROM users WHERE id=$1").bind(rita_id).fetch_one(&st.db).await.unwrap();
    assert_eq!(kept, vec!["10.9.9.0/24".to_string()], "invalid input changes nothing");
    let alice_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='alice'").fetch_one(&st.db).await.unwrap();
    let own = Request::post(format!("/settings/trusted-hosts/{alice_id}")).header("content-type", "application/x-www-form-urlencoded").header("cookie", &alice).header("x-real-ip", "10.20.30.1")
        .body(Body::from(format!("hosts=10.9.9.0%2F24&csrf={alice_csrf}"))).unwrap();
    send(&app, own).await;
    let mine: Vec<String> = sqlx::query_scalar("SELECT trusted_hosts FROM users WHERE id=$1").bind(alice_id).fetch_one(&st.db).await.unwrap();
    assert!(mine.is_empty(), "anti-lockout: an admin cannot exclude their own current address");
}

#[tokio::test]
async fn trust_store_import_refuse_toggle_delete() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, csrf) = login(&app, &st, "alice").await;
    let (vic, vic_csrf) = login(&app, &st, "vic").await;
    let enc = |s: &str| crate::state::urlenc(s);
    let chain = format!("{}{}", crate::trust::tests::CA, crate::trust::tests::LEAF);
    // operator cannot import
    let (s, _, _) = send(&app, form("/settings/trust-store", &vic, format!("pem={}&csrf={vic_csrf}", enc(&chain)))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // a chain: the CA lands, the leaf is refused with the reason
    let (s, h, _) = send(&app, form("/settings/trust-store", &alice, format!("pem={}&note=lab&csrf={csrf}", enc(&chain)))).await;
    assert!(s.is_redirection());
    let loc = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
    assert!(loc.contains("imported") && loc.contains("refused"), "{loc}");
    let (id, on): (uuid::Uuid, bool) = sqlx::query_as("SELECT id, enabled FROM trusted_cas WHERE name='FORGE Test Root CA'").fetch_one(&st.db).await.unwrap();
    assert!(on);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trusted_cas").fetch_one(&st.db).await.unwrap(), 1, "leaf must not be stored");
    // idempotent re-import, garbage refused
    send(&app, form("/settings/trust-store", &alice, format!("pem={}&csrf={csrf}", enc(crate::trust::tests::CA)))).await;
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trusted_cas").fetch_one(&st.db).await.unwrap(), 1);
    let (_, h, _) = send(&app, form("/settings/trust-store", &alice, format!("pem=hello&csrf={csrf}"))).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("certificate")));
    let (_, _, b) = send(&app, Request::get("/settings/trust-store").header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(b.contains("FORGE Test Root CA") && b.contains("b-ok"));
    // toggle, then delete; each audited
    send(&app, form(&format!("/settings/trust-store/{id}/toggle"), &alice, format!("csrf={csrf}"))).await;
    assert!(!sqlx::query_scalar::<_, bool>("SELECT enabled FROM trusted_cas WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap());
    send(&app, form(&format!("/settings/trust-store/{id}/delete"), &alice, format!("csrf={csrf}"))).await;
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trusted_cas").fetch_one(&st.db).await.unwrap(), 0);
    let acts: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log WHERE action LIKE 'trust_store.%' ORDER BY id").fetch_all(&st.db).await.unwrap();
    assert!(acts.contains(&"trust_store.import".into()) && acts.contains(&"trust_store.update".into()) && acts.contains(&"trust_store.delete".into()), "{acts:?}");
}

pub(crate) fn loc(h: &[(String, String)]) -> String {
    h.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone()).unwrap_or_default()
}

fn plain_login(user: &str, pw: &str) -> Request<Body> {
    Request::post("/login").header("content-type", "application/x-www-form-urlencoded").body(Body::from(format!("username={user}&password={}", crate::state::urlenc(pw)))).unwrap()
}

/// 0.7.0: service accounts + expiring keys, backup endpoint, password policy, RADIUS sign-in, proxy, diagnostics, web-cert validation.
#[tokio::test]
async fn identity_system_0_7() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, csrf) = login(&app, &st, "alice").await;
    let (vic, _) = login(&app, &st, "vic").await;
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();
    for p in ["/settings/password-policy", "/settings/auth-sources", "/settings/proxy", "/settings/web-cert", "/settings/backup"] {
        let (s, _, _) = send(&app, get(&vic, p)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{p} is admin-only");
    }

    // --- API key for a NEW service account, shown once, expiring
    let (_, h, _) = send(&app, form("/settings/tokens", &alice, format!("name=collector&days=0&account=new&username=svc-backup&csrf={csrf}"))).await;
    assert!(loc(&h).contains("expiry"), "days=0 refused");
    let (s, _, b) = send(&app, form("/settings/tokens", &alice, format!("name=collector&days=5&account=new&username=svc-backup&display_name=SATOM&p_system.backup=on&write=on&csrf={csrf}"))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let key = regex::Regex::new(r"forge_[0-9a-f]{12}_[0-9a-f]{40}").unwrap().find(&b).expect("key shown once on the page").as_str().to_string();
    let (kind, pw_hash, perms): (String, String, Vec<String>) = sqlx::query_as("SELECT kind, password_hash, permissions FROM users WHERE username='svc-backup'").fetch_one(&st.db).await.unwrap();
    assert_eq!((kind.as_str(), pw_hash.as_str(), perms), ("service", "!service", vec!["system.backup".to_string()]));
    // Even with a real password hash planted, the kind alone refuses interactive sign-in.
    sqlx::query("UPDATE users SET password_hash=$1 WHERE username='svc-backup'").bind(crate::auth::hash_password("correct horse battery").unwrap()).execute(&st.db).await.unwrap();
    let (_, h, _) = send(&app, plain_login("svc-backup", "correct horse battery")).await;
    assert!(loc(&h).starts_with("/login?err="), "a service account cannot sign in: {h:?}");
    let days: f64 = sqlx::query_scalar("SELECT extract(epoch FROM expires_at - now())::float8 / 86400 FROM api_tokens WHERE name='collector'").fetch_one(&st.db).await.unwrap();
    assert!((4.9..5.1).contains(&days), "expires in 5 days: {days}");
    let bearer = |p: &str| Request::get(p).header("authorization", format!("Bearer {key}")).body(Body::empty()).unwrap();
    let (s, _, _) = send(&app, bearer("/api/v1/signatures")).await;
    assert_eq!(s, StatusCode::OK);

    // --- backup: no passphrase -> 503; short passphrase refused; then ciphertext that decrypts to a tar.gz
    let (s, _, b) = send(&app, bearer("/api/v1/system/backup")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    let (_, h, _) = send(&app, form("/settings/backup/passphrase", &alice, format!("passphrase=short&confirm=short&csrf={csrf}"))).await;
    assert!(loc(&h).contains("16"));
    let pass = "a long backup passphrase 1";
    send(&app, form("/settings/backup/passphrase", &alice, format!("passphrase={0}&confirm={0}&csrf={csrf}", crate::state::urlenc(pass)))).await;
    let res = app.clone().oneshot(bearer("/api/v1/system/backup")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("content-disposition").unwrap().to_str().unwrap().contains(".tar.gz.enc"));
    let enc = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&enc[..8], b"FORGEBK1");
    let tgz = crate::backup::decrypt(pass, &enc).unwrap();
    assert_eq!(&tgz[..2], &[0x1f, 0x8b], "gzip inside");
    assert!(crate::backup::decrypt("wrong passphrase here!", &enc).is_err());
    let read_key = crate::auth::create_token(&st, sqlx::query_scalar("SELECT id FROM users WHERE username='svc-backup'").fetch_one(&st.db).await.unwrap(), "ro", false, 1).await.unwrap();
    let (s, _, _) = send(&app, Request::get("/api/v1/system/backup").header("authorization", format!("Bearer {read_key}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a read-scoped key cannot take a backup");
    // --- "Allow SATOM": the switch lets that account's read key (SATOM's packages key) collect; off = refused again
    let svc: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='svc-backup'").fetch_one(&st.db).await.unwrap();
    let ro = || Request::get("/api/v1/system/backup").header("authorization", format!("Bearer {read_key}")).body(Body::empty()).unwrap();
    let (_, h, _) = send(&app, form("/settings/backup/satom", &alice, format!("user_id={}&enabled=on&csrf={csrf}", sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM users WHERE kind<>'service' LIMIT 1").fetch_one(&st.db).await.unwrap()))).await;
    assert!(loc(&h).contains("not%20an%20active%20service%20account"), "{}", loc(&h));
    send(&app, form("/settings/backup/satom", &alice, format!("user_id={svc}&enabled=on&csrf={csrf}"))).await;
    let (s, _, b) = send(&app, ro()).await;
    assert_eq!(s, StatusCode::OK, "allowed account collects with a read key: {}", b.chars().take(200).collect::<String>());
    send(&app, form("/settings/backup/satom", &alice, format!("user_id={svc}&csrf={csrf}"))).await;
    let (s, _, _) = send(&app, ro()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "switch off = refused");
    sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE name='collector'").execute(&st.db).await.unwrap();
    let (s, _, _) = send(&app, bearer("/api/v1/signatures")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "an expired key is dead");

    // --- password policy: every rule listed, admin-set password must be replaced, history, max age
    send(&app, form("/settings/password-policy", &alice, format!("min_length=16&require_digit=on&forbid_personal=on&history=2&max_age_days=30&warn_days=7&csrf={csrf}"))).await;
    let (_, h, _) = send(&app, form("/settings/users", &alice, format!("username=pat&role=operator&password=short&confirm=short&csrf={csrf}"))).await;
    let l = loc(&h);
    assert!(l.contains("password%20refused") && l.contains("16") && l.contains("digit"), "{l}");
    let first = "Correct-horse-battery-9";
    send(&app, form("/settings/users", &alice, format!("username=pat&role=operator&password={0}&confirm={0}&csrf={csrf}", first))).await;
    let (_, h, _) = send(&app, plain_login("pat", first)).await;
    assert_eq!(loc(&h), "/login/password?u=pat", "admin-set password must be changed first");
    assert!(h.iter().all(|(k, _)| k != "set-cookie"), "no session before the change");
    let change = |cur: &str, new: &str| Request::post("/login/password").header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("username=pat&current={}&new={1}&confirm={1}", crate::state::urlenc(cur), crate::state::urlenc(new)))).unwrap();
    let (_, h, _) = send(&app, change(first, first)).await;
    assert!(loc(&h).contains("err="), "same password refused");
    let (_, h, _) = send(&app, change("wrong-current-pass-1", "Another-long-pass-77")).await;
    assert!(loc(&h).contains("err="), "current password proven first");
    let (_, h, _) = send(&app, change(first, "Another-long-pass-77")).await;
    assert_eq!(loc(&h), "/", "{h:?}");
    assert!(h.iter().any(|(k, _)| k == "set-cookie"));
    let hist: Vec<String> = sqlx::query_scalar("SELECT password_history FROM users WHERE username='pat'").fetch_one(&st.db).await.unwrap();
    assert_eq!(hist.len(), 1, "old hash kept for the history rule");
    sqlx::query("UPDATE users SET password_changed_at = now() - interval '31 days' WHERE username='pat'").execute(&st.db).await.unwrap();
    let (_, h, _) = send(&app, plain_login("pat", "Another-long-pass-77")).await;
    assert_eq!(loc(&h), "/login/password?u=pat", "expired by max age");
    let (_, h, _) = send(&app, change("Another-long-pass-77", first)).await;
    assert!(loc(&h).contains("err="), "history: a previous password is refused");

    // --- FortiAuthenticator / RADIUS sign-in with JIT provisioning, pinned source
    let port = crate::directory::tests::mock_radius("s3cret").await;
    let (_, h, _) = send(&app, form("/settings/auth-sources", &alice, format!("which=radius&host=127.0.0.1&port={port}&enabled=on&position=1&csrf={csrf}"))).await;
    assert!(loc(&h).contains("shared%20secret"), "enabling needs the secret: {}", loc(&h));
    send(&app, form("/settings/auth-sources", &alice, format!("which=radius&host=127.0.0.1&port={port}&secret=s3cret&timeout_s=2&nas_id=forge&enabled=on&position=1&csrf={csrf}"))).await;
    send(&app, form("/settings/auth-sources", &alice, format!("which=general&p_research.edit=on&csrf={csrf}"))).await;
    let stored: serde_json::Value = sqlx::query_scalar("SELECT value FROM settings WHERE key='auth.sources'").fetch_one(&st.db).await.unwrap();
    assert!(!stored.to_string().contains("s3cret"), "secret sealed at rest");
    let (_, h, _) = send(&app, form("/settings/auth-sources/test", &alice, format!("which=radius&test_user=dora&test_password=correct+horse+battery&csrf={csrf}"))).await;
    assert!(loc(&h).contains("%E2%9C%93"), "test button: {}", loc(&h));
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE username='dora'").fetch_one(&st.db).await.unwrap(), 0, "a test provisions nobody");
    let (_, h, _) = send(&app, plain_login("dora", "wrong")).await;
    assert!(loc(&h).starts_with("/login?err=invalid"), "{h:?}");
    let reason: String = sqlx::query_scalar("SELECT detail->>'reason' FROM audit_log WHERE action='auth.login_failed' ORDER BY id DESC LIMIT 1").fetch_one(&st.db).await.unwrap();
    assert!(reason.contains("denied by mock"), "real reason only in the audit: {reason}");
    let (_, h, _) = send(&app, plain_login("dora", "correct horse battery")).await;
    assert_eq!(loc(&h), "/", "{h:?}");
    let (src, perms, hash): (String, Vec<String>, String) = sqlx::query_as("SELECT auth_source, permissions, password_hash FROM users WHERE username='dora'").fetch_one(&st.db).await.unwrap();
    assert_eq!((src.as_str(), perms, hash.as_str()), ("radius", vec!["research.edit".to_string()], "!directory"));
    let (_, h, _) = send(&app, plain_login("rita", "correct horse battery")).await;
    assert_eq!(loc(&h), "/", "local accounts keep working with a directory enabled");
    // Empty password = unauthenticated bind that AD accepts: refused BEFORE any connection (port 1 would fail differently).
    let dead = crate::directory::Ldap { host: "127.0.0.1".into(), port: 1, ..Default::default() };
    assert_eq!(crate::directory::ldap_auth(&st, "ad", &dead, "dora", "").await.unwrap_err(), "empty password");
    send(&app, form("/settings/auth-sources", &alice, format!("which=radius&host=127.0.0.1&port={port}&csrf={csrf}"))).await; // disable
    let (_, h, _) = send(&app, plain_login("dora", "correct horse battery")).await;
    assert!(loc(&h).starts_with("/login?err="), "pinned to RADIUS: disabled source = no sign-in");

    // --- outbound proxy: validation, traffic goes through it, bypass goes direct
    let (_, h, _) = send(&app, form("/settings/proxy", &alice, format!("enabled=on&url=socks5%3A%2F%2Fp%3A1080&csrf={csrf}"))).await;
    assert!(loc(&h).contains("http"), "{}", loc(&h));
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pport = lis.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut c, _)) = lis.accept().await else { return };
            let mut buf = [0u8; 2048];
            let n = c.read(&mut buf).await.unwrap_or(0);
            seen2.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
        }
    });
    send(&app, form("/settings/proxy", &alice, format!("enabled=on&url=http%3A%2F%2F127.0.0.1%3A{pport}&bypass=direct.invalid&csrf={csrf}"))).await;
    let (_, h, _) = send(&app, form("/settings/proxy/test", &alice, format!("url=http%3A%2F%2Ffeeds.example.invalid%2Fx&csrf={csrf}"))).await;
    assert!(loc(&h).contains("HTTP%20200"), "{}", loc(&h));
    assert!(seen.lock().unwrap().contains("GET http://feeds.example.invalid/x"), "request went through the proxy");
    let (_, h, _) = send(&app, form("/settings/proxy/test", &alice, format!("url=http%3A%2F%2Fdirect.invalid%2F&csrf={csrf}"))).await;
    assert!(loc(&h).contains("%E2%9C%97"), "bypassed host goes direct (and fails to resolve): {}", loc(&h));
    send(&app, form("/settings/proxy", &alice, format!("csrf={csrf}"))).await; // off again

    // --- diagnostics + web certificate validation (no valid request is queued: data_dir is shared with the live runner)
    let (s, _, b) = send(&app, get(&alice, "/settings/diagnostics?format=json")).await;
    assert_eq!(s, StatusCode::OK);
    let d: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert!(d["checks"].as_array().unwrap().iter().any(|c| c["name"] == "Database" && c["status"] == "ok"), "{b}");
    assert!(d["checks"].as_array().unwrap().iter().any(|c| c["name"] == "API keys expiring in 30 days"));
    let (_, h, _) = send(&app, form("/settings/web-cert", &alice, format!("cert={}&key=x&csrf={csrf}", crate::state::urlenc(crate::trust::tests::CA)))).await;
    // In a container (scripts/dev-docker.sh) the page refuses before validating: nothing there would install the pair.
    let want = if crate::state::runner_state("forge-tls.path") == "docker" { "Docker" } else { "leaf" };
    assert!(loc(&h).contains(want), "{}", loc(&h));
    assert!(crate::webtls::check(crate::trust::tests::CA, "x").unwrap_err().contains("leaf"));
    let acts: Vec<String> = sqlx::query_scalar("SELECT DISTINCT action FROM audit_log").fetch_all(&st.db).await.unwrap();
    for a in ["user.create_service", "api_token.create", "backup.download", "password_policy.update", "auth.password_changed_due", "user.provision_directory", "auth_source.update", "auth_source.test", "proxy.update", "proxy.test"] {
        assert!(acts.iter().any(|x| x == a), "audited: {a} in {acts:?}");
    }
}

/// Real directory server (throwaway OpenLDAP in the Docker lab). Runs only when FORGE_LDAP_HOST, _PORT, _BIND_DN,
/// _BIND_PW, _BASE, _USER, _USER_DN and _USER_PW are set; skipped otherwise.
#[tokio::test]
async fn live_ldap_when_configured() {
    let e = |k: &str| std::env::var(format!("FORGE_LDAP_{k}")).ok().filter(|v| !v.is_empty());
    let (Some(host), Some(port), Some(bind_dn), Some(bind_pw), Some(base), Some(user), Some(user_dn), Some(pw)) =
        (e("HOST"), e("PORT"), e("BIND_DN"), e("BIND_PW"), e("BASE"), e("USER"), e("USER_DN"), e("USER_PW")) else { eprintln!("FORGE_LDAP_* unset: skipped"); return; };
    let Some((_, st)) = setup().await else { return; };
    use crate::directory::{ldap_auth, ldap_probe, seal, Ldap};
    let port: u16 = port.parse().unwrap();
    let c = Ldap { host: host.clone(), port, bind_dn: bind_dn.clone(), bind_password_enc: seal(&st, &bind_pw), base_dn: base.clone(), user_attr: "uid".into(), tls_verify: true, ..Default::default() };
    assert!(ldap_probe(&st, &c).await.unwrap().contains("base DN readable"));
    ldap_auth(&st, "ldap", &c, &user, &pw).await.expect("service bind -> search -> user re-bind");
    assert!(ldap_auth(&st, "ldap", &c, &user, "definitely-wrong-password").await.unwrap_err().contains("invalid password"));
    assert!(ldap_auth(&st, "ldap", &c, "no-such-user-forge", &pw).await.unwrap_err().contains("not found"));
    assert!(ldap_auth(&st, "ldap", &c, &user, "").await.is_err(), "empty password is never an anonymous success");
    assert!(ldap_auth(&st, "ldap", &c, "*", &pw).await.is_err(), "wildcard escaped, no match");
    let grp = Ldap { group_filter: "(memberOf=cn=forge-group-that-does-not-exist,ou=groups,dc=x)".into(), ..c.clone() };
    assert!(ldap_auth(&st, "ldap", &grp, &user, &pw).await.unwrap_err().contains("group"));
    let wrong_svc = Ldap { bind_password_enc: seal(&st, "nope"), ..c.clone() };
    assert!(ldap_auth(&st, "ldap", &wrong_svc, &user, &pw).await.unwrap_err().contains("service bind"));
    // AD mode = direct bind as the principal (no UPN on OpenLDAP: the user DN stands in for user@domain), then confirm under the base DN.
    let ad = Ldap { host: host.clone(), port, tls_verify: true, ..Default::default() };
    ldap_auth(&st, "ad", &ad, &user_dn, &pw).await.expect("AD-style direct bind");
    assert!(ldap_auth(&st, "ad", &ad, &user_dn, "definitely-wrong-password").await.is_err());
    // StartTLS: the server's self-signed certificate fails with verification on, works with it off.
    let tls = Ldap { start_tls: true, ..c.clone() };
    assert!(ldap_probe(&st, &tls).await.is_err(), "unknown issuer must fail with verification on");
    ldap_probe(&st, &Ldap { tls_verify: false, ..tls.clone() }).await.expect("StartTLS with verification off");
    ldap_auth(&st, "ldap", &Ldap { tls_verify: false, ..tls }, &user, &pw).await.expect("full sign-in over StartTLS");
}

#[tokio::test]
async fn list_column_filters() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, _) = login(&app, &st, "alice").await;
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();
    sqlx::query("INSERT INTO cves(id, vendor, product, cvss_score, epss, kev) VALUES ('CVE-2099-0001','Zzfiltvendor','alpha',9.8,0.9,true), ('CVE-2099-0002','Zzfiltvendor','beta',5.0,0.001,false) ON CONFLICT (id) DO NOTHING")
        .execute(&st.db).await.unwrap();
    let (s, _, b) = send(&app, get(&alice, "/cves?f_vendor=zzfiltvendor")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("CVE-2099-0001") && b.contains("CVE-2099-0002"), "text column filter matches vendor");
    let (_, _, b) = send(&app, get(&alice, "/cves?f_vendor=zzfiltvendor&f_cvss=7&kev=1")).await;
    assert!(b.contains("CVE-2099-0001") && !b.contains("CVE-2099-0002"), "value filters narrow the rows");
    assert!(b.contains(r#"<option value="7" selected>"#), "the chosen value stays selected in the header");
    let (_, _, b) = send(&app, get(&alice, "/cves?f_vendor=zzfiltvendor&f_epss=0.5")).await;
    assert!(b.contains("CVE-2099-0001") && !b.contains("CVE-2099-0002"));
    let (s, _, _) = send(&app, get(&alice, "/cves?f_cvss=abc&f_epss=x")).await;
    assert_eq!(s, StatusCode::OK, "a tampered number is ignored, not a 500");
    sqlx::query("INSERT INTO test_cases(id, corpus, name, kind, path, query, expect_block, author_kind) VALUES (gen_random_uuid(),'zzcorpus','zz union case','negative','/search','q=union+station',false,'seed'), (gen_random_uuid(),'zzcorpus','zz home case','negative','/','',false,'seed'), (gen_random_uuid(),'zzcorpus','zz attack case','positive','/x','id=1',true,'human')")
        .execute(&st.db).await.unwrap();
    let (s, _, b) = send(&app, get(&alice, "/corpus?f_corpus=zzcorpus&f_expect=allow&f_sig=-&f_req=union")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("zz union case") && !b.contains("zz home case") && !b.contains("zz attack case"), "corpus text + value filters");
    let (_, _, b) = send(&app, get(&alice, "/corpus?f_corpus=zzcorpus&f_expect=block&f_author=human")).await;
    assert!(b.contains("zz attack case") && !b.contains("zz union case"));
    assert!(b.contains(r#"<option value="zzcorpus" selected>"#), "corpus values come from the data");
    let (_, _, b) = send(&app, get(&alice, "/corpus?f_corpus=zzcorpus&f_kind=regression")).await;
    assert!(b.contains("No test cases match"));
    sqlx::query("DELETE FROM test_cases WHERE corpus='zzcorpus'").execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM cves WHERE id LIKE 'CVE-2099-%'").execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn ai_review_queue_for_operators() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();
    let case = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO research_cases(id, title) VALUES ($1, 'Zz queue case')").bind(case).execute(&st.db).await.unwrap();
    let (pending, done) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for (id, review) in [(pending, "pending"), (done, "accepted")] {
        sqlx::query("INSERT INTO ai_tasks(id, agent_slug, subject_type, subject_id, instruction, prompt_hash, status, review_state) VALUES ($1,'cve-researcher','research',$2,'','x','succeeded',$3)")
            .bind(id).bind(case.to_string()).bind(review).execute(&st.db).await.unwrap();
    }
    // operator with ai.run: sees the queue (only the pending one), the subject title, the link to decide, and the sidebar entry
    let (rita, _) = login(&app, &st, "rita").await;
    let (s, _, b) = send(&app, get(&rita, "/ai/review")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains(&format!("/ai/tasks/{pending}")) && !b.contains(&format!("/ai/tasks/{done}")), "only unreviewed tasks are queued");
    assert!(b.contains("Zz queue case") && b.contains(r#"href="/ai/review""#), "subject title + sidebar entry");
    assert!(!b.contains("needs the <b>ai.run</b>"));
    // operator without permissions: still sees the queue, told why they cannot decide
    let (vic, _) = login(&app, &st, "vic").await;
    let (s, _, b) = send(&app, get(&vic, "/ai/review")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains(&format!("/ai/tasks/{pending}")) && b.contains("needs the <b>ai.run</b>"));
    // the dashboard KPI leads to the queue
    let (_, _, b) = send(&app, get(&vic, "/")).await;
    assert!(b.contains("open the review queue"));
    sqlx::query("DELETE FROM ai_tasks WHERE subject_id=$1").bind(case.to_string()).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM research_cases WHERE id=$1").bind(case).execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn research_list_review_filters_and_active_pref() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let get = |c: &str, p: &str| Request::get(p).header("cookie", c).body(Body::empty()).unwrap();
    let (open_case, closed_case) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    sqlx::query("INSERT INTO research_cases(id, title, status) VALUES ($1,'Zz open case','analysis'), ($2,'Zz closed case','closed')")
        .bind(open_case).bind(closed_case).execute(&st.db).await.unwrap();
    for review in ["pending", "accepted"] {
        sqlx::query("INSERT INTO ai_tasks(id, agent_slug, subject_type, subject_id, status, review_state) VALUES ($1,'cve-researcher','research',$2,'succeeded',$3)")
            .bind(uuid::Uuid::new_v4()).bind(open_case.to_string()).bind(review).execute(&st.db).await.unwrap();
    }
    let (rita, rcsrf) = login(&app, &st, "rita").await;
    let (s, _, b) = send(&app, get(&rita, "/research")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("Zz open case") && b.contains("Zz closed case"));
    assert!(b.contains("1 waiting") && b.contains("1 done"), "review column: waiting + complete counts");
    assert!(b.contains("f-nav-alert"), "sidebar alert while a proposal waits");
    assert!(b.contains(r#"data-dialog="new""#) && b.contains(r#"<dialog class="f-dialog" id="new""#), "new case is a modal for research.edit");
    let (_, _, b) = send(&app, get(&rita, "/research?f_review=pending")).await;
    assert!(b.contains("Zz open case") && !b.contains("Zz closed case"), "review filter");
    let (_, _, b) = send(&app, get(&rita, "/research?f_status=closed&f_title=zz")).await;
    assert!(!b.contains("Zz open case") && b.contains("Zz closed case") && b.contains(r#"<option value="closed" selected>"#), "status + title filters");
    // the switch is saved on the profile and returns to the same filtered list
    let (s, h, _) = send(&app, form("/research/prefs", &rita, format!("active_only=1&qs=f_title%3Dzz&csrf={rcsrf}"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/research?f_title=zz"), "{h:?}");
    let (_, _, b) = send(&app, get(&rita, "/research")).await;
    assert!(b.contains("Zz open case") && !b.contains("Zz closed case") && b.contains(r#"aria-checked="true""#), "active only hides closed, persists");
    let (_, h, _) = send(&app, form("/research/prefs", &rita, format!("active_only=0&qs=%0d%0aSet-Cookie:x&csrf={rcsrf}"))).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v == "/research"), "a tampered qs is dropped");
    let (_, _, b) = send(&app, get(&rita, "/research")).await;
    assert!(b.contains("Zz closed case") && b.contains(r#"aria-checked="false""#));
    // no research.edit: no modal; no pending proposal: no alert
    sqlx::query("UPDATE ai_tasks SET review_state='rejected' WHERE subject_id=$1").bind(open_case.to_string()).execute(&st.db).await.unwrap();
    let (vic, _) = login(&app, &st, "vic").await;
    let (_, _, b) = send(&app, get(&vic, "/research")).await;
    assert!(!b.contains(r#"data-dialog="new""#) && !b.contains("f-nav-alert") && b.contains("2 done"));
    sqlx::query("DELETE FROM ai_tasks WHERE subject_id=$1").bind(open_case.to_string()).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM research_cases WHERE id IN ($1,$2)").bind(open_case).bind(closed_case).execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn research_poc_cycle_on_a_fortiweb() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let rule = "forge-zz-traversal";
    // A site behind "the FortiWeb": answers 200 to everything and records the raw request line.
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lis.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut s, _)) = lis.accept().await else { break };
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            seen2.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string());
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nzz-body").await;
        }
    });
    let sat = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO integrations(id,kind,name,base_url,tls_fingerprint,deployments) VALUES($1,'satom','zz-poc','https://satom-poc.e2e.invalid','00',$2)")
        .bind(sat).bind(json!([{"id": 77, "state": "deployed", "signature": "zz-traversal", "signature_version": 3, "rule_name": rule,
            "appliance": "fortiweb-zz", "firmware": "FortiWeb-KVM 7.6.8,build1128", "signature_policy": "zz-sig", "package_name": "zz", "package_version": "1.0.0"},
            {"id": 78, "state": "imported", "signature": "zz-traversal", "rule_name": rule, "appliance": "other"}]))
        .execute(&st.db).await.unwrap();
    // The target only counts once it is a registered asset of an authorised engagement (refusals below).
    let (eng, asset) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    sqlx::query("INSERT INTO engagements(id,name,authorised,authorised_until) VALUES($1,'Zz PoC engagement',true,now() + interval '1 day')").bind(eng).execute(&st.db).await.unwrap();
    let case = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO research_cases(id, title, status) VALUES ($1,'Zz PoC case','mitigation')").bind(case).execute(&st.db).await.unwrap();
    let status = || async { sqlx::query_scalar::<_, String>("SELECT status FROM research_cases WHERE id=$1").bind(case).fetch_one(&st.db).await.unwrap() };
    let (rita, rcsrf) = login(&app, &st, "rita").await;
    let path = format!("/research/{case}/poc");
    let body = |imp: u32, req: &str| format!("deployment={sat}%3A{imp}&target_url=http%3A%2F%2F127.0.0.1%3A{port}&request={}&csrf={rcsrf}", crate::state::urlenc(req));

    // the page offers only deployed SATOM deployments; poc/checked cannot be picked by hand
    let (_, _, b) = send(&app, Request::get(format!("/research/{case}")).header("cookie", &rita).body(Body::empty()).unwrap()).await;
    assert!(b.contains(&format!(r#"value="{sat}:77""#)) && !b.contains(":78\"") && !b.contains("<option>checked</option>"), "deployed targets only, keyed by SATOM pairing");
    send(&app, form(&format!("/research/{case}"), &rita, format!("status=checked&confidence=high&csrf={rcsrf}"))).await;
    assert_eq!(status().await, "mitigation", "checked is never set by hand");
    // refusals: not deployed, bad target, bad request line; vic (no research.edit) is forbidden
    send(&app, form(&path, &rita, body(78, ""))).await;
    send(&app, form(&path, &rita, format!("deployment={sat}%3A77&target_url=http%3A%2F%2Fh%2Fpath&csrf={rcsrf}"))).await;
    send(&app, form(&path, &rita, body(77, "GET /a b"))).await;
    assert_eq!(status().await, "mitigation");
    let (vic, vcsrf) = login(&app, &st, "vic").await;
    let (s, _, _) = send(&app, form(&path, &vic, format!("deployment={sat}%3A77&target_url=http%3A%2F%2F127.0.0.1%3A{port}&csrf={vcsrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // no registered asset, then an asset outside the scope, then one behind another device: nothing is sent
    let refused = |why: &'static str| { let (app, req) = (app.clone(), form(&path, &rita, body(77, ""))); async move {
        let (_, h, _) = send(&app, req).await;
        let to = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
        assert!(to.contains(&crate::state::urlenc(why)), "{why}: {to}");
    }};
    refused("not a registered asset").await;
    sqlx::query("INSERT INTO range_assets(id, engagement_id, name, base_url) VALUES($1,$2,'zz-poc-site',$3)").bind(asset).bind(eng).bind(format!("http://127.0.0.1:{port}")).execute(&st.db).await.unwrap();
    refused("FORGE will not send").await;
    sqlx::query("INSERT INTO scope_rules(engagement_id,kind,host,ports) VALUES($1,'include','127.0.0.1','*')").bind(eng).execute(&st.db).await.unwrap();
    for (rid, name) in [("901", "another-fortiweb"), ("902", "fortiweb-zz")] {
        sqlx::query("INSERT INTO devices(id,integration_id,remote_id,name,kind,present) VALUES($1,$2,$3,$4,'fortiweb',true)").bind(uuid::Uuid::new_v4()).bind(sat).bind(rid).bind(name).execute(&st.db).await.unwrap();
    }
    sqlx::query("UPDATE range_assets SET integration_id=$2, appliance='901' WHERE id=$1").bind(asset).bind(sat).execute(&st.db).await.unwrap();
    refused("behind another-fortiweb").await;
    sqlx::query("UPDATE range_assets SET appliance='902' WHERE id=$1").bind(asset).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE engagements SET status='closed' WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    refused("the engagement is closed").await;
    sqlx::query("UPDATE engagements SET status='active' WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    assert!(status().await == "mitigation" && seen.lock().unwrap().is_empty(), "a refused PoC sends nothing");

    // attempt 1: SATOM's log never shows our rule -> back to analysis with the evidence
    send(&app, form(&path, &rita, body(77, "GET /cgi-bin/.%2e/.%2e/etc/x"))).await;
    assert_eq!(status().await, "poc");
    let (run, marker): (uuid::Uuid, String) = sqlx::query_as("SELECT id, marker FROM research_poc_runs WHERE case_id=$1 AND attempt=1").bind(case).fetch_one(&st.db).await.unwrap();
    crate::poc::send(&st, &run.to_string()).await.unwrap();
    let first = seen.lock().unwrap().iter().find(|l| l.contains(&format!("forge_poc={marker}.1"))).cloned().expect("request to prove sent");
    assert!(first.starts_with("GET /cgi-bin/.%2e/.%2e/etc/x?forge_poc="), "sent byte for byte, not normalised: {first}");
    for _ in 0..6 { crate::poc::apply(&st, run, Ok(vec![])).await.unwrap(); }
    assert_eq!(status().await, "analysis", "a miss sends the case back to analysis");
    let (rs, checks): (String, i32) = sqlx::query_as("SELECT status, checks FROM research_poc_runs WHERE id=$1").bind(run).fetch_one(&st.db).await.unwrap();
    assert_eq!((rs.as_str(), checks), ("failed", 6));

    // attempt 2: SATOM unreachable -> asked again within the budget, then error: the case returns to where it was
    send(&app, form(&path, &rita, body(77, "GET /cgi-bin/.%2e/.%2e/etc/x"))).await;
    let run2: uuid::Uuid = sqlx::query_scalar("SELECT id FROM research_poc_runs WHERE case_id=$1 AND attempt=2").bind(case).fetch_one(&st.db).await.unwrap();
    crate::poc::apply(&st, run2, Err("SATOM HTTP 502".into())).await.unwrap();
    assert_eq!(status().await, "poc", "one unreadable attack log is retried, not concluded");
    for _ in 0..5 { crate::poc::apply(&st, run2, Err("SATOM HTTP 502".into())).await.unwrap(); }
    assert_eq!(status().await, "analysis");
    // a lost job never leaves the case in poc: the scheduler ends runs older than 20 minutes
    send(&app, form(&path, &rita, body(77, "GET /x"))).await;
    sqlx::query("UPDATE research_poc_runs SET started_at = now() - interval '21 minutes' WHERE case_id=$1 AND status='running'").bind(case).execute(&st.db).await.unwrap();
    crate::poc::expire_stale(&st).await.unwrap();
    assert_eq!(status().await, "analysis", "stale run expired");
    // a refused status change still saves the other fields
    send(&app, form(&format!("/research/{case}"), &rita, format!("status=checked&confidence=high&root_cause=zz-root&csrf={rcsrf}"))).await;
    let rc: String = sqlx::query_scalar("SELECT root_cause FROM research_cases WHERE id=$1").bind(case).fetch_one(&st.db).await.unwrap();
    assert_eq!((status().await.as_str(), rc.as_str()), ("analysis", "zz-root"));

    // attempt 4: our rule caught the attack request (and another rule fired on a benign one) -> checked
    send(&app, form(&path, &rita, body(77, "GET /cgi-bin/.%2e/.%2e/etc/x"))).await;
    let (run3, m3): (uuid::Uuid, String) = sqlx::query_as("SELECT id, marker FROM research_poc_runs WHERE case_id=$1 AND attempt=4").bind(case).fetch_one(&st.db).await.unwrap();
    crate::trace::JOB.scope(424242, crate::poc::send(&st, &run3.to_string())).await.unwrap();
    let rows = vec![json!({"http_agent": format!("FORGE-PoC/{m3}.1"), "msg": format!("Raw URI triggered custom signature rule {rule}"), "action": "Alert_Deny", "msg_id": "000000000042"}),
                    json!({"http_agent": format!("FORGE-PoC/{m3}.2"), "msg": "Parameter triggered signature ID 010000045", "action": "Alert"})];
    crate::poc::apply(&st, run3, Ok(rows)).await.unwrap();
    assert_eq!(status().await, "checked");
    // trace: start, every request with what came back through the "FortiWeb", the verdict; tagged with the running job
    let (_, _, b) = send(&app, Request::get(format!("/research/{case}/trace")).header("cookie", &rita).body(Body::empty()).unwrap()).await;
    assert!(b.contains("poc.start") && b.contains("poc.request") && b.contains("poc.verdict") && b.contains(&format!("forge_poc={m3}.1")) && b.contains("zz-body"), "trace page");
    let (_, h, b) = send(&app, Request::get(format!("/research/{case}/trace?format=json")).header("cookie", &rita).body(Body::empty()).unwrap()).await;
    assert!(h.iter().any(|(k, v)| k == "content-disposition" && v.contains("attachment")), "json is a download");
    let t: serde_json::Value = serde_json::from_str(&b).unwrap();
    let mine: Vec<&serde_json::Value> = t["events"].as_array().unwrap().iter().filter(|e| e["step"] == "poc.request" && e["job_id"] == 424242).collect();
    assert!(!mine.is_empty() && mine.iter().all(|e| e["status"] == 200 && e["response"]["body"] == "zz-body" && e["duration_ms"].is_i64()), "{mine:?}");
    assert!(mine.iter().any(|e| e["url"].as_str().unwrap().contains("/cgi-bin/.%2e/.%2e/etc/x?forge_poc=")), "the exact URL is recorded");
    assert!(t["events"].as_array().unwrap().iter().any(|e| e["step"] == "poc.verdict" && e["response"]["verdict"] == "passed"), "verdict recorded");
    // rita lacks research.close: no approval; an operator can't close by hand either
    let (s, _, _) = send(&app, form(&format!("/research/{case}/close"), &rita, format!("csrf={rcsrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    send(&app, form(&format!("/research/{case}"), &rita, format!("status=closed&confidence=high&csrf={rcsrf}"))).await;
    assert_eq!(status().await, "checked");
    let (alice, acsrf) = login(&app, &st, "alice").await;
    let (_, _, b) = send(&app, Request::get(format!("/research/{case}")).header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(b.contains("Approve &amp; close") && b.contains("000000000042"), "approval offered, evidence shown");
    send(&app, form(&format!("/research/{case}/close"), &alice, format!("comment=lab+verified&csrf={acsrf}"))).await;
    assert_eq!(status().await, "closed");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action IN ('research.poc_started','research.poc_failed','research.poc_error','research.poc_passed','research.closed') AND target_id=$1")
        .bind(case.to_string()).fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 9, "4 starts + failed + 2 errors (unreachable, stale) + passed + closed are audited");
    sqlx::query("DELETE FROM research_cases WHERE id=$1").bind(case).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM trace_events WHERE subject=$1").bind(format!("research:{case}")).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM range_assets WHERE id=$1").bind(asset).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM engagements WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM integrations WHERE id=$1").bind(sat).execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn due_password_change_needs_due_and_2fa_code_and_token_never_from_query() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let loc = |h: &Vec<(String, String)>| h.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone()).unwrap_or_default();
    let change = |code: &str| format!("username=rita&current=correct+horse+battery&new=New+horse+battery+9&confirm=New+horse+battery+9&code={code}");
    let post = |b: String| Request::post("/login/password").header("content-type", "application/x-www-form-urlencoded").body(Body::from(b)).unwrap();
    // not due: the password alone must not replace it (it could skip the 2FA step)
    let (_, h, _) = send(&app, post(change(""))).await;
    assert!(loc(&h).contains("not%20due"), "{h:?}");
    // due + 2FA on: no code -> refused; valid code -> changed and signed in, other sessions ended
    let secret = crate::mfa::new_secret();
    sqlx::query("UPDATE users SET password_must_change=true, totp_enabled=true, totp_secret_enc=$1, totp_last_step=0 WHERE username='rita'")
        .bind(st.sbox.seal(&secret)).execute(&st.db).await.unwrap();
    let (_, h, _) = send(&app, post(change("000000"))).await;
    assert!(loc(&h).contains("authenticator"), "{h:?}");
    let step = chrono::Utc::now().timestamp() as u64 / 30;
    let (s, h, _) = send(&app, post(change(&format!("{:06}", crate::mfa::code_at(&secret, step))))).await;
    assert_eq!((s, loc(&h).as_str()), (StatusCode::SEE_OTHER, "/"), "{h:?}");
    let must: bool = sqlx::query_scalar("SELECT password_must_change FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    assert!(!must);
    // /account never shows a "new token" taken from the query string
    let (alice, _) = login(&app, &st, "alice").await;
    let (_, _, b) = send(&app, Request::get("/account?token=forge_fake_PHISH").header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(!b.contains("forge_fake_PHISH"));
}

#[tokio::test]
async fn lab_verdict_waits_for_every_engine_and_never_masks_a_failure() {
    let Some((_app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    use forge_core::lifecycle::State;
    let sig = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO signatures(id, slug) VALUES($1, 'zz-verdict')").bind(sig).execute(&st.db).await.unwrap();
    let run = |engine: &'static str, status: &'static str, ago: i32| {
        let db = st.db.clone();
        async move {
            sqlx::query("INSERT INTO validation_runs(id,signature_id,version,engine,status,created_at) VALUES($1,$2,1,$3,$4, now() - make_interval(secs => $5))")
                .bind(uuid::Uuid::new_v4()).bind(sig).bind(engine).bind(status).bind(ago as f64).execute(&db).await.unwrap();
        }
    };
    run("coraza", "passed", 30).await;
    run("modsecurity", "running", 29).await;
    assert_eq!(crate::lab::verdict_for(&st.db, sig, 1).await.unwrap(), None, "an engine still running: no verdict yet");
    sqlx::query("UPDATE validation_runs SET status='failed' WHERE signature_id=$1 AND engine='modsecurity'").bind(sig).execute(&st.db).await.unwrap();
    assert_eq!(crate::lab::verdict_for(&st.db, sig, 1).await.unwrap(), Some(State::Failed), "one engine failed: failed, whatever finished last");
    run("modsecurity", "passed", 1).await;
    assert_eq!(crate::lab::verdict_for(&st.db, sig, 1).await.unwrap(), Some(State::Validated), "the latest run per engine decides");
    sqlx::query("DELETE FROM signatures WHERE id=$1").bind(sig).execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn trace_records_ai_agent_calls_on_a_case() {
    let Some((_app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // An Ollama stand-in: reads the whole request, answers one chat reply.
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lis.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = lis.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = s.read(&mut chunk).await.unwrap_or(0);
                if n == 0 { break; }
                buf.extend_from_slice(&chunk[..n]);
                let txt = String::from_utf8_lossy(&buf).to_string();
                if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    if body.len() >= len { break; }
                }
            }
            let reply = r#"{"message":{"content":"zz-agent-reply"},"prompt_eval_count":11,"eval_count":3}"#;
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes()).await;
        }
    });
    let prov = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO ai_providers(id,name,kind,base_url,model) VALUES($1,'zz-trace-ollama','ollama',$2,'zz-model')").bind(prov).bind(format!("http://127.0.0.1:{port}")).execute(&st.db).await.unwrap();
    let case = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO research_cases(id, title, status) VALUES ($1,'Zz trace case','analysis')").bind(case).execute(&st.db).await.unwrap();
    let rita: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='rita'").fetch_one(&st.db).await.unwrap();
    let task = crate::ai::create_task(&st, "cve-researcher", "research", &case.to_string(), "zz-instruction", rita, Some(prov), None).await.unwrap();
    crate::trace::JOB.scope(515151, crate::ai::run_task(&st, &task.to_string(), true)).await.unwrap();
    let t = crate::trace::for_case(&st, case).await.unwrap();
    let e = t["events"].as_array().unwrap().iter().find(|e| e["step"] == "ai.chat").cloned().expect("ai.chat recorded");
    assert_eq!((e["actor"].as_str(), e["status"].as_i64(), e["job_id"].as_i64()), (Some("cve-researcher"), Some(200), Some(515151)));
    assert!(e["url"].as_str().unwrap().ends_with("/api/chat") && e["peer"].as_str().unwrap().contains("zz-model"), "{e}");
    assert!(e["request"]["user"].as_str().unwrap().contains("zz-instruction") && e["request"]["system"].as_str().unwrap().len() > 100, "prompt as sent");
    assert_eq!((e["response"]["text"].as_str(), e["response"]["prompt_tokens"].as_i64()), (Some("zz-agent-reply"), Some(11)));
    assert!(t["ai_tasks"].as_array().unwrap().iter().any(|x| x["output"] == "zz-agent-reply"), "the task is listed with its output");
    assert!(t["jobs"].as_array().unwrap().iter().any(|j| j["kind"] == "ai_task"), "the queued ai_task job is listed");
    sqlx::query("DELETE FROM jobs WHERE payload->>'task_id'=$1").bind(task.to_string()).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM ai_tasks WHERE id=$1").bind(task).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM trace_events WHERE subject=$1").bind(format!("research:{case}")).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM research_cases WHERE id=$1").bind(case).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM ai_providers WHERE id=$1").bind(prov).execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn trace_records_satoms_hops_backend_and_prunes_old_rows() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let case = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO research_cases(id, title, status) VALUES ($1,'Zz hops case','poc')").bind(case).execute(&st.db).await.unwrap();
    // What SATOM 6e05b99e5+ answers on /forge/attack-log (trimmed): its calls to the FortiWeb + the derived backend.
    let v = json!({"appliance": "fortiweb-zz", "rows": [], "trace": [
        {"at": "2026-12-21T03:00:00.000+00:00", "method": "POST", "url": "https://fw-zz:443/logincheck", "status": 200, "ms": 52},
        {"at": "2026-12-21T03:00:00.100+00:00", "method": "GET", "url": "https://fw-zz:443/api/v2.0/log/logaccess.attack?log=alog.log&page=1", "status": 200, "ms": 268},
        {"at": "2026-12-21T03:00:00.400+00:00", "method": "NOTE", "note": "attack log page 1: 39 rows", "ok": true}],
        "backend": [{"policy": "zz-exc", "derived": true, "vserver": "zz-vs", "vips": [{"effective_ip": "10.9.9.9/24"}], "web_protection_profile": "zz-wpp",
                     "server_pool": "zz-pool", "health_check": "", "backends": [{"ip": "10.9.9.41", "port": 5020, "status": "enable"}]},
                    {"policy": "zz-broken", "derived": true, "error": "RuntimeError: device down"}]});
    crate::poc::satom_path(&st, case, "zz-a1", &v).await;
    let t = crate::trace::for_case(&st, case).await.unwrap();
    let ev = t["events"].as_array().unwrap();
    let hops: Vec<&serde_json::Value> = ev.iter().filter(|e| e["step"] == "satom.fortiweb").collect();
    assert_eq!(hops.len(), 3);
    assert!(hops.iter().all(|e| e["actor"] == "SATOM zz-a1" && e["peer"] == "fortiweb-zz"));
    assert_eq!((hops[1]["method"].as_str(), hops[1]["status"].as_i64(), hops[1]["duration_ms"].as_i64()), (Some("GET"), Some(200), Some(268)));
    assert!(hops[1]["url"].as_str().unwrap().contains("logaccess.attack") && hops[2]["response"]["note"] == "attack log page 1: 39 rows");
    let be: Vec<&serde_json::Value> = ev.iter().filter(|e| e["step"] == "fortiweb.backend").collect();
    assert_eq!(be.len(), 2);
    assert!(be[0]["response"]["backends"][0]["ip"] == "10.9.9.41" && be[1]["error"].as_str().unwrap().contains("device down"));
    // the page draws the derived chain
    let (rita, _) = login(&app, &st, "rita").await;
    let (_, _, b) = send(&app, Request::get(format!("/research/{case}/trace")).header("cookie", &rita).body(Body::empty()).unwrap()).await;
    assert!(b.contains("derived") && b.contains("zz-pool") && b.contains("10.9.9.41:5020") && b.contains("logaccess.attack"), "hops + backend on the page");
    // an older SATOM (no trace/backend) records nothing extra
    crate::poc::satom_path(&st, case, "zz-a1", &json!({"rows": []})).await;
    assert_eq!(crate::trace::for_case(&st, case).await.unwrap()["events"].as_array().unwrap().len(), 5);
    // retention: an old row goes, fresh ones stay
    sqlx::query("INSERT INTO trace_events(subject, step, at) VALUES ($1,'zz.old', now() - interval '181 days')").bind(format!("research:{case}")).execute(&st.db).await.unwrap();
    assert!(crate::trace::prune(&st.db).await.unwrap() >= 1);
    let left: Vec<String> = sqlx::query_scalar("SELECT step FROM trace_events WHERE subject=$1").bind(format!("research:{case}")).fetch_all(&st.db).await.unwrap();
    assert!(left.len() == 5 && !left.iter().any(|s| s == "zz.old"));
    sqlx::query("DELETE FROM trace_events WHERE subject=$1").bind(format!("research:{case}")).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM research_cases WHERE id=$1").bind(case).execute(&st.db).await.unwrap();
}

/// The reviewer's seal covers the text they read: a validated finding is read-only until it goes back to ready,
/// and only `findings.validate` can seal it.
#[tokio::test]
async fn validated_finding_is_read_only_and_validation_is_gated() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (eng, id) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    sqlx::query("INSERT INTO engagements(id,name) VALUES($1,'Zz findings')").bind(eng).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO findings(id,engagement_id,title,status) VALUES($1,$2,'original','ready')").bind(id).bind(eng).execute(&st.db).await.unwrap();
    let (c, csrf) = login(&app, &st, "rita").await;
    let row = || async { sqlx::query_as::<_, (String, String)>("SELECT title, status FROM findings WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap() };
    let (url, mv) = (format!("/manual/findings/{id}"), format!("/manual/findings/{id}/transition"));
    sqlx::query("UPDATE users SET role='operator', permissions='{engagements.edit}' WHERE username='rita'").execute(&st.db).await.unwrap();
    let (s, _, _) = send(&app, form(&mv, &c, format!("to=validated&csrf={csrf}"))).await;
    assert_eq!((s, row().await.1.as_str()), (StatusCode::FORBIDDEN, "ready"), "an editor cannot validate");
    sqlx::query("UPDATE users SET permissions='{engagements.edit,findings.validate}' WHERE username='rita'").execute(&st.db).await.unwrap();
    send(&app, form(&mv, &c, format!("to=validated&csrf={csrf}"))).await;
    assert_eq!(row().await.1, "validated");
    send(&app, form(&url, &c, format!("title=changed&severity=low&csrf={csrf}"))).await;
    assert_eq!(row().await.0, "original", "validated text must not change");
    send(&app, form(&mv, &c, format!("to=ready&csrf={csrf}"))).await;
    send(&app, form(&url, &c, format!("title=changed&severity=low&csrf={csrf}"))).await;
    assert_eq!(row().await, ("changed".to_string(), "ready".to_string()));
    sqlx::query("DELETE FROM engagements WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
}

/// The admin limits form is a state change like any other: no CSRF token, no write.
#[tokio::test]
async fn fuzzer_limits_need_a_csrf_token() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, csrf) = login(&app, &st, "alice").await;
    crate::state::set_setting(&st.db, "fuzz.max_cap", serde_json::json!(77)).await.unwrap();
    let (s, _, _) = send(&app, form("/manual/fuzzer-limits", &alice, "max_cap=5&min_delay_ms=50".into())).await;
    assert_eq!((s, crate::fuzz::limits(&st.db).await.0), (StatusCode::FORBIDDEN, 77));
    let (s, _, _) = send(&app, form("/manual/fuzzer-limits", &alice, format!("max_cap=5&min_delay_ms=50&csrf={csrf}"))).await;
    assert_eq!((s, crate::fuzz::limits(&st.db).await.0), (StatusCode::SEE_OTHER, 5));
    sqlx::query("DELETE FROM settings WHERE key LIKE 'fuzz.%'").execute(&st.db).await.unwrap();
}

/// The gate nginx uses for the ZAP and Burp screens: 401 without a session, 403 without the permission.
#[tokio::test]
async fn lab_tool_screens_need_a_session_and_the_permission() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, _) = login(&app, &st, "alice").await;
    let (vic, _) = login(&app, &st, "vic").await;
    for (cookie, want) in [("", StatusCode::UNAUTHORIZED), (alice.as_str(), StatusCode::NO_CONTENT), (vic.as_str(), StatusCode::FORBIDDEN)] {
        let r = Request::get("/manual/tools/access").header("cookie", cookie).body(Body::empty()).unwrap();
        assert_eq!(send(&app, r).await.0, want);
    }
}

/// The proxy's verdict: both address checks, chosen per engagement, and an engagement that stops being authorised.
#[tokio::test]
async fn proxy_scope_strict_or_by_name_and_only_while_authorised() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, csrf) = login(&app, &st, "alice").await;
    let eng = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO engagements(id,name,authorised,authorised_until) VALUES($1,'Zz scope',true,now() + interval '1 day')").bind(eng).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO scope_rules(engagement_id,kind,host,ports) VALUES($1,'include','app.example.com','443')").bind(eng).execute(&st.db).await.unwrap();
    crate::state::set_setting(&st.db, "proxy.engagement", serde_json::json!(eng.to_string())).await.unwrap();
    let ok = |ip: &'static str| { let st = st.clone(); async move { crate::proxy::authorize(&st, "app.example.com", ip, 443).await.unwrap().0 } };
    let add = |extra: &str| form(&format!("/engagements/{eng}/scope"), &alice, format!("kind=include&host=0.0.0.0/0{extra}&csrf={csrf}"));
    let wide = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM scope_rules WHERE engagement_id=$1 AND host='0.0.0.0/0'").bind(eng).fetch_one(&st.db).await.unwrap() };
    let (_, h, _) = send(&app, add("")).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("I%20mean%20it")) && wide().await == 0, "{h:?}");
    send(&app, add("&wide=on")).await;
    assert_eq!(wide().await, 1);
    sqlx::query("DELETE FROM scope_rules WHERE engagement_id=$1 AND host='0.0.0.0/0'").bind(eng).execute(&st.db).await.unwrap();
    let url = format!("/engagements/{eng}/scope-match");
    assert!(!ok("104.16.1.1").await, "strict is the default");
    assert_eq!(send(&app, form(&url, &alice, "match=name".into())).await.0, StatusCode::FORBIDDEN, "no CSRF token");
    assert_eq!(send(&app, form(&url, &alice, format!("match=other&csrf={csrf}"))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, form(&url, &alice, format!("match=name&csrf={csrf}"))).await.0, StatusCode::SEE_OTHER);
    assert!(!ok("104.16.1.1").await, "a wider scope withdrew the authorisation");
    sqlx::query("UPDATE engagements SET authorised=true, authorised_until=now() + interval '1 day' WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    assert!(ok("104.16.1.1").await && !ok("10.20.30.248").await, "by name: public address yes, private no");
    let page = send(&app, Request::get(format!("/engagements/{eng}")).header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(page.2.contains("value=\"name\" selected"), "the page shows the choice");
    let report = send(&app, Request::get(format!("/engagements/{eng}/report")).header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(report.2.contains("the name was enough"), "the report states the choice");
    for sql in ["UPDATE engagements SET authorised_until=now() - interval '1 second' WHERE id=$1", "UPDATE engagements SET authorised_until=NULL WHERE id=$1",
        "UPDATE engagements SET authorised=false, authorised_until=now() + interval '1 day' WHERE id=$1", "UPDATE engagements SET authorised=true, status='closed' WHERE id=$1"] {
        sqlx::query(sql).bind(eng).execute(&st.db).await.unwrap();
        assert!(!ok("104.16.1.1").await, "{sql}");
    }
    sqlx::query("DELETE FROM engagements WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
}

/// 0.29.0: two people, an end date, and exactly the scope that was read.
#[tokio::test]
async fn an_authorisation_needs_two_people_an_end_date_and_the_scope_that_was_read() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    sqlx::query("UPDATE users SET permissions='{engagements.edit,engagements.authorise}' WHERE username IN ('rita','rex')").execute(&st.db).await.unwrap();
    let (rita, rc) = login(&app, &st, "rita").await;
    let (rex, xc) = login(&app, &st, "rex").await;
    let (_, h, _) = send(&app, form("/engagements", &rita, format!("name=Two+people&csrf={rc}"))).await;
    let url = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
    let id: uuid::Uuid = url.rsplit('/').next().unwrap().parse().unwrap();
    let live = || async { sqlx::query_scalar::<_, bool>(&format!("SELECT {} FROM engagements WHERE id=$1", crate::proxy::AUTHORISED)).bind(id).fetch_one(&st.db).await.unwrap() };
    let page = |c: String| { let (app, url) = (app.clone(), url.clone()); async move { let r = send(&app, Request::get(url).header("cookie", c).body(Body::empty()).unwrap()).await; assert_eq!(r.0, StatusCode::OK, "{}", r.2); r.2 } };
    let seen = |html: &str| html.split("name=\"scope_seen\" value=\"").nth(1).expect("the form carries the scope").split('"').next().unwrap().to_string();
    let day = |n: i64| (chrono::Utc::now() + chrono::Duration::days(n)).format("%Y-%m-%d").to_string();
    let auth = |c: &str, csrf: &str, until: &str, seen: &str| form(&format!("{url}/authorise"), c, format!("authorised=on&until={until}&scope_seen={seen}&csrf={csrf}"));
    let rule = |c: &str, csrf: &str, kind: &str, host: &str| form(&format!("{url}/scope"), c, format!("kind={kind}&host={host}&csrf={csrf}"));

    send(&app, rule(&rita, &rc, "include", "10.99.0.0/24")).await;
    let s = seen(&page(rex.clone()).await);
    assert!(page(rita.clone()).await.contains("Another person has to authorise it"));
    send(&app, auth(&rita, &rc, &day(5), &s)).await;
    assert!(!live().await, "not by the person who created it");
    for bad in ["", "tomorrow", &day(-1), &day(400)] {
        send(&app, auth(&rex, &xc, bad, &s)).await;
        assert!(!live().await, "end date {bad:?}");
    }
    send(&app, rule(&rita, &rc, "include", "10.98.0.0/24")).await;
    send(&app, auth(&rex, &xc, &day(5), &s)).await;
    assert!(!live().await, "the scope changed after rex read it");
    let s = seen(&page(rex.clone()).await);
    send(&app, auth(&rex, &xc, &day(0), &s)).await;
    assert!(live().await, "today is a valid last day");
    assert!(page(rex.clone()).await.contains("authorised by rex"));

    send(&app, rule(&rita, &rc, "exclude", "10.99.0.9")).await;
    assert!(live().await, "narrowing keeps it");
    let excl: i64 = sqlx::query_scalar("SELECT id FROM scope_rules WHERE engagement_id=$1 AND kind='exclude'").bind(id).fetch_one(&st.db).await.unwrap();
    send(&app, form(&format!("{url}/scope/{excl}/delete"), &rita, format!("csrf={rc}"))).await;
    assert!(!live().await, "removing an exclusion withdraws it");
    let s = seen(&page(rex.clone()).await);
    send(&app, auth(&rex, &xc, &day(5), &s)).await;
    assert!(live().await);
    sqlx::query("UPDATE engagements SET authorised_until=now() - interval '1 minute' WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    assert!(page(rita.clone()).await.contains("authorisation expired"));
    send(&app, rule(&rex, &xc, "include", "10.97.0.0/24")).await;
    let s: String = sqlx::query_scalar("SELECT detail->>'scope' FROM audit_log WHERE action='engagement.authorise' AND detail->>'authorised'='true' ORDER BY id DESC LIMIT 1").fetch_one(&st.db).await.unwrap();
    send(&app, auth(&rex, &xc, &day(5), &s)).await;
    assert!(!live().await, "nor by someone who wrote part of the scope");
    send(&app, form(&format!("{url}/authorise"), &rita, format!("csrf={rc}"))).await;
    for path in ["/engagements", "/manual", "/manual/proxy", "/manual/fuzzer", "/manual/repeater"] {
        let r = send(&app, Request::get(path).header("cookie", &rita).body(Body::empty()).unwrap()).await;
        assert_eq!(r.0, StatusCode::OK, "{path}: {}", r.2);
    }
    sqlx::query("DELETE FROM engagements WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
}

/// 0.29.0: the database refuses to rewrite the audit trail, and shows it when someone gets around that.
#[tokio::test]
async fn the_audit_trail_cannot_be_rewritten_unnoticed() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (alice, _) = login(&app, &st, "alice").await;
    // Concurrent writers still make one chain.
    let writers: Vec<_> = (0..20).map(|n| { let db = st.db.clone(); tokio::spawn(async move { crate::audit::log(&db, None, "system", "test.row", "t", &n.to_string(), json!({"n": n, "x": "ñ \"q\""})).await.unwrap() }) }).collect();
    for w in writers { w.await.unwrap(); }
    let v = crate::audit::verify(&st.db).await.unwrap();
    assert!(v["rows"].as_i64().unwrap() >= 20 && v["broken"].is_null(), "{v}");
    for sql in ["UPDATE audit_log SET action='x'", "DELETE FROM audit_log", "TRUNCATE audit_log"] {
        assert!(sqlx::query(sql).execute(&st.db).await.unwrap_err().to_string().contains("append-only"), "{sql}");
    }
    let audit = || Request::get("/settings/audit").header("cookie", &alice).body(Body::empty()).unwrap();
    assert!(send(&app, audit()).await.2.contains("chain intact"));
    let mid: i64 = sqlx::query_scalar("SELECT id FROM audit_log WHERE action='test.row' ORDER BY id OFFSET 5 LIMIT 1").fetch_one(&st.db).await.unwrap();
    for (sql, broken) in [("UPDATE audit_log SET detail='{\"n\": 99}' WHERE id=$1", mid), ("DELETE FROM audit_log WHERE id=$1", mid + 1)] {
        let mut tx = st.db.begin().await.unwrap();
        sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only").execute(&mut *tx).await.unwrap();
        sqlx::query(sql).bind(mid).execute(&mut *tx).await.unwrap();
        sqlx::query("ALTER TABLE audit_log ENABLE TRIGGER audit_append_only").execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(crate::audit::verify(&st.db).await.unwrap()["broken"], json!(broken), "{sql}");
    }
    assert!(send(&app, audit()).await.2.contains("The chain breaks at row"));
}

/// 0.29.0: a restart or a failure ends a test; it never sends it again. Other work goes back to the queue.
#[tokio::test]
async fn a_restart_ends_a_test_instead_of_sending_it_again() {
    let Some((_, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (running, waiting, case, poc) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for (id, status) in [(running, "running"), (waiting, "queued")] {
        sqlx::query("INSERT INTO fuzz_runs(id,url_template,payloads,status,sent) VALUES($1,'http://t/FUZZ','a',$2,7)").bind(id).bind(status).execute(&st.db).await.unwrap();
        sqlx::query("INSERT INTO jobs(kind,payload,status) VALUES('fuzz_run',$1,$2)").bind(json!({"run_id": id})).bind(status).execute(&st.db).await.unwrap();
    }
    sqlx::query("INSERT INTO research_cases(id,title,status) VALUES($1,'Zz restart','poc')").bind(case).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO research_poc_runs(id,case_id,attempt,satom_import_id,signature_slug,rule_name,appliance,firmware,target_url,marker,prev_status,requests)
        VALUES($1,$2,1,1,'s','r','a','f','http://t','m','analysis','[]')").bind(poc).bind(case).execute(&st.db).await.unwrap();
    for kind in ["poc_send", "kev_sync"] {
        sqlx::query("INSERT INTO jobs(kind,payload,status) VALUES($1,$2,'running')").bind(kind).bind(json!({"run_id": poc})).execute(&st.db).await.unwrap();
    }
    crate::jobs::recover(&st).await.unwrap();
    let jobs: Vec<(String, String)> = sqlx::query_as("SELECT DISTINCT kind, status FROM jobs ORDER BY kind").fetch_all(&st.db).await.unwrap();
    assert_eq!(jobs, [("fuzz_run", "cancelled"), ("kev_sync", "queued"), ("poc_send", "cancelled")].map(|(a, b)| (a.to_string(), b.to_string())));
    for id in [running, waiting] {
        let (status, error, sent): (String, String, i32) = sqlx::query_as("SELECT status, error, sent FROM fuzz_runs WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
        assert!(status == "error" && error.contains("restarted") && sent == 7, "{status} {error} {sent}");
        crate::fuzz::run(&st, &id.to_string()).await.unwrap(); // even if its job came back
        assert_eq!(sqlx::query_scalar::<_, i32>("SELECT sent FROM fuzz_runs WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap(), 7);
        sqlx::query("DELETE FROM fuzz_runs WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    }
    let (run, case): (String, String) = sqlx::query_as("SELECT p.status, c.status FROM research_poc_runs p JOIN research_cases c ON c.id=p.case_id WHERE p.id=$1").bind(poc).fetch_one(&st.db).await.unwrap();
    assert_eq!((run.as_str(), case.as_str()), ("error", "analysis"));
}

/// 0.23.2: the private half of the signing key is a 0600 file, never a database value; replacing it keeps
/// old packages valid; revoking it takes its packages with it, or signs them again with the new key (0.24.0).
#[tokio::test]
async fn signing_key_custody() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    use std::os::unix::fs::PermissionsExt;
    let (alice, csrf) = login(&app, &st, "alice").await;
    let (vic, vic_csrf) = login(&app, &st, "vic").await;
    let file = |kid: &str| st.cfg.data_dir.join("signing").join(format!("{kid}.key"));
    let active = || async { sqlx::query_scalar::<_, String>("SELECT key_id FROM signing_keys WHERE active").fetch_one(&st.db).await.unwrap() };
    let (s, _, _) = send(&app, form("/settings/signing/rotate", &vic, format!("csrf={vic_csrf}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&app, form("/settings/signing/rotate", &alice, "csrf=wrong".into())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "CSRF is checked");

    send(&app, form("/settings/signing/rotate", &alice, format!("csrf={csrf}"))).await;
    let k1 = active().await;
    assert_eq!(std::fs::metadata(file(&k1)).unwrap().permissions().mode() & 0o777, 0o600);
    let in_db: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE private_key_enc IS NOT NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!(in_db, 0, "a database dump must not carry the private key");
    let env = forge_core::package::seal(json!({"schema": forge_core::package::SCHEMA, "name": "custody", "version": "1"}), &crate::packages::signing_key(&st).await.unwrap());
    sqlx::query("INSERT INTO packages(id,name,version,envelope,sha256,key_id) VALUES($1,'custody','1',$2,$3,$4)")
        .bind(uuid::Uuid::new_v4()).bind(&env).bind(env["sha256"].as_str()).bind(&k1).execute(&st.db).await.unwrap();

    // replace: old private half gone, its package still verifies
    send(&app, form("/settings/signing/rotate", &alice, format!("csrf={csrf}"))).await;
    let k2 = active().await;
    assert!(k1 != k2 && !file(&k1).exists() && file(&k2).exists());
    assert_eq!(crate::packages::verify(&st, &env).await.unwrap()["valid"], json!(true));

    // revoke: needs a reason; then neither trusted, nor published, and its package is revoked
    let (_, h, _) = send(&app, form(&format!("/settings/signing/{k1}/revoke"), &alice, format!("reason=x&csrf={csrf}"))).await;
    assert!(loc(&h).contains("reason"));
    send(&app, form(&format!("/settings/signing/{k1}/revoke"), &alice, format!("reason=backup+leaked&csrf={csrf}"))).await;
    assert_eq!(crate::packages::verify(&st, &env).await.unwrap()["valid"], json!(false));
    let trusted = crate::packages::trusted_keys(&st).await.unwrap();
    assert!(matches!(forge_core::package::verify(&env, &trusted), forge_core::package::Verdict::Invalid(_)), "the key itself is no longer trusted");
    let (s, _, b) = send(&app, Request::get("/api/v1/packages/keys").header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains(&k2) && !b.contains(&k1), "{b}");
    let (s, _, b) = send(&app, Request::get("/settings/signing").header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert!(s == StatusCode::OK && b.contains("backup leaked") && !b.contains("cannot sign"), "{b}");

    // revoke and sign again: same content and sha256, new signature; a package altered in the database is not re-signed
    let good = forge_core::package::seal(json!({"schema": forge_core::package::SCHEMA, "name": "keep", "version": "1", "n": 1.50}), &crate::packages::signing_key(&st).await.unwrap());
    let mut bad = forge_core::package::seal(json!({"schema": forge_core::package::SCHEMA, "name": "altered", "version": "1"}), &crate::packages::signing_key(&st).await.unwrap());
    bad["manifest"]["version"] = json!("2");
    for (n, e) in [("keep", &good), ("altered", &bad)] {
        sqlx::query("INSERT INTO packages(id,name,version,envelope,sha256,key_id) VALUES($1,$2,'1',$3,$4,$5)")
            .bind(uuid::Uuid::new_v4()).bind(n).bind(e).bind(e["sha256"].as_str()).bind(&k2).execute(&st.db).await.unwrap();
    }
    let (_, h, _) = send(&app, form(&format!("/settings/signing/{k2}/revoke"), &alice, format!("reason=backup+leaked&resign=on&csrf={csrf}"))).await;
    assert!(loc(&h).contains("replace%20it%20first") && active().await == k2, "{h:?}");
    send(&app, form("/settings/signing/rotate", &alice, format!("csrf={csrf}"))).await;
    let k3 = active().await;
    send(&app, form(&format!("/settings/signing/{k2}/revoke"), &alice, format!("reason=backup+leaked&resign=on&csrf={csrf}"))).await;
    let row = |n: &'static str| { let db = st.db.clone(); async move { sqlx::query_as::<_, (serde_json::Value, String, bool)>("SELECT envelope, key_id, revoked_at IS NOT NULL FROM packages WHERE name=$1").bind(n).fetch_one(&db).await.unwrap() } };
    let (env, kid, revoked) = row("keep").await;
    assert_eq!((&env["sha256"], &env["manifest"], &kid, revoked), (&good["sha256"], &good["manifest"], &k3, false));
    assert_eq!(crate::packages::verify(&st, &env).await.unwrap()["key_id"], json!(k3));
    assert!(row("altered").await.2, "a package that did not verify is revoked, not signed");
    let trusted = crate::packages::trusted_keys(&st).await.unwrap();
    assert!(matches!(forge_core::package::verify(&good, &trusted), forge_core::package::Verdict::Invalid(_)), "the old signature is worthless");
    sqlx::query("UPDATE packages SET envelope=jsonb_set(envelope,'{manifest,name}','\"x\"') WHERE name='keep'").execute(&st.db).await.unwrap();
    assert_eq!(row("keep").await.0, env, "the content stays immutable");
    let k2 = k3;

    // upgrade from < 0.23.2: the sealed column becomes the file, and signing goes on with the same key
    let sealed = std::fs::read(file(&k2)).unwrap();
    std::fs::remove_file(file(&k2)).unwrap();
    assert!(crate::packages::signing_key(&st).await.is_err());
    let (s, _, _) = send(&app, Request::get("/api/v1/packages/releases").header("cookie", &alice).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    sqlx::query("UPDATE signing_keys SET private_key_enc=$1 WHERE key_id=$2").bind(&sealed).bind(&k2).execute(&st.db).await.unwrap();
    crate::packages::adopt_db_keys(&st).await.unwrap();
    crate::packages::signing_key(&st).await.unwrap();
    let in_db: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE private_key_enc IS NOT NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!(in_db, 0);
}

/// A device control from the catalogue to a signed package, and the feed a FortiGate reads.
#[tokio::test]
async fn device_controls_and_threat_feeds() {
    let Some((app, st)) = setup().await else { return };
    sqlx::query("TRUNCATE feed_entries").execute(&st.db).await.unwrap();
    let (rita, csrf) = login(&app, &st, "rita").await;
    let (rex, rex_csrf) = login(&app, &st, "rex").await;
    let page = |p: String, c: String| { let app = app.clone(); async move { send(&app, Request::get(&p).header("cookie", &c).body(Body::empty()).unwrap()).await } };

    let (s, _, b) = page("/controls?product=fortigate&cve=CVE-2026-12345".into(), rita.clone()).await;
    assert!(s == StatusCode::OK && b.contains("kind=fgt-ips-web&amp;cve=CVE-2026-12345") && !b.contains("fwb-dlp"), "{b}");
    for k in forge_core::controls::kinds().iter().filter(|k| k.writes()) {
        let (s, _, b) = page(format!("/signatures/new?kind={}", k.kind), rita.clone()).await;
        assert!(s == StatusCode::OK && b.contains("forge.control/1") && b.contains("Fields each object accepts"), "{}: {b}", k.kind);
    }
    let (doc, _, _) = crate::controls::draft("fgt-ips-web", "CVE-2026-12345").unwrap();
    let post = |p: String, body: String| { let (app, rita, csrf) = (app.clone(), rita.clone(), csrf.clone()); async move { send(&app, form(&p, &rita, format!("{body}&csrf={csrf}"))).await } };
    // a field the device does not have is refused, not stored
    let mut bad = doc.clone();
    bad["objects"][0]["fields"]["no-such-field"] = json!("x");
    let (_, h, _) = post("/signatures".into(), format!("slug=ips-bad&doc={}", crate::state::urlenc(&bad.to_string()))).await;
    assert!(h.iter().any(|(k, v)| k == "location" && v.contains("no-such-field")), "{h:?}");
    let (_, h, _) = post("/signatures".into(), format!("slug=ips-web&doc={}", crate::state::urlenc(&doc.to_string()))).await;
    let loc = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
    let id = uuid::Uuid::parse_str(loc.trim_start_matches("/signatures/")).expect(&loc);

    let run = || async {
        let (_, h, _) = post(format!("{loc}/validate"), String::new()).await;
        let r = h.iter().find(|(k, _)| k == "location").unwrap().1.clone();
        crate::lab::run(&st, r.trim_start_matches("/runs/")).await.unwrap();
        let v: (String, serde_json::Value) = sqlx::query_as("SELECT status, summary FROM validation_runs WHERE id=$1").bind(uuid::Uuid::parse_str(r.trim_start_matches("/runs/")).unwrap()).fetch_one(&st.db).await.unwrap();
        (v.0, v.1, r)
    };
    assert_eq!(run().await.0, "failed", "without an attack case nothing is proven");
    post(format!("{loc}/cases"), "name=attack&kind=positive&method=GET&path=/cgi-bin/x.cgi&query=cmd%3D%253Bid".into()).await;
    let (_, _, b) = page(loc.clone(), rita.clone()).await;
    assert!(b.contains("F-SBID") && b.contains("Validate for fortigate"), "{b}");
    // the template's own pattern decides; the test uses a pattern and a request of its own
    let mut own = doc.clone();
    own["objects"][0]["fields"]["signature"] = json!("F-SBID( --attack_id $RID; --name \"$N\"; --protocol tcp; --service HTTP; --flow from_client; --pattern \"/cgi-bin/\"; --context uri; --no_case; )");
    post(format!("{loc}/edit"), format!("note=pattern&doc={}", crate::state::urlenc(&own.to_string()))).await;
    post(format!("{loc}/cases"), "name=benign&kind=negative&method=GET&path=/index.html".into()).await;
    let (status, sum, r) = run().await;
    assert_eq!((status.as_str(), &sum["fp"], &sum["fn_"]), ("passed", &json!(0), &json!(0)), "{sum}");
    assert!(sum["basis"].to_string().contains("not by a FortiGate"), "{sum}");
    let (s, _, b) = page(r, rita.clone()).await;
    assert!(s == StatusCode::OK && b.contains("What was checked"), "{b}");

    post(format!("{loc}/transition"), "to=pending_approval".into()).await;
    send(&app, form(&format!("{loc}/review"), &rex, format!("decision=approve&comment=ok&csrf={rex_csrf}"))).await;
    let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username='rex'").fetch_one(&st.db).await.unwrap();
    crate::packages::rotate_key(&st, user).await.unwrap();
    let pid = crate::packages::build(&st, "ctl", "1", &[id], user, "rex").await.unwrap();
    let env: serde_json::Value = sqlx::query_scalar("SELECT envelope FROM packages WHERE id=$1").bind(pid).fetch_one(&st.db).await.unwrap();
    let r = &env["manifest"]["signatures"][0]["renderings"][0];
    assert!(r["engine"] == "fortigate" && r["basis"] == "schema" && r["payload"]["objects"][0]["name"] == "forge-ips-web" && r["payload"]["attach"][0]["collection"] == "ips/sensor", "{r}");
    assert_eq!(page(format!("/packages/{pid}"), rex.clone()).await.0, StatusCode::OK);

    // feeds: validated on the way in, served only with an API key, expired entries left out
    let (_, h, _) = post("/feeds".into(), "kind=address&reason=scanner&values=0.0.0.0%2F0".into()).await;
    assert!(h.iter().any(|(_, v)| v.contains("nothing%20was%20added")), "{h:?}");
    post("/feeds".into(), "kind=address&reason=scanner&values=203.0.113.7%0A203.0.113.0%2F28".into()).await;
    sqlx::query("INSERT INTO feed_entries(kind,value,reason,expires_at) VALUES('address','198.51.100.1','old', now() - interval '1 day')").execute(&st.db).await.unwrap();
    assert_eq!(page("/feeds".into(), rita.clone()).await.0, StatusCode::OK);
    assert_eq!(page("/feeds/address.txt".into(), rita.clone()).await.0, StatusCode::UNAUTHORIZED, "a browser session is not a key");
    sqlx::query("INSERT INTO api_tokens(id,user_id,name,secret_hash,scopes) VALUES('feedtest',$1,'fgt',$2,ARRAY['read'])").bind(user).bind(crate::auth::sha256("s3cret")).execute(&st.db).await.unwrap();
    let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "forge:forge_feedtest_s3cret");
    let get = |a: String| Request::get("/feeds/address.txt").header("authorization", a).body(Body::empty()).unwrap();
    let (s, _, b) = send(&app, get(format!("Basic {basic}"))).await;
    assert_eq!((s, b.as_str()), (StatusCode::OK, "203.0.113.0/28\n203.0.113.7\n"));
    assert_eq!(send(&app, get("Bearer forge_feedtest_wrong".into())).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn forms_messages_and_guesses_from_outside() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let form_ct = "application/x-www-form-urlencoded";
    // Another site cannot submit the sign-in form; FORGE's own page can, with or without the browser's hint.
    let post = |h: &[(&str, &str)]| { let mut r = Request::post("/login").header("content-type", form_ct); for (k, v) in h { r = r.header(*k, *v); } r.body(Body::from("username=vic&password=correct+horse+battery")).unwrap() };
    for bad in [vec![("sec-fetch-site", "cross-site")], vec![("origin", "https://evil.example"), ("host", "forge.example")], vec![("origin", "null"), ("host", "forge.example")]] {
        assert_eq!(send(&app, post(&bad)).await.0, StatusCode::FORBIDDEN, "{bad:?}");
    }
    for good in [vec![("sec-fetch-site", "same-origin")], vec![("origin", "http://forge.example:8446"), ("host", "forge.example")]] {
        assert_eq!(send(&app, post(&good)).await.0, StatusCode::SEE_OTHER, "{good:?}");
    }
    // A message is shown only with FORGE's own seal.
    let show = |url: String| { let app = app.clone(); async move { send(&app, Request::get(url).body(Body::empty()).unwrap()).await.2 } };
    assert!(show(crate::state::notice("/login", "err", "zz real words")).await.contains("zz real words"));
    assert!(!show("/login?err=zz+call+this+number&seal=0123".into()).await.contains("zz call"));
    assert!(!show(format!("{}&msg=x", crate::state::notice("/login", "err", "zz real words"))).await.contains("zz real words"), "one seal, one text");
    // Twenty wrong guesses from one address block it, whatever the names; another address still works.
    let from = |ip: &str, user: String| Request::post("/login").header("content-type", form_ct).header("x-real-ip", ip)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 1)))).body(Body::from(format!("username={user}&password=correct+horse+battery"))).unwrap();
    for n in 0..20 { send(&app, from("203.0.113.77", format!("zz-nobody-{n}"))).await; }
    let to = |h: Vec<(String, String)>| h.into_iter().find(|(k, _)| k == "location").unwrap().1;
    assert!(to(send(&app, from("203.0.113.77", "vic".into())).await.1).contains("too%20many"), "address blocked");
    assert_eq!(to(send(&app, from("203.0.113.78", "vic".into())).await.1), "/");
    // Jobs: what they carry is for administrators.
    sqlx::query("INSERT INTO jobs(kind, payload, status, last_error) VALUES('zz','{\"zz\":\"zz-secret-host\"}','failed','zz-secret-reason')").execute(&st.db).await.unwrap();
    for (user, sees) in [("vic", false), ("alice", true)] {
        let (c, _) = login(&app, &st, user).await;
        let b = send(&app, Request::get("/jobs").header("cookie", &c).body(Body::empty()).unwrap()).await.2;
        assert!(b.contains("zz-secret-host") == sees && b.contains("zz-secret-reason") == sees, "{user}");
    }
    sqlx::query("DELETE FROM jobs WHERE kind='zz'").execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn fortigate_ips_for_each_cve() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (rita, _) = login(&app, &st, "rita").await;
    let get = |p: String| { let (app, c) = (app.clone(), rita.clone()); async move { send(&app, Request::get(&p).header("cookie", &c).body(Body::empty()).unwrap()).await } };
    let (sat, dev) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    sqlx::query("INSERT INTO integrations(id,kind,name,base_url,tls_fingerprint) VALUES($1,'satom','zz-ips','https://satom-ips.e2e.invalid','00')").bind(sat).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO devices(id,integration_id,remote_id,name,kind,host,present) VALUES($1,$2,'37','zz-fgt','fortigate','10.9.0.1',true)").bind(dev).bind(sat).execute(&st.db).await.unwrap();
    for c in ["CVE-1999-9101", "CVE-1999-9102"] { sqlx::query("INSERT INTO cves(id) VALUES($1) ON CONFLICT DO NOTHING").bind(c).execute(&st.db).await.unwrap(); }
    // What SATOM answers. 9103 is not in the FORGE catalogue and still counts; the made-up state is dropped.
    let now = chrono::Utc::now().to_rfc3339();
    let item = json!({"appliance_id": 37, "read_at": now, "error": "", "db_version": "6.00741", "db_date": "2015-12-01T00:00:00+00:00", "db_old": true, "licensed": false, "revision": "r1"});
    let sig = |n: &str| json!([{"id": 39294, "name": n, "severity": "critical", "custom": false}]);
    let detail = json!({"revision": "r1", "zones": [[{"network": "10.20.30.0/24", "policies": [1], "gaps": ["encrypted traffic is not opened <b>"]}]], "cves": {
        "CVE-1999-9101": {"state": "block", "next": "close_gaps", "zones": 0, "signatures": sig("Bash.Function.Zz")},
        "CVE-1999-9103": {"state": "unused", "next": "apply", "zones": null, "signatures": sig("Other.Zz")},
        "CVE-1999-9104": {"state": "nonsense", "next": "", "zones": null, "signatures": []}}});
    crate::ips::store(&st, sat, &item, Some(&detail)).await.unwrap();
    assert_eq!(crate::ips::revision(&st, sat, &item).await.unwrap(), "r1");
    // a device FORGE does not know is ignored
    crate::ips::store(&st, sat, &json!({"appliance_id": 99}), None).await.unwrap();

    let one = |c: &'static str| { let st = st.clone(); async move { crate::ips::for_cve(&st, c).await.unwrap().into_iter().find(|r| r["device"] == "zz-fgt").unwrap_or_default() } };
    assert_eq!((one("CVE-1999-9101").await["state"].clone(), one("CVE-1999-9101").await["zones"][0]["network"].clone()), (json!("block"), json!("10.20.30.0/24")));
    assert_eq!((one("CVE-1999-9102").await["state"].clone(), one("CVE-1999-9102").await["next"].clone()), (json!("absent"), json!("update")));
    assert_eq!(one("CVE-1999-9103").await["next"], "apply");
    assert!(one("CVE-1999-9104").await.is_null());

    let (s, _, b) = get("/cves/CVE-1999-9101".into()).await;
    assert!(s == StatusCode::OK && b.contains("IPS: blocks") && b.contains("Bash.Function.Zz") && b.contains("not opened &lt;b&gt;"), "{b}");
    let (s, _, b) = get(format!("/ips?f_device={dev}&f_state=unused&f_sig=other")).await;
    assert!(s == StatusCode::OK && b.contains("CVE-1999-9103") && !b.contains("CVE-1999-9101") && b.contains("kind=fgt-ips-vendor"), "{b}");
    let (s, _, b) = get(format!("/ips?f_device={dev}&f_state=absent&f_cve=1999-9102")).await;
    assert!(s == StatusCode::OK && b.contains("no licence to update it") && b.contains("Total: 1<"), "{b}");

    // VEYRS reads only what is blocked, with a key; an old reading proves nothing.
    assert_eq!(send(&app, Request::get("/api/v1/ips/coverage").body(Body::empty()).unwrap()).await.0, StatusCode::UNAUTHORIZED);
    let api = || async { let (s, _, b) = get("/api/v1/ips/coverage".into()).await; assert_eq!(s, StatusCode::OK, "{b}");
        serde_json::from_str::<serde_json::Value>(&b).unwrap()["devices"].as_array().unwrap().iter().find(|d| d["device"] == "zz-fgt").unwrap().clone() };
    let d = api().await;
    assert_eq!(d["cves"], json!({"CVE-1999-9101": {"zone": 0, "signatures": ["Bash.Function.Zz"]}}));
    assert_eq!((d["stale"].clone(), d["zones"][0][0]["gaps"][0].clone()), (json!(false), json!("encrypted traffic is not opened <b>")));
    let mut old = item.clone();
    old["read_at"] = json!("2026-01-01T00:00:00+00:00");
    crate::ips::store(&st, sat, &old, None).await.unwrap();
    let d = api().await;
    assert_eq!((d["stale"].clone(), d["cves"].clone()), (json!(true), json!({})));
    assert_eq!(one("CVE-1999-9101").await["state"], "unknown");

    crate::ips::forget(&st, sat, &[]).await.unwrap();
    assert!(one("CVE-1999-9101").await.is_null());
    sqlx::query("DELETE FROM integrations WHERE id=$1").bind(sat).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM cves WHERE id LIKE 'CVE-1999-910%'").execute(&st.db).await.unwrap();
}

#[tokio::test]
async fn fortinet_signatures_of_every_device() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (rita, _) = login(&app, &st, "rita").await;
    let get = |p: String| { let (app, c) = (app.clone(), rita.clone()); async move { let (s, _, b) = send(&app, Request::get(&p).header("cookie", &c).body(Body::empty()).unwrap()).await; assert_eq!(s, StatusCode::OK, "{b}"); b } };
    let sat = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO integrations(id,kind,name,base_url,tls_fingerprint) VALUES($1,'satom','zz-vs','https://satom-vs.e2e.invalid','00')").bind(sat).execute(&st.db).await.unwrap();
    for (rid, name, kind) in [("1", "zz-fwb-a", "fortiweb"), ("2", "zz-fwb-b", "fortiweb"), ("3", "zz-adc", "fortiadc"), ("4", "zz-fwb-c", "fortiweb")] {
        sqlx::query("INSERT INTO devices(id,integration_id,remote_id,name,kind,host,present) VALUES(gen_random_uuid(),$1,$2,$3,$4,'10.9.0.9',true)").bind(sat).bind(rid).bind(name).bind(kind).execute(&st.db).await.unwrap();
    }
    use crate::vendor_signatures as vs;
    let web = json!([{"id": "990001", "family": "web", "name": "Zz Exploits", "severity": "", "enabled": true, "category": "Known Exploits", "description": "stops <b>CVE-1999-9201</b>", "date": null, "cves": ["CVE-1999-9201"]}]);
    let adc = json!([{"id": "51", "family": "ips", "name": "Zz.Remote.Execution", "severity": "critical", "action": "block", "enabled": false, "date": "2026-01-02", "cves": ["CVE-1999-9201", "CVE-1999-9202"]},
        {"id": "52", "family": "web", "name": "Zz scan", "severity": "low", "cves": []}, {"id": "53", "family": "nonsense", "name": "x", "cves": []}]);
    assert_eq!(vs::store(&st, "zz-cat-web", &web).await.unwrap(), 1);
    assert_eq!(vs::store(&st, "zz-cat-adc", &adc).await.unwrap(), 2);
    let dev = |id: i64, cat: &str, err: &str| json!({"appliance_id": id, "catalogue": cat, "versions": {"web": "1.2"}, "db_date": null, "read_at": "2026-12-30T10:00:00Z", "licensed": false, "error": err});
    let items = [dev(1, "zz-cat-web", ""), dev(2, "zz-cat-web", ""), dev(3, "zz-cat-adc", ""), dev(4, "", "no version <i>"), dev(99, "zz-cat-web", "")];
    vs::devices_of(&st, sat, &items).await.unwrap();

    // The page of the CVE names every device once, and says nothing it does not know.
    sqlx::query("INSERT INTO cves(id) VALUES('CVE-1999-9201') ON CONFLICT DO NOTHING").execute(&st.db).await.unwrap();
    let b = get("/cves/CVE-1999-9201".into()).await;
    assert!(b.contains("zz-fwb-a, zz-fwb-b") && b.contains("Zz.Remote.Execution") && b.contains("Zz Exploits") && !b.contains("Zz scan"), "{b}");
    // Filters work in the database, and the text of a signature is text.
    let b = get("/vendor-signatures?f_name=9201&f_kind=fortiweb".into()).await;
    assert!(b.contains("stops &lt;b&gt;CVE-1999-9201") && !b.contains("Zz.Remote") && b.contains("no version &lt;i&gt;") && b.contains("no licence for updates"), "{b}");
    let b = get("/vendor-signatures?f_family=ips&f_cve=1999-9202&f_severity=critical".into()).await;
    assert!(b.contains("Zz.<wbr>Remote.<wbr>Execution") && b.contains("off by default") && b.contains("Total: 1<"), "{b}");

    // A device that no longer has a catalogue: nobody else has it, so it goes.
    vs::devices_of(&st, sat, &items[..2]).await.unwrap();
    assert!(vs::has(&st, "zz-cat-web").await.unwrap() && !vs::has(&st, "zz-cat-adc").await.unwrap());
    sqlx::query("DELETE FROM integrations WHERE id=$1").bind(sat).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM vendor_signatures WHERE catalogue LIKE 'zz-cat-%'").execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM cves WHERE id='CVE-1999-9201'").execute(&st.db).await.unwrap();
}
