//! ARES end to end. The first test plays the runner by hand and checks every rule of FORGE; the second one runs
//! the real `forge-runner` binaries against this FORGE, through a small device that blocks, only alerts or does nothing.

use crate::ares::{self as range, Ask};
use crate::http_tests::{form, loc, login, send, setup};
use crate::state::{urlenc, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use forge_core::ares::{self as core, Limits, LocalPolicy, Order, Signed};
use serde_json::{json, Value};
use std::time::Duration;
use uuid::Uuid;

async fn get(app: &Router, path: &str, cookie: &str) -> String {
    let (s, h, b) = send(app, Request::get(path).header("cookie", cookie).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK, "{path}: {h:?} {b}");
    b
}
async fn call(app: &Router, what: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, b) = send(app, Request::post(format!("/api/v1/range/runner/{what}")).header("authorization", format!("Bearer {token}")).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await;
    (s, serde_json::from_str(&b).unwrap_or_default())
}
async fn col<T: for<'a> sqlx::Decode<'a, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin>(st: &AppState, c: &str, id: Uuid) -> T {
    sqlx::query_scalar(&format!("SELECT {c} FROM range_runs WHERE id=$1")).bind(id).fetch_one(&st.db).await.unwrap()
}
async fn engagement(st: &AppState, cidr: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO engagements(id,name,authorised,authorised_until) VALUES($1,'Ares lab',true,now() + interval '1 day')").bind(id).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO scope_rules(engagement_id,kind,host,ports) VALUES($1,'include',$2,'*')").bind(id).bind(cidr).execute(&st.db).await.unwrap();
    id
}
fn token_in(page: &str) -> String { page.split("ARES_TOKEN: ").nth(1).expect("the token is shown once").split_whitespace().next().unwrap().to_string() }

#[tokio::test]
async fn ares_rules_with_a_hand_made_runner() {
    let Some((app, st)) = setup().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    sqlx::query("UPDATE users SET permissions='{range.run,range.assets,engagements.edit,ai.run}' WHERE username='rita'").execute(&st.db).await.unwrap();
    sqlx::query("UPDATE users SET permissions='{range.approve}' WHERE username='rex'").execute(&st.db).await.unwrap();
    let ((alice, ac), (rita, rc), (rex, xc), (vic, vc)) = (login(&app, &st, "alice").await, login(&app, &st, "rita").await, login(&app, &st, "rex").await, login(&app, &st, "vic").await);
    let user = |n: &'static str| { let st = st.clone(); async move { sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE username=$1").bind(n).fetch_one(&st.db).await.unwrap() } };
    let eng = engagement(&st, "10.77.0.0/24").await;

    // empty pages, for somebody without permissions
    for p in ["/ares", "/ares/runs", "/ares/assets", "/ares/campaigns", "/ares/scenarios", "/ares/captures", "/ares/report"] { assert!(get(&app, p, &vic).await.contains("ARES is off"), "{p}"); }
    for (p, b) in [("/ares/assets", "name=x"), ("/ares/plan", "kind=tls"), ("/ares/runners", "name=abc"), ("/ares/switch", "on=true"), ("/ares/campaigns", "name=abc")] {
        assert_eq!(send(&app, form(p, &vic, format!("{b}&csrf={vc}"))).await.0, StatusCode::FORBIDDEN, "{p}");
        assert_eq!(send(&app, form(p, &alice, b.into())).await.0, StatusCode::FORBIDDEN, "{p} without csrf");
    }

    // the runner: its token is shown once and only its hash is kept
    let page = send(&app, form("/ares/runners", &alice, format!("name=Lab-A&csrf={ac}"))).await.2;
    let token = token_in(&page);
    assert!(!get(&app, "/ares/runners", &alice).await.contains(&token));
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM range_runners").fetch_one(&st.db).await.unwrap();
    assert!(!token.contains(&stored) && stored.len() == 64);
    assert_eq!(call(&app, "claim", &format!("{}x", &token[..token.len() - 1]), json!({})).await.0, StatusCode::UNAUTHORIZED);
    let hello = json!({"version": "t", "networks": ["10.77.0.0/24"], "limits": {"rps": 300, "conns": 60, "secs": 600, "bytes": 1u64 << 30}, "catalogue": core::catalogue_sha256(), "browser": false});
    assert_eq!(call(&app, "claim", &token, hello.clone()).await, (StatusCode::OK, json!({"order": null})));

    // the asset, created on the page
    let make = |name: &str, url: &str| form("/ares/assets", &rita, format!("name={name}&engagement_id={eng}&base_url={}&direct_url={}&servers=10.77.0.10&platform=fortiweb&must_block=on&log_source=none&known_rps=2500&csrf={rc}", urlenc(url), urlenc("http://10.77.0.10:8080")));
    let l = loc(&send(&app, make("Web", "http://10.77.0.5")).await.1);
    let asset: Uuid = l.rsplit('/').next().unwrap().parse().unwrap_or_else(|_| panic!("{l}"));
    assert!(loc(&send(&app, make("Bad", "http://10.77.0.5/path")).await.1).contains("only%20the%20address"));

    let ask = |work: Value, rps: u32| serde_json::from_value::<Ask>(json!({"asset": asset, "work": work, "limits": {"rps": rps, "conns": 5, "secs": 10, "bytes": 1 << 20}})).unwrap();
    let probes = json!({"do": "probes", "scenarios": ["web-xss", "benign-web"]});
    let (rid, xid) = (user("rita").await, user("rex").await);
    // off: nothing starts, and the refusal is on record
    let e = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap_err().to_string();
    assert!(e.contains("switched on"), "{e}");
    send(&app, form("/ares/switch", &alice, format!("on=true&csrf={ac}"))).await;

    // preview on the page: nothing is created
    let plan = send(&app, form("/ares/plan", &rita, format!("kind=probes&asset={asset}&s_web-xss=on&s_benign-web=on&csrf={rc}"))).await.2;
    assert!(plan.contains("Start</button>") && !plan.contains("<button class=\"btn-f primary\" disabled"), "{plan}");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM range_runs").fetch_one(&st.db).await.unwrap(), 0);
    // out of scope, public, over the runner's own ceilings, without a browser
    for (set, why) in [("base_url='http://10.77.1.5'", "scope"), ("base_url='http://8.8.8.8'", "not a private address"), ("direct_url='http://10.77.9.9:8080'", "Direct address"), ("servers='{10.78.0.1}'", "Server in scope")] {
        let old: (String, String, Vec<String>) = sqlx::query_as("SELECT base_url, direct_url, servers FROM range_assets").fetch_one(&st.db).await.unwrap();
        sqlx::query(&format!("UPDATE range_assets SET {set}")).execute(&st.db).await.unwrap();
        let e = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap_err().to_string();
        assert!(e.contains(why), "{set}: {e}");
        sqlx::query("UPDATE range_assets SET base_url=$1, direct_url=$2, servers=$3").bind(old.0).bind(old.1).bind(old.2).execute(&st.db).await.unwrap();
    }
    let load = |profile: &str| json!({"do": "load", "load": {"profile": profile, "http": "1.1", "path": "/", "reuse": true}, "scenarios": []});
    assert!(range::create(&st, &ask(load("constant"), 1000), None, rid, None).await.unwrap_err().to_string().contains("ceilings set on the runner"));
    assert!(range::create(&st, &ask(json!({"do": "bot", "path": "/"}), 5), None, rid, None).await.unwrap_err().to_string().contains("Chromium"));
    // another runner is online but may not send there: the one that reaches the asset is chosen
    sqlx::query("INSERT INTO range_runners(id,name,token_hash,last_seen,info) VALUES(gen_random_uuid(),'aaa-elsewhere','x',now(),'{\"networks\":[\"10.99.0.0/24\"]}')").execute(&st.db).await.unwrap();
    assert_eq!(range::preview(&st, &ask(probes.clone(), 5)).await.unwrap().0.runner_name, "lab-a");
    sqlx::query("DELETE FROM range_runners WHERE name='aaa-elsewhere'").execute(&st.db).await.unwrap();

    // the plan that was read is the plan that starts
    let (p, _) = range::preview(&st, &ask(probes.clone(), 5)).await.unwrap();
    sqlx::query("UPDATE range_assets SET must_block=false").execute(&st.db).await.unwrap();
    assert!(range::create(&st, &ask(probes.clone(), 5), Some(&p.sha256()), rid, None).await.unwrap_err().to_string().contains("changed since the preview"));
    sqlx::query("UPDATE range_assets SET must_block=true").execute(&st.db).await.unwrap();
    let id = range::create(&st, &ask(probes.clone(), 5), Some(&p.sha256()), rid, None).await.unwrap();

    // the order: signed, for this runner, for a minute, once
    let key = range::order_key(&st).await.unwrap().verifying_key();
    let policy = LocalPolicy { runner: "lab-a".into(), networks: vec!["10.77.0.0/24".into()], limits: Limits { rps: 300, conns: 60, secs: 600, bytes: 1 << 30 } };
    let claim = || async { let v = call(&app, "claim", &token, hello.clone()).await.1; serde_json::from_value::<Signed>(v["order"].clone()).ok() };
    let signed = claim().await.expect("an order");
    let order: Order = core::open(&signed, &key).unwrap();
    core::admit(&order, &policy, chrono::Utc::now().timestamp()).unwrap();
    assert_eq!((order.run.as_str(), order.target.ip.to_string().as_str()), (id.to_string().as_str(), "10.77.0.5"));
    assert_eq!(col::<String>(&st, "status", id).await, "running");
    let lease = || call(&app, "lease", &token, json!({"run": id, "samples": []}));
    assert_eq!(lease().await.1["go"], true);

    // results, judged with the log of the device: one attack only alerted
    let shots: Vec<Value> = ["web-xss", "benign-web"].iter().flat_map(|s| core::scenario(s).unwrap().probes.into_iter().map(move |p| (s.to_string(), p))).enumerate()
        .map(|(i, (s, p))| json!({"n": i + 1, "scenario": s, "name": p.name, "attack": p.attack, "sent": true, "code": if p.attack && i == 0 { 403 } else { 200 }, "ms": 2.0, "arrived": !(p.attack && i == 0), "request": format!("GET /?ares={}.{}", order.marker, i + 1)})).collect();
    let n = shots.len();
    let report = json!({"run": id, "report": {"shots": shots, "arrived": n - 1}});
    assert_eq!(call(&app, "results", &token, report.clone()).await.0, StatusCode::OK);
    assert_eq!(call(&app, "results", &token, report.clone()).await.0, StatusCode::CONFLICT, "a result is accepted once");
    let row = |i: usize, action: &str| json!({"http_url": format!("/search?q=x&ares={}.{i}", order.marker), "action": action, "msg": "xss"});
    range::conclude(&st, id, Ok(vec![row(1, "Alert_Deny"), row(2, "Alert")])).await.unwrap();
    assert_eq!((col::<String>(&st, "status", id).await.as_str(), col::<String>(&st, "verdict", id).await.as_str()), ("done", "failed"));
    assert!(col::<String>(&st, "reason", id).await.contains("detected but not blocked (web-xss)"));
    assert_eq!(col::<Value>(&st, "summary", id).await["techniques"]["T1190"], "failed");

    // history cannot be rewritten
    assert!(sqlx::query("UPDATE range_runs SET verdict='passed' WHERE id=$1").bind(id).execute(&st.db).await.is_err());
    assert!(sqlx::query("UPDATE range_results SET outcome='blocked' WHERE run_id=$1").bind(id).execute(&st.db).await.is_err());

    // the same test with everything blocked passes; then a miss is a regression, named
    let mut last = id;
    for (rows, arrived, verdict) in [(vec![1usize, 2], vec![], "passed"), (vec![1], vec![2usize], "failed")] {
        let id = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap();
        let o = core::open(&claim().await.unwrap(), &key).unwrap();
        let mut s = shots.clone();
        for x in &mut s { let n = x["n"].as_u64().unwrap() as usize; if n <= 2 { x["arrived"] = json!(arrived.contains(&n)); } }
        call(&app, "results", &token, json!({"run": id, "report": {"shots": s}})).await;
        range::conclude(&st, id, Ok(rows.iter().map(|i| json!({"http_url": format!("/?ares={}.{i}", o.marker), "action": "Deny"})).collect())).await.unwrap();
        assert_eq!(col::<String>(&st, "verdict", id).await, verdict);
        assert_eq!(col::<bool>(&st, "regression", id).await, verdict == "failed");
        last = id;
    }
    assert!(col::<Value>(&st, "summary", last).await["worse"].to_string().contains("event handler: blocked → missed"));
    // an unreadable log is never a pass
    let id2 = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap();
    claim().await.unwrap();
    let mut s = shots.clone(); for x in &mut s { x["arrived"] = json!(x["attack"] == false); }
    call(&app, "results", &token, json!({"run": id2, "report": {"shots": s}})).await;
    range::conclude(&st, id2, Err("the log is off".into())).await.unwrap();
    assert_eq!((col::<String>(&st, "verdict", id2).await, col::<String>(&st, "log_error", id2).await), ("inconclusive".into(), "the log is off".into()));

    // a device that notices the automation of the browser says nothing about people; a stopped browser without that is a false positive
    for (msg, verdict, why) in [("is a bot due to Bot Traits (Webdriver[5])", "inconclusive", "bots: all 1 attacks blocked (1 of 1); the device noticed that the runner's browser is automated, which is true"), ("is a bot due to lack of Click", "failed", "legitimate request(s) stopped")] {
        let id = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap();
        let o = core::open(&claim().await.unwrap(), &key).unwrap();
        let mut person: Vec<Value> = (1..=2).map(|n| json!({"n": n, "scenario": "bot-browser", "name": "a person's browser", "attack": false, "sent": true, "code": 200, "ms": 1.0, "arrived": n == 1, "request": ""})).collect();
        person.push(json!({"n": 3, "scenario": "bot-tool", "name": "a command-line tool", "attack": true, "sent": true, "code": 403, "ms": 1.0, "arrived": false, "request": ""}));
        call(&app, "results", &token, json!({"run": id, "report": {"shots": person}})).await;
        range::conclude(&st, id, Ok(vec![json!({"http_url": format!("/?ares={}.2", o.marker), "action": "Alert_Deny", "msg": msg})])).await.unwrap();
        assert_eq!(col::<String>(&st, "verdict", id).await, verdict);
        assert!(col::<String>(&st, "reason", id).await.contains(why));
    }

    // R2 waits for another person; the database refuses the shortcut as well
    let id3 = range::create(&st, &ask(load("capacity"), 100), None, rid, None).await.unwrap();
    assert_eq!(col::<String>(&st, "status", id3).await, "awaiting_approval");
    assert!(claim().await.is_none());
    assert!(sqlx::query("UPDATE range_runs SET status='queued' WHERE id=$1").bind(id3).execute(&st.db).await.is_err());
    assert!(sqlx::query("UPDATE range_runs SET status='queued', approved_by=requested_by WHERE id=$1").bind(id3).execute(&st.db).await.is_err());
    let sha: String = col(&st, "plan_sha256", id3).await;
    assert!(range::decide(&st, id3, rid, true, &sha).await.unwrap_err().to_string().contains("another person"));
    assert!(range::decide(&st, id3, xid, true, "other").await.is_err());
    assert_eq!(send(&app, form(&format!("/ares/runs/{id3}/decide"), &vic, format!("decision=approve&sha={sha}&csrf={vc}"))).await.0, StatusCode::FORBIDDEN);
    send(&app, form(&format!("/ares/runs/{id3}/decide"), &rex, format!("decision=approve&sha={sha}&csrf={xc}"))).await;
    claim().await.expect("approved");
    // samples arrive with the lease; anybody signed in stops everything; the runner is told at the next renewal
    let sample = json!({"t": 0, "want": 10, "sent": 10, "ok": 10, "errors": 0, "p50": 1.0, "p95": 2.0, "p99": 3.0, "bytes": 100});
    assert_eq!(call(&app, "lease", &token, json!({"run": id3, "samples": [sample, sample]})).await.1["go"], true);
    send(&app, form("/ares/stop-all", &vic, format!("csrf={vc}"))).await;
    let l = call(&app, "lease", &token, json!({"run": id3, "samples": []})).await.1;
    assert!(l["go"] == false && l["why"].as_str().unwrap().contains("vic"), "{l}");
    call(&app, "results", &token, json!({"run": id3, "report": {"stopped": l["why"], "samples": [sample], "totals": {"sent": 10, "ok": 10, "errors": 0, "rps": 10.0, "new_conns": 1, "mbps": 0.1, "p50": 1.0, "p95": 2.0, "p99": 3.0, "max": 3.0, "jitter": 0.1, "handshake_ms": 0.0, "bytes": 100, "secs": 1.0}}})).await;
    range::judge(&st, &id3.to_string()).await.unwrap();
    assert_eq!((col::<String>(&st, "status", id3).await, col::<String>(&st, "verdict", id3).await), ("stopped".into(), "inconclusive".into()));

    // permission ends with the authorisation, with the switch, and with a runner that vanished or restarted
    let start = || async { let id = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap(); (id, claim().await) };
    let ended = |id: Uuid| { let st = st.clone(); async move { (col::<String>(&st, "status", id).await, col::<String>(&st, "reason", id).await) } };
    let (a, _) = start().await;
    sqlx::query("UPDATE engagements SET authorised_until=now() - interval '1 second' WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    assert_eq!(call(&app, "lease", &token, json!({"run": a})).await.1["go"], false);
    sqlx::query("UPDATE engagements SET authorised_until=now() + interval '1 day' WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    assert!(claim().await.is_none(), "a runner that asks again lost its test");
    assert!(ended(a).await.1.contains("runner restarted"));
    let (b, _) = start().await;
    sqlx::query("UPDATE range_runs SET lease_at=now() - interval '1 minute' WHERE id=$1").bind(b).execute(&st.db).await.unwrap();
    range::tick(&st).await.unwrap();
    assert!(ended(b).await.1.contains("disappeared"));
    let (c, _) = start().await;
    range::recover(&st).await.unwrap();
    assert!(ended(c).await == ("stopped".into(), "FORGE restarted during the test; start a new one to repeat it".into()));
    // withdrawn between the request and the order: nothing is handed out
    let d = range::create(&st, &ask(probes.clone(), 5), None, rid, None).await.unwrap();
    sqlx::query("UPDATE engagements SET authorised=false WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    assert!(claim().await.is_none());
    assert!(ended(d).await.0 == "failed" && ended(d).await.1.contains("not authorised"));
    sqlx::query("UPDATE engagements SET authorised=true WHERE id=$1").bind(eng).execute(&st.db).await.unwrap();
    // the runner's own barrier
    let (e, _) = start().await;
    call(&app, "results", &token, json!({"refused": "10.77.0.5 is not in the networks allowed on this runner"})).await;
    assert!(ended(e).await.1.contains("the runner refused the order"));

    // a scheduled campaign: launched once, in order, and it stops at the first failure
    send(&app, form("/ares/campaigns", &rita, format!("name=Nightly&schedule=daily&hour=3&watch={asset}&stop_on_fail=on&csrf={rc}"))).await;
    let camp: Uuid = sqlx::query_scalar("SELECT id FROM range_campaigns").fetch_one(&st.db).await.unwrap();
    let add = |w: Value| form("/ares/campaigns/add", &rita, format!("do=add&campaign={camp}&ask={}&csrf={rc}", urlenc(&serde_json::to_string(&ask(w, 5)).unwrap())));
    assert!(loc(&send(&app, add(load("capacity"))).await.1).contains("needs%20approval"));
    send(&app, add(probes.clone())).await;
    sqlx::query("UPDATE range_campaigns SET next_at=now() - interval '1 minute'").execute(&st.db).await.unwrap();
    range::tick(&st).await.unwrap(); range::tick(&st).await.unwrap();
    let runs: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM range_runs WHERE campaign_id=$1 ORDER BY n").bind(camp).fetch_all(&st.db).await.unwrap();
    assert_eq!(runs.len(), 2);
    let o = core::open(&claim().await.unwrap(), &key).unwrap();
    assert_eq!(o.run, runs[0].to_string());
    let mut s = shots.clone(); for x in &mut s { x["arrived"] = json!(true); }
    call(&app, "results", &token, json!({"run": runs[0], "report": {"shots": s}})).await;
    range::conclude(&st, runs[0], Ok(vec![])).await.unwrap();
    assert!(claim().await.is_none());
    assert!(ended(runs[1]).await.1.contains("an earlier test of the campaign failed"));

    // every page with data, the comparison, the files
    for p in ["/ares".into(), "/ares/runs".into(), "/ares/runs?state=failed&kind=probes&asset=we".into(), "/ares/assets".into(), format!("/ares/assets/{asset}"), "/ares/campaigns".into(), "/ares/report".into(), format!("/ares/runs/{last}"), format!("/ares/runs/{id3}"), format!("/ares/compare?a={id}&b={last}")] { get(&app, &p, &rita).await; }
    get(&app, "/ares/assets/new", &rita).await;
    for k in ["probes", "load", "fault", "limit", "bot", "tls", "api", "tcp", "udp", "dns"] { get(&app, &format!("/ares/new?kind={k}"), &rita).await; }
    let export = |f: &str| { let (app, rita, u) = (app.clone(), rita.clone(), format!("/ares/runs/{last}/export/{f}")); async move { send(&app, Request::get(u).header("cookie", rita).body(Body::empty()).unwrap()).await } };
    assert!(export("pdf").await.2.starts_with("%PDF"));
    assert!(export("csv").await.2.contains("\"web-xss\""));
    crate::packages::rotate_key(&st, xid).await.unwrap();
    let signed: Value = serde_json::from_str(&export("json").await.2).unwrap();
    let verify = |v: Value| { let (app, rita) = (app.clone(), rita.clone()); async move { send(&app, Request::post("/api/v1/range/reports/verify").header("cookie", rita).header("content-type", "application/json").body(Body::from(v.to_string())).unwrap()).await.2 } };
    assert!(verify(signed.clone()).await.contains("\"valid\":true"));
    let mut forged = signed; forged["manifest"]["verdict"] = json!("passed");
    assert!(verify(forged).await.contains("\"valid\":false"));
    let l = loc(&send(&app, form(&format!("/ares/runs/{last}/finding"), &rita, format!("csrf={rc}"))).await.1);
    assert!(get(&app, &l, &rita).await.contains("event handler"));
    // coverage: the proof expires when the asset changes
    let stale = |c: Vec<Value>| c.iter().find(|x| x["technique"] == "T1190").map(|x| x["stale"].as_str().unwrap().to_string());
    assert_eq!(stale(range::coverage(&st).await.unwrap()), Some(String::new()));
    let why = range::coverage(&st).await.unwrap().iter().find(|x| x["technique"] == "T1190").unwrap()["reason"].as_str().unwrap().to_string();
    assert!(why.contains(" of ") && why.contains(" blocked") && !why.contains("legitimate"), "each technique tells its own result: {why}");
    // many attacks: five names and a count
    sqlx::query("INSERT INTO range_results(run_id,n,scenario,technique,name,attack,sent,code,ms,outcome) SELECT r.id, 900+i, 'web-xss', 'T1190', 'attack '||i, true, true, 200, 1, 'missed' FROM range_runs r, generate_series(1,9) i WHERE r.status='done'").execute(&st.db).await.unwrap();
    let why = range::coverage(&st).await.unwrap().iter().find(|x| x["technique"] == "T1190").unwrap()["reason"].as_str().unwrap().to_string();
    assert!(why.contains("; not detected: ") && why.split("; not detected: ").nth(1).unwrap().matches(", ").count() == 4 && why.ends_with(" more"), "a short reason: {why}");
    sqlx::query("UPDATE range_assets SET updated_at=now()").execute(&st.db).await.unwrap();
    assert_eq!(stale(range::coverage(&st).await.unwrap()), Some("the asset changed".into()));
    // a test without attack techniques counts by its own name
    sqlx::query("INSERT INTO range_runs(id,engagement_id,asset_id,runner_id,requested_by,test_key,plan,plan_sha256,marker,risk,status,verdict,summary,ended_at)
        SELECT gen_random_uuid(),engagement_id,asset_id,runner_id,requested_by,'bot',plan || '{\"work\":{\"do\":\"bot\",\"path\":\"/\"},\"title\":\"Bot mitigation\"}',plan_sha256,'arsbot','R1','done','failed','{\"techniques\":{}}',now() FROM range_runs WHERE id=$1").bind(id3).execute(&st.db).await.unwrap();
    assert!(range::coverage(&st).await.unwrap().iter().any(|c| c["check"] == "Bot mitigation" && c["technique"] == "" && c["verdict"] == "failed"));
    assert!(get(&app, "/ares", &rita).await.contains("<th>Bot mitigation</th>"));
    // the API takes the operations from the OpenAPI document of the asset, like the form
    let contract = || { let (app, rita, rc) = (app.clone(), rita.clone(), rc.clone()); let b = json!({"asset": asset, "work": {"do": "api"}, "dry_run": true}).to_string();
        async move { send(&app, Request::post("/api/v1/range/runs").header("cookie", rita).header("x-csrf-token", rc).header("content-type", "application/json").body(Body::from(b)).unwrap()).await } };
    assert!(contract().await.2.contains("no OpenAPI document"));
    sqlx::query("UPDATE range_assets SET openapi='{\"paths\":{\"/orders/{id}\":{\"get\":{\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\"}}]}}}}' WHERE id=$1").bind(asset).execute(&st.db).await.unwrap();
    let b = contract().await.2; assert!(b.contains("/orders/"), "{b}");
    let (s, _, b) = send(&app, Request::get("/api/v1/range/coverage").header("cookie", &vic).body(Body::empty()).unwrap()).await;
    assert!(s == StatusCode::OK && b.contains("T1190"));
    assert_eq!(send(&app, Request::get("/api/v1/range/coverage").body(Body::empty()).unwrap()).await.0, StatusCode::UNAUTHORIZED);
}

/// A device for the tests: 0 blocks what looks like an attack, 1 only writes it down, 2 does nothing. Over 20 requests a second it cuts.
async fn device(port: u16, target: String, log: std::path::PathBuf, mode: std::sync::Arc<std::sync::atomic::AtomicU8>) {
    use std::sync::atomic::Ordering::Relaxed;
    let (client, count) = (reqwest::Client::builder().no_proxy().build().unwrap(), std::sync::Arc::new(std::sync::Mutex::new((0i64, 0u32))));
    let app = Router::new().fallback(move |req: axum::extract::Request| {
        let (client, target, log, mode, count) = (client.clone(), target.clone(), log.clone(), mode.load(Relaxed), count.clone());
        async move {
            let (parts, body) = req.into_parts();
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
            let uri = parts.uri.to_string();
            let agent = parts.headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let text = format!("{uri} {} {agent}", String::from_utf8_lossy(&body)).to_lowercase();
            let bad = ["%27%20or", "union%20select%20u", "admin%27--", "%3cscript", "onerror", "%3bcat", "%24(id)", "eicar", "sqlmap", "nikto"].iter().any(|k| text.contains(k));
            let fast = parts.uri.path() == "/limited" && { let mut c = count.lock().unwrap(); let now = chrono::Utc::now().timestamp(); if c.0 != now { *c = (now, 0); } c.1 += 1; c.1 > 20 };
            if (bad || fast) && mode < 2 {
                use std::io::Write;
                let row = json!({"transaction": {"time_stamp": "now", "request": {"uri": uri}, "response": {"http_code": if mode == 0 { 403 } else { 200 }}, "producer": {"secrules_engine": if mode == 0 { "Enabled" } else { "DetectionOnly" }}, "messages": [{"message": "test rule"}]}});
                writeln!(std::fs::OpenOptions::new().append(true).create(true).open(&log).unwrap(), "{row}").unwrap();
                if mode == 0 { return axum::response::IntoResponse::into_response((StatusCode::FORBIDDEN, "blocked")); }
            }
            let r = client.request(parts.method, format!("{target}{uri}")).header("user-agent", agent).body(body).send().await;
            match r { Ok(r) => axum::response::IntoResponse::into_response((r.status(), r.bytes().await.unwrap_or_default())), Err(_) => axum::response::IntoResponse::into_response(StatusCode::BAD_GATEWAY) }
        }
    });
    axum::serve(tokio::net::TcpListener::bind(("0.0.0.0", port)).await.unwrap(), app).await.unwrap();
}

struct Child(std::process::Child);
impl Drop for Child { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

/// FORGE, the target, the runner and the device, all real, in this container.
struct Rig { st: AppState, me: std::net::IpAddr, user: Uuid, rex: Uuid, eng: Uuid, mode: std::sync::Arc<std::sync::atomic::AtomicU8>, forge: tokio::task::JoinHandle<()>, _children: [Child; 2] }

impl Rig {
    async fn new() -> Option<Self> {
        let (app, st) = setup().await?;
        let bin = std::env::current_exe().unwrap().ancestors().map(|d| d.join("forge-runner")).find(|f| f.is_file()).expect("build it first: cargo build --release -p forge-runner");
        let me = { let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap(); s.connect("10.255.255.255:9").unwrap(); s.local_addr().unwrap().ip() };
        assert!(core::is_private(me), "this machine has no private address");
        let log = std::env::temp_dir().join("ares-e2e-audit.json"); std::fs::write(&log, "").unwrap();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
        tokio::spawn(device(18081, format!("http://{me}:8080"), log.clone(), mode.clone()));
        let forge = tokio::spawn(async move { axum::serve(tokio::net::TcpListener::bind("127.0.0.1:18890").await.unwrap(), app).await.unwrap() });
        let id = |n: &'static str| { let st = st.clone(); async move { sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE username=$1").bind(n).fetch_one(&st.db).await.unwrap() } };
        let (user, rex) = (id("alice").await, id("rex").await);
        crate::state::set_setting(&st.db, range::ENABLED, json!(true)).await.unwrap();
        let (token, key) = (range::register(&st, "real", user).await.unwrap(), range::public_key(&st).await.unwrap());
        let run = |what: &str| { let mut c = std::process::Command::new(&bin); c.arg(what).env("ARES_FORGE_KEY", &key).env("ARES_FORGE_URL", "http://forge:18890").env("ARES_RUNNER", "real").env("ARES_TOKEN", &token)
            .env("ARES_NETWORKS", format!("{me}/32")).env("ARES_WAF_LOG", &log); Child(c.spawn().unwrap()) };
        let children = [run("target"), run("run")];
        let eng = engagement(&st, &me.to_string()).await;
        for _ in 0..40 { if sqlx::query_scalar::<_, bool>("SELECT last_seen IS NOT NULL FROM range_runners").fetch_one(&st.db).await.unwrap() { break; } tokio::time::sleep(Duration::from_millis(250)).await; }
        Some(Self { st, me, user, rex, eng, mode, forge, _children: children })
    }
    async fn asset(&self, name: &str, url: String) -> Uuid {
        let (id, me) = (Uuid::new_v4(), self.me);
        sqlx::query("INSERT INTO range_assets(id,engagement_id,name,base_url,direct_url,servers,platform,log_source) VALUES($1,$2,$3,$4,$5,$6,'other','runner')").bind(id).bind(self.eng).bind(name).bind(url).bind(format!("http://{me}:8080")).bind(vec![me.to_string()]).execute(&self.st.db).await.unwrap();
        id
    }
    async fn web(&self) -> Uuid { self.asset("Device", format!("http://{}:18081", self.me)).await }
    async fn start(&self, asset: Uuid, work: Value, rps: u32, secs: u32) -> Uuid {
        let ask: Ask = serde_json::from_value(json!({"asset": asset, "work": work, "limits": {"rps": rps, "conns": 10, "secs": secs, "bytes": 100 << 20}})).unwrap();
        let id = range::create(&self.st, &ask, None, self.user, None).await.unwrap();
        if col::<String>(&self.st, "status", id).await == "awaiting_approval" { let sha: String = col(&self.st, "plan_sha256", id).await; range::decide(&self.st, id, self.rex, true, &sha).await.unwrap(); }
        id
    }
    /// The job queue is not running in the tests: judge as soon as the result is in.
    async fn finish(&self, id: Uuid) -> (String, String) {
        for _ in 0..240 { match col::<String>(&self.st, "status", id).await.as_str() { "queued" | "running" => tokio::time::sleep(Duration::from_millis(250)).await, "collecting" => { range::judge(&self.st, &id.to_string()).await.unwrap(); break; } _ => break } }
        (col::<Option<String>>(&self.st, "verdict", id).await.unwrap_or_default(), col::<String>(&self.st, "reason", id).await)
    }
    async fn sending(&self, id: Uuid) {
        for _ in 0..160 { if sqlx::query_scalar::<_, i64>("SELECT count(*) FROM range_samples WHERE run_id=$1").bind(id).fetch_one(&self.st.db).await.unwrap() > 1 { return; } tokio::time::sleep(Duration::from_millis(250)).await; }
        panic!("the run never sent anything");
    }
    /// Requests of this run that the target counted.
    async fn seen(&self, id: Uuid) -> u64 {
        let marker: String = col(&self.st, "marker", id).await;
        reqwest::Client::builder().no_proxy().build().unwrap().get(format!("http://{}:9099/seen?marker={marker}", self.me)).send().await.unwrap().json::<Value>().await.unwrap()["total"].as_u64().unwrap()
    }
}
fn load(fault: Value, scenarios: Value) -> Value { json!({"do": "load", "load": {"profile": "constant", "http": "1.1", "path": "/", "reuse": true}, "scenarios": scenarios, "fault": fault}) }

/// The verdict is only worth something if it tells three devices apart: one that blocks, one that only alerts, one that is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ares_real_runner_tells_three_devices_apart() {
    let Some(r) = Rig::new().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let web = r.web().await;
    let work = json!({"do": "probes", "scenarios": ["web-sqli", "web-xss", "web-cmdi", "file-eicar", "recon-scanner", "benign-web"]});
    for (m, verdict, why) in [(0u8, "passed", "all "), (1, "failed", "detected but not blocked"), (2, "failed", "not detected")] {
        r.mode.store(m, std::sync::atomic::Ordering::Relaxed);
        let (v, y) = r.finish(r.start(web, work.clone(), 10, 30).await).await;
        assert!(v == verdict && y.contains(why), "mode {m}: {v} {y}");
    }
    r.mode.store(0, std::sync::atomic::Ordering::Relaxed);
    // rate limit: 70 % passes, 130 % is cut
    let (v, y) = r.finish(r.start(web, json!({"do": "limit", "path": "/limited", "limit": 20, "window_s": 1}), 50, 60).await).await;
    assert!(v == "passed" && y.contains("were cut"), "{v} {y}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ares_real_runner_measures() {
    let Some(r) = Rig::new().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let (web, me) = (r.web().await, r.me);
    // a load with attacks mixed in, calibrated against the target
    let id = r.start(web, load(Value::Null, json!(["web-xss"])), 40, 8).await;
    let (v, y) = r.finish(id).await;
    assert!(v == "passed", "{v} {y}");
    assert!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM range_samples WHERE run_id=$1").bind(id).fetch_one(&r.st.db).await.unwrap() >= 7);
    // the only server fails for 4 s and comes back: measured, and over what was acceptable
    let id = r.start(web, load(json!({"server": me, "kind": "error", "at_s": 4, "for_s": 4, "tolerate_s": 1}), json!([])), 20, 14).await;
    let (v, y) = r.finish(id).await;
    assert!(v == "failed" && y.contains("in a row losing requests"), "{v} {y}");
    let o = col::<Value>(&r.st, "summary", id).await["outage"]["longest_s"].as_u64().unwrap();
    assert!((3..=6).contains(&o), "outage of {o} s");
    for (url, w) in [(format!("tcp://{me}:9100"), json!({"do": "tcp"})), (format!("udp://{me}:9101"), json!({"do": "udp"})), (format!("dns://{me}:5353"), json!({"do": "dns", "zone": "ares.test"}))] {
        let a = r.asset(w["do"].as_str().unwrap(), url).await;
        let (v, y) = r.finish(r.start(a, w.clone(), 20, 3).await).await;
        assert!(v == "passed", "{w}: {v} {y}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ares_real_runner_stops() {
    let Some(r) = Rig::new().await else { eprintln!("FORGE_TEST_CONFIG unset: skipped"); return; };
    let web = r.web().await;
    let quiet = |id: Uuid| { let r = &r; async move { let a = r.seen(id).await; tokio::time::sleep(Duration::from_secs(1)).await; assert_eq!(a, r.seen(id).await, "still sending"); } };
    // Stop: nothing leaves two seconds later, and half a test is not a result
    let id = r.start(web, load(Value::Null, json!([])), 20, 60).await;
    r.sending(id).await;
    range::stop(&r.st, Some(id), Some(r.user), "stopped by the test").await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    quiet(id).await;
    assert_eq!(r.finish(id).await, ("inconclusive".into(), "stopped by the test".into()));
    // FORGE disappears: the runner stops alone within five seconds
    let id = r.start(web, load(Value::Null, json!([])), 20, 60).await;
    r.sending(id).await;
    sqlx::query("UPDATE range_runners SET token_hash='gone'").execute(&r.st.db).await.unwrap();
    r.forge.abort();
    tokio::time::sleep(Duration::from_secs(6)).await;
    quiet(id).await;
}
