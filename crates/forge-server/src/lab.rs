//! Validation lab: runs ONE signature version against its corpus inside a
//! disposable, network-less container (ModSecurity v3/nginx or Coraza/Caddy).
//!
//! Isolation: `--network none` (no route anywhere: requests are issued from
//! inside the container to 127.0.0.1), read-only rootfs, tmpfs scratch, 256 MB
//! RAM, 1 CPU, 64 pids, rule files mounted read-only, container removed in
//! every code path. Results are the engine's real HTTP verdicts (403 = blocked).

use crate::state::AppState;
use anyhow::{bail, Context, Result};
use forge_core::adapters;
use forge_core::capability::Engine;
use forge_core::lifecycle::{self, State};
use forge_core::metrics::{summarize, Outcome};
use forge_core::signature::Signature;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::process::Command;
use uuid::Uuid;

const NGINX_CONF: &str = r#"load_module modules/ngx_http_modsecurity_module.so;
worker_processes 1;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  error_log /dev/stderr warn;
  client_body_temp_path /tmp/cb; proxy_temp_path /tmp/pt; fastcgi_temp_path /tmp/fc; uwsgi_temp_path /tmp/uw; scgi_temp_path /tmp/sc;
  server { listen 127.0.0.1:8081; location / { return 200 "ok\n"; } }
  server {
    listen 127.0.0.1:8080;
    modsecurity on;
    modsecurity_rules_file /forge/rules.conf;
    location / { proxy_pass http://127.0.0.1:8081; }
  }
}
"#;

const CADDYFILE: &str = "{\n\tadmin off\n\tauto_https off\n\torder coraza_waf first\n}\n:8080 {\n\tbind 127.0.0.1\n\tcoraza_waf {\n\t\tdirectives `\n\t\t\tInclude /forge/rules.conf\n\t\t`\n\t}\n\trespond \"ok\" 200\n}\n";

const ENGINE_PREAMBLE: &str = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimit 1048576\n";

async fn docker(args: &[&str]) -> Result<(bool, String, String)> {
    let out = tokio::time::timeout(Duration::from_secs(60), Command::new("docker").args(args).output()).await
        .context("docker command timed out")??;
    Ok((out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_string(), String::from_utf8_lossy(&out.stderr).trim().to_string()))
}

pub async fn image_id(image: &str) -> Option<String> {
    docker(&["image", "inspect", "--format", "{{.Id}}", image]).await.ok().filter(|r| r.0).map(|r| r.1)
}

/// Queue a validation run (state -> testing is applied when the run starts).
pub async fn request(st: &AppState, sig_id: Uuid, engine: Engine, user: Uuid) -> Result<Uuid> {
    let (version,): (i32,) = sqlx::query_as("SELECT current_version FROM signatures WHERE id=$1").bind(sig_id).fetch_one(&st.db).await?;
    let id = Uuid::new_v4();
    let image = match engine { Engine::Coraza => st.cfg.lab_coraza_image.clone(), _ => st.cfg.lab_modsec_image.clone() };
    sqlx::query("INSERT INTO validation_runs(id,signature_id,version,engine,engine_image,requested_by) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(id).bind(sig_id).bind(version).bind(engine.as_str()).bind(&image).bind(user).execute(&st.db).await?;
    crate::jobs::enqueue(st, "validate", json!({"run_id": id})).await?;
    Ok(id)
}

pub async fn transition_system(st: &AppState, sig: Uuid, version: i32, to: State, reason: &str, evidence: Value) -> Result<bool> {
    let cur: String = sqlx::query_scalar("SELECT state FROM signatures WHERE id=$1").bind(sig).fetch_one(&st.db).await?;
    let from = State::parse(&cur).context("bad state")?;
    if from == to || lifecycle::check(from, to, None, false).is_err() {
        return Ok(false);
    }
    sqlx::query("UPDATE signatures SET state=$2, updated_at=now() WHERE id=$1").bind(sig).bind(to.as_str()).execute(&st.db).await?;
    sqlx::query("INSERT INTO signature_transitions(signature_id,version,from_state,to_state,actor_kind,reason,evidence) VALUES($1,$2,$3,$4,'system',$5,$6)")
        .bind(sig).bind(version).bind(from.as_str()).bind(to.as_str()).bind(reason).bind(&evidence).execute(&st.db).await?;
    crate::audit::log(&st.db, None, "system", "signature.transition", "signature", &sig.to_string(), json!({"from": from.as_str(), "to": to.as_str(), "reason": reason, "evidence": evidence})).await?;
    Ok(true)
}

pub async fn run(st: &AppState, run_id: &str) -> Result<()> {
    let run_id = Uuid::parse_str(run_id).context("fatal: bad run id")?;
    let (sig_id, version, engine_s, image): (Uuid, i32, String, String) =
        sqlx::query_as("SELECT signature_id, version, engine, engine_image FROM validation_runs WHERE id=$1").bind(run_id).fetch_one(&st.db).await?;
    let (doc, rule_id, slug, cur_version): (Value, i32, String, i32) = sqlx::query_as(
        "SELECT v.doc, s.rule_id, s.slug, s.current_version FROM signature_versions v JOIN signatures s ON s.id=v.signature_id WHERE v.signature_id=$1 AND v.version=$2")
        .bind(sig_id).bind(version).fetch_one(&st.db).await?;
    sqlx::query("UPDATE validation_runs SET status='running', started_at=now() WHERE id=$1").bind(run_id).execute(&st.db).await?;
    if cur_version == version {
        transition_system(st, sig_id, version, State::Testing, "validation run started", json!({"run_id": run_id})).await?;
    }
    // A control runs against its product (schema, simulator, lab device); a signature against a real engine.
    let mut verdict = None;
    let mut basis = Value::Null;
    let result = if forge_core::controls::is_control(&doc) {
        crate::controls::validate(st, sig_id, version, &doc, rule_id, &slug).await.map(|(ok, sum, b, ev, text)| { verdict = Some(ok); basis = b; (sum, ev, text) })
    } else {
        match Engine::parse(&engine_s) { Some(engine) => execute(st, run_id, sig_id, engine, &image, &doc, rule_id, &slug, version).await, None => Err(anyhow::anyhow!("fatal: unknown engine")) }
    };
    let (status, summary, evidence, error, rule_text) = match result {
        Ok((sum, ev, text)) => {
            let rejected = ev.as_array().map(|a| a.iter().filter(|e| e["outcome"] == "PARSER_REJECTED").count()).unwrap_or(0);
            let mut sv = serde_json::to_value(&sum)?;
            sv["parser_rejected"] = json!(rejected);
            if !basis.is_null() { sv["basis"] = basis; }
            (if verdict.unwrap_or(sum.passes()) { "passed" } else { "failed" }, sv, ev, String::new(), text)
        }
        Err(e) => ("error", json!({}), json!([]), forge_core::redact::redact(&format!("{e:#}")).0, String::new()),
    };
    let iid = if image.is_empty() { String::new() } else { image_id(&image).await.unwrap_or_default() };
    sqlx::query("UPDATE validation_runs SET status=$2, summary=$3, evidence=$4, error=$5, rule_text=$6, image_id=$7, corpus_size=jsonb_array_length($4), finished_at=now() WHERE id=$1")
        .bind(run_id).bind(status).bind(&summary).bind(&evidence).bind(&error).bind(&rule_text).bind(&iid).execute(&st.db).await?;
    if cur_version == version {
        if let Some(to) = verdict_for(&st.db, sig_id, version).await? {
            transition_system(st, sig_id, version, to, &format!("validation run {status} on {engine_s}"), json!({"run_id": run_id, "summary": summary})).await?;
        }
    }
    Ok(())
}

/// The version's lab verdict once none of its runs is pending: Failed if the LATEST run of any engine
/// failed or errored, else Validated. Runs per engine go in parallel, so a run finishing first must not
/// decide alone (before 0.10.0 a Coraza pass finishing first left a ModSecurity failure unseen).
pub async fn verdict_for(db: &sqlx::PgPool, sig: Uuid, version: i32) -> Result<Option<State>> {
    let (pending, bad): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status IN ('queued','running')), count(*) FILTER (WHERE status IN ('failed','error'))
         FROM (SELECT DISTINCT ON (engine) status FROM validation_runs WHERE signature_id=$1 AND version=$2 ORDER BY engine, created_at DESC) l")
        .bind(sig).bind(version).fetch_one(db).await?;
    Ok(if pending > 0 { None } else if bad > 0 { Some(State::Failed) } else { Some(State::Validated) })
}

#[allow(clippy::too_many_arguments)]
async fn execute(st: &AppState, run_id: Uuid, sig_id: Uuid, engine: Engine, image: &str, doc: &Value, rule_id: i32, slug: &str, version: i32)
    -> Result<(forge_core::metrics::Summary, Value, String)> {
    let sig = Signature::from_json(doc).map_err(|e| anyhow::anyhow!("fatal: stored signature invalid: {e:?}"))?;
    if sig.is_response() {
        bail!("fatal: response-direction signatures cannot be validated in this lab (fixed backend body); validate on a device lab");
    }
    let r = adapters::seclang(&sig, engine, rule_id as u32, &format!("forge/{slug}/v{version}"));
    if !r.exportable() {
        bail!("fatal: rule not renderable for {}: {}", engine.as_str(), r.unsupported.join("; "));
    }
    let cases: Vec<(Uuid, String, String, String, String, String, Value, String, bool)> = sqlx::query_as(
        "SELECT id, name, kind, method, path, query, headers, body, expect_block FROM test_cases
         WHERE signature_id=$1 OR corpus='benign-baseline' ORDER BY expect_block DESC, name")
        .bind(sig_id).fetch_all(&st.db).await?;
    if !cases.iter().any(|c| c.8) || !cases.iter().any(|c| !c.8) {
        bail!("fatal: corpus needs at least one positive (expect_block) and one negative case");
    }
    let dir = st.cfg.data_dir.join("lab").join(run_id.to_string());
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("rules.conf"), format!("{ENGINE_PREAMBLE}{}", r.text))?;
    let dir_s = dir.to_string_lossy().to_string();
    let mount = format!("{dir_s}:/forge:ro");
    let mut args: Vec<String> = ["run", "-d", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/var/cache/nginx", "--tmpfs", "/var/run",
        "--memory", "256m", "--cpus", "1", "--pids-limit", "64", "--security-opt", "no-new-privileges", "--label", "forge.lab=1", "-v", &mount]
        .iter().map(|s| s.to_string()).collect();
    match engine {
        Engine::Coraza => {
            std::fs::write(dir.join("Caddyfile"), CADDYFILE)?;
            args.extend(["-e", "XDG_DATA_HOME=/tmp", "-e", "XDG_CONFIG_HOME=/tmp", image, "run", "--config", "/forge/Caddyfile", "--adapter", "caddyfile"].iter().map(|s| s.to_string()));
        }
        _ => {
            std::fs::write(dir.join("nginx.conf"), NGINX_CONF)?;
            args.extend(["--entrypoint", "nginx", image, "-c", "/forge/nginx.conf", "-g", "daemon off;"].iter().map(|s| s.to_string()));
        }
    }
    let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let (ok, cid, err) = docker(&argv).await?;
    if !ok { bail!("container start failed: {err}"); }
    let res = probe_cases(&cid, &cases).await;
    let logs = docker(&["logs", "--tail", "40", &cid]).await.map(|r| format!("{}\n{}", r.1, r.2)).unwrap_or_default();
    let _ = docker(&["rm", "-f", &cid]).await;
    let _ = std::fs::remove_dir_all(&dir);
    let (outcomes, evidence) = res.map_err(|e| anyhow::anyhow!("{e:#}\n--- engine log ---\n{logs}"))?;
    Ok((summarize(&outcomes), Value::Array(evidence), r.text))
}

#[allow(clippy::type_complexity)]
async fn probe_cases(cid: &str, cases: &[(Uuid, String, String, String, String, String, Value, String, bool)]) -> Result<(Vec<Outcome>, Vec<Value>)> {
    // readiness: any HTTP answer from the engine
    let mut ready = false;
    for _ in 0..50 {
        let (_, code, _) = docker(&["exec", cid, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "1", "http://127.0.0.1:8080/"]).await?;
        if code != "000" && !code.is_empty() { ready = true; break; }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !ready { bail!("engine did not become ready (rule failed to load?)"); }
    let mut outcomes = Vec::new();
    let mut evidence = Vec::new();
    for (id, name, kind, method, path, query, headers, body, expect) in cases {
        let url = if query.is_empty() { format!("http://127.0.0.1:8080{path}") } else { format!("http://127.0.0.1:8080{path}?{query}") };
        let mut a: Vec<String> = vec!["exec".into(), cid.into(), "curl".into(), "-s".into(), "-g".into(), "--path-as-is".into(), "-o".into(), "/dev/null".into(),
            "-w".into(), "%{http_code} %{time_total}".into(), "--max-time".into(), "5".into(), "-X".into(), method.clone()];
        if let Some(h) = headers.as_object() {
            for (k, v) in h { a.push("-H".into()); a.push(format!("{k}: {}", v.as_str().unwrap_or(""))); }
        }
        if !body.is_empty() { a.push("--data-binary".into()); a.push(body.clone()); }
        a.push(url);
        let argv: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
        let (_, out, _) = docker(&argv).await?;
        let mut it = out.split_whitespace();
        let code: u16 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let secs: f64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        if code == 0 || code >= 500 {
            bail!("case '{name}' got HTTP {code}: engine error, run is not trustworthy");
        }
        if code == 400 {
            // The engine's front HTTP parser (nginx/Caddy) refused the request before the WAF phase:
            // the signature was never evaluated, so this is neither a TP nor an FN.
            evidence.push(json!({"case_id": id, "name": name, "kind": kind, "expect_block": expect, "http_code": code, "blocked": false, "outcome": "PARSER_REJECTED",
                "note": "rejected by the lab HTTP parser before the WAF; excluded from metrics", "ms": (secs * 1000.0 * 1000.0).round() / 1000.0}));
            continue;
        }
        let blocked = code == 403;
        let outcome = match (*expect, blocked) { (true, true) => "TP", (false, false) => "TN", (false, true) => "FP", (true, false) => "FN" };
        outcomes.push(Outcome { expect_block: *expect, blocked, ms: secs * 1000.0 });
        evidence.push(json!({"case_id": id, "name": name, "kind": kind, "expect_block": expect, "http_code": code, "blocked": blocked, "outcome": outcome, "ms": (secs * 1000.0 * 1000.0).round() / 1000.0}));
    }
    Ok((outcomes, evidence))
}
