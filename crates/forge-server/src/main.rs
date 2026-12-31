//! FORGE — Firewall Optimization, Research & Generation Engine.
//!
//! `forge serve` runs the web UI, /api/v1, the persisted job workers and the
//! scheduler in one process. Admin subcommands read secrets from environment
//! variables (never argv): FORGE_PASSWORD, FORGE_LAB_PASSWORD, FORGE_AI_KEY.

mod agents;
mod ai;
mod api;
mod ares;
mod audit;
mod auth;
mod chat;
mod controls;
mod cve;
mod devref;
mod docs;
mod fortiweb;
mod fuzz;
mod ips;
mod jobs;
mod knowledge;
mod lab;
mod mfa;
mod policy;
mod directory;
mod diag;
mod webtls;
mod backup;
mod packages;
mod poc;
mod proxy;
mod satom;
mod state;
mod tools;
mod trace;
mod trust;
mod update;
mod vendor_signatures;
mod veyrs;
mod web;

use anyhow::{bail, Context, Result};
use serde_json::json;
use state::{AppState, Config};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub async fn build_state(cfg: Config) -> Result<AppState> {
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(16).acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&cfg.database_url).await.context("connecting to PostgreSQL")?;
    let mut migrator = sqlx::migrate!("../../migrations");
    // A rolled-back binary must keep running on the newer (additive) schema.
    migrator.set_ignore_missing(true);
    migrator.run(&db).await.context("running migrations")?;
    let key = std::fs::read(&cfg.secret_key_file).with_context(|| format!("reading {}", cfg.secret_key_file.display()))?;
    let sbox = forge_core::secretbox::SecretBox::new(&key)?;
    let mut env = minijinja::Environment::new();
    env.set_loader(minijinja::path_loader(&cfg.templates_dir));
    // The published edition ships without the internal reports: menus hide what is not on disk.
    let docs_dir = cfg.docs_dir.clone();
    env.add_function("has_doc", move |href: String| href.strip_prefix("/docs/FORGE_").is_none_or(|s| docs_dir.join(format!("FORGE_{s}.md")).is_file()));
    env.add_filter("short", |s: String| s.chars().take(8).collect::<String>());
    env.add_filter("pct", |v: f64| format!("{:.1}%", v * 100.0));
    env.add_filter("ts", |s: String| s.replace('T', " ").chars().take(19).collect::<String>());
    env.add_filter("tojson_pretty", |v: minijinja::Value| serde_json::to_string_pretty(&v).unwrap_or_default());
    let http = Arc::new(std::sync::RwLock::new(trust::build_client(&db, &sbox).await?));
    let st = AppState { db, cfg: Arc::new(cfg), tpl: Arc::new(env), sbox: Arc::new(sbox), http, login_fail: Arc::new(Mutex::new(HashMap::new())) };
    seed(&st).await?;
    Ok(st)
}

/// Registry data that lives in code: agents and built-in capability profiles.
async fn seed(st: &AppState) -> Result<()> {
    for a in agents::AGENTS {
        sqlx::query("INSERT INTO ai_agents(slug,name,summary,output_kind,permissions,prompt,prompt_hash) VALUES($1,$2,$3,$4,$5,$6,$7)
                     ON CONFLICT(slug) DO UPDATE SET name=EXCLUDED.name, summary=EXCLUDED.summary, output_kind=EXCLUDED.output_kind, permissions=EXCLUDED.permissions,
                     prompt=EXCLUDED.prompt, prompt_hash=EXCLUDED.prompt_hash, updated_at=now() WHERE ai_agents.prompt_hash <> EXCLUDED.prompt_hash")
            .bind(a.slug).bind(a.name).bind(a.summary).bind(a.output).bind(a.permissions.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .bind(format!("{}\n\n{}", agents::POLICY, a.prompt)).bind(agents::prompt_hash(a)).execute(&st.db).await?;
    }
    for (p, prov) in forge_core::capability::builtin() {
        sqlx::query("INSERT INTO capability_profiles(id,engine,firmware,profile,source_kind,provenance) VALUES($1,$2,$3,$4,'builtin',$5)
                     ON CONFLICT(engine,firmware,source_kind) DO UPDATE SET profile=EXCLUDED.profile, provenance=EXCLUDED.provenance")
            .bind(uuid::Uuid::new_v4()).bind(p.engine.as_str()).bind(&p.firmware).bind(serde_json::to_value(&p)?).bind(prov).execute(&st.db).await?;
    }
    Ok(())
}

fn env(k: &str) -> Result<String> {
    std::env::var(k).with_context(|| format!("set {k} in the environment"))
}

/// Secret material is born 0600 (no window where the umask leaves it readable). `new_only` = never overwrite.
fn write_private(path: &std::path::Path, data: &[u8], new_only: bool) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut o = std::fs::OpenOptions::new();
    o.write(true).mode(0o600);
    if new_only { o.create_new(true); } else { o.create(true).truncate(true); }
    let mut f = o.open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?; // an existing file keeps its old mode otherwise
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().json().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into())).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("serve");
    // Signing and checking a package need no installation.
    match cmd {
        "update-keygen" => {
            let out = std::path::PathBuf::from(args.get(1).context("update-keygen <private-key-file>")?);
            let k = forge_core::package::generate_key();
            write_private(&out, base64::Engine::encode(&base64::engine::general_purpose::STANDARD, k.to_bytes()).as_bytes(), true)
                .with_context(|| format!("{}: refusing to overwrite a signing key", out.display()))?;
            println!("{}  # forge update key {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, k.verifying_key().as_bytes()), update::key_id(&k.verifying_key()));
            return Ok(());
        }
        "update-sign" => {
            let dir = std::path::PathBuf::from(args.get(1).context("update-sign <stage-dir> <private-key-file>")?);
            let key = update::read_signing_key(std::path::Path::new(args.get(2).context("private key file")?))?;
            let e = |k: &str| std::env::var(k).unwrap_or_default();
            let m = update::sign_dir(&dir, &key, state::VERSION, &e("FORGE_UPDATE_COMMIT"), &e("FORGE_UPDATE_MIN_FROM"), &e("FORGE_UPDATE_NOTES"))?;
            println!("signed FORGE {} ({} files, key {})", m.version, m.files.len(), update::key_id(&key.verifying_key()));
            return Ok(());
        }
        // Run by the host's updater.sh in the installed image: update-verify <package> <empty dir> [--allow-downgrade]
        "update-verify" => {
            let p = |i: usize| args.get(i).map(std::path::PathBuf::from).context("update-verify <package> <out-dir> [--allow-downgrade]");
            let (m, kind, signer) = update::verify_package(&p(1)?, &p(2)?, args.get(3).is_some_and(|a| a == "--allow-downgrade"))?;
            println!("{kind} {} {signer}", m.version);
            return Ok(());
        }
        _ => {}
    }
    let cfg = Config::load()?;
    // Update tooling runs without the database (the runner restarts the server).
    match cmd {
        "update-run" => return update::run_pending(&cfg).await,
        "tls-run" => return webtls::run_pending(&cfg),
        "backup-decrypt" => {
            let (inp, out) = (args.get(1).context("backup-decrypt <in.tar.gz.enc> <out.tar.gz>  (passphrase in FORGE_BACKUP_PASSPHRASE)")?, args.get(2).context("output file")?);
            let plain = backup::decrypt(&env("FORGE_BACKUP_PASSPHRASE")?, &std::fs::read(inp)?)?;
            write_private(std::path::Path::new(out), &plain, false)?;
            println!("decrypted to {out} (0600): restore with scripts/restore.sh {out}");
            return Ok(());
        }
        "docs-inventory" => { print!("{}", devref::inventory_tsv(&cfg.repo_dir, &cfg.data_dir)); return Ok(()); }
        "docs-snapshot" => {
            let commit = std::process::Command::new("git").args(["-c", &format!("safe.directory={}", cfg.repo_dir.display()), "-C"]).arg(&cfg.repo_dir).args(["rev-parse", "--short", "HEAD"])
                .output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            println!("{}", devref::write_snapshot(&cfg.repo_dir, &cfg.data_dir, &commit)?);
            return Ok(());
        }
        _ => {}
    }
    let st = build_state(cfg).await?;
    match cmd {
        "serve" => {
            for d in [update::staging_dir(&st.cfg), update::requests_dir(&st.cfg), update::status_dir(&st.cfg), webtls::requests_dir(&st.cfg), webtls::status_dir(&st.cfg)] { std::fs::create_dir_all(d)?; }
            packages::adopt_db_keys(&st).await.context("moving the package-signing key out of the database")?;
            if st.cfg.workers { jobs::start(st.clone()).await?; }
            let addr = st.cfg.bind.clone();
            let app = web::router(st).layer(tower_http::trace::TraceLayer::new_for_http());
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            tracing::info!(%addr, version = state::VERSION, "FORGE listening");
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
        }
        "migrate" => println!("migrations applied"),
        "user-add" => {
            let (name, role) = (args.get(1).context("user-add <username> <admin|operator> [perm,perm…]")?, args.get(2).context("level")?);
            let level = forge_core::access::Role::parse(role).context("level: admin|operator")?;
            let perms: Vec<String> = match (level, args.get(3)) {
                (forge_core::access::Role::Admin, _) => vec![],
                (_, Some(list)) => list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
                (_, None) => forge_core::access::operator_defaults(),
            };
            if let Some(bad) = perms.iter().find(|p| !forge_core::access::grantable(p)) { bail!("{bad} is not an operator-grantable permission"); }
            let pw = env("FORGE_PASSWORD")?;
            // Owner override (2026-12-20): FORGE_ALLOW_WEAK_PASSWORD=1 skips the 12-char policy; audited below.
            let weak = std::env::var("FORGE_ALLOW_WEAK_PASSWORD").as_deref() == Ok("1");
            if !weak { policy::validate(&st.db, &policy::load(&st.db).await, None, name, "", &pw).await.map_err(|e| anyhow::anyhow!(e))?; }
            sqlx::query("INSERT INTO users(id,username,password_hash,role,permissions,password_changed_at) VALUES($1,$2,$3,$4,$5,now()) ON CONFLICT(username) DO UPDATE SET password_hash=EXCLUDED.password_hash, role=EXCLUDED.role, permissions=EXCLUDED.permissions, active=true, password_changed_at=now(), password_must_change=false")
                .bind(uuid::Uuid::new_v4()).bind(name.to_lowercase()).bind(auth::hash_password(&pw)?).bind(role).bind(&perms).execute(&st.db).await?;
            audit::log(&st.db, None, "system", "user.create_cli", "user", name, json!({"role": role, "permissions": perms, "policy_bypassed": weak})).await?;
            println!("user {name} ({role}) ready");
        }
        "user-unlock" => {
            // Lockout recovery (lost authenticator / wrong trusted hosts): clears 2FA and trusted hosts.
            let name = args.get(1).context("user-unlock <username>")?.to_lowercase();
            let n = sqlx::query("UPDATE users SET totp_enabled=false, totp_secret_enc=NULL, totp_last_step=0, trusted_hosts='{}' WHERE username=$1")
                .bind(&name).execute(&st.db).await?.rows_affected();
            if n == 0 { bail!("no user {name}"); }
            audit::log(&st.db, None, "system", "user.unlock_cli", "user", &name, json!({"cleared": ["2fa", "trusted_hosts"]})).await?;
            println!("user {name}: two-factor authentication and trusted hosts cleared");
        }
        "lab-fortiweb" => {
            let (host, user) = (args.get(1).context("lab-fortiweb <host> <username> [bench url] [bench policy name]")?, args.get(2).context("username")?);
            let fp = web::sig::configure_lab(&st, host, user, &env("FORGE_LAB_PASSWORD")?, "root", args.get(3).map_or("", |s| s), args.get(4).map_or("", |s| s)).await?;
            audit::log(&st.db, None, "system", "lab.fortiweb.configure_cli", "lab", host, json!({"fingerprint": fp})).await?;
            println!("lab FortiWeb {host} configured, fingerprint {fp}");
        }
        "provider-add" => {
            let g = |i: usize, n: &str| args.get(i).cloned().with_context(|| format!("provider-add <name> <ollama|openai|anthropic> <base_url> <model> [hosted]: missing {n}"));
            let (name, kind, base, model) = (g(1, "name")?, g(2, "kind")?, g(3, "base_url")?, g(4, "model")?);
            let key = std::env::var("FORGE_AI_KEY").ok().filter(|k| !k.is_empty()).map(|k| st.sbox.seal(k.as_bytes()));
            let first: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM ai_providers)").fetch_one(&st.db).await?;
            sqlx::query("INSERT INTO ai_providers(id,name,kind,base_url,model,api_key_enc,hosted,is_default) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(name) DO UPDATE SET kind=EXCLUDED.kind, base_url=EXCLUDED.base_url, model=EXCLUDED.model, api_key_enc=coalesce(EXCLUDED.api_key_enc, ai_providers.api_key_enc), hosted=EXCLUDED.hosted")
                .bind(uuid::Uuid::new_v4()).bind(&name).bind(&kind).bind(base.trim_end_matches('/')).bind(&model).bind(key).bind(args.get(5).map(|s| s == "hosted").unwrap_or(false)).bind(first)
                .execute(&st.db).await?;
            audit::log(&st.db, None, "system", "ai.provider.add_cli", "ai_provider", &name, json!({"kind": kind, "base_url": base, "model": model})).await?;
            println!("provider {name} saved");
        }
        "veyrs-connect" => {
            // Key via env so it never lands in shell history or argv.
            let url = args.get(1).context("veyrs-connect <https://veyrs-url>  (key in FORGE_VEYRS_KEY)")?;
            let id = veyrs::connect(&st, url, env("FORGE_VEYRS_KEY")?.trim(), None).await?;
            println!("VEYRS connected ({id}). CVE source unchanged ({}): pick it in Settings › Integrations › VEYRS", veyrs::source(&st).await);
        }
        "job" => {
            let kind = args.get(1).context("job <kind> [json]")?;
            let payload = args.get(2).map(|s| serde_json::from_str(s)).transpose()?.unwrap_or(json!({}));
            println!("job {}", jobs::enqueue(&st, kind, payload).await?);
        }
        other => bail!("unknown command {other}: serve | migrate | user-add | user-unlock | lab-fortiweb | provider-add | veyrs-connect | job | update-run | tls-run | backup-decrypt | update-keygen | update-sign | docs-inventory | docs-snapshot"),
    }
    Ok(())
}

#[cfg(test)]
mod ai_tests;
#[cfg(test)]
mod ares_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod chat_tests;
