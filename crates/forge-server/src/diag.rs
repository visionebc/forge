//! Settings › System › Diagnostics (VEYRS `services/diagnostics.py` model): one page of
//! "should / is" checks with a fix hint per failure. Read-only; the optional network
//! pass opens one HTTPS request per CVE feed through the CURRENT client (trust store + proxy).

use crate::state::{setting, AppState};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

fn check(area: &str, name: &str, status: &str, detail: impl Into<String>, fix: &str) -> Value {
    json!({"area": area, "name": name, "status": status, "detail": detail.into(), "fix": fix})
}

fn cmd(prog: &str, args: &[&str]) -> Option<String> {
    std::process::Command::new(prog).args(args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Free space under `dir` in KiB and use %, from `df -Pk`.
fn disk(dir: &std::path::Path) -> Option<(u64, u32)> {
    let out = cmd("df", &["-Pk", &dir.display().to_string()])?;
    let f: Vec<&str> = out.lines().nth(1)?.split_whitespace().collect();
    Some((f.get(3)?.parse().ok()?, f.get(4)?.trim_end_matches('%').parse().ok()?))
}

async fn scalar_i64(st: &AppState, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql).fetch_one(&st.db).await.unwrap_or(-1)
}

pub async fn run(st: &AppState, network: bool) -> Vec<Value> {
    let mut c = vec![];
    let cfg = &st.cfg;

    // ---- platform
    match sqlx::query_as::<_, (String, i64, i64)>("SELECT current_setting('server_version'), (SELECT coalesce(max(version),0) FROM _sqlx_migrations), (SELECT count(*) FROM _sqlx_migrations WHERE NOT success)").fetch_one(&st.db).await {
        Ok((v, m, bad)) if bad == 0 => c.push(check("Platform", "Database", "ok", format!("PostgreSQL {v}, schema migration {m}"), "")),
        Ok((v, m, bad)) => c.push(check("Platform", "Database", "fail", format!("PostgreSQL {v}, migration {m}, {bad} failed migration(s)"), "Run `forge migrate` and read the error; restore the last backup if the schema is damaged.")),
        Err(e) => c.push(check("Platform", "Database", "fail", e.to_string(), "Check postgresql.service and database_url in /etc/forge/forge.toml.")),
    }
    match disk(&cfg.data_dir) {
        Some((kb, pct)) if pct >= 95 || kb < 1_048_576 => c.push(check("Platform", "Disk (data)", "fail", format!("{} free, {pct}% used", human(kb)), "Free space under the data directory (old update packages, backups, lab logs).")),
        Some((kb, pct)) if pct >= 85 => c.push(check("Platform", "Disk (data)", "warn", format!("{} free, {pct}% used", human(kb)), "Plan to free space before it reaches 95 %.")),
        Some((kb, pct)) => c.push(check("Platform", "Disk (data)", "ok", format!("{} free, {pct}% used", human(kb)), "")),
        None => c.push(check("Platform", "Disk (data)", "warn", "df did not answer", "")),
    }
    match std::fs::metadata(&cfg.secret_key_file) {
        // root:forge 0640 is the installed layout: group read for the service is intended; world bits or group write are not.
        Ok(m) if m.permissions().mode() & 0o027 == 0 => c.push(check("Platform", "Secret key", "ok", format!("{} present, mode {:o}", cfg.secret_key_file.display(), m.permissions().mode() & 0o777), "Keep an offline copy: without it no stored secret can be decrypted.")),
        Ok(m) => c.push(check("Platform", "Secret key", "fail", format!("mode {:o}: readable by others or writable by the group", m.permissions().mode() & 0o777), "chown root:forge and chmod 0640 the key file (as scripts/install.sh does).")),
        Err(e) => c.push(check("Platform", "Secret key", "fail", e.to_string(), "Restore /etc/forge/secret.key from your backup.")),
    }
    let runner = crate::update::runner(cfg);
    let (ok, fix) = (runner == "active", if crate::state::in_docker() { "sudo ./setup.sh in the folder of FORGE on the server" } else { "systemctl enable --now forge-updater.path (as root)" });
    c.push(check("Platform", "Software update runner", if ok { "ok" } else { "fail" }, runner, if ok { "" } else { fix }));
    for (unit, what, fix) in [("forge-tls.path", "Web certificate runner", "systemctl enable --now forge-tls.path (as root)")] {
        match crate::state::runner_state(unit).as_str() {
            "active" => c.push(check("Platform", what, "ok", format!("{unit}: active"), "")),
            "docker" => c.push(check("Platform", what, "info", "not used in Docker (docs: Docker deployment)", "")),
            state => c.push(check("Platform", what, "fail", format!("{unit}: {state}"), fix)),
        }
    }

    // ---- jobs and data
    let failed = scalar_i64(st, "SELECT count(*) FROM jobs WHERE status='failed' AND updated_at > now() - interval '24 hours'").await;
    c.push(check("Jobs", "Failed in 24 h", if failed == 0 { "ok" } else { "warn" }, format!("{failed} failed job(s)"), if failed == 0 { "" } else { "Open Jobs, read last_error and re-run once the cause is fixed." }));
    let stuck = scalar_i64(st, "SELECT count(*) FROM jobs WHERE status='running' AND updated_at < now() - interval '2 hours'").await;
    c.push(check("Jobs", "Stuck running > 2 h", if stuck == 0 { "ok" } else { "warn" }, format!("{stuck} job(s)"), if stuck == 0 { "" } else { "A worker died mid-job: restart forge (stuck jobs are re-queued)." }));
    for (kind, label, hours) in [("kev_sync", "KEV sync", 36), ("epss_sync", "EPSS sync", 36)] {
        let last: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar("SELECT max(updated_at) FROM jobs WHERE kind=$1 AND status='done'").bind(kind).fetch_one(&st.db).await.ok().flatten();
        match last {
            Some(t) if t > chrono::Utc::now() - chrono::Duration::hours(hours) => c.push(check("CVE data", label, "ok", format!("last success {}", t.format("%Y-%m-%d %H:%M UTC")), "")),
            Some(t) => c.push(check("CVE data", label, "warn", format!("last success {} (> {hours} h ago)", t.format("%Y-%m-%d %H:%M UTC")), "Check the CVE source (Settings › Integrations › VEYRS) and the outbound proxy.")),
            None => c.push(check("CVE data", label, "warn", "never succeeded", "Run it once from the CVE page; check the network pass below.")),
        }
    }
    let source = crate::veyrs::source(st).await;
    c.push(check("CVE data", "CVE source", "info", source.to_string(), ""));

    // ---- identity
    let admins_no_2fa: Vec<String> = sqlx::query_scalar("SELECT username FROM users WHERE role='admin' AND active AND kind='human' AND NOT totp_enabled ORDER BY 1").fetch_all(&st.db).await.unwrap_or_default();
    c.push(check("Identity", "Admins without 2FA", if admins_no_2fa.is_empty() { "ok" } else { "warn" }, if admins_no_2fa.is_empty() { "none".into() } else { admins_no_2fa.join(", ") }, if admins_no_2fa.is_empty() { "" } else { "Each admin turns on two-factor authentication in Profile." }));
    let keys_soon = scalar_i64(st, "SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at BETWEEN now() AND now() + interval '30 days'").await;
    let keys_never = scalar_i64(st, "SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at IS NULL").await;
    c.push(check("Identity", "API keys expiring in 30 days", if keys_soon == 0 { "ok" } else { "warn" }, format!("{keys_soon} key(s)"), if keys_soon == 0 { "" } else { "Issue a replacement in Settings › API tokens and update the client before the old one expires." }));
    c.push(check("Identity", "API keys without expiry", if keys_never == 0 { "ok" } else { "warn" }, format!("{keys_never} key(s) issued before 0.7.0"), if keys_never == 0 { "" } else { "Replace them with expiring keys and revoke the old ones." }));
    let pol = crate::policy::load(&st.db).await;
    let pw_due: i64 = if pol.max_age_days > 0 {
        sqlx::query_scalar("SELECT count(*) FROM users WHERE active AND kind='human' AND auth_source='local' AND (password_must_change OR password_changed_at < now() - make_interval(days => $1))").bind(pol.max_age_days as i32).fetch_one(&st.db).await.unwrap_or(-1)
    } else { scalar_i64(st, "SELECT count(*) FROM users WHERE active AND kind='human' AND auth_source='local' AND password_must_change").await };
    c.push(check("Identity", "Passwords due", "info", format!("{pw_due} local account(s) must choose a new password at next sign-in"), ""));
    let src = crate::directory::load(st).await;
    c.push(check("Identity", "Directory sign-in", "info", if src.order.is_empty() { "off (local accounts only)".into() } else { src.order.iter().map(|s| crate::directory::label(s)).collect::<Vec<_>>().join(" → ") }, ""));

    // ---- TLS / network / backup
    let cas = scalar_i64(st, "SELECT count(*) FROM trusted_cas WHERE enabled AND not_after < now() + interval '30 days'").await;
    c.push(check("TLS", "Trust store CAs expiring", if cas == 0 { "ok" } else { "warn" }, format!("{cas} enabled CA(s) expire within 30 days"), if cas == 0 { "" } else { "Import the renewed CA before the old one expires." }));
    match crate::webtls::installed() {
        Some(i) => {
            let days = i["days_left"].as_i64().unwrap_or(0);
            c.push(check("TLS", "Web server certificate", if days < 0 { "fail" } else if days < 30 { "warn" } else { "ok" }, format!("{} — expires {} ({days} days)", i["subject"].as_str().unwrap_or(""), i["not_after"].as_str().unwrap_or("")), if days < 30 { "Upload the renewed certificate in Settings › System › Web certificate." } else { "" }));
        }
        None => c.push(check("TLS", "Web server certificate", "info", "none installed (HTTPS terminates at an upstream proxy)", "")),
    }
    let px = setting(&st.db, crate::trust::PROXY_KEY).await.unwrap_or(json!({}));
    c.push(check("Network", "Outbound proxy", "info", if px["enabled"] == json!(true) { format!("via {}", px["url"].as_str().unwrap_or("")) } else { "direct".into() }, ""));
    if network {
        for (feed, _, _) in crate::cve::FEEDS {
            let url = crate::cve::feed_url(st, feed).await;
            let name = format!("{} feed reachable", feed.to_uppercase());
            // Any HTTP status proves DNS, route, proxy and TLS; only a transport error fails.
            match st.http().head(&url).timeout(Duration::from_secs(15)).send().await {
                Ok(r) => c.push(check("Network", &name, "ok", format!("HTTP {} from {url}", r.status().as_u16()), "")),
                Err(e) => c.push(check("Network", &name, "fail", format!("{url}: {e}"), "Check DNS, the outbound proxy and the trust store (Settings › System).")),
            }
        }
    }
    let last = setting(&st.db, crate::backup::LAST_KEY).await;
    match last.as_ref().and_then(|v| v["at"].as_str()).and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()) {
        Some(t) if t > chrono::Utc::now() - chrono::Duration::days(8) => c.push(check("Backup", "Last backup", "ok", format!("{} via {}", t.format("%Y-%m-%d %H:%M UTC"), last.as_ref().and_then(|v| v["via"].as_str()).unwrap_or("?")), "")),
        Some(t) => c.push(check("Backup", "Last backup", "warn", format!("{} (older than 7 days)", t.format("%Y-%m-%d %H:%M UTC")), "Check the SATOM backup schedule or run Settings › System › Backup.")),
        None => c.push(check("Backup", "Last backup", "warn", "never", "Set the backup passphrase in Settings › System › Backup and connect SATOM (or download one).")),
    }
    c
}

fn human(kb: u64) -> String {
    if kb >= 1_048_576 { format!("{:.1} GiB", kb as f64 / 1_048_576.0) } else { format!("{} MiB", kb / 1024) }
}
