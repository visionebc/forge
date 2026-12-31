//! Settings › System › Web certificate (VEYRS `services/web_tls.py` model, upload part):
//! the admin uploads the server certificate chain + private key; the web worker (user
//! forge) only validates and ENQUEUES. `forge-tls.path` starts `forge tls-run` as root,
//! which checks the key matches, installs into /etc/forge/tls, writes the nginx :443
//! site, runs `nginx -t`, reloads and health-checks — and puts the previous files back
//! on any failure. Same split as the software update runner.

use crate::state::Config;
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const TLS_DIR: &str = "/etc/forge/tls";
const NGINX_SITE: &str = "/etc/nginx/sites-available/forge-tls";
const NGINX_LINK: &str = "/etc/nginx/sites-enabled/forge-tls";
const MAX_REQUEST: u64 = 256 * 1024;

pub fn requests_dir(cfg: &Config) -> PathBuf { cfg.data_dir.join("tls-requests") }
pub fn status_dir(cfg: &Config) -> PathBuf { cfg.data_dir.join("tls-status") }

/// The certificate nginx serves now (fullchain is world-readable; the key is not).
pub fn installed() -> Option<Value> { describe_file(&Path::new(TLS_DIR).join("fullchain.pem")) }

fn describe_file(p: &Path) -> Option<Value> {
    let pem = std::fs::read(p).ok()?;
    let leaf = crate::trust::parse(&pem).ok()?.into_iter().next()?;
    let days = (leaf.not_after - chrono::Utc::now()).num_days();
    Some(json!({"subject": leaf.subject, "issuer": leaf.issuer, "name": leaf.name, "not_after": leaf.not_after.format("%Y-%m-%d").to_string(), "days_left": days, "fingerprint": leaf.fingerprint}))
}

/// Validation the web worker can do without root: a leaf first, in date, a plain PEM key.
pub fn check(cert: &str, key: &str) -> Result<Value, String> {
    let chain = crate::trust::parse(cert.as_bytes())?;
    let leaf = &chain[0];
    if leaf.is_ca { return Err("the first certificate must be the server certificate (leaf), not a CA: paste leaf, then intermediates".into()); }
    let now = chrono::Utc::now();
    if leaf.not_after < now { return Err(format!("the server certificate expired on {}", leaf.not_after.format("%Y-%m-%d"))); }
    if leaf.not_before > now { return Err("the server certificate is not valid yet".into()); }
    let k = key.trim();
    if k.contains("ENCRYPTED") { return Err("the private key is passphrase-protected: export it without a passphrase (openssl pkey -in key.pem -out plain.pem)".into()); }
    if !(k.starts_with("-----BEGIN") && k.contains("PRIVATE KEY-----")) || k.len() > 16 * 1024 { return Err("paste the private key as PEM (-----BEGIN PRIVATE KEY----- …)".into()); }
    Ok(json!({"subject": leaf.subject, "name": leaf.name, "not_after": leaf.not_after.format("%Y-%m-%d").to_string(), "chain": chain.len()}))
}

/// Enqueue an install request (0600, owner forge). Returns the request id.
pub fn enqueue(cfg: &Config, cert: &str, key: &str, by: &str) -> anyhow::Result<String> {
    let id = format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S"), crate::auth::random_hex(3));
    let dir = requests_dir(cfg);
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".{id}.tmp"));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(serde_json::to_vec(&json!({"id": id, "cert": cert, "key": key, "by": by}))?.as_slice())?;
    drop(f);
    std::fs::rename(&tmp, dir.join(format!("{id}.json")))?;
    write_status(&status_dir(cfg), &json!({"id": id, "state": "queued", "by": by, "steps": []}))?;
    Ok(id)
}

pub fn recent(cfg: &Config, n: usize) -> Vec<Value> {
    let mut v: Vec<Value> = std::fs::read_dir(status_dir(cfg)).into_iter().flatten().flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()).collect();
    v.sort_by(|a: &Value, b: &Value| b["id"].as_str().cmp(&a["id"].as_str()));
    v.truncate(n);
    v
}

/// Atomic write that never follows a symlink planted at the target (root writes into a forge-owned dir).
fn write_status(dir: &Path, v: &Value) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let id = v["id"].as_str().unwrap_or("x");
    anyhow::ensure!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "bad id");
    let tmp = dir.join(format!(".{id}.{}.tmp", crate::auth::random_hex(4)));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(v)?)?;
    drop(f);
    std::fs::rename(&tmp, dir.join(format!("{id}.json")))?;
    Ok(())
}

fn openssl(args: &[&str], stdin: &str) -> Result<String, String> {
    use std::process::{Command, Stdio};
    let mut ch = Command::new("openssl").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    ch.stdin.take().unwrap().write_all(stdin.as_bytes()).map_err(|e| e.to_string())?;
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).to_string()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

fn sh(prog: &str, args: &[&str]) -> Result<String, String> {
    let o = std::process::Command::new(prog).args(args).output().map_err(|e| format!("{prog}: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string();
    if o.status.success() { Ok(text) } else { Err(text) }
}

fn site(cfg: &Config) -> String {
    let up = cfg.bind.clone();
    format!("# Written by `forge tls-run` (Settings › System › Web certificate). Do not edit: the next upload rewrites it.
server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate {TLS_DIR}/fullchain.pem;
    ssl_certificate_key {TLS_DIR}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 8m;
    server_tokens off;
    add_header Strict-Transport-Security \"max-age=31536000\" always;
    location /static/ {{ alias {static}/; expires 1h; add_header X-Content-Type-Options nosniff always; }}
    location = /settings/update/upload {{ client_max_body_size 128m; proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-Proto https; proxy_read_timeout 300s; }}
    location = /ares/captures/upload {{ client_max_body_size 101m; proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-Proto https; proxy_read_timeout 300s; }}
    location = /api/v1/range/runner/results {{ client_max_body_size 33m; proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-Proto https; proxy_read_timeout 300s; }}
    location / {{ proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto https; proxy_read_timeout 300s; }}
}}
", static = cfg.static_dir.display().to_string().trim_end_matches('/'))
}

/// Entry point of `forge tls-run` (root, started by forge-tls.path).
pub fn run_pending(cfg: &Config) -> anyhow::Result<()> {
    let dir = requests_dir(cfg);
    let mut reqs: Vec<PathBuf> = std::fs::read_dir(&dir)?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    reqs.sort();
    for p in reqs {
        // Never follow a link or read a giant file planted by the (less trusted) forge user.
        let md = std::fs::symlink_metadata(&p)?;
        let raw = if md.file_type().is_file() && md.len() <= MAX_REQUEST { std::fs::read(&p).ok() } else { None };
        let _ = std::fs::remove_file(&p);
        let Some(req) = raw.and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
        let id = req["id"].as_str().unwrap_or("").to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') { continue; }
        let mut status = json!({"id": id, "state": "running", "by": req["by"], "steps": []});
        let r = install(cfg, req["cert"].as_str().unwrap_or(""), req["key"].as_str().unwrap_or(""), &mut status);
        status["state"] = json!(if r.is_ok() { "done" } else { "failed" });
        if let Err(e) = r { status["error"] = json!(e); }
        status["finished_at"] = json!(chrono::Utc::now().to_rfc3339());
        write_status(&status_dir(cfg), &status)?;
    }
    Ok(())
}

fn install(cfg: &Config, cert: &str, key: &str, status: &mut Value) -> Result<(), String> {
    let mut step = |name: &str, ok: bool, detail: String| { status["steps"].as_array_mut().unwrap().push(json!({"name": name, "ok": ok, "detail": detail})); };
    let info = check(cert, key).map_err(|e| { step("validate", false, e.clone()); e })?;
    // Key ↔ certificate: same public key (works for RSA, EC and Ed25519 alike).
    let cert_pub = openssl(&["x509", "-noout", "-pubkey"], cert).map_err(|e| { let m = format!("certificate unreadable: {e}"); step("key matches certificate", false, m.clone()); m })?;
    let key_pub = openssl(&["pkey", "-pubout"], key).map_err(|e| { let m = format!("private key unreadable: {e}"); step("key matches certificate", false, m.clone()); m })?;
    if cert_pub.trim() != key_pub.trim() { let m = "the private key does not belong to this certificate".to_string(); step("key matches certificate", false, m.clone()); return Err(m); }
    step("key matches certificate", true, format!("{} (chain of {})", info["subject"].as_str().unwrap_or(""), info["chain"]));

    let tls = Path::new(TLS_DIR);
    std::fs::create_dir_all(tls).map_err(|e| e.to_string())?;
    std::fs::set_permissions(tls, std::fs::Permissions::from_mode(0o755)).ok();
    let (full, priv_) = (tls.join("fullchain.pem"), tls.join("privkey.pem"));
    let had = full.exists() && priv_.exists();
    if had { for f in [&full, &priv_] { std::fs::copy(f, f.with_extension("pem.prev")).map_err(|e| e.to_string())?; } }
    let put = |p: &Path, body: &str, mode: u32| -> Result<(), String> {
        let tmp = p.with_extension("pem.new");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, p).map_err(|e| e.to_string())
    };
    put(&full, &format!("{}\n", cert.trim()), 0o644)?;
    put(&priv_, &format!("{}\n", key.trim()), 0o600)?;
    step("install files", true, format!("{} (0644), {} (0600)", full.display(), priv_.display()));

    let site_existed = Path::new(NGINX_LINK).exists();
    let rollback = |why: String| -> String {
        if had { for f in [&full, &priv_] { let _ = std::fs::rename(f.with_extension("pem.prev"), f); } }
        else { let _ = std::fs::remove_file(&full); let _ = std::fs::remove_file(&priv_); }
        if !site_existed { let _ = std::fs::remove_file(NGINX_LINK); let _ = std::fs::remove_file(NGINX_SITE); }
        let _ = sh("systemctl", &["reload", "nginx"]);
        format!("{why} — previous state restored")
    };
    std::fs::write(NGINX_SITE, site(cfg)).map_err(|e| rollback(e.to_string()))?;
    if !site_existed { std::os::unix::fs::symlink(NGINX_SITE, NGINX_LINK).map_err(|e| rollback(e.to_string()))?; }
    match sh("nginx", &["-t"]) {
        Ok(d) => step("nginx -t", true, d),
        Err(e) => { step("nginx -t", false, e.clone()); return Err(rollback(format!("nginx refused the configuration: {e}"))); }
    }
    sh("systemctl", &["reload", "nginx"]).map_err(|e| rollback(format!("nginx reload failed: {e}")))?;
    step("reload nginx", true, "HTTPS on :443".into());
    // Health through the new listener: the served certificate must be the uploaded one.
    std::thread::sleep(std::time::Duration::from_millis(800));
    let served = openssl(&["s_client", "-connect", "127.0.0.1:443", "-servername", info["name"].as_str().unwrap_or("localhost")], "")
        .ok().and_then(|o| openssl(&["x509", "-noout", "-pubkey"], &o).ok()).unwrap_or_default();
    if served.trim() != cert_pub.trim() { step("health", false, "the :443 listener does not serve the uploaded certificate".into()); return Err(rollback("health check failed".into())); }
    step("health", true, "the :443 listener serves the uploaded certificate".into());
    for f in [&full, &priv_] { let _ = std::fs::remove_file(f.with_extension("pem.prev")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn web_side_validation() {
        use crate::trust::tests::{CA, LEAF};
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(check(CA, key).unwrap_err().contains("leaf"), "a CA first is refused");
        let ok = check(&format!("{LEAF}{CA}"), key).unwrap();
        assert_eq!((ok["name"].as_str(), ok["chain"].as_u64()), (Some("leaf.test"), Some(2)));
        assert!(check(LEAF, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n-----END ENCRYPTED PRIVATE KEY-----").unwrap_err().contains("passphrase"));
        assert!(check(LEAF, "garbage").is_err() && check("garbage", key).is_err());
        assert!(site(&toml::from_str::<Config>("bind='127.0.0.1:8090'\ndatabase_url='x'\ndata_dir='/d'\nsecret_key_file='/k'\ntemplates_dir='/t'\nstatic_dir='/opt/forge/static/'\ndocs_dir='/x'\nrepo_dir='/r'").unwrap())
            .contains("alias /opt/forge/static/;"));
    }
}
