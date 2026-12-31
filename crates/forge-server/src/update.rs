//! Web-console software update (same flow as SATOM's Software Update).
//!
//! Package `forge-update-<version>.tar.gz` = ONE top directory
//! `forge-update-<version>/` holding `manifest.json`, `manifest.sig` (base64
//! Ed25519 over the exact manifest bytes) and `payload/` (`bin/forge` plus the
//! `templates/ static/ docs/ scripts/ deployment/` trees). Every payload file is
//! listed in the manifest with its sha256; an unlisted, missing, changed or
//! non-regular file rejects the package.
//!
//! In Docker the package is the file FORGE is installed with, `forge-docker-<version>.tar`: the same
//! manifest and signature beside the files of the stack, without `payload/` (`target` = "docker").
//! The root half is `deployment/docker/updater.sh`, on the host; it verifies with `forge update-verify`
//! of the INSTALLED image. The container has no Docker socket and mounts the status directory read-only.
//!
//! The web process (user `forge`) only stages, pre-checks and QUEUES: it writes
//! a request JSON into `<data_dir>/update-requests/`. `forge-updater.path`
//! starts `forge update-run` as root, which re-verifies everything in a
//! root-only directory, backs up the database, snapshots the current install,
//! installs, restarts and health-checks — and rolls back on any failure.
//! Trusted public keys: /etc/forge/update-keys (root-owned, not group/world
//! writable). Migrations must stay additive: a rolled-back binary keeps running
//! on the newer schema (the migrator ignores migrations it does not know).

use crate::state::Config;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SCHEMA: &str = "forge.update-package/1";
pub const KEYS_FILE: &str = "/etc/forge/update-keys";
const WORK: &str = "/var/lib/forge-update";
/// payload tree -> where it is installed.
fn trees(cfg: &Config) -> Vec<(&'static str, PathBuf)> {
    vec![("templates", cfg.templates_dir.clone()), ("static", cfg.static_dir.clone()), ("docs", cfg.docs_dir.clone()),
         ("scripts", cfg.repo_dir.join("scripts")), ("deployment", cfg.repo_dir.join("deployment"))]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: String,
    pub product: String,
    /// "" = systemd install, "docker" = Docker stack
    #[serde(default)]
    pub target: String,
    pub version: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub built_at: String,
    /// Oldest installed version this package may upgrade ("" = any).
    #[serde(default)]
    pub min_from_version: String,
    #[serde(default)]
    pub notes: String,
    /// payload-relative path -> sha256 hex
    pub files: BTreeMap<String, String>,
}

pub fn staging_dir(cfg: &Config) -> PathBuf { cfg.data_dir.join("update-staging") }
pub fn requests_dir(cfg: &Config) -> PathBuf { cfg.data_dir.join("update-requests") }
pub fn status_dir(cfg: &Config) -> PathBuf { cfg.data_dir.join("update-status") }

pub fn valid_name(n: &str) -> bool {
    n.len() < 100 && ((n.starts_with("forge-update-") && n.ends_with(".tar.gz")) || (n.starts_with("forge-docker-") && n.ends_with(".tar")))
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) && !n.contains("..")
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn version_parts(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)).collect()
}

pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (version_parts(a), version_parts(b));
    let n = x.len().max(y.len());
    x.resize(n, 0);
    y.resize(n, 0);
    x.cmp(&y)
}

/// "upgrade" | "reinstall" | "downgrade", or why the package may not be applied.
pub fn version_rules(current: &str, m: &Manifest, allow_downgrade: bool) -> Result<&'static str, String> {
    match cmp_versions(&m.version, current) {
        Ordering::Greater => {
            if !m.min_from_version.is_empty() && cmp_versions(current, &m.min_from_version) == Ordering::Less {
                return Err(format!("{} requires at least {} installed (this node runs {current})", m.version, m.min_from_version));
            }
            Ok("upgrade")
        }
        Ordering::Equal if allow_downgrade => Ok("reinstall"),
        Ordering::Equal => Err(format!("{current} is already installed — tick \"allow reinstall / downgrade\" to reinstall it")),
        Ordering::Less if allow_downgrade => Ok("downgrade"),
        Ordering::Less => Err(format!("{} is older than the running {current} — tick \"allow reinstall / downgrade\" to go back", m.version)),
    }
}

fn sha256_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

/// Every regular file under `root` (relative, '/'-separated). Symlinks and other
/// special files are an error: a package carries regular files only.
fn walk(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let t = std::fs::symlink_metadata(e.path())?.file_type();
            if t.is_dir() { stack.push(e.path()); }
            else if t.is_file() { out.push(e.path().strip_prefix(root)?.to_string_lossy().replace('\\', "/")); }
            else { bail!("{} is not a regular file", e.path().display()); }
        }
    }
    out.sort();
    Ok(out)
}

/// Trusted keys: one base64 Ed25519 public key per line, '#' comments. With
/// `strict`, the file must be root-owned and not writable by group/others.
pub fn read_keys(path: &Path, strict: bool) -> Result<Vec<VerifyingKey>> {
    let md = std::fs::metadata(path).with_context(|| format!("trust anchor {} missing", path.display()))?;
    if strict && (md.uid() != 0 || md.mode() & 0o022 != 0) { bail!("{} must be owned by root and not group/world-writable", path.display()); }
    let mut keys = Vec::new();
    for l in std::fs::read_to_string(path)?.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let b: [u8; 32] = B64.decode(l.split_whitespace().next().unwrap_or(""))?.try_into().map_err(|_| anyhow::anyhow!("key is not 32 bytes"))?;
        keys.push(VerifyingKey::from_bytes(&b)?);
    }
    if keys.is_empty() { bail!("{} holds no key", path.display()); }
    Ok(keys)
}

pub fn key_id(k: &VerifyingKey) -> String { hex::encode(Sha256::digest(k.as_bytes()))[..16].to_string() }

/// Signature over manifest.json + schema/product. Returns the manifest and the signer's key id.
pub fn verify_signature(dir: &Path, keys: &[VerifyingKey]) -> Result<(Manifest, String)> {
    let bytes = std::fs::read(dir.join("manifest.json")).context("manifest.json missing")?;
    let sig_b = B64.decode(std::fs::read_to_string(dir.join("manifest.sig")).context("manifest.sig missing")?.trim())?;
    let sig = Signature::from_bytes(&sig_b.try_into().map_err(|_| anyhow::anyhow!("manifest.sig is not a 64-byte signature"))?);
    let signer = keys.iter().find(|k| k.verify(&bytes, &sig).is_ok()).ok_or_else(|| anyhow::anyhow!("signature does not match any trusted key"))?;
    let m: Manifest = serde_json::from_slice(&bytes)?;
    if m.schema != SCHEMA || m.product != "forge" { bail!("not a FORGE update package (schema {}, product {})", m.schema, m.product); }
    Ok((m, key_id(signer)))
}

/// Where the listed files are, and which they are (without the manifest and its signature).
fn payload(dir: &Path, docker: bool) -> Result<(PathBuf, Vec<String>)> {
    let own = |f: &String| f == "manifest.json" || f == "manifest.sig";
    if docker { return Ok((dir.to_path_buf(), walk(dir)?.into_iter().filter(|f| !own(f)).collect())); }
    let top: Vec<String> = walk(dir)?.into_iter().filter(|f| !f.starts_with("payload/") && !own(f)).collect();
    if !top.is_empty() { bail!("unexpected files next to the payload: {top:?}"); }
    Ok((dir.join("payload"), walk(&dir.join("payload"))?))
}

/// A package only fits the kind of installation it was built for.
pub fn right_target(m: &Manifest, docker: bool) -> Result<&'static str> {
    match (m.target.as_str(), docker) {
        ("docker", true) => Ok("Docker"),
        ("", false) => Ok("systemd"),
        (_, true) => bail!("this FORGE runs in Docker: upload forge-docker-<version>.tar"),
        (_, false) => bail!("this FORGE runs without Docker: upload forge-update-<version>.tar.gz"),
    }
}

/// Exact file set + hashes. Returns the number of files checked.
pub fn verify_files(dir: &Path, m: &Manifest) -> Result<usize> {
    let docker = m.target == "docker";
    let (root, have) = payload(dir, docker)?;
    let want: Vec<&String> = m.files.keys().collect();
    if have.iter().collect::<Vec<_>>() != want {
        let extra: Vec<_> = have.iter().filter(|f| !m.files.contains_key(*f)).take(5).collect();
        let missing: Vec<_> = m.files.keys().filter(|f| !have.contains(f)).take(5).collect();
        bail!("payload does not match the manifest (unlisted: {extra:?}, missing: {missing:?})");
    }
    for (rel, sum) in &m.files {
        if &sha256_file(&root.join(rel))? != sum { bail!("sha256 mismatch: {rel}"); }
    }
    for need in if docker { &["compose.yaml", "images.tar.gz", "setup.sh", "update-keys", "updater.sh"][..] } else { &["bin/forge"][..] } {
        if !m.files.contains_key(*need) { bail!("the package has no {need}"); }
    }
    Ok(m.files.len())
}

/// Everything the host's updater asks of a package, with the keys and the version of THIS image.
/// Extracts under `out`; returns the manifest, "upgrade" | "reinstall" | "downgrade" and the signer.
pub fn verify_package(pkg: &Path, out: &Path, allow_downgrade: bool) -> Result<(Manifest, &'static str, String)> {
    let dir = extract(pkg, out)?;
    let (m, signer) = verify_signature(&dir, &read_keys(Path::new(KEYS_FILE), true)?)?;
    right_target(&m, crate::state::in_docker())?;
    verify_files(&dir, &m)?;
    let kind = version_rules(crate::state::VERSION, &m, allow_downgrade).map_err(|e| anyhow::anyhow!(e))?;
    Ok((m, kind, signer))
}

/// Build side: hash the files (`dir/payload`, or all of `dir` for a Docker stack), write manifest.json + manifest.sig.
pub fn sign_dir(dir: &Path, key: &SigningKey, version: &str, commit: &str, min_from: &str, notes: &str) -> Result<Manifest> {
    let mut files = BTreeMap::new();
    let docker = !dir.join("payload").is_dir();
    let (root, list) = payload(dir, docker)?;
    for rel in list { let sum = sha256_file(&root.join(&rel))?; files.insert(rel, sum); }
    let m = Manifest { schema: SCHEMA.into(), product: "forge".into(), target: if docker { "docker" } else { "" }.into(), version: version.into(), commit: commit.into(),
        built_at: chrono::Utc::now().to_rfc3339(), min_from_version: min_from.into(), notes: notes.into(), files };
    let bytes = serde_json::to_vec_pretty(&m)?;
    std::fs::write(dir.join("manifest.json"), &bytes)?;
    std::fs::write(dir.join("manifest.sig"), B64.encode(key.sign(&bytes).to_bytes()))?;
    Ok(m)
}

pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let b: [u8; 32] = B64.decode(std::fs::read_to_string(path)?.trim())?.try_into().map_err(|_| anyhow::anyhow!("signing key is not 32 bytes"))?;
    Ok(SigningKey::from_bytes(&b))
}

/// Safe extraction with the system tar: regular files and directories only, one
/// top directory named like the package, no absolute or `..` paths.
pub fn extract(tarball: &Path, dest: &Path) -> Result<PathBuf> {
    let list = |args: &[&str]| -> Result<String> {
        let o = Command::new("tar").args(args).arg(tarball).output()?;
        if !o.status.success() { bail!("not a readable package: {}", String::from_utf8_lossy(&o.stderr).trim()); }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let top = tarball.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".tar.gz").or(n.strip_suffix(".tar"))).context("package name")?.to_string();
    for l in list(&["-tvf"])?.lines() {
        if !matches!(l.chars().next(), Some('-') | Some('d')) { bail!("package holds a non-regular entry: {l}"); }
    }
    for n in list(&["-tf"])?.lines() {
        let first = n.split('/').next().unwrap_or("");
        if n.starts_with('/') || n.split('/').any(|c| c == "..") || first != top { bail!("unsafe or unexpected path in package: {n}"); }
    }
    std::fs::create_dir_all(dest)?;
    let o = Command::new("tar").args(["-xf"]).arg(tarball).arg("-C").arg(dest).args(["--no-same-owner", "--no-same-permissions"]).output()?;
    if !o.status.success() { bail!("extract failed: {}", String::from_utf8_lossy(&o.stderr).trim()); }
    Ok(dest.join(top))
}

/// Web-side check of a staged package (the runner repeats all of it as root).
pub fn preflight(cfg: &Config, name: &str, allow_downgrade: bool) -> Value {
    let mut checks = Vec::new();
    let mut add = |label: &str, r: Result<String, String>| { let ok = r.is_ok(); checks.push(json!({"label": label, "ok": ok, "detail": r.unwrap_or_else(|e| e)})); ok };
    let tmp = staging_dir(cfg).join(format!(".check-{}", crate::auth::random_hex(6)));
    let mut manifest = Value::Null;
    let mut kind = Value::Null;
    let res = (|| -> Option<()> {
        let pkg = staging_dir(cfg).join(name);
        if !add("package name", if valid_name(name) && pkg.is_file() { Ok(name.to_string()) } else { Err("not a staged package".into()) }) { return None; }
        let dir = extract(&pkg, &tmp).map_err(|e| format!("{e:#}"));
        if !add("archive layout", dir.as_ref().map(|_| "one top directory, regular files only".to_string()).map_err(|e| e.clone())) { return None; }
        let dir = dir.ok()?;
        let keys = read_keys(Path::new(KEYS_FILE), true).map_err(|e| format!("{e:#}"));
        if !add("trust anchor", keys.as_ref().map(|k| format!("{} trusted key(s) in {KEYS_FILE}", k.len())).map_err(|e| e.clone())) { return None; }
        let sig = verify_signature(&dir, &keys.ok()?).map_err(|e| format!("{e:#}"));
        if !add("signature", sig.as_ref().map(|(m, k)| format!("valid Ed25519 signature (key {k}) for FORGE {}", m.version)).map_err(|e| e.clone())) { return None; }
        let (m, _) = sig.ok()?;
        manifest = json!({"version": m.version, "commit": m.commit, "built_at": m.built_at, "min_from_version": m.min_from_version, "notes": m.notes, "files": m.files.len()});
        if !add("type of installation", right_target(&m, crate::state::in_docker()).map(|t| format!("built for {t}")).map_err(|e| e.to_string())) { return None; }
        if !add("file hashes", verify_files(&dir, &m).map(|n| format!("{n} files match their sha256, nothing unlisted")).map_err(|e| format!("{e:#}"))) { return None; }
        let vr = version_rules(crate::state::VERSION, &m, allow_downgrade);
        kind = json!(vr.as_ref().ok());
        add("version rules", vr.map(|k| format!("{k}: {} → {}", crate::state::VERSION, m.version)));
        Some(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    let can_apply = res.is_some() && checks.iter().all(|c| c["ok"] == json!(true));
    json!({"name": name, "checks": checks, "can_apply": can_apply, "manifest": manifest, "kind": kind, "checked_at": chrono::Utc::now().to_rfc3339()})
}

/// Atomic write: temp file in the same directory, then rename.
pub fn write_json(path: &Path, v: &Value) -> Result<()> {
    use std::io::Write;
    // The root runner writes here, in a directory the web user owns: a new file with a name nobody can guess,
    // never through a link somebody left waiting.
    let tmp = path.with_file_name(format!(".{}.{}", path.file_name().and_then(|n| n.to_str()).unwrap_or("x"), crate::auth::random_hex(8)));
    std::fs::File::options().write(true).create_new(true).open(&tmp)?.write_all(&serde_json::to_vec_pretty(v)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Queue an apply. Returns the request id.
/// The request file IS the "queued" state: in Docker only the host writes the status directory.
pub fn enqueue(cfg: &Config, name: &str, allow_downgrade: bool, by: &str) -> Result<String> {
    let id = format!("{}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"), crate::auth::random_hex(3));
    let now = chrono::Utc::now().to_rfc3339();
    write_json(&requests_dir(cfg).join(format!("{id}.json")), &json!({"id": id, "state": "queued", "steps": [], "kind": "package", "package": name, "allow_downgrade": allow_downgrade, "requested_by": by, "requested_at": now}))?;
    Ok(id)
}

pub fn read_status(cfg: &Config, id: &str) -> Option<Value> {
    if !valid_id(id) { return None; }
    [status_dir(cfg), requests_dir(cfg)].iter().find_map(|d| serde_json::from_slice(&std::fs::read(d.join(format!("{id}.json"))).ok()?).ok())
}

/// "active" when something on the host will run a queued request; in Docker, setup.sh leaves the mark.
pub fn runner(cfg: &Config) -> String {
    if !crate::state::in_docker() { return crate::state::runner_state("forge-updater.path"); }
    if status_dir(cfg).join("host-updater").is_file() { "active" } else { "not installed" }.into()
}

pub fn recent(cfg: &Config, n: usize) -> Vec<Value> {
    let mut v: Vec<Value> = [status_dir(cfg), requests_dir(cfg)].into_iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json") && !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()).collect();
    v.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    v.truncate(n);
    v
}

// ------------------------------------------------------------------ runner ---

struct Status { path: PathBuf, v: Value }

impl Status {
    fn save(&mut self) {
        self.v["updated_at"] = json!(chrono::Utc::now().to_rfc3339());
        if let Err(e) = write_json(&self.path, &self.v) { eprintln!("status write failed: {e:#}"); }
    }
    fn begin(&mut self, name: &str) {
        self.v["current"] = json!({"name": name, "since": chrono::Utc::now().to_rfc3339()});
        self.save();
    }
    fn step(&mut self, name: &str, ok: bool, detail: &str) {
        let d: String = detail.chars().take(500).collect();
        self.v["steps"].as_array_mut().unwrap().push(json!({"name": name, "ok": ok, "detail": d, "at": chrono::Utc::now().to_rfc3339()}));
        self.save();
    }
}

fn copy_tree(src: &Path, dst: &Path) -> Result<usize> {
    let files = walk(src)?;
    for rel in &files {
        let to = dst.join(rel);
        if let Some(p) = to.parent() { std::fs::create_dir_all(p)?; }
        std::fs::copy(src.join(rel), &to)?;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(if rel.ends_with(".sh") { 0o755 } else { 0o644 }))?;
    }
    Ok(files.len())
}

fn install_binary(src: &Path, bin: &Path) -> Result<()> {
    let tmp = bin.with_extension("new");
    std::fs::copy(src, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, bin)?;
    Ok(())
}

async fn health(cfg: &Config, want: &str, secs: u64) -> Result<String> {
    let url = format!("http://{}/healthz", cfg.bind);
    let c = reqwest::Client::builder().timeout(std::time::Duration::from_secs(3)).build()?;
    let mut last = String::from("no answer");
    for _ in 0..secs {
        if let Ok(r) = c.get(&url).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["status"] == "ok" && v["version"] == want { return Ok(format!("healthz ok, version {want}")); }
                last = v.to_string();
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    bail!("no healthy {want} after {secs} s (last: {last})")
}

fn systemctl(args: &[&str]) -> Result<()> {
    let o = Command::new("systemctl").args(args).output()?;
    if !o.status.success() { bail!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()); }
    Ok(())
}

/// Entry point of `forge update-run` (root, started by forge-updater.path).
pub async fn run_pending(cfg: &Config) -> Result<()> {
    let mut reqs: Vec<PathBuf> = std::fs::read_dir(requests_dir(cfg))?.flatten().map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false) && !p.file_name().unwrap().to_string_lossy().starts_with('.')).collect();
    reqs.sort();
    for p in reqs {
        let raw = std::fs::read(&p);
        let _ = std::fs::remove_file(&p); // consumed first: a malformed request is dropped, never retried
        let Ok(req) = raw.map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice::<Value>(&b)?)) else { continue };
        let id = req["id"].as_str().unwrap_or("").to_string();
        if !valid_id(&id) || req["kind"] != "package" { continue; }
        run_one(cfg, &id, &req).await;
    }
    Ok(())
}

async fn run_one(cfg: &Config, id: &str, req: &Value) {
    let path = status_dir(cfg).join(format!("{id}.json"));
    let mut s = Status { path, v: req.clone() };
    s.v["kind"] = Value::Null;
    s.v["state"] = json!("running");
    s.v["steps"] = json!([]);
    s.v["started_at"] = json!(chrono::Utc::now().to_rfc3339());
    s.v["previous_version"] = json!(crate::state::VERSION);
    s.v["rolled_back"] = json!(false);
    s.save();
    let work = Path::new(WORK).join(id);
    let mut installed = false;
    let r = apply(cfg, req, &mut s, &work, &mut installed).await;
    match r {
        Ok(v) => {
            s.v["state"] = json!("success");
            s.v["applied_version"] = json!(v);
            let name = req["package"].as_str().unwrap_or("");
            let _ = std::fs::remove_file(staging_dir(cfg).join(name));
            let _ = std::fs::remove_file(staging_dir(cfg).join(format!("{name}.preflight.json")));
        }
        Err(e) => {
            let msg = format!("{e:#}");
            s.v["state"] = json!("failed");
            s.v["error"] = json!(msg);
            if installed {
                s.begin("rollback");
                let rb = rollback(cfg, &work).await;
                s.step("rollback", rb.is_ok(), &rb.as_ref().map(|x| x.clone()).unwrap_or_else(|e| format!("{e:#}")));
                s.v["rolled_back"] = json!(true);
                s.v["recovered"] = json!(rb.is_ok());
            }
        }
    }
    s.v["current"] = Value::Null;
    s.save();
    let _ = std::fs::remove_dir_all(&work);
}

async fn apply(cfg: &Config, req: &Value, s: &mut Status, work: &Path, installed: &mut bool) -> Result<String> {
    macro_rules! step {
        ($name:expr, $e:expr) => {{
            s.begin($name);
            match $e {
                Ok(v) => { s.step($name, true, &format!("{}", v)); v }
                Err(e) => { let e: anyhow::Error = e.into(); s.step($name, false, &format!("{e:#}")); return Err(e); }
            }
        }};
    }
    let name = req["package"].as_str().unwrap_or("").to_string();
    let src = staging_dir(cfg).join(&name);
    step!("locate package", if valid_name(&name) && src.is_file() { Ok::<_, anyhow::Error>(name.clone()) } else { Err(anyhow::anyhow!("{name} is not staged")) });
    let pkg = work.join(&name);
    step!("copy to root-only work directory", (|| -> Result<String> {
        std::fs::create_dir_all(WORK)?;
        std::fs::set_permissions(WORK, std::fs::Permissions::from_mode(0o700))?;
        std::fs::create_dir_all(work)?;
        use std::os::unix::fs::OpenOptionsExt;
        let mut from = std::fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW).open(&src).context("the staged package is not a plain file")?;
        std::io::copy(&mut from, &mut std::fs::File::create(&pkg)?)?;
        Ok(work.display().to_string())
    })());
    let dir = step!("extract", extract(&pkg, &work.join("x")).map(|d| d.display().to_string()));
    let dir = PathBuf::from(dir);
    s.begin("verify signature");
    let (m, signer) = match read_keys(Path::new(KEYS_FILE), true).and_then(|k| verify_signature(&dir, &k)) {
        Ok((m, k)) => { s.step("verify signature", true, &format!("FORGE {} signed by trusted key {k}", m.version)); (m, k) }
        Err(e) => { s.step("verify signature", false, &format!("{e:#}")); return Err(e); }
    };
    s.v["signed_by"] = json!(signer);
    s.v["target_version"] = json!(m.version);
    step!("type of installation", right_target(&m, false));
    step!("verify file hashes", verify_files(&dir, &m).map(|n| format!("{n} files")));
    let kind = step!("version rules", version_rules(crate::state::VERSION, &m, req["allow_downgrade"].as_bool().unwrap_or(false)).map_err(|e| anyhow::anyhow!(e)));
    s.v["kind"] = json!(kind);
    step!("database backup", (|| -> Result<String> {
        let o = Command::new("bash").arg(cfg.repo_dir.join("scripts/backup.sh")).arg(cfg.data_dir.join("backups")).output()?;
        if !o.status.success() { bail!("backup.sh failed: {}", String::from_utf8_lossy(&o.stderr).trim()); }
        Ok(String::from_utf8_lossy(&o.stdout).lines().last().unwrap_or("").to_string())
    })());
    let bin = std::env::current_exe()?.canonicalize()?;
    step!("snapshot current install", (|| -> Result<String> {
        let rb = work.join("rollback");
        std::fs::create_dir_all(&rb)?;
        std::fs::copy(&bin, rb.join("forge"))?;
        let mut n = 0;
        for (t, d) in trees(cfg) { if d.is_dir() { n += copy_tree(&d, &rb.join(t))?; } }
        std::fs::write(rb.join("bin-path"), bin.display().to_string())?;
        Ok(format!("binary + {n} files"))
    })());
    *installed = true;
    step!("install application tree", (|| -> Result<String> {
        let mut n = 0;
        for (t, d) in trees(cfg) { let p = dir.join("payload").join(t); if p.is_dir() { n += copy_tree(&p, &d)?; } }
        Ok(format!("{n} files"))
    })());
    step!("install binary", install_binary(&dir.join("payload/bin/forge"), &bin).map(|_| bin.display().to_string()));
    step!("restart forge", systemctl(&["restart", "forge"]).map(|_| "forge.service restarted".to_string()));
    step!("health check", health(cfg, &m.version, 90).await);
    Ok(m.version)
}

async fn rollback(cfg: &Config, work: &Path) -> Result<String> {
    let rb = work.join("rollback");
    let bin = PathBuf::from(std::fs::read_to_string(rb.join("bin-path"))?);
    install_binary(&rb.join("forge"), &bin)?;
    for (t, d) in trees(cfg) { if rb.join(t).is_dir() { copy_tree(&rb.join(t), &d)?; } }
    systemctl(&["restart", "forge"])?;
    health(cfg, crate::state::VERSION, 90).await.map(|h| format!("previous install restored; {h}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(tag: &str) -> (PathBuf, SigningKey) {
        let d = std::env::temp_dir().join(format!("forge-upd-test-{tag}-{}", crate::auth::random_hex(4)));
        std::fs::create_dir_all(d.join("payload/bin")).unwrap();
        std::fs::create_dir_all(d.join("payload/templates")).unwrap();
        std::fs::write(d.join("payload/bin/forge"), b"\x7fELF fake").unwrap();
        std::fs::write(d.join("payload/templates/base.html"), b"<html>").unwrap();
        let k = forge_core::package::generate_key();
        sign_dir(&d, &k, "9.9.9", "abc", "", "test").unwrap();
        (d, k)
    }

    #[test]
    fn signed_package_verifies_and_tampering_is_caught() {
        let (d, k) = pkg("ok");
        let keys = vec![k.verifying_key()];
        let (m, _) = verify_signature(&d, &keys).unwrap();
        assert_eq!(verify_files(&d, &m).unwrap(), 2);
        // wrong key
        assert!(verify_signature(&d, &[forge_core::package::generate_key().verifying_key()]).is_err());
        // changed file
        std::fs::write(d.join("payload/templates/base.html"), b"<html>evil").unwrap();
        assert!(verify_files(&d, &m).unwrap_err().to_string().contains("sha256 mismatch"));
        std::fs::write(d.join("payload/templates/base.html"), b"<html>").unwrap();
        // unlisted file
        std::fs::write(d.join("payload/templates/extra.html"), b"x").unwrap();
        assert!(verify_files(&d, &m).unwrap_err().to_string().contains("unlisted"));
        std::fs::remove_file(d.join("payload/templates/extra.html")).unwrap();
        // edited manifest breaks the signature
        let mut txt = std::fs::read_to_string(d.join("manifest.json")).unwrap();
        txt = txt.replace("9.9.9", "9.9.10");
        std::fs::write(d.join("manifest.json"), txt).unwrap();
        assert!(verify_signature(&d, &keys).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn docker_package_is_the_signed_stack_and_fits_only_docker() {
        let root = std::env::temp_dir().join(format!("forge-upd-docker-{}", crate::auth::random_hex(4)));
        let d = root.join("forge-docker-9.9.9");
        std::fs::create_dir_all(d.join("proxy")).unwrap();
        for f in ["compose.yaml", "images.tar.gz", "setup.sh", "update-keys", "proxy/addon.py"] { std::fs::write(d.join(f), f).unwrap(); }
        let k = forge_core::package::generate_key();
        let incomplete = sign_dir(&d, &k, "9.9.9", "", "", "").unwrap();
        assert!(verify_files(&d, &incomplete).unwrap_err().to_string().contains("updater.sh"));
        std::fs::write(d.join("updater.sh"), b"#!/bin/bash").unwrap();
        sign_dir(&d, &k, "9.9.9", "", "", "").unwrap();
        // through the archive, as the host gets it
        let tar = root.join("forge-docker-9.9.9.tar");
        assert!(Command::new("tar").arg("-cf").arg(&tar).arg("-C").arg(&root).arg("forge-docker-9.9.9").status().unwrap().success());
        let x = extract(&tar, &root.join("out")).unwrap();
        let (m, _) = verify_signature(&x, &[k.verifying_key()]).unwrap();
        assert_eq!((m.target.as_str(), verify_files(&x, &m).unwrap()), ("docker", 6));
        assert!(right_target(&m, true).is_ok() && right_target(&m, false).is_err());
        std::fs::write(x.join("updater.sh"), b"evil").unwrap();
        assert!(verify_files(&x, &m).unwrap_err().to_string().contains("sha256 mismatch"));
        std::fs::write(x.join("updater.sh"), b"#!/bin/bash").unwrap();
        std::fs::write(x.join(".env"), b"x").unwrap();
        assert!(verify_files(&x, &m).unwrap_err().to_string().contains("unlisted"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn version_rules_and_names() {
        let mut m = Manifest { schema: SCHEMA.into(), product: "forge".into(), target: String::new(), version: "0.3.0".into(), commit: String::new(), built_at: String::new(), min_from_version: String::new(), notes: String::new(), files: BTreeMap::new() };
        assert_eq!(version_rules("0.2.0", &m, false), Ok("upgrade"));
        assert!(version_rules("0.3.0", &m, false).is_err());
        assert_eq!(version_rules("0.3.0", &m, true), Ok("reinstall"));
        assert!(version_rules("0.10.0", &m, false).is_err(), "0.10 > 0.3 numerically");
        assert_eq!(version_rules("0.10.0", &m, true), Ok("downgrade"));
        m.min_from_version = "0.2.5".into();
        assert!(version_rules("0.2.0", &m, false).is_err());
        assert!(valid_name("forge-update-0.2.0.tar.gz") && !valid_name("../forge-update-0.2.0.tar.gz") && !valid_name("forge-update-x.zip"));
        assert!(valid_name("forge-docker-0.37.0.tar") && !valid_name("forge-docker-0.37.0.tar.gz") && !valid_name("forge-docker-../x.tar"));
        assert!(valid_id("20261220-101010-abc123") && !valid_id("../x"));
    }

    #[test]
    fn extract_rejects_escapes_and_symlinks() {
        let root = std::env::temp_dir().join(format!("forge-upd-tar-{}", crate::auth::random_hex(4)));
        let top = root.join("forge-update-1.0.0");
        std::fs::create_dir_all(&top).unwrap();
        std::fs::write(top.join("manifest.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", top.join("link")).unwrap();
        let tgz = root.join("forge-update-1.0.0.tar.gz");
        assert!(Command::new("tar").arg("-czf").arg(&tgz).arg("-C").arg(&root).arg("forge-update-1.0.0").status().unwrap().success());
        let e = extract(&tgz, &root.join("out")).unwrap_err().to_string();
        assert!(e.contains("non-regular"), "{e}");
        std::fs::remove_file(top.join("link")).unwrap();
        assert!(Command::new("tar").arg("-czf").arg(&tgz).arg("-C").arg(&root).arg("forge-update-1.0.0").status().unwrap().success());
        assert!(extract(&tgz, &root.join("out")).unwrap().join("manifest.json").is_file());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
