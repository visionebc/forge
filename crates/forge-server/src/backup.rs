//! FORGE backup, built to be COLLECTED by SATOM and stored on SATOM's backup server
//! (Settings › Source of Truth & Backup › Backup Server, SFTP). FORGE never holds the
//! backup server's credentials: SATOM pulls `GET /api/v1/system/backup` with a FORGE API
//! key (service account, permission `system.backup`, write scope) and pushes the file.
//!
//! The archive (database dump + secret key + config; NOT the update signing key nor the package-signing key) is encrypted BEFORE it leaves
//! FORGE with a passphrase only the operator knows (Argon2id → XChaCha20-Poly1305):
//! SATOM and the backup server only ever see ciphertext. Restore: `forge backup-decrypt`.

use crate::state::{set_setting, setting, AppState};
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use rand::RngCore;
use serde_json::json;

pub const PASS_KEY: &str = "backup.passphrase_enc";
pub const LAST_KEY: &str = "backup.last";
/// `{"enabled": bool, "user_id": "<service account uuid>"}`: the FORGE-side switch "allow SATOM to back up
/// this server". SATOM reuses the key it already holds for packages (read scope); this switch is the consent.
pub const SATOM_KEY: &str = "backup.satom";
const MAGIC: &[u8; 8] = b"FORGEBK1";
pub const MIN_PASSPHRASE: usize = 16;

/// The file leaves this server and holds the instance key: guessing its passphrase must be expensive
/// (64 MiB, 3 passes). Backups made before 0.24.0 used the library default.
fn kdf() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(64 * 1024, 3, 4, None).expect("valid Argon2 parameters"))
}

fn derive(kdf: &Argon2, pass: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut k = [0u8; 32];
    kdf.hash_password_into(pass.as_bytes(), salt, &mut k).map_err(|e| anyhow::anyhow!("key derivation: {e}"))?;
    Ok(k)
}

/// `FORGEBK1 | salt(16) | XChaCha20-Poly1305(nonce ‖ ciphertext)`.
pub fn encrypt(pass: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let sbox = forge_core::secretbox::SecretBox::new(&derive(&kdf(), pass, &salt)?)?;
    Ok([&MAGIC[..], &salt, &sbox.seal(plain)].concat())
}

pub fn decrypt(pass: &str, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 8 + 16 + 25 || &data[..8] != MAGIC { bail!("not a FORGE encrypted backup (FORGEBK1)"); }
    for k in [kdf(), Argon2::default()] {
        if let Ok(plain) = forge_core::secretbox::SecretBox::new(&derive(&k, pass, &data[8..24])?)?.open(&data[24..]) { return Ok(plain); }
    }
    bail!("wrong passphrase or damaged file")
}

pub async fn passphrase(st: &AppState) -> Option<String> {
    let enc = setting(&st.db, PASS_KEY).await?.as_str().map(String::from)?;
    let raw = base64::engine::general_purpose::STANDARD.decode(enc).ok()?;
    st.sbox.open(&raw).ok().map(|b| String::from_utf8_lossy(&b).to_string())
}

/// The service account SATOM may collect backups with, when the switch is on.
pub async fn satom_account(st: &AppState) -> Option<uuid::Uuid> {
    let v = setting(&st.db, SATOM_KEY).await?;
    if v["enabled"] != json!(true) { return None; }
    v["user_id"].as_str()?.parse().ok()
}

pub async fn set_passphrase(st: &AppState, pass: &str) -> Result<()> {
    if pass.chars().count() < MIN_PASSPHRASE { bail!("the backup passphrase needs at least {MIN_PASSPHRASE} characters"); }
    set_setting(&st.db, PASS_KEY, json!(base64::engine::general_purpose::STANDARD.encode(st.sbox.seal(pass.as_bytes())))).await
}

/// pg_dump of the FORGE database (credentials via PG* env, never argv) + secret key + config → tar.gz → encrypted.
pub async fn create(st: &AppState, via: &str, by: &str) -> Result<(String, Vec<u8>)> {
    let pass = passphrase(st).await.context("no backup passphrase set (Settings › System › Backup)")?;
    let url = reqwest::Url::parse(&st.cfg.database_url).context("database_url is not a URL")?;
    let guard = tempdir()?; // removed on every exit path: it holds plaintext copies of secret.key and the dump
    let work = guard.0.clone();
    let dump = work.join("forge.dump");
    let db = url.path().trim_start_matches('/').to_string();
    let pw = url.password().map(|p| percent_decode(p)).unwrap_or_default();
    let out = tokio::process::Command::new("pg_dump").args(["-Fc", "--no-owner", "-f"]).arg(&dump)
        .env("PGHOST", url.host_str().unwrap_or("127.0.0.1")).env("PGPORT", url.port().unwrap_or(5432).to_string())
        .env("PGUSER", percent_decode(url.username())).env("PGPASSWORD", pw).env("PGDATABASE", &db)
        .output().await.context("running pg_dump")?;
    if !out.status.success() { bail!("pg_dump failed: {}", String::from_utf8_lossy(&out.stderr).trim()); }
    let mut files = vec!["forge.dump".to_string()];
    for src in [st.cfg.secret_key_file.clone(), std::path::PathBuf::from(std::env::var("FORGE_CONFIG").unwrap_or_else(|_| "/etc/forge/forge.toml".into())), "/etc/forge/db.password".into()] {
        if let (Some(name), Ok(b)) = (src.file_name().map(|n| n.to_string_lossy().to_string()), std::fs::read(&src)) {
            std::fs::write(work.join(&name), b)?;
            files.push(name);
        }
    }
    std::fs::write(work.join("MANIFEST.json"), serde_json::to_vec_pretty(&json!({"product": "forge", "version": crate::state::VERSION, "created_at": chrono::Utc::now().to_rfc3339(), "files": files, "via": via}))?)?;
    let tar = tokio::process::Command::new("tar").arg("-C").arg(&work).args(["-czf", "-", "."]).output().await.context("running tar")?;
    drop(guard);
    if !tar.status.success() { bail!("tar failed: {}", String::from_utf8_lossy(&tar.stderr).trim()); }
    let enc = encrypt(&pass, &tar.stdout)?;
    let name = format!("forge-backup-{}-{}.tar.gz.enc", crate::state::VERSION, chrono::Utc::now().format("%Y%m%dT%H%M%SZ"));
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&enc));
    set_setting(&st.db, LAST_KEY, json!({"at": chrono::Utc::now().to_rfc3339(), "name": name, "bytes": enc.len(), "sha256": sha, "via": via, "by": by})).await?;
    Ok((name, enc))
}

/// A private (0700) work directory deleted when dropped, whatever path the function leaves by.
struct WorkDir(std::path::PathBuf);
impl Drop for WorkDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn tempdir() -> Result<WorkDir> {
    use std::os::unix::fs::DirBuilderExt;
    let d = std::env::temp_dir().join(format!("forge-backup-{}", crate::auth::random_hex(6)));
    std::fs::DirBuilder::new().mode(0o700).create(&d)?;
    Ok(WorkDir(d))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) { out.push(v); i += 3; continue; }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_wrong_pass_and_decode() {
        let c = encrypt("a long backup passphrase", b"payload").unwrap();
        assert_eq!(&c[..8], MAGIC);
        assert_eq!(decrypt("a long backup passphrase", &c).unwrap(), b"payload");
        assert!(decrypt("another passphrase!!", &c).is_err());
        assert!(decrypt("x", b"FORGEBK1short").is_err());
        // a backup made before 0.24.0 still opens
        let old = forge_core::secretbox::SecretBox::new(&derive(&Argon2::default(), "a long backup passphrase", &[7; 16]).unwrap()).unwrap();
        let old = [&MAGIC[..], &[7; 16], &old.seal(b"old")].concat();
        assert_eq!(decrypt("a long backup passphrase", &old).unwrap(), b"old");
        assert_eq!(percent_decode("p%40ss%2Fw"), "p@ss/w");
        assert_eq!(percent_decode("100%"), "100%");
    }
}
