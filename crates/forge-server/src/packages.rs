//! Package build/sign/verify. Only APPROVED signature versions can be packaged, published ones
//! again too; building publishes them (Approved -> Published, system gate). The content of a
//! package is immutable (DB rule); it can be revoked, or re-signed when its key is revoked.

use crate::state::AppState;
use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use forge_core::adapters;
use forge_core::capability::{Engine, Profile};
use forge_core::lifecycle::State;
use forge_core::package::{self, SCHEMA};
use forge_core::signature::Signature;
use serde_json::{json, Value};
use uuid::Uuid;

/// The private half of a signing key is a file, sealed with the instance key, and never in the database:
/// a database dump or a FORGE backup (dump + secret.key) cannot sign packages.
fn key_file(st: &AppState, key_id: &str) -> std::path::PathBuf {
    st.cfg.data_dir.join("signing").join(format!("{key_id}.key"))
}

fn write_key_file(st: &AppState, key_id: &str, sealed: &[u8]) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(st.cfg.data_dir.join("signing"))?;
    crate::write_private(&key_file(st, key_id), sealed, false).with_context(|| format!("writing signing key {key_id}"))
}

fn open_key(st: &AppState, key_id: &str, sealed: &[u8]) -> Result<SigningKey> {
    let raw: [u8; 32] = st.sbox.open(sealed)?.as_slice().try_into().context("bad key length")?;
    let k = SigningKey::from_bytes(&raw);
    if package::key_id(&k.verifying_key()) != key_id { bail!("the file of signing key {key_id} holds another key"); }
    Ok(k)
}

/// The active signing key. Never created here: an administrator does it (`rotate_key`).
pub async fn signing_key(st: &AppState) -> Result<SigningKey> {
    let kid: String = sqlx::query_scalar("SELECT key_id FROM signing_keys WHERE active").fetch_optional(&st.db).await?
        .context("no active package-signing key: an administrator creates it in Settings › Package signing keys")?;
    let sealed = std::fs::read(key_file(st, &kid)).with_context(|| format!("the private half of signing key {kid} is not on this server (backups do not carry it): create a new key in Settings › Package signing keys"))?;
    open_key(st, &kid, &sealed)
}

/// Before 0.23.2 the sealed private key was a database column: move it to its file once, at start-up.
/// The column is emptied only after the file was read back and opened.
pub async fn adopt_db_keys(st: &AppState) -> Result<()> {
    let rows: Vec<(String, Vec<u8>, bool)> = sqlx::query_as("SELECT key_id, private_key_enc, active FROM signing_keys WHERE private_key_enc IS NOT NULL").fetch_all(&st.db).await?;
    for (kid, sealed, active) in rows {
        if active {
            write_key_file(st, &kid, &sealed)?;
            open_key(st, &kid, &std::fs::read(key_file(st, &kid))?)?;
        }
        sqlx::query("UPDATE signing_keys SET private_key_enc=NULL WHERE key_id=$1").bind(&kid).execute(&st.db).await?;
        crate::audit::log(&st.db, None, "system", "signing_key.moved_out_of_database", "signing_key", &kid, json!({"kept": active})).await?;
    }
    Ok(())
}

/// Create the signing key, or replace the active one. The previous key is retired: its private half is
/// deleted, but it is still trusted, so a copy of it that leaked is only stopped by `revoke_key`.
/// SATOM must pin the keys again after this.
pub async fn rotate_key(st: &AppState, user: Uuid) -> Result<String> {
    let k = package::generate_key();
    let vk = k.verifying_key();
    let kid = package::key_id(&vk);
    write_key_file(st, &kid, &st.sbox.seal(&k.to_bytes()))?;
    let swap = async {
        let mut tx = st.db.begin().await?;
        let old: Option<String> = sqlx::query_scalar("UPDATE signing_keys SET active=false WHERE active RETURNING key_id").fetch_optional(&mut *tx).await?;
        sqlx::query("INSERT INTO signing_keys(key_id,public_key) VALUES($1,$2)").bind(&kid).bind(vk.as_bytes().to_vec()).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(old)
    }.await;
    let old = match swap {
        Ok(o) => o,
        Err(e) => { drop_key_file(st, &kid); return Err(e.into()); }
    };
    if let Some(o) = &old { drop_key_file(st, o); }
    crate::audit::log(&st.db, Some(user), "user", "signing_key.created", "signing_key", &kid, json!({"replaces": old})).await?;
    Ok(kid)
}

/// Stop trusting a key (it leaked, or may have). With `resign`, the packages in this database that verify
/// with it are signed again by the active key: same content and sha256, so their releases and deployments
/// stand. Every other package it signed is revoked. Returns (revoked, signed again).
pub async fn revoke_key(st: &AppState, key_id: &str, reason: &str, resign: bool, user: Uuid) -> Result<(u64, usize)> {
    let new_key = if resign { Some(signing_key(st).await?) } else { None };
    if new_key.as_ref().is_some_and(|k| package::key_id(&k.verifying_key()) == key_id) {
        bail!("this is the active key: replace it first, so that its packages can be signed with the new one");
    }
    let mut tx = st.db.begin().await?;
    let public: Vec<u8> = sqlx::query_scalar("UPDATE signing_keys SET active=false, revoked_at=now(), revoked_reason=$2 WHERE key_id=$1 AND revoked_at IS NULL RETURNING public_key")
        .bind(key_id).bind(reason).fetch_optional(&mut *tx).await?.context("no such key, or it is already revoked")?;
    let mut resigned = Vec::new();
    if let Some(k) = &new_key {
        let old = VerifyingKey::from_bytes(public.as_slice().try_into().context("bad key length")?)?;
        let rows: Vec<(Uuid, Value, String)> = sqlx::query_as("SELECT id, envelope, sha256 FROM packages WHERE key_id=$1 AND revoked_at IS NULL FOR UPDATE")
            .bind(key_id).fetch_all(&mut *tx).await?;
        for (id, env, sha) in rows {
            if !matches!(package::verify(&env, &[old]), package::Verdict::Valid { .. }) || env["sha256"] != json!(sha) { continue; }
            let env = package::seal(env["manifest"].clone(), k);
            sqlx::query("UPDATE packages SET envelope=$2, key_id=$3 WHERE id=$1").bind(id).bind(&env).bind(env["signature"]["key_id"].as_str()).execute(&mut *tx).await?;
            resigned.push(sha);
        }
    }
    let n = sqlx::query("UPDATE packages SET revoked_at=now(), revoked_reason=$2 WHERE key_id=$1 AND revoked_at IS NULL")
        .bind(key_id).bind(format!("signing key {key_id} revoked: {reason}")).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    drop_key_file(st, key_id);
    crate::audit::log(&st.db, Some(user), "user", "signing_key.revoke", "signing_key", key_id, json!({"reason": reason, "packages_revoked": n, "packages_signed_again": resigned})).await?;
    Ok((n, resigned.len()))
}

fn drop_key_file(st: &AppState, key_id: &str) {
    if let Err(e) = std::fs::remove_file(key_file(st, key_id)) {
        if e.kind() != std::io::ErrorKind::NotFound { tracing::warn!(key_id, "could not delete the signing key file: {e}"); }
    }
}

/// Every key that was not revoked: packages signed by a retired key still verify.
pub async fn trusted_keys(st: &AppState) -> Result<Vec<VerifyingKey>> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT public_key FROM signing_keys WHERE revoked_at IS NULL").fetch_all(&st.db).await?;
    Ok(rows.iter().filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).filter_map(|a| VerifyingKey::from_bytes(&a).ok()).collect())
}

pub async fn build(st: &AppState, name: &str, version: &str, sig_ids: &[Uuid], user: Uuid, username: &str) -> Result<Uuid> {
    if sig_ids.is_empty() { bail!("select at least one approved signature"); }
    let key = signing_key(st).await?;
    let fw_targets = fortiweb_targets(st).await?;
    let mut entries = Vec::new();
    let mut fresh = Vec::new();
    for sid in sig_ids {
        let (slug, state, ver, rule_id, doc): (String, String, i32, i32, Value) = sqlx::query_as(
            "SELECT s.slug, s.state, s.current_version, s.rule_id, v.doc FROM signatures s JOIN signature_versions v ON v.signature_id=s.id AND v.version=s.current_version WHERE s.id=$1")
            .bind(sid).fetch_one(&st.db).await?;
        match state.as_str() {
            "approved" => fresh.push((*sid, ver)),
            "published" => {} // editing resets the state, so this version still holds its approval
            _ => bail!("{slug} is '{state}': only approved or published signatures can be packaged"),
        }
        let renderings = if forge_core::controls::is_control(&doc) {
            let c = forge_core::controls::Control::from_json(&doc).map_err(|e| anyhow::anyhow!("{slug}: invalid doc {e:?}"))?;
            crate::controls::renderings(st, &c, *sid, ver, &slug, rule_id).await?
        } else {
        let sig = Signature::from_json(&doc).map_err(|e| anyhow::anyhow!("{slug}: invalid doc {e:?}"))?;
        let mut renderings = Vec::new();
        for e in [Engine::Modsecurity, Engine::Coraza] {
            let r = adapters::seclang(&sig, e, rule_id as u32, &format!("forge/{slug}/v{ver}"));
            renderings.push(json!({"engine": e.as_str(), "exportable": r.exportable(), "text": if r.exportable() { r.text } else { String::new() }, "warnings": r.warnings, "unsupported": r.unsupported}));
        }
        for (p, basis) in &fw_targets {
            let name = format!("forge-{}", slug.chars().take(28).collect::<String>());
            let r = if *basis == "measured" { adapters::fortiweb(&sig, &name, p) } else { adapters::fortiweb_candidate(&sig, &name, p) };
            renderings.push(json!({"engine": "fortiweb", "firmware": p.firmware, "basis": basis, "exportable": r.exportable(), "payload": if r.exportable() { r.payload } else { None }, "warnings": r.warnings, "unsupported": r.unsupported}));
        }
        renderings.extend(crate::controls::fortigate_renderings(st, &sig, &slug, rule_id).await?);
        renderings
        };
        let validation: Value = sqlx::query_scalar("SELECT coalesce(json_agg(r),'[]') FROM (SELECT id, engine, status, summary, image_id, finished_at FROM validation_runs WHERE signature_id=$1 AND version=$2 AND status IN ('passed','failed') ORDER BY finished_at DESC) r")
            .bind(sid).bind(ver).fetch_one(&st.db).await?;
        let compat: Value = sqlx::query_scalar("SELECT coalesce(json_agg(r),'[]') FROM (SELECT engine, firmware, check_kind, ok, at FROM compat_results WHERE signature_id=$1 AND version=$2 ORDER BY at DESC) r")
            .bind(sid).bind(ver).fetch_one(&st.db).await?;
        let approvals: Value = sqlx::query_scalar("SELECT coalesce(json_agg(r),'[]') FROM (SELECT u.username AS reviewer, r.decision, r.comment, r.at FROM reviews r JOIN users u ON u.id=r.reviewer_id WHERE r.signature_id=$1 AND r.version=$2) r")
            .bind(sid).bind(ver).fetch_one(&st.db).await?;
        entries.push(json!({"slug": slug, "version": ver, "rule_id": rule_id, "canonical": doc, "renderings": renderings, "validation": validation, "compatibility": compat, "approvals": approvals}));
    }
    let manifest = json!({
        "schema": SCHEMA, "name": name, "version": version, "created_at": chrono::Utc::now().to_rfc3339(), "created_by": username,
        "expires_at": (chrono::Utc::now() + chrono::Duration::days(365)).to_rfc3339(),
        "producer": format!("FORGE {}", crate::state::VERSION), "signatures": entries,
        "known_limitations": [
            "WAF/IPS signatures are compensating controls, not vendor patches.",
            "FortiWeb renderings: basis 'measured' = checked against a lab-probed profile of that build; basis 'candidate' = a build seen in SATOM that FORGE has not measured. Neither is released for a non-lab FortiWeb until SATOM wrote and re-read it on a FortiWeb of that build (GET /api/v1/packages/releases, forge.release/1).",
            "FortiGate and FortiADC renderings: basis 'schema' = every field exists in the configuration schema captured from that version; no FortiGate or FortiADC has run them. SATOM re-reads what it writes; test the traffic on a device of your own first.",
            "Installing a FortiWeb custom signature does not enable it: it must be bound through a custom-protection-group and signature policy."
        ],
    });
    let env = package::seal(manifest, &key);
    let id = Uuid::new_v4();
    let mut tx = st.db.begin().await?;
    sqlx::query("INSERT INTO packages(id,name,version,envelope,sha256,key_id,created_by) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(id).bind(name).bind(version).bind(&env).bind(env["sha256"].as_str()).bind(env["signature"]["key_id"].as_str()).bind(user)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    for (sid, ver) in fresh {
        crate::lab::transition_system(st, sid, ver, State::Published, &format!("included in package {name} {version}"), json!({"package_id": id})).await?;
    }
    crate::audit::log(&st.db, Some(user), "user", "package.build", "package", &id.to_string(), json!({"name": name, "version": version, "sha256": env["sha256"], "signatures": sig_ids})).await?;
    Ok(id)
}

/// One FortiWeb profile per exact build: a lab-probed profile renders strictly
/// ("measured"); every other build FORGE knows of — limits learned from SATOM
/// deploys (`pack`/`manual`) or a firmware string in a paired SATOM's inventory —
/// renders as a "candidate" on the documented baseline.
pub async fn fortiweb_targets(st: &AppState) -> Result<Vec<(Profile, &'static str)>> {
    let rows: Vec<(Value, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (firmware) profile, source_kind FROM capability_profiles
         WHERE engine='fortiweb' AND source_kind IN ('probe','pack','manual')
         ORDER BY firmware, (source_kind='probe') DESC, measured_at DESC").fetch_all(&st.db).await?;
    let mut out = Vec::new();
    for (p, kind) in rows {
        out.push((serde_json::from_value::<Profile>(p)?, if kind == "probe" { "measured" } else { "candidate" }));
    }
    let base = forge_core::capability::builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).context("no FortiWeb baseline")?.0;
    let seen: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT d.firmware FROM devices d JOIN integrations i ON i.id=d.integration_id AND i.enabled
         WHERE d.present AND d.kind='fortiweb' AND d.firmware<>'' ORDER BY 1").fetch_all(&st.db).await?;
    for fw in seen {
        if out.iter().any(|(p, _)| p.firmware == fw) { continue; }
        let mut notes = base.notes.clone();
        notes.push(format!("Candidate for {fw} (seen in SATOM's inventory): baseline facts, limits unknown until SATOM verifies a deploy."));
        out.push((Profile { firmware: fw, notes, ..base.clone() }, "candidate"));
    }
    Ok(out)
}

pub const RELEASE_SCHEMA: &str = "forge.release/1";

/// SATOM's verdicts on FortiWeb deploys of FORGE packages (its
/// `/api/v1/forge/deployments` items) -> releases + learned limits.
/// `verified` (SATOM wrote it and re-read exactly what it sent) releases that
/// (package, signature, build); a `failed` deploy where the device kept a strict
/// prefix of the expression teaches the build's expression limit (profile `pack`).
/// Only our own packages count. Returns how many verdicts were recorded.
pub async fn ingest_deployments(st: &AppState, integration: Uuid, satom: &str, items: &Value) -> Result<usize> {
    let mut n = 0;
    for d in items.as_array().map(Vec::as_slice).unwrap_or_default() {
        let (Some(verdict @ ("verified" | "failed")), Some(sha), Some(slug)) =
            (d["verdict"].as_str(), d["package_sha256"].as_str(), d["signature"].as_str()) else { continue };
        let fw = d["firmware"].as_str().unwrap_or("").trim();
        if fw.is_empty() { continue; }
        let ours: Option<i32> = sqlx::query_scalar("SELECT 1 FROM packages WHERE sha256=$1").bind(sha).fetch_optional(&st.db).await?;
        if ours.is_none() { continue; }
        let device = d["appliance"].as_str().unwrap_or("");
        let detail = json!({"steps": d["steps"], "rolled_back": d["rolled_back"], "deployed_at": d["deployed_at"], "deployed_by": d["deployed_by"]});
        let prev: Option<String> = sqlx::query_scalar("SELECT verdict FROM fortiweb_verifications WHERE integration_id=$1 AND package_sha256=$2 AND signature_slug=$3 AND firmware=$4 AND device=$5")
            .bind(integration).bind(sha).bind(slug).bind(fw).bind(device).fetch_optional(&st.db).await?;
        sqlx::query(
            "INSERT INTO fortiweb_verifications(id,integration_id,package_sha256,signature_slug,signature_version,firmware,device,verdict,detail)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT(integration_id,package_sha256,signature_slug,firmware,device) DO UPDATE SET verdict=EXCLUDED.verdict, detail=EXCLUDED.detail,
               signature_version=EXCLUDED.signature_version, observed_at=CASE WHEN fortiweb_verifications.verdict=EXCLUDED.verdict THEN fortiweb_verifications.observed_at ELSE now() END")
            .bind(Uuid::new_v4()).bind(integration).bind(sha).bind(slug).bind(d["signature_version"].as_i64().unwrap_or(0) as i32)
            .bind(fw).bind(device).bind(verdict).bind(&detail).execute(&st.db).await?;
        n += 1;
        if prev.as_deref() != Some(verdict) {
            let action = if verdict == "verified" { "release.granted" } else { "release.verification_failed" };
            crate::audit::log(&st.db, None, "system", action, "package", sha, json!({"signature": slug, "firmware": fw, "device": device, "satom": satom})).await?;
        }
        if verdict == "failed" {
            if let Some(limit) = truncation_limit(&d["steps"]) {
                learn_regex_limit(st, fw, limit, satom, device, &detail).await?;
            }
        }
    }
    Ok(n)
}

/// Kept length when the device silently truncated an expression: SATOM's re-read
/// reports `mismatch.expression = {sent, device}` and `device` is a strict prefix of `sent`.
pub fn truncation_limit(steps: &Value) -> Option<usize> {
    steps.as_array()?.iter()
        .filter_map(|s| s["mismatch"]["expression"].as_object())
        .filter_map(|m| Some((m.get("sent")?.as_str()?, m.get("device")?.as_str()?)))
        .filter(|(sent, kept)| !kept.is_empty() && kept.len() < sent.len() && sent.starts_with(kept))
        .map(|(_, kept)| kept.len())
        .min()
}

async fn learn_regex_limit(st: &AppState, fw: &str, limit: usize, satom: &str, device: &str, evidence: &Value) -> Result<()> {
    let cur: Option<Value> = sqlx::query_scalar("SELECT profile FROM capability_profiles WHERE engine='fortiweb' AND firmware=$1 AND source_kind='pack'")
        .bind(fw).fetch_optional(&st.db).await?;
    let mut p: Profile = match cur {
        Some(v) => serde_json::from_value(v)?,
        None => {
            let base = forge_core::capability::builtin().into_iter().find(|(p, _)| p.engine == Engine::Fortiweb).context("no FortiWeb baseline")?.0;
            Profile { firmware: fw.to_string(), ..base }
        }
    };
    if p.regex_max_len.is_some_and(|m| m <= limit) { return Ok(()); }
    p.regex_max_len = Some(limit);
    // one current note per limit: drop the baseline note and any earlier learned one (a lower limit replaces it)
    p.notes.retain(|n| !n.starts_with("Regex length limit") && !n.starts_with("Expression limit"));
    p.notes.push(format!("Expression limit {limit} learned from SATOM {satom}: {device} accepted a longer expression and kept {limit} chars (silent truncation)."));
    sqlx::query("INSERT INTO capability_profiles(id,engine,firmware,profile,source_kind,provenance,evidence) VALUES($1,'fortiweb',$2,$3,'pack',$4,$5)
                 ON CONFLICT(engine,firmware,source_kind) DO UPDATE SET profile=EXCLUDED.profile, provenance=EXCLUDED.provenance, evidence=EXCLUDED.evidence, measured_at=now()")
        .bind(Uuid::new_v4()).bind(fw).bind(serde_json::to_value(&p)?).bind(format!("learned: SATOM {satom} deploy on {device} (write+re-read)")).bind(evidence)
        .execute(&st.db).await?;
    crate::audit::log(&st.db, None, "system", "capability.learned", "capability_profile", fw, json!({"regex_max_len": limit, "satom": satom, "device": device})).await?;
    Ok(())
}

/// Signed list of what FORGE releases for non-lab FortiWebs: every (package,
/// signature, exact build) a paired SATOM verified, minus revoked packages.
/// Short-lived (24 h) so a revocation reaches SATOM by the next fetch.
pub async fn releases(st: &AppState) -> Result<Value> {
    let items: Value = sqlx::query_scalar(
        "SELECT coalesce(json_agg(r ORDER BY r.package_sha256, r.signature, r.firmware),'[]') FROM (
           SELECT v.package_sha256, v.signature_slug AS signature, max(v.signature_version) AS version, v.firmware,
                  to_char(min(v.observed_at) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS verified_at,
                  json_agg(json_build_object('satom', i.name, 'device', v.device) ORDER BY i.name, v.device) AS verified_on
           FROM fortiweb_verifications v JOIN integrations i ON i.id=v.integration_id
           JOIN packages p ON p.sha256=v.package_sha256 AND p.revoked_at IS NULL
           WHERE v.verdict='verified' GROUP BY v.package_sha256, v.signature_slug, v.firmware) r").fetch_one(&st.db).await?;
    let now = chrono::Utc::now();
    let manifest = json!({
        "schema": RELEASE_SCHEMA, "issued_at": now.to_rfc3339(), "expires_at": (now + chrono::Duration::hours(24)).to_rfc3339(),
        "producer": format!("FORGE {}", crate::state::VERSION), "items": items,
    });
    Ok(package::seal(manifest, &signing_key(st).await?))
}

pub async fn verify(st: &AppState, envelope: &Value) -> Result<Value> {
    let trusted = trusted_keys(st).await?;
    let verdict = package::verify(envelope, &trusted);
    let sha = envelope["sha256"].as_str().unwrap_or_default();
    let revoked: Option<(String, Option<String>)> = sqlx::query_as("SELECT name, revoked_reason FROM packages WHERE sha256=$1 AND revoked_at IS NOT NULL").bind(sha).fetch_optional(&st.db).await?;
    Ok(match (verdict, revoked) {
        (_, Some((n, r))) => json!({"valid": false, "reason": format!("package {n} is REVOKED: {}", r.unwrap_or_default())}),
        (package::Verdict::Valid { key_id }, None) => json!({"valid": true, "key_id": key_id, "sha256": sha}),
        (package::Verdict::Invalid(m), None) => json!({"valid": false, "reason": m}),
    })
}

#[cfg(test)]
mod tests {
    use super::truncation_limit;
    use serde_json::json;
    #[test]
    fn truncation_is_a_strict_prefix_only() {
        let long = "a".repeat(4096);
        let kept = "a".repeat(2071);
        let steps = json!([{"step": "rule", "ok": true}, {"step": "condition 1", "ok": false, "mismatch": {"expression": {"sent": long, "device": kept}}}]);
        assert_eq!(truncation_limit(&steps), Some(2071));
        // A different value (device normalised it) is a mismatch, not a length limit.
        assert_eq!(truncation_limit(&json!([{"mismatch": {"expression": {"sent": "abc", "device": "xbc"}}}])), None);
        assert_eq!(truncation_limit(&json!([{"mismatch": {"expression": {"sent": "abc", "device": ""}}}])), None);
        assert_eq!(truncation_limit(&json!([{"mismatch": {"severity": {"sent": "High", "device": "Hi"}}}])), None);
        assert_eq!(truncation_limit(&json!(null)), None);
    }
}
