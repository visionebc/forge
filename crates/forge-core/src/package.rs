//! Signed protection packages (`forge.package/1`).
//!
//! Envelope = {manifest, sha256, signature{alg,key_id,public_key_b64,value_b64}}.
//! The signed bytes are the canonical JSON of `manifest`: serde_json's default
//! map is a BTreeMap, so keys serialise sorted and the bytes are deterministic.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "forge.package/1";

pub fn canonical_bytes(manifest: &Value) -> Vec<u8> {
    serde_json::to_vec(manifest).expect("json")
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn generate_key() -> SigningKey {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

pub fn key_id(vk: &VerifyingKey) -> String {
    sha256_hex(vk.as_bytes())[..16].to_string()
}

pub fn seal(manifest: Value, key: &SigningKey) -> Value {
    let bytes = canonical_bytes(&manifest);
    let sig = key.sign(&bytes);
    let vk = key.verifying_key();
    json!({
        "manifest": manifest,
        "sha256": sha256_hex(&bytes),
        "signature": {"alg": "ed25519", "key_id": key_id(&vk), "public_key_b64": B64.encode(vk.as_bytes()), "value_b64": B64.encode(sig.to_bytes())},
    })
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Valid { key_id: String },
    Invalid(String),
}

/// Verify integrity + signature against a set of TRUSTED public keys (never the
/// key embedded in the envelope alone: that only proves self-consistency).
pub fn verify(envelope: &Value, trusted: &[VerifyingKey]) -> Verdict { verify_as(envelope, trusted, SCHEMA) }

/// The same check for another kind of signed document; a report never passes as a package.
pub fn verify_as(envelope: &Value, trusted: &[VerifyingKey], schema: &str) -> Verdict {
    let Some(manifest) = envelope.get("manifest") else { return Verdict::Invalid("missing manifest".into()) };
    if manifest.get("schema").and_then(Value::as_str) != Some(schema) {
        return Verdict::Invalid(format!("this is not a {schema} document"));
    }
    let bytes = canonical_bytes(manifest);
    if envelope.get("sha256").and_then(Value::as_str) != Some(sha256_hex(&bytes).as_str()) {
        return Verdict::Invalid("sha256 mismatch: manifest was modified".into());
    }
    let sig = &envelope["signature"];
    let kid = sig["key_id"].as_str().unwrap_or_default();
    let Some(vk) = trusted.iter().find(|k| key_id(k) == kid) else {
        return Verdict::Invalid(format!("signing key {kid} is not trusted by this FORGE"));
    };
    let Some(raw) = sig["value_b64"].as_str().and_then(|s| B64.decode(s).ok()) else {
        return Verdict::Invalid("malformed signature".into());
    };
    let Ok(arr) = <[u8; 64]>::try_from(raw.as_slice()) else { return Verdict::Invalid("malformed signature".into()) };
    match vk.verify(&bytes, &EdSig::from_bytes(&arr)) {
        Ok(()) => {
            if let Some(exp) = manifest.get("expires_at").and_then(Value::as_str) {
                if let Ok(t) = chrono::DateTime::parse_from_rfc3339(exp) {
                    if t < chrono::Utc::now() {
                        return Verdict::Invalid(format!("package expired at {exp}"));
                    }
                }
            }
            Verdict::Valid { key_id: kid.to_string() }
        }
        Err(_) => Verdict::Invalid("signature does not verify".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sign_verify_tamper() {
        let k = generate_key();
        let env = seal(json!({"schema": SCHEMA, "name": "p", "version": "1", "signatures": []}), &k);
        let trusted = [k.verifying_key()];
        assert!(matches!(verify(&env, &trusted), Verdict::Valid { .. }));
        let mut bad = env.clone();
        bad["manifest"]["name"] = json!("q");
        assert!(matches!(verify(&bad, &trusted), Verdict::Invalid(m) if m.contains("sha256")));
        let other = generate_key();
        assert!(matches!(verify(&env, &[other.verifying_key()]), Verdict::Invalid(m) if m.contains("not trusted")));
    }
    #[test]
    fn expired_package_rejected() {
        let k = generate_key();
        let env = seal(json!({"schema": SCHEMA, "expires_at": "2000-01-01T00:00:00Z"}), &k);
        assert!(matches!(verify(&env, &[k.verifying_key()]), Verdict::Invalid(m) if m.contains("expired")));
    }
}
