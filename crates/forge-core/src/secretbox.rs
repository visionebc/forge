//! At-rest encryption for secrets (AI provider keys, integration tokens, lab
//! credentials, the package signing key). XChaCha20-Poly1305, random 24-byte
//! nonce prepended. Key file: 32 bytes, mode 0600, outside the database.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

pub struct SecretBox(XChaCha20Poly1305);

impl SecretBox {
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            bail!("secret key must be 32 bytes, got {}", key.len());
        }
        Ok(Self(XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key"))?))
    }
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let mut out = nonce.to_vec();
        out.extend(self.0.encrypt(&nonce, plaintext).expect("encryption cannot fail"));
        out
    }
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 25 {
            bail!("sealed value too short");
        }
        let (n, c) = sealed.split_at(24);
        self.0.decrypt(XNonce::from_slice(n), c).map_err(|_| anyhow!("decryption failed (wrong key or tampered value)"))
    }
    pub fn open_string(&self, sealed: &[u8]) -> Result<String> {
        Ok(String::from_utf8(self.open(sealed)?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_tamper() {
        let b = SecretBox::new(&[7u8; 32]).unwrap();
        let s = b.seal(b"sk-secret");
        assert_eq!(b.open_string(&s).unwrap(), "sk-secret");
        let mut t = s.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(b.open(&t).is_err());
        assert!(SecretBox::new(&[0u8; 31]).is_err());
        assert_ne!(b.seal(b"x"), b.seal(b"x"));
    }
}
