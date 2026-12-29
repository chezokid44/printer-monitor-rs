//! Symmetric encryption for SNMP credential secrets stored at rest, plus
//! password hashing for user logins.
//!
//! For the secrets-at-rest encryption, this uses AES-256-GCM from the
//! general-purpose `aes-gcm` crate rather than hand-rolling authenticated
//! encryption ourselves -- "implement SNMP/IPP manually" is about not
//! depending on *protocol* wrapper crates (snmp/ipp libraries); it is not a
//! reason to hand-roll AEAD crypto, any more than the SNMPv3 code hand-rolls
//! HMAC. This mirrors the Django version's use of Fernet (AES-128-CBC +
//! HMAC-SHA256) for the same purpose, adapted to a well-reviewed Rust
//! primitive: AES-256-GCM is authenticated (tamper-evident) and the
//! standard choice for "encrypt a secret now, decrypt it later".
//!
//! If `CREDENTIAL_ENCRYPTION_KEY` is not configured, encryption is skipped
//! and secrets are stored in plain text (prefixed so this is visible in the
//! database) -- fine for a first local test, but set a real key (32
//! standard-base64-encoded random bytes) before pointing this at production
//! credentials.
//!
//! Base64 is hand-rolled below rather than pulling in a `base64` crate: it
//! is a small, fully-specified encoding (RFC 4648 section 4) with no
//! cryptographic content of its own, so writing it directly keeps this
//! module's actual dependency list to just `aes-gcm`, `argon2`, and `rand`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};

const PLAINTEXT_PREFIX: &str = "plain:";
const AESGCM_PREFIX: &str = "aesgcm:";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("{0}")]
    NotConfigured(String),
    #[error("CREDENTIAL_ENCRYPTION_KEY must decode (standard base64) to exactly {KEY_LEN} bytes for AES-256: {0}")]
    InvalidKey(String),
    #[error("failed to decrypt stored value: {0}")]
    DecryptFailed(String),
    #[error("password hashing error: {0}")]
    Hash(String),
}

// ---------------------------------------------------------------------
// Hand-rolled standard base64 (RFC 4648 section 4), with padding.
// ---------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(B64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let val = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 character: {}", c as char)),
        } as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Credential encryption
// ---------------------------------------------------------------------

fn load_key(configured_key: &str) -> Result<Option<[u8; KEY_LEN]>, CryptoError> {
    if configured_key.is_empty() {
        return Ok(None);
    }
    let raw = base64_decode(configured_key).map_err(CryptoError::InvalidKey)?;
    if raw.len() != KEY_LEN {
        return Err(CryptoError::InvalidKey(format!("decoded to {} bytes", raw.len())));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&raw);
    Ok(Some(key))
}

/// Encrypt a secret for storage. `configured_key` is the value of
/// `CREDENTIAL_ENCRYPTION_KEY` (empty string if unset). Returns a prefixed
/// string safe to store directly in a text column.
pub fn encrypt_value(value: &str, configured_key: &str) -> Result<String, CryptoError> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let key = match load_key(configured_key)? {
        None => return Ok(format!("{PLAINTEXT_PREFIX}{value}")),
        Some(k) => k,
    };
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    for b in nonce_bytes.iter_mut() {
        *b = rand::random::<u8>();
    }
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, value.as_bytes())
        .map_err(|e| CryptoError::Hash(format!("encryption failure: {e}")))?;
    let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(format!("{AESGCM_PREFIX}{}", base64_encode(&combined)))
}

/// Reverse of `encrypt_value`. Understands both prefixes so existing
/// plaintext rows keep working if encryption is switched on later (they
/// are re-encrypted the next time they are saved).
pub fn decrypt_value(stored: &str, configured_key: &str) -> Result<String, CryptoError> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = stored.strip_prefix(PLAINTEXT_PREFIX) {
        return Ok(rest.to_string());
    }
    if let Some(rest) = stored.strip_prefix(AESGCM_PREFIX) {
        let key = load_key(configured_key)?.ok_or_else(|| {
            CryptoError::NotConfigured(
                "this value was encrypted with CREDENTIAL_ENCRYPTION_KEY, but no key is configured \
                 in the current environment"
                    .to_string(),
            )
        })?;
        let combined = base64_decode(rest).map_err(CryptoError::DecryptFailed)?;
        if combined.len() < NONCE_LEN {
            return Err(CryptoError::DecryptFailed("stored value too short to contain a nonce".to_string()));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| CryptoError::DecryptFailed(e.to_string()))?;
        return String::from_utf8(plaintext).map_err(|e| CryptoError::DecryptFailed(e.to_string()));
    }
    // Unprefixed legacy/manual value -- treat as plain text.
    Ok(stored.to_string())
}

// ---------------------------------------------------------------------
// User password hashing (Argon2id, via the `argon2` crate's
// `password_hash` support -- not a protocol wrapper crate, same rationale
// as AES-GCM above).
// ---------------------------------------------------------------------

pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    use argon2::password_hash::rand_core::OsRng;
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| CryptoError::Hash(e.to_string()))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, stored_hash: &str) -> Result<bool, CryptoError> {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    let parsed = PasswordHash::new(stored_hash).map_err(|e| CryptoError::Hash(e.to_string()))?;
    Ok(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}
