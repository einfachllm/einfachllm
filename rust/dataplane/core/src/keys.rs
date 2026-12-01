//! API key and operator token material.
//!
//! Keys are high-entropy random tokens, so a fast SHA-256 is the right hash
//! (unlike user passwords, which need a slow KDF) — the same hash the `/v1`
//! lookup indexes on. Only the hash and a short display prefix are ever
//! stored; the secret is returned once at issuance and never persisted.
//!
//! The generated shape: 32 CSPRNG bytes, base64url, padding stripped — 43
//! characters — behind the `ein_` prefix.

use sha2::{Digest, Sha256};

/// Prefix every API key carries (`keys.KEY_PREFIX`).
pub const KEY_PREFIX: &str = "ein_";
/// Prefix of an operator token.
pub const OPERATOR_PREFIX: &str = "ein_op_";

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `secrets.token_urlsafe(nbytes)`: base64url of `nbytes` CSPRNG bytes with
/// the `=` padding stripped.
pub fn token_urlsafe(nbytes: usize) -> String {
    use rand::Rng;
    let mut bytes = vec![0u8; nbytes];
    rand::rng().fill_bytes(&mut bytes);
    base64url_nopad(&bytes)
}

fn base64url_nopad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        // 3 bytes → 4 chars, 2 bytes → 3 chars, 1 byte → 2 chars (no padding).
        for i in 0..chunk.len() + 1 {
            let index = (triple >> (18 - 6 * i)) & 0x3f;
            out.push(B64URL[index as usize] as char);
        }
    }
    out
}

/// A fresh API key secret, shown to the caller exactly once.
pub fn generate_api_key() -> String {
    format!("{KEY_PREFIX}{}", token_urlsafe(32))
}

/// A fresh operator token secret.
pub fn generate_operator_token() -> String {
    format!("{OPERATOR_PREFIX}{}", token_urlsafe(32))
}

/// The stored hash of a key or token. Deterministic, so it can be indexed.
pub fn hash_api_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// The short, non-secret display prefix (`key[:12]`), never the secret.
pub fn key_prefix(key: &str) -> String {
    key.chars().take(12).collect()
}

/// An operator token's display prefix (`token[:15]`).
pub fn operator_prefix(token: &str) -> String {
    token.chars().take(15).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_alphabet_and_padding_rule() {
        // RFC 4648 §5 base64url, padding stripped.
        assert_eq!(base64url_nopad(b""), "");
        assert_eq!(base64url_nopad(b"f"), "Zg");
        assert_eq!(base64url_nopad(b"fo"), "Zm8");
        assert_eq!(base64url_nopad(b"foo"), "Zm9v");
        assert_eq!(base64url_nopad(b"foobar"), "Zm9vYmFy");
        // The two characters that differ from standard base64.
        assert_eq!(base64url_nopad(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn generated_keys_have_the_gateways_shape() {
        let key = generate_api_key();
        assert!(key.starts_with("ein_"));
        // 32 bytes → 43 base64url characters, padding stripped.
        assert_eq!(key.len(), 4 + 43);
        assert_eq!(key_prefix(&key).len(), 12);
        assert!(key
            .trim_start_matches("ein_")
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(key, generate_api_key());

        let token = generate_operator_token();
        assert!(token.starts_with("ein_op_"));
        assert_eq!(operator_prefix(&token).len(), 15);
    }

    #[test]
    fn hashes_match_the_gateways_sha256_hex() {
        // hashlib.sha256(b"abc").hexdigest() — the same digest the gateway
        // indexes `api_keys.hashed_key` on.
        assert_eq!(
            hash_api_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hash_api_key("").len(), 64);
    }
}
