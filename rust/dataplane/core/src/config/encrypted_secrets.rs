//! Provider credentials pasted into the admin UI where no private local store
//! exists (shared PostgreSQL metadata): AES-256-GCM under a key derived from
//! `EINFACHLLM_MASTER_KEY`, carried inline in the record as
//! `${enc:v1.<key id>.<base64url(nonce ‖ ciphertext ‖ tag)>}`.
//!
//! The record holds only ciphertext, so every replica reading the same
//! metadata resolves the same key without a shared file or a secret manager,
//! and a metadata export or history row never contains the plaintext. The key
//! id names which master key encrypted it: a rotated master key fails with a
//! message that says so instead of an opaque decryption error.

use super::secrets::{SecretBackend, SecretResult};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

const VERSION_V1: &str = "v1";
const VERSION_V2: &str = "v2";
const SALT: &[u8] = b"einfachllm encrypted secrets";
const INFO: &[u8] = b"provider credential v1";
const MAX_SECRET_BYTES: usize = 16 * 1024;

// Every message below starts with this prefix, which `secrets::is_safe_message`
// lets through: none of them carries the locator or any plaintext.
const PREFIX: &str = "encrypted secret ";

struct Key {
    aead: LessSafeKey,
    id: String,
}

/// The derived key, or None while no master key is set.
fn key() -> Option<Key> {
    let master =
        super::loader::runtime_env(crate::adminauth::MASTER_KEY_ENV).filter(|v| !v.is_empty())?;
    key_from(&master)
}

fn key_from(master: &str) -> Option<Key> {
    let mut bytes = [0u8; 32];
    Salt::new(HKDF_SHA256, SALT)
        .extract(master.as_bytes())
        .expand(&[INFO], &AES_256_GCM)
        .ok()?
        .fill(&mut bytes)
        .ok()?;
    // A short fingerprint of the derived key — not of the master key — so the
    // id says "which key" without being a brute-force oracle for the master.
    let id = hex::encode(&Sha256::digest([b"einfachllm key id ".as_slice(), &bytes].concat())[..4]);
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).ok()?);
    Some(Key { aead, id })
}

/// Whether a pasted credential can be stored encrypted on this process.
pub fn available() -> bool {
    key().is_some()
}

/// Where a credential pasted into the admin UI goes: the private local store
/// on SQLite metadata where one is configured (it never leaves the host),
/// otherwise encrypted into the record — the only option on shared
/// PostgreSQL metadata, which refuses `${local:…}`. None = neither exists.
/// Probes the local directory: call off the async workers.
pub fn storage(postgres: bool) -> Option<Storage> {
    if !postgres && super::local_secrets::available() {
        Some(Storage::Local)
    } else if available() {
        Some(Storage::Encrypted)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
    Local,
    Encrypted,
}

impl Storage {
    pub fn as_str(self) -> &'static str {
        match self {
            Storage::Local => "local",
            Storage::Encrypted => "encrypted",
        }
    }
}

/// The canonical AEAD scope of a `${enc:v2.…}` credential: the config
/// `section` (`providers`, `mcp`), the `entry` it belongs to (the provider or
/// MCP server id; `None` outside a list entry) and the `field` within it.
/// Every part is length-prefixed, so no choice of ids or field names makes
/// two different positions encode alike — entry ids are free-form text.
pub fn scope(section: &str, entry: Option<&str>, field: &str) -> String {
    let entry = entry.unwrap_or("");
    format!(
        "{}:{section}{}:{entry}{}:{field}",
        section.len(),
        entry.len(),
        field.len()
    )
}

/// Encrypt `plaintext` bound to a canonical config `scope` (see [`scope`])
/// via AES-GCM AAD, so the resulting `${enc:v2.…}` ciphertext cannot be
/// transplanted into another field, another entry or another section.
pub fn encrypt_for(plaintext: &str, scope: &str) -> Result<String, String> {
    let key = key().ok_or_else(|| {
        format!("{PREFIX}storage needs EINFACHLLM_MASTER_KEY; use an environment or secret-manager reference")
    })?;
    encrypt_with(&key, plaintext, Some(scope))
}

fn encrypt_with(key: &Key, plaintext: &str, scope: Option<&str>) -> Result<String, String> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "{PREFIX}must be between 1 and {MAX_SECRET_BYTES} bytes"
        ));
    }
    let (version, aad) = match scope {
        Some(s) if !s.is_empty() => (VERSION_V2, format!("{VERSION_V2}:{s}")),
        _ => (VERSION_V1, VERSION_V1.to_owned()),
    };
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| format!("{PREFIX}could not be encrypted"))?;
    let mut sealed = plaintext.as_bytes().to_vec();
    key.aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_bytes()),
            &mut sealed,
        )
        .map_err(|_| format!("{PREFIX}could not be encrypted"))?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    Ok(format!(
        "${{enc:{version}.{}.{}}}",
        key.id,
        URL_SAFE_NO_PAD.encode(blob)
    ))
}

/// Decrypt an `${enc:…}` locator for a given canonical config `scope`.
/// `v2` ciphertexts require a matching `Some(scope)`; legacy `v1` ciphertexts
/// remain decryptable for backwards compatibility.
pub fn decrypt_for(locator: &str, field: Option<&str>, scope: Option<&str>) -> SecretResult {
    if field.is_some() {
        return Err(format!("{PREFIX}references take no #field"));
    }
    let key = key().ok_or_else(|| format!("{PREFIX}needs EINFACHLLM_MASTER_KEY to be set"))?;
    decrypt_with(&key, locator, scope)
}

fn decrypt_with(key: &Key, locator: &str, scope: Option<&str>) -> SecretResult {
    let malformed = || format!("{PREFIX}reference is malformed");
    let mut parts = locator.splitn(3, '.');
    let (Some(version), Some(id), Some(data)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(malformed());
    };
    let aad = match version {
        VERSION_V1 => VERSION_V1.to_owned(),
        VERSION_V2 => match scope {
            Some(s) if !s.is_empty() => format!("{VERSION_V2}:{s}"),
            _ => return Err(format!("{PREFIX}is not valid in this configuration field")),
        },
        _ => return Err(format!("{PREFIX}uses an unsupported format")),
    };
    if id != key.id {
        return Err(format!(
            "{PREFIX}was encrypted with a different EINFACHLLM_MASTER_KEY; start with the master key it was saved under, or replace it with an environment or secret-manager reference (docs/secrets.md)"
        ));
    }
    let blob = URL_SAFE_NO_PAD.decode(data).map_err(|_| malformed())?;
    if blob.len() <= NONCE_LEN {
        return Err(malformed());
    }
    let (nonce, sealed) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| malformed())?;
    let mut buffer = sealed.to_vec();
    let plain = key
        .aead
        .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buffer)
        .map_err(|_| format!("{PREFIX}could not be decrypted"))?;
    String::from_utf8(plain.to_vec()).map_err(|_| format!("{PREFIX}could not be decrypted"))
}

pub struct EncryptedBackend;

impl SecretBackend for EncryptedBackend {
    fn scheme(&self) -> &'static str {
        "enc"
    }
    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        decrypt_for(locator, field, None)
    }
}

const MCP_OAUTH_INFO: &[u8] = b"mcp oauth token v1";
const TOTP_INFO: &[u8] = b"totp secret v1";
/// The scheme of every encrypted database value, whichever version follows.
const SEALED_SCHEME: &str = "enc:";
const SEALED_PREFIX: &str = "enc:v1.";

fn key_from_domain(master: &str, info: &[u8]) -> Option<Key> {
    if master.is_empty() {
        return None;
    }
    let mut bytes = [0u8; 32];
    Salt::new(HKDF_SHA256, SALT)
        .extract(master.as_bytes())
        .expand(&[info], &AES_256_GCM)
        .ok()?
        .fill(&mut bytes)
        .ok()?;
    let id = hex::encode(&Sha256::digest([b"einfachllm key id ".as_slice(), &bytes].concat())[..4]);
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).ok()?);
    Some(Key { aead, id })
}

/// Encrypt an MCP OAuth access or refresh token for storage in the database.
/// Uses a separate HKDF domain (`mcp oauth token v1`) from provider credentials.
pub fn seal_mcp_token(master_key: &str, plaintext: &str) -> Result<String, String> {
    seal_value(
        master_key,
        MCP_OAUTH_INFO,
        MCP_OAUTH_INFO,
        "mcp oauth token",
        plaintext,
    )
}

/// Encrypt the TOTP secret of `subject` (`master` or `u:<user id>`) for
/// storage, bound to it: copied into another account's row it does not open.
pub fn seal_totp_secret(master_key: &str, subject: &str, secret: &str) -> Result<String, String> {
    seal_value(
        master_key,
        TOTP_INFO,
        &totp_aad(subject),
        "totp secret",
        secret,
    )
}

/// Decrypt what [`seal_totp_secret`] stored. A bare secret stored by an
/// earlier release is returned as it is.
pub fn open_totp_secret(master_key: &str, subject: &str, stored: &str) -> Result<String, String> {
    open_value(
        master_key,
        TOTP_INFO,
        &totp_aad(subject),
        "totp secret",
        stored,
    )
}

fn totp_aad(subject: &str) -> Vec<u8> {
    [TOTP_INFO, b":", subject.as_bytes()].concat()
}

/// `what` names the value in the error, which never carries the value itself.
fn seal_value(
    master_key: &str,
    info: &[u8],
    aad: &[u8],
    what: &str,
    plaintext: &str,
) -> Result<String, String> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_BYTES {
        return Err(format!("{what} length out of bounds"));
    }
    let key = key_from_domain(master_key, info)
        .ok_or_else(|| format!("{what} encryption requires EINFACHLLM_MASTER_KEY"))?;
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| format!("{what} could not be encrypted"))?;
    let mut sealed = plaintext.as_bytes().to_vec();
    key.aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut sealed,
        )
        .map_err(|_| format!("{what} could not be encrypted"))?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    Ok(format!(
        "{SEALED_PREFIX}{}.{}",
        key.id,
        URL_SAFE_NO_PAD.encode(blob)
    ))
}

/// Decrypt an MCP OAuth token read from the database. Ciphertexts carrying the
/// `enc:v1.` prefix fail closed on wrong key or tampering.
///
/// The legacy plaintext fallback is gated on the *format*, not on the absence
/// of a master key: a row stored before encryption was introduced is a bare
/// token (no `enc:` prefix), and only such a row is returned as-is until the
/// next refresh or reconnect re-encrypts it. Anything that *is* an encrypted
/// reference — `enc:` with an unknown version or a mangled prefix — fails
/// closed instead of being used as the secret itself: a damaged ciphertext
/// read as plaintext would send garbage to the IdP, and a future version's
/// ciphertext must not be mistaken for a token.
pub fn open_mcp_token(master_key: &str, stored: &str) -> Result<String, String> {
    open_value(
        master_key,
        MCP_OAUTH_INFO,
        MCP_OAUTH_INFO,
        "mcp oauth token",
        stored,
    )
}

fn open_value(
    master_key: &str,
    info: &[u8],
    aad: &[u8],
    what: &str,
    stored: &str,
) -> Result<String, String> {
    let malformed = || format!("stored {what} is malformed");
    let Some(rest) = stored.strip_prefix(SEALED_PREFIX) else {
        // `enc:` but not `enc:v1.`: a version this build cannot read, or a
        // reference whose prefix was damaged. Never a plaintext value.
        if stored.starts_with(SEALED_SCHEME) {
            return Err(malformed());
        }
        return Ok(stored.to_owned());
    };
    let key = key_from_domain(master_key, info)
        .ok_or_else(|| format!("{what} decryption requires EINFACHLLM_MASTER_KEY"))?;
    let (id, data) = rest.split_once('.').ok_or_else(malformed)?;
    if id != key.id {
        return Err(format!(
            "stored {what} was encrypted with a different EINFACHLLM_MASTER_KEY"
        ));
    }
    let blob = URL_SAFE_NO_PAD.decode(data).map_err(|_| malformed())?;
    if blob.len() <= NONCE_LEN {
        return Err(malformed());
    }
    let (nonce, sealed) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| malformed())?;
    let mut buffer = sealed.to_vec();
    let plain = key
        .aead
        .open_in_place(nonce, Aad::from(aad), &mut buffer)
        .map_err(|_| format!("stored {what} could not be decrypted"))?;
    String::from_utf8(plain.to_vec()).map_err(|_| format!("stored {what} could not be decrypted"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locator(reference: &str) -> &str {
        reference
            .strip_prefix("${enc:")
            .and_then(|r| r.strip_suffix('}'))
            .unwrap()
    }

    #[test]
    fn roundtrip_hides_the_plaintext_and_uses_a_fresh_nonce() {
        let key = key_from("master-one").unwrap();
        let a = encrypt_with(&key, "sk-provider-secret", None).unwrap();
        let b = encrypt_with(&key, "sk-provider-secret", None).unwrap();
        assert!(a.starts_with("${enc:v1."));
        assert!(!a.contains("sk-provider-secret"));
        assert_ne!(a, b, "a reused nonce would repeat the ciphertext");
        assert_eq!(
            decrypt_with(&key, locator(&a), None).unwrap(),
            "sk-provider-secret"
        );
        assert_eq!(
            decrypt_with(&key, locator(&b), None).unwrap(),
            "sk-provider-secret"
        );
    }

    #[test]
    fn v2_scope_binding_blocks_cross_field_transplant() {
        let key = key_from("master-one").unwrap();
        let bound = scope("providers", Some("mistral"), "api_key");
        let reference = encrypt_with(&key, "sk-bound-secret", Some(&bound)).unwrap();
        assert!(reference.starts_with("${enc:v2."));
        let loc = locator(&reference);
        assert_eq!(
            decrypt_with(&key, loc, Some(&bound)).unwrap(),
            "sk-bound-secret"
        );
        // Transplanting into another entry, field or section fails closed.
        for other in [
            scope("providers", Some("attacker"), "api_key"),
            scope("providers", Some("mistral"), "azure_client_secret"),
            scope("providers", None, "api_key"),
            scope("mcp", Some("mistral"), "api_key"),
        ] {
            assert!(decrypt_with(&key, loc, Some(&other)).is_err(), "{other}");
        }
        assert!(decrypt_with(&key, loc, Some("mcp.api_key")).is_err());
        assert!(decrypt_with(&key, loc, None).is_err());
        assert!(decrypt_with(&key, loc, Some("")).is_err());
    }

    #[test]
    fn scopes_are_injective_over_free_form_ids() {
        // A dot or digits in an id cannot make two positions collide.
        let pairs = [
            (
                scope("providers", Some("a.b"), "api_key"),
                scope("providers", Some("a"), "b.api_key"),
            ),
            (
                scope("providers", Some("1:x"), "api_key"),
                scope("providers", Some("1"), "x:api_key"),
            ),
            (
                scope("providers", Some(""), "api_key"),
                scope("providers", None, "api_key"),
            ),
        ];
        assert_ne!(pairs[0].0, pairs[0].1);
        assert_ne!(pairs[1].0, pairs[1].1);
        // An empty id and no entry are the same position by design: an id is
        // never empty (the item API and the schema refuse one).
        assert_eq!(pairs[2].0, pairs[2].1);
    }

    #[test]
    fn a_different_master_key_is_named_not_garbled() {
        let one = key_from("master-one").unwrap();
        let two = key_from("master-two").unwrap();
        let reference = encrypt_with(&one, "secret", None).unwrap();
        let err = decrypt_with(&two, locator(&reference), None).unwrap_err();
        assert!(err.contains("different EINFACHLLM_MASTER_KEY"), "{err}");
    }

    #[test]
    fn tampering_and_malformed_references_fail_closed() {
        let key = key_from("master-one").unwrap();
        let reference = encrypt_with(&key, "secret", None).unwrap();
        let loc = locator(&reference).to_owned();
        // Flip one character of the ciphertext: the tag no longer verifies.
        let mut tampered = loc.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(decrypt_with(&key, &tampered, None).is_err());
        for bad in [
            "",
            "v1",
            "v1.abc",
            "v2.x.y",
            "v9.x.y",
            &format!("v1.{}.!!", key.id),
            &format!("v1.{}.AAAA", key.id),
        ] {
            let err = decrypt_with(&key, bad, None).unwrap_err();
            assert!(err.starts_with(PREFIX), "{bad:?}: {err}");
            assert!(
                !err.contains(bad) || bad.is_empty(),
                "the locator leaked: {err}"
            );
        }
        assert!(encrypt_with(&key, "", None).is_err());
        assert!(encrypt_with(&key, &"x".repeat(MAX_SECRET_BYTES + 1), None).is_err());
        assert!(EncryptedBackend.get(&loc, Some("field")).is_err());
    }

    #[test]
    fn a_totp_secret_opens_only_for_its_own_account() {
        let sealed = seal_totp_secret("master-one", "u:ada", "JBSWY3DPEHPK3PXP").unwrap();
        assert!(sealed.starts_with(SEALED_PREFIX) && !sealed.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            open_totp_secret("master-one", "u:ada", &sealed).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert!(open_totp_secret("master-one", "u:grace", &sealed).is_err());
        assert!(open_totp_secret("master-two", "u:ada", &sealed).is_err());
        assert!(open_mcp_token("master-one", &sealed).is_err());
        // Stored before encryption was introduced.
        assert_eq!(
            open_totp_secret("master-one", "u:ada", "JBSWY3DPEHPK3PXP").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn mcp_oauth_tokens_seal_open_fail_closed_and_tolerate_legacy_plaintext() {
        let a = seal_mcp_token("master-one", "oauth-access-token").unwrap();
        let b = seal_mcp_token("master-one", "oauth-access-token").unwrap();
        assert!(a.starts_with(SEALED_PREFIX));
        assert!(!a.contains("oauth-access-token"));
        assert_ne!(a, b);
        assert_eq!(
            open_mcp_token("master-one", &a).unwrap(),
            "oauth-access-token"
        );
        assert!(open_mcp_token("master-two", &a).is_err());
        assert!(open_mcp_token("", &a).is_err());
        // Tampered ciphertext fails closed.
        let mut tampered = a.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(open_mcp_token("master-one", &String::from_utf8(tampered).unwrap()).is_err());
        // Legacy plaintext rows before encryption still read cleanly…
        assert_eq!(
            open_mcp_token("master-one", "legacy-plain-token").unwrap(),
            "legacy-plain-token"
        );
        // …but only a value that is not an encrypted-reference shape: an
        // `enc:` value with an unknown version (or a mangled prefix) is a
        // broken ciphertext, never a token to use as plaintext.
        for malformed in [
            "enc:v2.AAAA.BBBB",
            "enc:v1",
            "enc:",
            "enc:v1.only-id",
            "enc:v1.id.not-base64!!",
        ] {
            assert!(
                open_mcp_token("master-one", malformed).is_err(),
                "{malformed} must fail closed"
            );
        }
    }
}
