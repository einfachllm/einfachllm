//! TOTP second-factor enrolment and verification.
//!
//! SHA-1, 6 digits, 30-second steps with ±1 step of clock drift. Verification
//! returns the matched counter so the caller can persist it as the new
//! high-water mark — a counter at or below the mark never verifies again, so
//! a code cannot be replayed. Enrolment mints a fresh 160-bit secret and the
//! `otpauth://` URI the authenticator app scans; the secret stays inert until
//! a first valid code confirms it.

use hmac::{Hmac, Mac};
use sha1::Sha1;

const STEP_SECONDS: i64 = 30;
const DRIFT_STEPS: i64 = 1;

/// A fresh 160-bit shared secret, base32 without padding (the alphabet
/// authenticator apps expect).
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 20];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut bytes);
    }
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    // 20 bytes are a whole number of 5-bit groups: nothing is left over.
    debug_assert_eq!(bits, 0);
    out
}

/// Percent-encode a URI path segment: letters, digits and `_.-~` plus `/` pass through, every other
/// UTF-8 byte becomes `%XX`. In practice the label `einfachllm:<account>`
/// only ever encodes the `:`.
fn quote_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~' | b'/') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The `otpauth://totp/...` enrolment URI (QR payload / manual entry) —
/// with the fixed `einfachllm` issuer.
/// The secret and issuer are base32 / ASCII by construction, so the query
/// needs no encoding; only the label is quoted.
pub fn provisioning_uri(secret: &str, account: &str) -> String {
    let label = quote_label(&format!("einfachllm:{account}"));
    format!("otpauth://totp/{label}?secret={secret}&issuer=einfachllm")
}

/// Decode a base32 secret as stored (no padding, any case). Returns `None`
/// on invalid characters, interior padding, or an impossible length.
fn decode_base32(secret: &str) -> Option<Vec<u8>> {
    let upper = secret.to_ascii_uppercase();
    let body = upper.trim_end_matches('=');
    if body.contains('=') {
        return None;
    }
    // A stripped body is valid iff len % 8 is 0, 2, 4, 5 or 7.
    if !matches!(body.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in body.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        } as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The 6-digit code for `counter` under `key` (dynamic truncation).
fn code_at(key: &[u8], counter: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0F) as usize;
    let value = u32::from_be_bytes(digest[offset..offset + 4].try_into().expect("offset < 16"))
        & 0x7FFF_FFFF;
    format!("{:06}", value % 1_000_000)
}

/// The code `step_offset` steps from now, for tests that enrol and then log
/// in: `0` is the current step, `1` the next one (still inside the drift
/// window, and newer than a counter the enrolment consumed).
#[cfg(any(test, feature = "test-util"))]
pub fn code_for(secret: &str, step_offset: i64) -> Option<String> {
    let counter = jiff::Timestamp::now().as_second() / STEP_SECONDS + step_offset;
    Some(code_at(
        &decode_base32(secret)?,
        u64::try_from(counter).ok()?,
    ))
}

/// Verify `code` within the drift window; returns the matched counter
/// (persist it as the new high-water mark) or `None`. `now` is epoch
/// seconds override for tests; `None` = the current time.
pub fn verify_code(secret: &str, code: &str, last_counter: i64, now: Option<i64>) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now.unwrap_or_else(|| jiff::Timestamp::now().as_second()) / STEP_SECONDS;
    let key = decode_base32(secret)?;
    for counter in (current - DRIFT_STEPS)..=(current + DRIFT_STEPS) {
        if counter <= last_counter || counter < 0 {
            continue;
        }
        let expected = code_at(&key, counter as u64);
        use subtle::ConstantTimeEq;
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            return Some(counter);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_reference_vectors() {
        let secret = "JBSWY3DPEHPK3PXP";
        // code for counter 41152263 at t=1234567890
        assert_eq!(
            verify_code(secret, "742275", 0, Some(1234567890)),
            Some(41152263)
        );
        // drift: previous step's code still verifies
        assert_eq!(
            verify_code(secret, "709928", 0, Some(1234567890)),
            Some(41152262)
        );
        // replay: at or below the high-water mark never verifies
        assert_eq!(
            verify_code(secret, "742275", 41152263, Some(1234567890)),
            None
        );
        // counter 0 is never above a zero high-water mark
        assert_eq!(verify_code(secret, "282760", 0, Some(29)), None);
        // malformed codes
        assert_eq!(verify_code(secret, "12345", 0, Some(1234567890)), None);
        assert_eq!(verify_code(secret, "abcdef", 0, Some(1234567890)), None);
        assert_eq!(
            verify_code("!!!not-base32!!!", "742275", 0, Some(1234567890)),
            None
        );
    }

    #[test]
    fn secrets_are_32_uppercase_chars_decoding_to_20_bytes() {
        for _ in 0..10 {
            let secret = generate_secret();
            assert_eq!(secret.len(), 32, "{secret:?}");
            assert!(
                secret
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
                "{secret:?}"
            );
            assert_eq!(decode_base32(&secret).map(|key| key.len()), Some(20));
        }
        // No two draws collide.
        assert_ne!(generate_secret(), generate_secret());
    }

    #[test]
    fn enrolment_uris_match_the_gateway_byte_for_byte() {
        assert_eq!(
            provisioning_uri("JBSWY3DPEHPK3PXP", "alice"),
            "otpauth://totp/einfachllm%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=einfachllm"
        );
        assert_eq!(
            provisioning_uri("JBSWY3DPEHPK3PXP", "master"),
            "otpauth://totp/einfachllm%3Amaster?secret=JBSWY3DPEHPK3PXP&issuer=einfachllm"
        );
        // `quote(safe='/')`: the slash passes through, the space does not.
        assert_eq!(
            provisioning_uri("JBSWY3DPEHPK3PXP", "a/b c"),
            "otpauth://totp/einfachllm%3Aa/b%20c?secret=JBSWY3DPEHPK3PXP&issuer=einfachllm"
        );
    }
}
