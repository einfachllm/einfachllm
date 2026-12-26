//! WebAuthn passkey verification for admin login.
//!
//! The gateway acts as a WebAuthn Relying Party for exactly two ceremonies —
//! registering a passkey from an authenticated admin session and asserting
//! one at login. Attestation is not verified (`attestation: "none"`, the
//! industry default: the credential is trusted because an authenticated admin
//! session registered it), which keeps the parser surface to a minimal CBOR
//! subset and two COSE key types (ES256 / RS256).
//!
//! Challenges are stateless across pods, like the SSO state: the server signs
//! `purpose.user_id.challenge.issued_at` with the master key into a
//! short-lived httpOnly cookie, so the options and finish requests may hit
//! different pods. The origin and RP id are operator configuration — never
//! derived from request headers. [`WebAuthnError`] carries only safe
//! messages (the failed check, never key material or client data).
//!
//! [`CorruptError`] covers the inputs answered as a plain 500 (server-side
//! corruption, or stored bytes the decoder rejects): an undecodable stored
//! key, an off-curve point. Client-controlled malformed data (including a
//! valid non-object clientDataJSON) is always a denial, never a 500.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// 5 minutes: one ceremony, bounded replay window.
pub const CHALLENGE_MAX_AGE_SECONDS: i64 = 300;
pub const REGISTER_COOKIE: &str = "einfachllm_webauthn_reg";
pub const LOGIN_COOKIE: &str = "einfachllm_webauthn_login";
const PREFIX: &str = "v1";

/// A ceremony failed verification (bad origin, challenge, signature, …).
/// The message is safe to relay: it names the failed check, never key
/// material or client data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnError(pub String);

/// A failure answered with a 500: never rendered, only mapped to the
/// plain-text internal error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptError;

/// Either a safe denial or server-side corruption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeremonyFailure {
    Deny(WebAuthnError),
    Corrupt,
}

impl From<WebAuthnError> for CeremonyFailure {
    fn from(err: WebAuthnError) -> Self {
        CeremonyFailure::Deny(err)
    }
}

impl From<CorruptError> for CeremonyFailure {
    fn from(_: CorruptError) -> Self {
        CeremonyFailure::Corrupt
    }
}

fn deny(message: impl Into<String>) -> CeremonyFailure {
    CeremonyFailure::Deny(WebAuthnError(message.into()))
}

// --------------------------------------------------------------------------- //
// base64url (no padding), mirroring the stdlib helpers
// --------------------------------------------------------------------------- //

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode without padding (`urlsafe_b64encode(...).rstrip(b"=")`).
pub fn b64url_encode(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let mut bits: u32 = 0;
        for byte in chunk {
            bits = (bits << 8) | u32::from(*byte);
        }
        bits <<= 8 * (3 - chunk.len());
        for i in 0..chunk.len() + 1 {
            out.push(ALPHABET[((bits >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Decode unpadded base64url leniently: characters outside the urlsafe
/// alphabet are discarded before the padding check; a single leftover data
/// character is an error.
#[allow(clippy::result_unit_err)] // no detail to carry: valid or not, like a bool
pub fn b64url_decode(value: &str) -> Result<Vec<u8>, ()> {
    let clean: Vec<u8> = value
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        .collect();
    if clean.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let (chunks, rem) = clean.as_chunks::<4>();
    for chunk in chunks {
        let mut bits: u32 = 0;
        for byte in chunk {
            let sextet = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                _ => 63, // b'_': the filter above leaves nothing else
            } as u32;
            bits = (bits << 6) | sextet;
        }
        out.push((bits >> 16) as u8);
        out.push((bits >> 8) as u8);
        out.push(bits as u8);
    }
    if !rem.is_empty() {
        let mut bits: u32 = 0;
        for byte in rem {
            let sextet = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                _ => 63,
            } as u32;
            bits = (bits << 6) | sextet;
        }
        bits <<= 6 * (4 - rem.len());
        for i in 0..rem.len() - 1 {
            out.push((bits >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

// --------------------------------------------------------------------------- //
// stateless signed challenge (same construction as the SSO state cookie)
// --------------------------------------------------------------------------- //

const WEBAUTHN_CHALLENGE_HMAC_DOMAIN: &str = "einfachllm:webauthn-challenge:v1";
const WEBAUTHN_SYNTHETIC_CRED_DOMAIN: &str = "einfachllm:webauthn-synthetic-cred:v1";

fn sign(payload: &str, master: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(master.as_bytes()).expect("HMAC accepts any key length");
    mac.update(WEBAUTHN_CHALLENGE_HMAC_DOMAIN.as_bytes());
    mac.update(&[0]);
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Deterministic base64url synthetic credential ID for a username that has no
/// registered passkeys (or does not exist). Returning a plausible 1-element
/// `allowCredentials` list prevents unauthenticated username enumeration on
/// `POST /admin/login/webauthn/options` while remaining stable across retries.
pub fn synthetic_credential_id(master: &str, username: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(master.as_bytes()).expect("HMAC accepts any key length");
    mac.update(WEBAUTHN_SYNTHETIC_CRED_DOMAIN.as_bytes());
    mac.update(&[0]);
    mac.update(username.as_bytes());
    b64url_encode(&mac.finalize().into_bytes())
}

/// Fresh (cookie_value, challenge_b64url) binding a ceremony to a user.
/// `now` is an epoch-seconds override for tests; `None` = the current time.
pub fn mint_challenge(
    master: &str,
    user_id: &str,
    purpose: &str,
    now: Option<i64>,
) -> (String, String) {
    let issued_at = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
    let mut random = [0u8; 32];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut random);
    }
    let challenge = b64url_encode(&random);
    let user_b64 = b64url_encode(user_id.as_bytes());
    let payload = format!("{PREFIX}.{purpose}.{user_b64}.{challenge}.{issued_at}");
    (format!("{payload}.{}", sign(&payload, master)), challenge)
}

/// Return `(user_id, challenge)` iff the cookie is authentic, fresh, and
/// minted for `purpose`; `None` otherwise.
pub fn verify_challenge_cookie(
    cookie: &str,
    master: &str,
    purpose: &str,
    now: Option<i64>,
) -> Option<(String, String)> {
    let current = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
    let parts: Vec<&str> = cookie.split('.').collect();
    if parts.len() != 6 {
        return None;
    }
    let [prefix, cookie_purpose, user_b64, challenge, issued_str, signature] = parts[..] else {
        return None;
    };
    let payload = format!("{prefix}.{cookie_purpose}.{user_b64}.{challenge}.{issued_str}");
    if prefix != PREFIX {
        return None;
    }
    let expected = sign(&payload, master);
    {
        use subtle::ConstantTimeEq;
        if !bool::from(signature.as_bytes().ct_eq(expected.as_bytes())) {
            return None;
        }
    }
    if cookie_purpose != purpose {
        return None;
    }
    let issued_at = issued_str.parse::<i64>().ok()?;
    let user_id = String::from_utf8(b64url_decode(user_b64).ok()?).ok()?;
    if !(0..=CHALLENGE_MAX_AGE_SECONDS).contains(&(current - issued_at)) {
        return None;
    }
    Some((user_id, challenge.to_owned()))
}

// --------------------------------------------------------------------------- //
// minimal CBOR decoding (RFC 8949 subset: what attestationObject/COSE need)
// --------------------------------------------------------------------------- //

/// A decoded CBOR item. Map keys stay values (COSE labels are integers), so
/// lookups compare by value instead of hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
}

/// The decoder's failure: a wire-format message, or undecodable UTF-8
/// (handled per call site — during registration it is "malformed
/// registration response", everywhere else a 500).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CborError {
    Protocol(WebAuthnError),
    Utf8,
}

impl From<WebAuthnError> for CborError {
    fn from(err: WebAuthnError) -> Self {
        CborError::Protocol(err)
    }
}

fn cbor_uint(data: &[u8], info: u8, offset: &mut usize) -> Result<u64, CborError> {
    if info < 24 {
        return Ok(u64::from(info));
    }
    let size = match info {
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(WebAuthnError("unsupported or truncated CBOR length".to_owned()).into()),
    };
    if size > data.len().saturating_sub(*offset) {
        return Err(WebAuthnError("unsupported or truncated CBOR length".to_owned()).into());
    }
    let value = u64::from_be_bytes({
        let mut padded = [0u8; 8];
        padded[8 - size..].copy_from_slice(&data[*offset..*offset + size]);
        padded
    });
    *offset += size;
    Ok(value)
}

/// Nesting a COSE key or an attestation object never needs; deeper is a
/// crafted body, refused before the recursion can exhaust the stack.
const CBOR_MAX_DEPTH: u8 = 32;

fn cbor_decode_at(data: &[u8], offset: &mut usize) -> Result<CborValue, CborError> {
    cbor_decode_depth(data, offset, 0)
}

fn cbor_decode_depth(data: &[u8], offset: &mut usize, depth: u8) -> Result<CborValue, CborError> {
    if depth > CBOR_MAX_DEPTH {
        return Err(WebAuthnError("CBOR nested too deeply".to_owned()).into());
    }
    if *offset >= data.len() {
        return Err(WebAuthnError("truncated CBOR".to_owned()).into());
    }
    let initial = data[*offset];
    *offset += 1;
    let (major, info) = (initial >> 5, initial & 0x1F);
    match major {
        0 => {
            let value = cbor_uint(data, info, offset)?;
            u64_to_int(value).map(CborValue::Int)
        }
        1 => {
            let value = cbor_uint(data, info, offset)?;
            neg_int(value).map(CborValue::Int)
        }
        2 | 3 => {
            let length = cbor_uint(data, info, offset)?;
            let length: usize = length
                .try_into()
                .map_err(|_| WebAuthnError("truncated CBOR string".to_owned()))?;
            // An 8-byte length near `u64::MAX` would wrap `offset + length`
            // and panic on the slice below instead of denying: fail the
            // absurd length itself.
            let end = (*offset)
                .checked_add(length)
                .ok_or_else(|| WebAuthnError("unsupported or truncated CBOR length".to_owned()))?;
            if end > data.len() {
                return Err(WebAuthnError("truncated CBOR string".to_owned()).into());
            }
            let raw = data[*offset..end].to_vec();
            *offset = end;
            if major == 2 {
                Ok(CborValue::Bytes(raw))
            } else {
                String::from_utf8(raw)
                    .map(CborValue::Text)
                    .map_err(|_| CborError::Utf8)
            }
        }
        4 => {
            let length = cbor_uint(data, info, offset)?;
            let mut items = Vec::new();
            for _ in 0..length {
                items.push(cbor_decode_depth(data, offset, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let length = cbor_uint(data, info, offset)?;
            let mut out = Vec::new();
            for _ in 0..length {
                let key = cbor_decode_depth(data, offset, depth + 1)?;
                let value = cbor_decode_depth(data, offset, depth + 1)?;
                out.push((key, value));
            }
            Ok(CborValue::Map(out))
        }
        _ => Err(WebAuthnError(format!("unsupported CBOR major type {major}")).into()),
    }
}

/// Major 0: a value past `i64::MAX` cannot be a COSE label, so it fails
/// like a bad length.
fn u64_to_int(value: u64) -> Result<i64, CborError> {
    value
        .try_into()
        .map_err(|_| WebAuthnError("unsupported or truncated CBOR length".to_owned()).into())
}

/// Major 1 (`-1 - value`); underflow past `i64::MIN` fails like a bad length.
fn neg_int(value: u64) -> Result<i64, CborError> {
    if value > i64::MAX as u64 {
        return Err(WebAuthnError("unsupported or truncated CBOR length".to_owned()).into());
    }
    Ok(-1 - value as i64)
}

fn cbor_decode(data: &[u8]) -> Result<CborValue, CborError> {
    let mut offset = 0;
    cbor_decode_at(data, &mut offset)
}

/// Look a map up by integer label (COSE labels are integers).
fn map_get(map: &[(CborValue, CborValue)], label: i64) -> Option<&CborValue> {
    map.iter()
        .find(|(key, _)| *key == CborValue::Int(label))
        .map(|(_, value)| value)
}

/// The map's label-3 value for `"unsupported COSE algorithm {alg}"`: ints
/// as digits, text raw, bytes as hex, `missing` when absent.
fn alg_label(map: &[(CborValue, CborValue)]) -> String {
    match map_get(map, 3) {
        None => "missing".to_owned(),
        Some(CborValue::Int(alg)) => alg.to_string(),
        Some(CborValue::Text(alg)) => alg.clone(),
        Some(CborValue::Bytes(alg)) => format!("0x{}", hex::encode(alg)),
        Some(CborValue::Array(_)) => "array".to_owned(),
        Some(CborValue::Map(_)) => "map".to_owned(),
    }
}

// --------------------------------------------------------------------------- //
// COSE keys + signature verification
// --------------------------------------------------------------------------- //

const ES256: i64 = -7;
const RS256: i64 = -257;

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// Verify `signature` over `message` with a stored COSE public key.
fn verify_cose_signature(
    cose_key: &[(CborValue, CborValue)],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CeremonyFailure> {
    match map_get(cose_key, 3) {
        Some(CborValue::Int(ES256)) => {
            let (Some(CborValue::Bytes(x)), Some(CborValue::Bytes(y))) =
                (map_get(cose_key, -2), map_get(cose_key, -3))
            else {
                return Err(deny("malformed EC2 COSE key"));
            };
            // An off-curve stored key is corruption (a 500), not a denial.
            if x.len() != 32 || y.len() != 32 {
                return Err(CorruptError.into());
            }
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(x);
            sec1[33..65].copy_from_slice(y);
            let key =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| CorruptError)?;
            // The DER signature encoding authenticators emit.
            let signature = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| deny("signature verification failed"))?;
            use p256::ecdsa::signature::Verifier;
            key.verify(message, &signature)
                .map_err(|_| deny("signature verification failed"))?;
            Ok(())
        }
        Some(CborValue::Int(RS256)) => {
            let (Some(CborValue::Bytes(n)), Some(CborValue::Bytes(e))) =
                (map_get(cose_key, -1), map_get(cose_key, -2))
            else {
                return Err(deny("malformed RSA COSE key"));
            };
            // ring wants minimal big-endian integers and answers every
            // failure with one opaque error, so the key is checked here
            // first: an exponent no RSA key can have is a corrupt stored key
            // (a 500), a modulus outside ring's 2048–8192 bits is a denial.
            let n = strip_leading_zeros(n);
            let e = strip_leading_zeros(e);
            let exponent = match e.len() {
                1..=8 => e.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)),
                _ => return Err(CorruptError.into()),
            };
            if !(3..1 << 33).contains(&exponent) || exponent & 1 == 0 {
                return Err(CorruptError.into());
            }
            let n_bits = match n.first() {
                Some(top) => (n.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
                None => return Err(CorruptError.into()),
            };
            if !(2048..=8192).contains(&n_bits) {
                return Err(deny("unsupported RSA key size"));
            }
            ring::signature::RsaPublicKeyComponents { n, e }
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    message,
                    signature,
                )
                .map_err(|_| deny("signature verification failed"))?;
            Ok(())
        }
        _ => Err(deny(format!(
            "unsupported COSE algorithm {}",
            alg_label(cose_key)
        ))),
    }
}

// --------------------------------------------------------------------------- //
// ceremonies
// --------------------------------------------------------------------------- //

/// What registration yields for storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCredential {
    /// base64url credential id
    pub credential_id: String,
    /// base64url CBOR/COSE bytes
    pub public_key: String,
    pub sign_count: u32,
}

/// Fetch a required string field from a JSON object; anything else is a
/// malformed ceremony response.
fn field<'a>(
    obj: &'a serde_json::Value,
    response: &str,
    name: &str,
) -> Result<&'a str, WebAuthnError> {
    obj.get(name)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| WebAuthnError(format!("malformed {response} response")))
}

fn client_data_or_raise(
    raw: &[u8],
    expected_type: &str,
    challenge: &str,
    origin: &str,
) -> Result<(), CeremonyFailure> {
    let client_data: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| deny("clientDataJSON is not valid JSON"))?;
    // The browser sends an object; any other valid JSON is a malformed
    // client response (a denial), not server-side corruption.
    let Some(obj) = client_data.as_object() else {
        return Err(deny("clientDataJSON is not a JSON object"));
    };
    if obj.get("type").and_then(serde_json::Value::as_str) != Some(expected_type) {
        return Err(deny(format!(
            "unexpected clientData type (want {expected_type})"
        )));
    }
    if obj.get("challenge").and_then(serde_json::Value::as_str) != Some(challenge) {
        return Err(deny("challenge mismatch"));
    }
    if obj.get("origin").and_then(serde_json::Value::as_str) != Some(origin) {
        return Err(deny("origin mismatch"));
    }
    // `crossOrigin` (WebAuthn L2/L3) is the client's own claim that this
    // ceremony ran in a cross-origin iframe. A same-origin ceremony omits it;
    // `true` is a signal the page may not be the one we configured, so the
    // assertion is refused rather than trusted. Absent or `false` passes.
    match obj.get("crossOrigin") {
        None | Some(serde_json::Value::Bool(false)) => {}
        Some(serde_json::Value::Bool(true)) => return Err(deny("cross-origin ceremony")),
        // A non-boolean is not a clientDataJSON a browser wrote.
        Some(_) => return Err(deny("malformed clientDataJSON crossOrigin")),
    }
    Ok(())
}

/// Validate authenticatorData; returns `(sign_count, credential_id,
/// cose_key_bytes)`. The id/key are empty unless `require_attested`.
fn parse_auth_data(
    auth_data: &[u8],
    rp_id: &str,
    require_attested: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), WebAuthnError> {
    if auth_data.len() < 37 {
        return Err(WebAuthnError("authenticatorData too short".to_owned()));
    }
    {
        use subtle::ConstantTimeEq;
        if !bool::from(auth_data[..32].ct_eq(Sha256::digest(rp_id.as_bytes()).as_slice())) {
            return Err(WebAuthnError("rpIdHash mismatch".to_owned()));
        }
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        // UP: user presence
        return Err(WebAuthnError("user presence flag not set".to_owned()));
    }
    if flags & 0x04 == 0 {
        // UV: user verification (required so passkey login is true MFA)
        return Err(WebAuthnError("user verification flag not set".to_owned()));
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().expect("length checked"));
    if !require_attested {
        return Ok((sign_count, Vec::new(), Vec::new()));
    }
    if flags & 0x40 == 0 {
        // AT: attested credential data present
        return Err(WebAuthnError("no attested credential data".to_owned()));
    }
    if auth_data.len() < 55 {
        return Err(WebAuthnError(
            "attested credential data too short".to_owned(),
        ));
    }
    let cred_len = u16::from_be_bytes(auth_data[53..55].try_into().expect("length checked"));
    let cred_len = usize::from(cred_len);
    if auth_data.len() < 55 + cred_len {
        return Err(WebAuthnError("truncated credential id".to_owned()));
    }
    Ok((
        sign_count,
        auth_data[55..55 + cred_len].to_vec(),
        auth_data[55 + cred_len..].to_vec(),
    ))
}

/// Verify a `navigator.credentials.create` response and return the credential
/// to store.
pub fn verify_registration(
    response: &serde_json::Value,
    challenge: &str,
    origin: &str,
    rp_id: &str,
) -> Result<RegisteredCredential, CeremonyFailure> {
    let malformed = || deny("malformed registration response");
    let inner = response.get("response").ok_or_else(malformed)?;
    let client_data_raw =
        b64url_decode(field(inner, "registration", "clientDataJSON")?).map_err(|_| malformed())?;
    let attestation_raw = b64url_decode(field(inner, "registration", "attestationObject")?)
        .map_err(|_| malformed())?;
    let attestation = match cbor_decode(&attestation_raw) {
        Ok(value) => value,
        Err(CborError::Protocol(err)) => return Err(err.into()),
        Err(CborError::Utf8) => return Err(malformed()),
    };
    let client_data = client_data_raw;
    // clientData first: a bad origin beats a bad authData.
    client_data_or_raise(&client_data, "webauthn.create", challenge, origin)?;
    let CborValue::Map(attestation) = attestation else {
        return Err(deny("attestationObject carries no authData"));
    };
    let Some(CborValue::Bytes(auth_data)) = attestation
        .iter()
        .find(|(key, _)| *key == CborValue::Text("authData".to_owned()))
        .map(|(_, value)| value)
    else {
        return Err(deny("attestationObject carries no authData"));
    };
    let (sign_count, cred_id, cose_raw) = parse_auth_data(auth_data, rp_id, true)?;
    let cose_key = match cbor_decode(&cose_raw) {
        Ok(value) => value,
        // Wire errors keep their message, undecodable UTF-8 is a 500.
        Err(CborError::Protocol(err)) => return Err(err.into()),
        Err(CborError::Utf8) => return Err(CorruptError.into()),
    };
    match &cose_key {
        CborValue::Map(entries)
            if matches!(map_get(entries, 3), Some(CborValue::Int(ES256 | RS256))) =>
        {
            Ok(RegisteredCredential {
                credential_id: b64url_encode(&cred_id),
                public_key: b64url_encode(&cose_raw),
                sign_count,
            })
        }
        _ => Err(deny(
            "unsupported credential algorithm (want ES256 or RS256)",
        )),
    }
}

/// Verify a `navigator.credentials.get` response against the stored
/// credential; returns the new sign count.
///
/// A sign count that moves backwards while the stored one is non-zero signals
/// a cloned authenticator; authenticators that never increment report 0 and
/// are accepted.
pub fn verify_assertion(
    response: &serde_json::Value,
    challenge: &str,
    origin: &str,
    rp_id: &str,
    public_key: &str,
    stored_sign_count: i64,
) -> Result<u32, CeremonyFailure> {
    let malformed = || deny("malformed assertion response");
    let inner = response.get("response").ok_or_else(malformed)?;
    let client_data_raw =
        b64url_decode(field(inner, "assertion", "clientDataJSON")?).map_err(|_| malformed())?;
    let auth_data =
        b64url_decode(field(inner, "assertion", "authenticatorData")?).map_err(|_| malformed())?;
    let signature =
        b64url_decode(field(inner, "assertion", "signature")?).map_err(|_| malformed())?;
    client_data_or_raise(&client_data_raw, "webauthn.get", challenge, origin)?;
    let (sign_count, _, _) = parse_auth_data(&auth_data, rp_id, false)?;
    // The stored key is server-side: undecodable base64 is a 500 (only CBOR
    // wire errors and shape checks deny).
    let cose_raw = b64url_decode(public_key).map_err(|_| CorruptError)?;
    let cose_key = match cbor_decode(&cose_raw) {
        Ok(value) => value,
        Err(CborError::Protocol(err)) => return Err(err.into()),
        Err(CborError::Utf8) => return Err(CorruptError.into()),
    };
    let CborValue::Map(entries) = &cose_key else {
        return Err(deny("stored credential key is malformed"));
    };
    let mut message = auth_data;
    message.extend_from_slice(Sha256::digest(&client_data_raw).as_slice());
    verify_cose_signature(entries, &message, &signature)?;
    if (sign_count != 0 || stored_sign_count != 0) && i64::from(sign_count) <= stored_sign_count {
        return Err(deny(
            "sign count regression — possible cloned authenticator",
        ));
    }
    Ok(sign_count)
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_support {
    //! Deterministic software authenticator for unit and golden tests.
    //! Builds genuine WebAuthn registration and assertion payloads with
    //! configurable authenticatorData flags (e.g. `0x45`/`0x05` for UP+UV,
    //! `0x41`/`0x01` for UP-only) and sign counts.

    use super::{b64url_encode, CborValue, ES256};
    use p256::ecdsa::signature::Signer;
    use sha2::{Digest, Sha256};

    pub fn cbor_encode(value: &CborValue) -> Vec<u8> {
        fn head(major: u8, n: u64, out: &mut Vec<u8>) {
            if n < 24 {
                out.push(major << 5 | n as u8);
            } else if n < 256 {
                out.push(major << 5 | 24);
                out.push(n as u8);
            } else if n < 65536 {
                out.push(major << 5 | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            } else {
                out.push(major << 5 | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
        }
        fn item(value: &CborValue, out: &mut Vec<u8>) {
            match value {
                CborValue::Int(n) if *n >= 0 => head(0, *n as u64, out),
                CborValue::Int(n) => head(1, (-1 - *n) as u64, out),
                CborValue::Bytes(raw) => {
                    head(2, raw.len() as u64, out);
                    out.extend_from_slice(raw);
                }
                CborValue::Text(text) => {
                    head(3, text.len() as u64, out);
                    out.extend_from_slice(text.as_bytes());
                }
                CborValue::Array(items) => {
                    head(4, items.len() as u64, out);
                    for entry in items {
                        item(entry, out);
                    }
                }
                CborValue::Map(entries) => {
                    head(5, entries.len() as u64, out);
                    for (key, val) in entries {
                        item(key, out);
                        item(val, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        item(value, &mut out);
        out
    }

    pub struct SoftPasskey {
        signing_key: p256::ecdsa::SigningKey,
        credential_id_raw: Vec<u8>,
    }

    impl SoftPasskey {
        pub fn new(seed_byte: u8, credential_id: &[u8]) -> Self {
            let secret = [seed_byte; 32];
            let signing_key =
                p256::ecdsa::SigningKey::from_bytes(&secret.into()).expect("valid P-256 key");
            Self {
                signing_key,
                credential_id_raw: credential_id.to_vec(),
            }
        }

        pub fn credential_id_b64(&self) -> String {
            b64url_encode(&self.credential_id_raw)
        }

        pub fn cose_public_key(&self) -> Vec<u8> {
            let verifying = self.signing_key.verifying_key();
            let point = verifying.to_sec1_point(false);
            let x = point.x().expect("x").as_slice().to_vec();
            let y = point.y().expect("y").as_slice().to_vec();
            cbor_encode(&CborValue::Map(vec![
                (CborValue::Int(1), CborValue::Int(2)), // kty: EC2
                (CborValue::Int(3), CborValue::Int(ES256)),
                (CborValue::Int(-1), CborValue::Int(1)), // crv: P-256
                (CborValue::Int(-2), CborValue::Bytes(x)),
                (CborValue::Int(-3), CborValue::Bytes(y)),
            ]))
        }

        pub fn cose_public_key_b64(&self) -> String {
            b64url_encode(&self.cose_public_key())
        }

        pub fn register(
            &self,
            rp_id: &str,
            origin: &str,
            challenge: &str,
            flags: u8,
            sign_count: u32,
        ) -> serde_json::Value {
            let client_data = serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": origin,
            })
            .to_string();
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(Sha256::digest(rp_id.as_bytes()).as_slice());
            auth_data.push(flags);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
            auth_data.extend_from_slice(&(self.credential_id_raw.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(&self.credential_id_raw);
            auth_data.extend_from_slice(&self.cose_public_key());
            let attestation = cbor_encode(&CborValue::Map(vec![
                (
                    CborValue::Text("fmt".to_owned()),
                    CborValue::Text("none".to_owned()),
                ),
                (
                    CborValue::Text("attStmt".to_owned()),
                    CborValue::Map(vec![]),
                ),
                (
                    CborValue::Text("authData".to_owned()),
                    CborValue::Bytes(auth_data),
                ),
            ]));
            let id = self.credential_id_b64();
            serde_json::json!({
                "id": id,
                "rawId": id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client_data.as_bytes()),
                    "attestationObject": b64url_encode(&attestation),
                },
            })
        }

        pub fn assert(
            &self,
            rp_id: &str,
            origin: &str,
            challenge: &str,
            flags: u8,
            sign_count: u32,
        ) -> serde_json::Value {
            self.assert_with_extra(
                rp_id,
                origin,
                challenge,
                flags,
                sign_count,
                serde_json::json!({}),
            )
        }

        /// [`SoftPasskey::assert`], with extra `clientDataJSON` members (e.g.
        /// `crossOrigin`) spliced in *before* signing, so the signature still
        /// matches what the gateway verifies.
        pub fn assert_with_extra(
            &self,
            rp_id: &str,
            origin: &str,
            challenge: &str,
            flags: u8,
            sign_count: u32,
            extra: serde_json::Value,
        ) -> serde_json::Value {
            let mut client_data = serde_json::json!({
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": origin,
            });
            if let (Some(obj), Some(extra)) = (client_data.as_object_mut(), extra.as_object()) {
                for (key, value) in extra {
                    obj.insert(key.clone(), value.clone());
                }
            }
            let client_data = client_data.to_string();
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(Sha256::digest(rp_id.as_bytes()).as_slice());
            auth_data.push(flags);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            let mut message = auth_data.clone();
            message.extend_from_slice(Sha256::digest(client_data.as_bytes()).as_slice());
            let sig: p256::ecdsa::DerSignature = self.signing_key.sign(&message);
            let id = self.credential_id_b64();
            serde_json::json!({
                "id": id,
                "rawId": id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client_data.as_bytes()),
                    "authenticatorData": b64url_encode(&auth_data),
                    "signature": b64url_encode(sig.as_bytes()),
                },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{cbor_encode, SoftPasskey};
    use super::*;

    // Fixed reference vectors for cookies and UP-only (UV=0) legacy bytes.
    const MASTER: &str = "vector-master";
    const USER: &str = "alice@example.com";
    const RP_ID: &str = "example.com";
    const ORIGIN: &str = "https://example.com";
    const CHALLENGE: &str = "UlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlI";
    const ISSUED: i64 = 1_790_000_000;
    const COOKIE: &str = "v1.register.YWxpY2VAZXhhbXBsZS5jb20.UlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlI.1790000000.daef71f52a7d6fc990789a919b44b5d0df982c31f754f7857659d59712ae18cf";
    const LEGACY_COOKIE: &str = "v1.register.YWxpY2VAZXhhbXBsZS5jb20.UlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlI.1790000000.2fe6bc5c8d52dbbabf21ef7ca3379a86a9a59563b82b8ba5ad4a7104e9e1d719";

    // UP-only (flags=0x41 / 0x01, UV=0): retained to verify UV=0 rejection.
    const REG_CLIENT_DATA: &str = "eyJ0eXBlIjogIndlYmF1dGhuLmNyZWF0ZSIsICJjaGFsbGVuZ2UiOiAiVWxKU1VsSlNVbEpTVWxKU1VsSlNVbEpTVWxKU1VsSlNVbEpTVWxKU1VsSSIsICJvcmlnaW4iOiAiaHR0cHM6Ly9leGFtcGxlLmNvbSJ9";
    const REG_ATTESTATION_UP_ONLY: &str = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViYo3mm9u6vuaVeN4wRgDTidR5oL6ufLTCrE9ISVYbOGUdBAAAAAAAAAAAAAAAAAAAAAAAAAAAAFHZlY3Rvci1jcmVkZW50aWFsLTAxpQECAyYgASFYIGmpLHRd9weNEXIyLI2dsTlgQZkRVdwIo38MYmzYrGJFIlggsxpj8HTw6ZfeCQmrfcaKkAycBfVSuIJald5OkBfEvDE";
    const REG_CREDENTIAL_ID: &str = "dmVjdG9yLWNyZWRlbnRpYWwtMDE";
    const REG_PUBLIC_KEY_UP_ONLY: &str = "pQECAyYgASFYIGmpLHRd9weNEXIyLI2dsTlgQZkRVdwIo38MYmzYrGJFIlggsxpj8HTw6ZfeCQmrfcaKkAycBfVSuIJald5OkBfEvDE";

    const ASSERT_CLIENT_DATA: &str = "eyJ0eXBlIjogIndlYmF1dGhuLmdldCIsICJjaGFsbGVuZ2UiOiAiVWxKU1VsSlNVbEpTVWxKU1VsSlNVbEpTVWxKU1VsSlNVbEpTVWxKU1VsSSIsICJvcmlnaW4iOiAiaHR0cHM6Ly9leGFtcGxlLmNvbSJ9";
    const ASSERT_AUTH_DATA_UP_ONLY: &str = "o3mm9u6vuaVeN4wRgDTidR5oL6ufLTCrE9ISVYbOGUcBAAAAAQ";
    const ASSERT_SIG_UP_ONLY: &str = "MEYCIQDujE3G97ebFHAkFuOKitiJvLuJIB7hLtoG7fcjqvRyEQIhAMBM4cJuLa1FMNjpAiTpe6886MYfu4A_WYPm5mE8tJm-";

    fn passkey() -> SoftPasskey {
        SoftPasskey::new(0x42, b"vector-credential-01")
    }

    fn reg_response() -> serde_json::Value {
        // 0x45 = UP (0x01) | UV (0x04) | AT (0x40)
        passkey().register(RP_ID, ORIGIN, CHALLENGE, 0x45, 0)
    }

    fn assert_response() -> serde_json::Value {
        // 0x05 = UP (0x01) | UV (0x04)
        passkey().assert(RP_ID, ORIGIN, CHALLENGE, 0x05, 1)
    }

    fn deny_message(result: Result<impl Sized + std::fmt::Debug, CeremonyFailure>) -> String {
        match result {
            Err(CeremonyFailure::Deny(err)) => err.0,
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn b64url_round_trips_without_padding() {
        assert_eq!(b64url_encode(b""), "");
        assert_eq!(b64url_encode(&[b'R'; 32]), CHALLENGE);
        assert_eq!(b64url_decode(CHALLENGE).unwrap(), vec![b'R'; 32]);
        assert_eq!(b64url_decode("").unwrap(), b"");
    }

    #[test]
    fn b64url_decode_leniency() {
        // Non-alphabet characters are discarded, like `validate=False`.
        assert_eq!(b64url_decode("!!!").unwrap(), b"");
        assert_eq!(b64url_decode("a b\tc\nd").unwrap(), b"i\xb7\x1d");
        // One leftover data character is an error, two or three pad out.
        assert!(b64url_decode("a").is_err());
        assert_eq!(b64url_decode("ab").unwrap(), b"i");
    }

    #[test]
    fn reference_challenge_cookies_verify() {
        assert_eq!(
            verify_challenge_cookie(COOKIE, MASTER, "register", Some(ISSUED)),
            Some((USER.to_owned(), CHALLENGE.to_owned()))
        );
        assert_eq!(
            verify_challenge_cookie(LEGACY_COOKIE, MASTER, "register", Some(ISSUED)),
            None,
            "un-separated legacy signature must be rejected"
        );
        // Freshness window: the boundary second verifies, the next does not.
        assert!(verify_challenge_cookie(
            COOKIE,
            MASTER,
            "register",
            Some(ISSUED + CHALLENGE_MAX_AGE_SECONDS)
        )
        .is_some());
        assert!(verify_challenge_cookie(
            COOKIE,
            MASTER,
            "register",
            Some(ISSUED + CHALLENGE_MAX_AGE_SECONDS + 1)
        )
        .is_none());
        // Future-dated, wrong key, wrong purpose, tampered signature.
        assert_eq!(
            verify_challenge_cookie(COOKIE, MASTER, "register", Some(ISSUED - 1)),
            None
        );
        assert_eq!(
            verify_challenge_cookie(COOKIE, "other", "register", Some(ISSUED)),
            None
        );
        assert_eq!(
            verify_challenge_cookie(COOKIE, MASTER, "login", Some(ISSUED)),
            None
        );
        let mut tampered = COOKIE.to_owned();
        tampered.pop();
        tampered.push('0');
        assert_eq!(
            verify_challenge_cookie(&tampered, MASTER, "register", Some(ISSUED)),
            None
        );
        // Not six parts, bad prefix, bad timestamp.
        let bad_ts = COOKIE.replacen(".1790000000.", ".notanint.", 1);
        for bad in ["v1.register.a.b", &COOKIE.replace("v1.", "v2."), &bad_ts] {
            assert_eq!(
                verify_challenge_cookie(bad, MASTER, "register", Some(ISSUED)),
                None,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn minted_challenges_bind_user_purpose_and_window() {
        let (cookie, challenge) = mint_challenge(MASTER, USER, "login", Some(ISSUED));
        assert_eq!(b64url_decode(&challenge).unwrap().len(), 32);
        assert_eq!(
            verify_challenge_cookie(&cookie, MASTER, "login", Some(ISSUED)),
            Some((USER.to_owned(), challenge))
        );
    }

    #[test]
    fn cbor_errors_carry_the_oracle_messages() {
        let err = |data: &[u8]| {
            let CborError::Protocol(WebAuthnError(message)) = cbor_decode(data).unwrap_err() else {
                panic!("expected a protocol error")
            };
            message
        };
        assert_eq!(err(b""), "truncated CBOR");
        assert_eq!(err(b"\x18"), "unsupported or truncated CBOR length");
        assert_eq!(err(b"\x1f"), "unsupported or truncated CBOR length");
        assert_eq!(err(b"\x42\x01"), "truncated CBOR string");
        assert_eq!(err(b"\xc0"), "unsupported CBOR major type 6");
        assert_eq!(err(b"\xe0"), "unsupported CBOR major type 7");
        // Scalars round-trip, including negative ints and nested maps.
        let mut offset = 0;
        assert_eq!(
            cbor_decode_at(b"\xA1\x26\x41\x61", &mut offset).unwrap(),
            CborValue::Map(vec![(CborValue::Int(-7), CborValue::Bytes(vec![0x61]))])
        );
    }

    #[test]
    fn cbor_maximum_lengths_deny_without_panicking() {
        // `0x5B`/`0x7B` + eight `0xFF`: `offset + length` wraps `usize`
        // and would panic on the slice instead of denying.
        for initial in [0x5Bu8, 0x7B] {
            let mut wire = vec![initial];
            wire.extend_from_slice(&[0xFF; 8]);
            let CborError::Protocol(WebAuthnError(message)) = cbor_decode(&wire).unwrap_err()
            else {
                panic!("expected a protocol error")
            };
            assert_eq!(message, "unsupported or truncated CBOR length");
        }
    }

    #[test]
    fn registration_vector_verifies() {
        let pk = passkey();
        let registered = verify_registration(&reg_response(), CHALLENGE, ORIGIN, RP_ID).unwrap();
        assert_eq!(
            registered,
            RegisteredCredential {
                credential_id: REG_CREDENTIAL_ID.to_owned(),
                public_key: pk.cose_public_key_b64(),
                sign_count: 0,
            }
        );
    }

    #[test]
    fn registration_rejects_missing_uv_flag() {
        // UP-only registration (UV=0) must be rejected when UV is required.
        let up_only = passkey().register(RP_ID, ORIGIN, CHALLENGE, 0x41, 0);
        assert_eq!(
            deny_message(verify_registration(&up_only, CHALLENGE, ORIGIN, RP_ID)),
            "user verification flag not set"
        );
        // Legacy UP-only reference bytes also fail on UV.
        let legacy = serde_json::json!({
            "id": REG_CREDENTIAL_ID,
            "type": "public-key",
            "response": {
                "clientDataJSON": REG_CLIENT_DATA,
                "attestationObject": REG_ATTESTATION_UP_ONLY,
            },
        });
        assert_eq!(
            deny_message(verify_registration(&legacy, CHALLENGE, ORIGIN, RP_ID)),
            "user verification flag not set"
        );
    }

    #[test]
    fn registration_rejects_bad_vectors() {
        assert_eq!(
            deny_message(verify_registration(
                &reg_response(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ORIGIN,
                RP_ID
            )),
            "challenge mismatch"
        );
        assert_eq!(
            deny_message(verify_registration(
                &reg_response(),
                CHALLENGE,
                "https://evil.example",
                RP_ID
            )),
            "origin mismatch"
        );
        // Malformed envelopes (missing fields, bad base64, no authData).
        let mut missing = reg_response();
        missing.as_object_mut().unwrap().remove("response");
        assert_eq!(
            deny_message(verify_registration(&missing, CHALLENGE, ORIGIN, RP_ID)),
            "malformed registration response"
        );
        let mut bad_b64 = reg_response();
        bad_b64["response"]["clientDataJSON"] = serde_json::json!("a");
        assert_eq!(
            deny_message(verify_registration(&bad_b64, CHALLENGE, ORIGIN, RP_ID)),
            "malformed registration response"
        );
        // A truncated attestation keeps its wire message.
        let mut truncated = reg_response();
        let att = truncated["response"]["attestationObject"]
            .as_str()
            .unwrap()
            .to_owned();
        truncated["response"]["attestationObject"] = serde_json::json!(&att[..att.len() - 4]);
        assert_eq!(
            deny_message(verify_registration(&truncated, CHALLENGE, ORIGIN, RP_ID)),
            "truncated CBOR string"
        );
        // An attestation map without authData.
        let client_data_b64 = reg_response()["response"]["clientDataJSON"]
            .as_str()
            .unwrap()
            .to_owned();
        let no_auth = serde_json::json!({
            "response": {
                "clientDataJSON": client_data_b64,
                "attestationObject": b64url_encode(&cbor_like_map_without_auth()),
            },
        });
        assert_eq!(
            deny_message(verify_registration(&no_auth, CHALLENGE, ORIGIN, RP_ID)),
            "attestationObject carries no authData"
        );
        // A COSE key with an unknown algorithm.
        let bad_alg = serde_json::json!({
            "response": {
                "clientDataJSON": client_data_b64,
                "attestationObject": attestation_with_cose(
                    &cbor_encode(&CborValue::Map(vec![
                        (CborValue::Int(1), CborValue::Int(2)),
                        (CborValue::Int(3), CborValue::Int(-8)),
                    ]))
                ),
            },
        });
        assert_eq!(
            deny_message(verify_registration(&bad_alg, CHALLENGE, ORIGIN, RP_ID)),
            "unsupported credential algorithm (want ES256 or RS256)"
        );
    }

    #[test]
    fn assertion_vectors_verify() {
        let pk = passkey();
        // ES256 (DER-encoded) with UV=1.
        assert_eq!(
            verify_assertion(
                &assert_response(),
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &pk.cose_public_key_b64(),
                0
            ),
            Ok(1)
        );
        // RS256 with UV=1, signed by a fixed test-only key (PKCS#1 DER):
        // ring verifies RSA but cannot generate keys.
        const RSA_TEST_KEY: [&str; 21] = [
            "MIIEowIBAAKCAQEA2voMbkenjzjR11NlRhl7xbxLL3IgwhjVcs9gKJtNtjUdTiUojIPECB77kFJ5",
            "vc7AbDbpHhUgFoySPDUXc2bbk_dkHWLQ1LoY-fHcSY02Z2jMU75nBMU8FcVavjnfQ1dTqS0QbEVB",
            "65ZSQnW9H26ZclbYGiyBy4qOFim4riKsq_-ZYpE1ii_loo-zJJzJQFtATCPZYCwPe2FF6rowqTcd",
            "pFIK615CsPA5LWiSCSSBUd3qphSVpMyn_WLbFwZVz8DXJKpAd8_Dk-CEUsnPCSmpx9A2VW5geOW8",
            "nmGs0itlf6_yC86fEjRqigQsYp20LflBvCw4ADLFPmzyAsO_vPXxwQIDAQABAoIBADRRTasDf6se",
            "XjRd_nJTIFlL9YKud9kn6cd2eHj7MgP4iLnk8t0vliSCkoQW0HNi9GJmdCf10CbTCxVLcgDmcEvX",
            "7Zl_xHkuxUziVklUbc0jIr5XXXGsVgC1mEqetRL3yEtBMw1LNsa8sYajbr4VxJ-m1Bbcz138CpqM",
            "-UzRiAPHqoqhfzJ4JprBZQh0beIn5a1CMAmn8Ka69qetW6r9E4Uk3EHCwmXmX6MfnfMVZDHRhcqm",
            "wIWEkmnANOrwRp1veO83ggpDSZIyEHLhquDHBczJ9i5YBBZXFtaQSEYMTlDlDasDsioB6MDGb8nW",
            "1iodCwDHZPYhSdtXDEevJtRu_-ECgYEA8bsJC0x-49PHUcBZmaTx2lFedbXg973gkdcR6jCr45HC",
            "f5eXMOCa3Fd4tzy-NjzzGfWZk7U8KwZKbbK-mNNIo2o7He1bkj2udkU6rbD0EDNgoYh-oQ6nsu9l",
            "JBp3k-Z1UDw3M7mVo9_pl697J8tSQdUSJqdeIeQ2XCJWLulPJ80CgYEA5-cp1NT3puPO5Bd-fw5R",
            "wn-paRiFlguYF90MxRNUFo7PewAVnB6aItYDt9Tx3TnnhNuRnbWJ4lOfj6Q4R2fRmEyGl5tWaB2q",
            "PuPEmNG4YuCpNrAgIpXHMMwR-IrlOIxCA0kLtc53S8VKNsisX9V4pZ-2qs-WzftF_iygNT5qlcUC",
            "gYAXMlyW0ftnP35kEPJINTTkP2SyJQb2nyj6tcnJUGxeRTGF7vUaQqN5u4chBlo2eDjX5-KZ8w1Y",
            "D51602lI3xWcYOhVYd6ktPiV7uTHoDB7kYKXXbLRH8fl-uUYxtVswvPFBFJDy25ZsHYJEVTfJ7q4",
            "CItaXDtDQ1QYGU9t5wOqjQKBgQDkK3vrHse0evx7S-p4VLx5JGapMyls4md5Q1NnLIdV0pmuKf0Z",
            "KLr7f5sU6v42btyuyeLSS2YpO6IJEMkW6L0-njznOj2gH1_8lNpAikhjcSzM1CoqHThpeMBNzUuP",
            "geEJnntZHJYgBTPqBzQi7sTQIP73vVxhutO5LGtNN-ZjCQKBgAv2xg2LHPjE_mtUwe7ctZMD9lc6",
            "iSZtODB6yVBhnpYMmQRKmJLeN00tkRH0UIFSTffU5DPwrg6pJV8-8qCYGEOfEokVQxOkL3vUk5JX",
            "hEJzhWTLwsPstN7ycUGO0Tutnk8h5zJi9PAYK25fHbiVa2kOpMassEUCLjoHEX3e4tAD",
        ];
        let rsa_der = b64url_decode(&RSA_TEST_KEY.concat()).unwrap();
        let rsa_priv = ring::rsa::KeyPair::from_der(&rsa_der).unwrap();
        let rsa_cose_for = |n: &[u8], e: &[u8]| {
            b64url_encode(&cbor_encode(&CborValue::Map(vec![
                (CborValue::Int(1), CborValue::Int(3)), // kty: RSA
                (CborValue::Int(3), CborValue::Int(RS256)),
                (CborValue::Int(-1), CborValue::Bytes(n.to_vec())),
                (CborValue::Int(-2), CborValue::Bytes(e.to_vec())),
            ])))
        };
        let ring::rsa::PublicKeyComponents::<Vec<u8>> { n: rsa_n, e: rsa_e } =
            rsa_priv.public().into();
        let rsa_cose = rsa_cose_for(&rsa_n, &rsa_e);
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": CHALLENGE,
            "origin": ORIGIN,
        })
        .to_string();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(Sha256::digest(RP_ID.as_bytes()).as_slice());
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        let mut msg = auth_data.clone();
        msg.extend_from_slice(Sha256::digest(client_data.as_bytes()).as_slice());
        let mut sig = vec![0u8; rsa_priv.public().modulus_len()];
        rsa_priv
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                &msg,
                &mut sig,
            )
            .unwrap();
        let rsa_assert_with = |sig: &[u8]| {
            serde_json::json!({
                "id": REG_CREDENTIAL_ID,
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client_data.as_bytes()),
                    "authenticatorData": b64url_encode(&auth_data),
                    "signature": b64url_encode(sig),
                },
            })
        };
        let rsa_assert = rsa_assert_with(&sig);
        assert_eq!(
            verify_assertion(&rsa_assert, CHALLENGE, ORIGIN, RP_ID, &rsa_cose, 0),
            Ok(1)
        );
        // A modulus stored with a sign-padding zero byte is the same key.
        let padded_n = [&[0u8][..], &rsa_n].concat();
        assert_eq!(
            verify_assertion(
                &rsa_assert,
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &rsa_cose_for(&padded_n, &rsa_e),
                0
            ),
            Ok(1)
        );
        // A tampered signature is a denial.
        let mut bad_sig = sig.clone();
        bad_sig[10] ^= 0x01;
        assert_eq!(
            deny_message(verify_assertion(
                &rsa_assert_with(&bad_sig),
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &rsa_cose,
                0
            )),
            "signature verification failed"
        );
        // A modulus under 2048 bits is refused before any verification.
        assert_eq!(
            deny_message(verify_assertion(
                &rsa_assert,
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &rsa_cose_for(&[0xC1; 128], &rsa_e),
                0
            )),
            "unsupported RSA key size"
        );
        // An exponent no RSA key can have is a corrupt stored key.
        for e in [&[0x02][..], &[0x01], &[], &[0x02, 0x00, 0x00, 0x00, 0x01]] {
            assert_eq!(
                verify_assertion(
                    &rsa_assert,
                    CHALLENGE,
                    ORIGIN,
                    RP_ID,
                    &rsa_cose_for(&rsa_n, e),
                    0
                ),
                Err(CeremonyFailure::Corrupt),
                "exponent {e:?}"
            );
        }
    }

    #[test]
    fn assertion_rejects_missing_uv_and_sign_count_regression_to_zero() {
        let pk = passkey();
        let pub_b64 = pk.cose_public_key_b64();

        // UP-only (UV=0) assertion is rejected.
        let up_only = pk.assert(RP_ID, ORIGIN, CHALLENGE, 0x01, 1);
        assert_eq!(
            deny_message(verify_assertion(
                &up_only, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0
            )),
            "user verification flag not set"
        );
        // Legacy UP-only reference bytes also fail on UV.
        let legacy = serde_json::json!({
            "id": REG_CREDENTIAL_ID,
            "type": "public-key",
            "response": {
                "clientDataJSON": ASSERT_CLIENT_DATA,
                "authenticatorData": ASSERT_AUTH_DATA_UP_ONLY,
                "signature": ASSERT_SIG_UP_ONLY,
            },
        });
        assert!(
            verify_assertion(&legacy, CHALLENGE, ORIGIN, RP_ID, REG_PUBLIC_KEY_UP_ONLY, 0).is_err()
        );

        // Non-incrementing authenticator (0 -> 0) stays accepted.
        let count_zero = pk.assert(RP_ID, ORIGIN, CHALLENGE, 0x05, 0);
        assert_eq!(
            verify_assertion(&count_zero, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0),
            Ok(0)
        );
        // Regression from non-zero stored count back to 0 must be rejected (H-5).
        assert_eq!(
            deny_message(verify_assertion(
                &count_zero,
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &pub_b64,
                5
            )),
            "sign count regression — possible cloned authenticator"
        );
        // Equal or lower non-zero counts are rejected; strictly higher succeeds.
        let count_five = pk.assert(RP_ID, ORIGIN, CHALLENGE, 0x05, 5);
        assert_eq!(
            deny_message(verify_assertion(
                &count_five,
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &pub_b64,
                5
            )),
            "sign count regression — possible cloned authenticator"
        );
        let count_six = pk.assert(RP_ID, ORIGIN, CHALLENGE, 0x05, 6);
        assert_eq!(
            verify_assertion(&count_six, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 5),
            Ok(6)
        );
    }

    #[test]
    fn assertion_rejects_bad_vectors() {
        let pub_b64 = passkey().cose_public_key_b64();
        // Stale challenge, phishing origin, cloned counter.
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ORIGIN,
                RP_ID,
                &pub_b64,
                0
            )),
            "challenge mismatch"
        );
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                CHALLENGE,
                "https://evil.example",
                RP_ID,
                &pub_b64,
                0
            )),
            "origin mismatch"
        );
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &pub_b64,
                1
            )),
            "sign count regression — possible cloned authenticator"
        );
        // A cross-origin ceremony (`crossOrigin: true` in clientDataJSON) is
        // refused even with a matching origin: the page is not ours to vouch
        // for. Absent and `false` are same-origin and pass.
        let crossed = passkey().assert_with_extra(
            RP_ID,
            ORIGIN,
            CHALLENGE,
            0x05,
            1,
            serde_json::json!({"crossOrigin": true}),
        );
        assert_eq!(
            deny_message(verify_assertion(
                &crossed, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0
            )),
            "cross-origin ceremony"
        );
        let explicit_same_origin = passkey().assert_with_extra(
            RP_ID,
            ORIGIN,
            CHALLENGE,
            0x05,
            1,
            serde_json::json!({"crossOrigin": false}),
        );
        assert_eq!(
            verify_assertion(&explicit_same_origin, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0),
            Ok(1)
        );
        // A non-boolean is not something a browser wrote.
        let malformed = passkey().assert_with_extra(
            RP_ID,
            ORIGIN,
            CHALLENGE,
            0x05,
            1,
            serde_json::json!({"crossOrigin": "yes"}),
        );
        assert_eq!(
            deny_message(verify_assertion(
                &malformed, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0
            )),
            "malformed clientDataJSON crossOrigin"
        );
        // A zero stored count accepts any count (platform authenticators).
        assert_eq!(
            verify_assertion(&assert_response(), CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0),
            Ok(1)
        );
        // Forged signature over the same bytes.
        let mut forged = assert_response();
        let mut sig_bytes =
            b64url_decode(forged["response"]["signature"].as_str().unwrap()).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0xff;
        forged["response"]["signature"] = serde_json::json!(b64url_encode(&sig_bytes));
        assert_eq!(
            deny_message(verify_assertion(
                &forged, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0
            )),
            "signature verification failed"
        );
        // Malformed envelope and rpId mismatch.
        let mut missing = assert_response();
        missing.as_object_mut().unwrap().remove("response");
        assert_eq!(
            deny_message(verify_assertion(
                &missing, CHALLENGE, ORIGIN, RP_ID, &pub_b64, 0
            )),
            "malformed assertion response"
        );
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                CHALLENGE,
                ORIGIN,
                "other.example",
                &pub_b64,
                0
            )),
            "rpIdHash mismatch"
        );
        // An unknown COSE algorithm names itself.
        let cose_other = b64url_encode(&cbor_encode(&CborValue::Map(vec![(
            CborValue::Int(3),
            CborValue::Int(-8),
        )])));
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &cose_other,
                0
            )),
            "unsupported COSE algorithm -8"
        );
        // A non-map stored key.
        let cose_array = b64url_encode(&cbor_encode(&CborValue::Array(vec![])));
        assert_eq!(
            deny_message(verify_assertion(
                &assert_response(),
                CHALLENGE,
                ORIGIN,
                RP_ID,
                &cose_array,
                0
            )),
            "stored credential key is malformed"
        );
    }

    fn cbor_like_map_without_auth() -> Vec<u8> {
        cbor_encode(&CborValue::Map(vec![(
            CborValue::Text("fmt".to_owned()),
            CborValue::Text("none".to_owned()),
        )]))
    }

    fn attestation_with_cose(cose: &[u8]) -> String {
        let auth_data = b64url_decode(ASSERT_AUTH_DATA_UP_ONLY).unwrap();
        // Registration authData: UP|UV|AT flags, credential id, then the key.
        let mut reg_auth = Vec::from(&auth_data[..37]);
        reg_auth[32] = 0x45;
        reg_auth.extend_from_slice(&[0u8; 16]);
        let cred_id = b64url_decode(REG_CREDENTIAL_ID).unwrap();
        reg_auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        reg_auth.extend_from_slice(&cred_id);
        reg_auth.extend_from_slice(cose);
        b64url_encode(&cbor_encode(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".to_owned()),
                CborValue::Text("none".to_owned()),
            ),
            (
                CborValue::Text("attStmt".to_owned()),
                CborValue::Map(vec![]),
            ),
            (
                CborValue::Text("authData".to_owned()),
                CborValue::Bytes(reg_auth),
            ),
        ])))
    }

    #[test]
    fn cbor_nesting_is_bounded() {
        // `0x81` = array of one; 40 of them nest past CBOR_MAX_DEPTH.
        let deep = vec![0x81u8; 40];
        let err = cbor_decode(&deep).unwrap_err();
        assert_eq!(
            err,
            CborError::Protocol(WebAuthnError("CBOR nested too deeply".into()))
        );
        // Right at the limit still decodes (…with a trailing `0x80` empty array).
        let mut ok = vec![0x81u8; usize::from(CBOR_MAX_DEPTH)];
        ok.push(0x80);
        assert!(cbor_decode(&ok).is_ok());
    }

    #[test]
    fn hmac_domains_are_separated_across_cookie_types() {
        let payload = "v1.login.dXNlcg.chal.1000";
        let webauthn_sig = sign(payload, "master");
        let oidc_sig = crate::oidc::hmac_hex_domain("einfachllm:oidc-state:v1", payload, "master");
        let mcp_sig =
            crate::oidc::hmac_hex_domain("einfachllm:mcp-oauth-state:v1", payload, "master");
        assert_ne!(webauthn_sig, oidc_sig);
        assert_ne!(webauthn_sig, mcp_sig);
        assert_ne!(oidc_sig, mcp_sig);
        // A cookie signed under the OIDC domain must not verify as a WebAuthn challenge.
        let forged = format!("{payload}.{oidc_sig}");
        assert!(verify_challenge_cookie(&forged, "master", "login", Some(1000)).is_none());
    }

    #[test]
    fn synthetic_credential_id_is_deterministic_and_distinct_per_user() {
        let a1 = synthetic_credential_id("master", "alice");
        let a2 = synthetic_credential_id("master", "alice");
        let b = synthetic_credential_id("master", "bob");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_eq!(b64url_decode(&a1).unwrap().len(), 32);
    }

    #[test]
    fn non_object_client_data_is_a_denial_not_corruption() {
        for raw in [b"[]".as_slice(), b"null", b"123", br#""text""#] {
            match client_data_or_raise(raw, "webauthn.get", CHALLENGE, ORIGIN) {
                Err(CeremonyFailure::Deny(err)) => {
                    assert_eq!(err.0, "clientDataJSON is not a JSON object")
                }
                other => panic!("{raw:?}: expected denial, got {other:?}"),
            }
        }
    }
}
