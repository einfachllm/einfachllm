//! OIDC SSO plumbing.
//!
//! The authorization-code flow needs three values to survive the round trip
//! to the IdP: `state` (CSRF binding), `nonce` (ID-token replay binding) and
//! the PKCE `verifier`. There is no server-side session store (multi-pod,
//! stateless), so they travel in a short-lived cookie signed exactly like
//! the admin session: HMAC-SHA256 keyed by the master key.
//!
//! Cookie format: `v1.<state>.<nonce>.<verifier>.<issued_at>.<hex_hmac>`.
//!
//! The ID token is verified (signature via JWKS, iss, aud, exp, nonce)
//! before any claim is read; group→team mappings come from the database
//! (`sso_groups`), never from client-controlled input or the routing
//! snapshot. Security decisions derive only from the DB and the snapshot.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::SsoSnapshot;
use crate::sso_groups::GroupMapping;

/// 10 minutes: enough for a login form + MFA prompt, short enough to bound
/// replay.
pub const MAX_AGE_SECONDS: i64 = 600;
/// The state cookie name.
pub const STATE_COOKIE: &str = "einfachllm_sso_state";
const PREFIX: &str = "v1";

/// Discovery + JWKS re-fetch interval. Key
/// rotations are additionally handled by an immediate one-shot refetch when
/// a token names an unknown kid.
const CACHE_TTL: Duration = Duration::from_secs(3600);

/// A coarse, safe-to-surface OIDC failure (`oidc.OidcError`): the short slug
/// is what `?sso_error=` and the audit target carry, never token contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcError {
    pub code: String,
    pub detail: String,
}

impl OidcError {
    pub fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// The round-trip values a fresh authorization request mints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoState {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

const OIDC_STATE_HMAC_DOMAIN: &str = "einfachllm:oidc-state:v1";

/// Domain-separated HMAC-SHA256 of `payload` under the master key, hex-encoded.
/// Every stateless cookie type supplies its own domain string so a signature
/// minted for one flow cannot cross-verify under another.
pub fn hmac_hex_domain(domain: &str, payload: &str, master: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(master.as_bytes()).expect("HMAC accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn sign(payload: &str, master: &str) -> String {
    hmac_hex_domain(OIDC_STATE_HMAC_DOMAIN, payload, master)
}

/// `secrets.token_urlsafe(nbytes)`: url-safe base64 without padding over
/// `nbytes` of CSPRNG output — the same helper the key material uses.
use crate::keys::token_urlsafe;

/// S256 code challenge for a PKCE verifier (RFC 7636 §4.2).
pub fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Fresh (cookie_value, SsoState) for a new authorization request (`now`:
/// epoch seconds override for tests; `None` = the current time).
pub fn mint_state(master: &str, now: Option<i64>) -> (String, SsoState) {
    let issued_at = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
    // RFC 7636: the verifier must be 43..128 chars; token_urlsafe(48) → 64.
    let st = SsoState {
        state: token_urlsafe(24),
        nonce: token_urlsafe(24),
        verifier: token_urlsafe(48),
    };
    let payload = format!(
        "{PREFIX}.{}.{}.{}.{issued_at}",
        st.state, st.nonce, st.verifier
    );
    (format!("{payload}.{}", sign(&payload, master)), st)
}

/// Return the SsoState iff the cookie is authentic, fresh, and matches the
/// callback's `state` query parameter; `None` otherwise.
pub fn verify_state(
    cookie: &str,
    master: &str,
    state_param: &str,
    now: Option<i64>,
) -> Option<SsoState> {
    use subtle::ConstantTimeEq;
    let current = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
    let parts: Vec<&str> = cookie.split('.').collect();
    if parts.len() != 6 {
        return None;
    }
    let [prefix, state, nonce, verifier, issued_str, signature] = parts.as_slice() else {
        return None;
    };
    if *prefix != PREFIX {
        return None;
    }
    let payload = format!("{prefix}.{state}.{nonce}.{verifier}.{issued_str}");
    let expected = sign(&payload, master);
    if signature.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    let Ok(issued_at) = issued_str.parse::<i64>() else {
        return None;
    };
    if !(0..=MAX_AGE_SECONDS).contains(&(current - issued_at)) {
        return None;
    }
    if state.as_bytes().ct_eq(state_param.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    Some(SsoState {
        state: state.to_string(),
        nonce: nonce.to_string(),
        verifier: verifier.to_string(),
    })
}

/// The discovery document, cached ~1h.
#[derive(Debug, Clone)]
pub struct Discovery {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: Option<String>,
}

#[derive(Default)]
struct CacheInner {
    discovery: Option<Discovery>,
    jwks: Option<serde_json::Value>,
    fetched_at: Option<Instant>,
    /// The `sso.issuer` the cached endpoints were fetched from. A hot
    /// reload that changes the issuer must not keep redirecting to and
    /// redeeming codes at the old IdP, so an entry keyed by any other
    /// issuer is discarded. `client_id` needs no key: it never feeds the
    /// cached discovery/JWKS documents — it is read live from the
    /// snapshot for the authorize redirect, the code exchange, and the
    /// audience check.
    issuer: Option<String>,
}

impl CacheInner {
    fn update(&mut self, issuer: &str, discovery: Discovery, jwks: serde_json::Value) {
        self.issuer = Some(issuer.to_owned());
        self.discovery = Some(discovery);
        self.jwks = Some(jwks);
        self.fetched_at = Some(Instant::now());
    }
}

/// Per-pod TTL cache for the discovery document and JWKS
/// (`oidc.OidcCache`).
#[derive(Default)]
pub struct OidcCache {
    inner: Mutex<CacheInner>,
}

impl OidcCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop the cached documents: a reload may have changed the issuer.
    pub fn clear(&self) {
        *self.inner.lock().expect("oidc cache lock") = CacheInner::default();
    }

    fn fresh(&self, issuer: &str) -> Option<Discovery> {
        let inner = self.inner.lock().expect("oidc cache lock");
        match (&inner.discovery, inner.fetched_at) {
            (Some(discovery), Some(fetched_at))
                if fetched_at.elapsed() < CACHE_TTL && inner.issuer.as_deref() == Some(issuer) =>
            {
                Some(discovery.clone())
            }
            _ => None,
        }
    }
}

async fn get_json(
    client: &reqwest::Client,
    url: &str,
    what: &str,
) -> Result<serde_json::Value, OidcError> {
    let resp =
        client.get(url).send().await.map_err(|e| {
            OidcError::new("idp_unreachable", format!("failed to fetch {what}: {e}"))
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(OidcError::new(
            "idp_unreachable",
            format!("{what} returned HTTP {}", status.as_u16()),
        ));
    }
    let data: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| OidcError::new("idp_invalid", format!("{what} is not valid JSON")))?;
    if !data.is_object() {
        return Err(OidcError::new(
            "idp_invalid",
            format!("{what} is not a JSON object"),
        ));
    }
    Ok(data)
}

fn discovery_endpoint(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Whether a discovery document's `end_session_endpoint` may be used as a
/// browser redirect target.
///
/// The endpoint is the IdP's own claim, but the browser follows it verbatim
/// (with our `id_token_hint` appended), so it has to be as trustworthy as the
/// issuer we configured: `https`, or `http` only when the operator's issuer is
/// itself `http` (loopback dev setups). Anything else — `javascript:`, a
/// scheme-relative or relative value, a cleartext endpoint behind an https
/// issuer — is dropped: the logout then skips the IdP hop and still clears
/// the local session, which is the safe failure.
pub(crate) fn safe_end_session_url(endpoint: &str, issuer: &str) -> bool {
    let Ok(parsed) = url::Url::parse(endpoint) else {
        return false;
    };
    match parsed.scheme() {
        "https" => true,
        "http" => issuer.starts_with("http://"),
        _ => false,
    }
}

/// The discovery document (cached ~1h). Also primes the JWKS cache.
pub async fn load_provider(
    client: &reqwest::Client,
    sso: &SsoSnapshot,
    cache: &OidcCache,
) -> Result<Discovery, OidcError> {
    if let Some(discovery) = cache.fresh(&sso.issuer) {
        return Ok(discovery);
    }
    let document = get_json(
        client,
        &discovery_endpoint(&sso.issuer),
        "OIDC discovery document",
    )
    .await?;
    // The discovery document must name the issuer we fetched it from:
    // OIDC Discovery §4.3 makes `issuer` mandatory, and a document served
    // under one URL that claims another issuer is either a
    // misconfiguration or a mix-up — refusing it keeps the endpoints and
    // the JWKS we are about to cache tied to the operator's configured
    // issuer, never to whatever document was served.
    let discovered_issuer = document.get("issuer").and_then(serde_json::Value::as_str);
    if discovered_issuer != Some(sso.issuer.as_str()) {
        return Err(OidcError::new(
            "idp_invalid",
            format!(
                "discovery document issuer {} does not match the configured issuer {}",
                discovered_issuer.map_or_else(|| "(missing)".to_owned(), crate::textfmt::quote),
                crate::textfmt::quote(&sso.issuer),
            ),
        ));
    }
    let get_str = |name: &str| {
        document
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let (Some(authorization_endpoint), Some(token_endpoint), Some(jwks_uri)) = (
        get_str("authorization_endpoint"),
        get_str("token_endpoint"),
        get_str("jwks_uri"),
    ) else {
        let missing = ["authorization_endpoint", "token_endpoint", "jwks_uri"]
            .into_iter()
            .find(|name| get_str(name).is_none())
            .unwrap_or("authorization_endpoint");
        return Err(OidcError::new(
            "idp_invalid",
            format!("discovery document lacks {missing}"),
        ));
    };
    if !safe_end_session_url(&authorization_endpoint, &sso.issuer) {
        return Err(OidcError::new(
            "idp_invalid",
            "discovery document has an unsafe authorization_endpoint",
        ));
    }
    let end_session_endpoint =
        get_str("end_session_endpoint").filter(|url| safe_end_session_url(url, &sso.issuer));
    let jwks = get_json(client, &jwks_uri, "JWKS document").await?;
    let discovery = Discovery {
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        end_session_endpoint,
    };
    cache
        .inner
        .lock()
        .expect("oidc cache lock")
        .update(&sso.issuer, discovery.clone(), jwks);
    Ok(discovery)
}

/// The exact algorithm allowlist — EdDSA excluded.
pub(crate) fn allowed_algorithm(name: &str) -> Option<jsonwebtoken::Algorithm> {
    use jsonwebtoken::Algorithm;
    match name {
        "RS256" => Some(Algorithm::RS256),
        "RS384" => Some(Algorithm::RS384),
        "RS512" => Some(Algorithm::RS512),
        "ES256" => Some(Algorithm::ES256),
        "ES384" => Some(Algorithm::ES384),
        _ => None,
    }
}

/// The JWA name of an allowlisted algorithm (the inverse of
/// [`allowed_algorithm`], used to match a JWK's `alg`).
fn alg_name(alg: jsonwebtoken::Algorithm) -> &'static str {
    use jsonwebtoken::Algorithm;
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        // `allowed_algorithm` admits nothing else; keep a total function so
        // a future addition fails closed at key selection, not here.
        _ => "",
    }
}

/// Encode authorization-redirect / logout query pairs as
/// `application/x-www-form-urlencoded` (space becomes `+`).
pub fn encode_query(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

/// The first value for `name` in an `application/x-www-form-urlencoded`
/// query string.
pub fn query_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}
/// The token's unverified header: its `kid` (for key lookup) and `alg`.
fn unverified_header(token: &str) -> Result<(Option<String>, Option<String>), OidcError> {
    let malformed = || OidcError::new("token_invalid", "malformed ID token");
    let segment = token.split('.').next().ok_or_else(malformed)?;
    let bytes = URL_SAFE_NO_PAD.decode(segment).map_err(|_| malformed())?;
    let header: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    Ok((
        header
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        header
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    ))
}

/// The token's `kid` for the rotation-miss detail (log-only, the code is
/// surfaced).
fn repr_kid(kid: Option<&str>) -> String {
    match kid {
        Some(kid) => crate::textfmt::quote(kid),
        None => "(none)".to_owned(),
    }
}

/// Build the verification key from a JWK (`kty` RSA / EC). Malformed and
/// unsupported key types yield `None`, which callers treat as "not found".
pub(crate) fn decoding_key(entry: &serde_json::Value) -> Option<jsonwebtoken::DecodingKey> {
    let kty = entry.get("kty")?.as_str()?;
    match kty {
        "RSA" => {
            let (n, e) = (entry.get("n")?.as_str()?, entry.get("e")?.as_str()?);
            jsonwebtoken::DecodingKey::from_rsa_components(n, e).ok()
        }
        "EC" => {
            let (x, y) = (entry.get("x")?.as_str()?, entry.get("y")?.as_str()?);
            jsonwebtoken::DecodingKey::from_ec_components(x, y).ok()
        }
        _ => None,
    }
}

/// The one refusal a key lookup can end in (`token_invalid`, log-only detail).
fn no_key(kid: Option<&str>) -> OidcError {
    OidcError::new(
        "token_invalid",
        format!("no JWKS key for kid {}", repr_kid(kid)),
    )
}

/// Whether a JWKS entry may verify a signature made with `alg` under `kid`.
///
/// RFC 7517: an absent `use` places no restriction, and `"sig"` is the only
/// value that names signature verification — `"enc"`, or a value of the
/// wrong type, is never a verification key. An absent `alg` is likewise
/// unrestricted; when present it must be the token's algorithm, so a key set
/// that lists one key per algorithm cannot be used to make a token verified
/// under an algorithm the IdP did not pair with that key.
fn signing_use(entry: &serde_json::Value, kid: Option<&str>, alg: &str) -> bool {
    if entry.get("kid").and_then(serde_json::Value::as_str) != kid {
        return false;
    }
    match entry.get("use") {
        None => {}
        Some(serde_json::Value::String(use_)) if use_ == "sig" => {}
        Some(_) => return false,
    }
    match entry.get("alg") {
        None => {}
        Some(serde_json::Value::String(jwk_alg)) if jwk_alg == alg => {}
        Some(_) => return false,
    }
    true
}

/// The outcome of looking a token's `kid` up in a JWKS document.
enum KeyLookup {
    /// The entry verifies this signature.
    Found(jsonwebtoken::DecodingKey),
    /// The `kid` is present but its JWK refuses this use: it is an
    /// encryption key, or it declares another algorithm. Definitive — a
    /// rotation refetch cannot change what the IdP said this key is for, so
    /// an unusable key must never cost a network round trip (nor, worse,
    /// get a second chance against a freshly fetched document).
    Unusable,
    /// No entry carries the `kid` (or the entry is malformed): possibly a
    /// rotation, so the caller may refetch once.
    Absent,
}

/// Look `kid` up in `jwks` for a signature made with `alg`.
fn select_key(jwks: Option<&serde_json::Value>, kid: Option<&str>, alg: &str) -> KeyLookup {
    let Some(keys) = jwks
        .and_then(|jwks| jwks.get("keys"))
        .and_then(|k| k.as_array())
    else {
        return KeyLookup::Absent;
    };
    let mut present = false;
    for entry in keys {
        if entry.get("kid").and_then(serde_json::Value::as_str) != kid {
            continue;
        }
        present = true;
        if !signing_use(entry, kid, alg) {
            continue;
        }
        if let Some(key) = decoding_key(entry) {
            return KeyLookup::Found(key);
        }
        // Malformed or unsupported key type: treated as absent so the
        // one-shot refetch can heal a stale cache.
    }
    if present {
        KeyLookup::Unusable
    } else {
        KeyLookup::Absent
    }
}

/// The refusal for a `kid` the IdP published but marked unusable for this
/// signature (`use`/`alg`).
fn key_not_usable(kid: Option<&str>, alg: &str) -> OidcError {
    OidcError::new(
        "token_invalid",
        format!(
            "JWKS key {} is not a signature key for {alg}",
            repr_kid(kid)
        ),
    )
}

/// Resolve the signing key for `token`'s kid and algorithm, refetching the
/// JWKS once on miss (key rotation). An entry cached for another issuer is
/// discarded: the token is never verified against the old IdP's keys, nor is
/// its JWKS URI refetched. A refetch that completes after the configured
/// issuer has changed is discarded too, never installed under the new issuer.
async fn key_for(
    client: &reqwest::Client,
    cache: &OidcCache,
    issuer: &str,
    kid: Option<&str>,
    alg: &str,
) -> Result<jsonwebtoken::DecodingKey, OidcError> {
    {
        let inner = cache.inner.lock().expect("oidc cache lock");
        if inner.issuer.as_deref() != Some(issuer) {
            return Err(no_key(kid));
        }
        match select_key(inner.jwks.as_ref(), kid, alg) {
            KeyLookup::Found(key) => return Ok(key),
            // Present but not a signature key: definitive, never a refetch.
            KeyLookup::Unusable => return Err(key_not_usable(kid, alg)),
            KeyLookup::Absent => {}
        }
        if inner.discovery.is_none() {
            return Err(no_key(kid));
        }
    }
    // One-shot refetch on rotation: the discovery document is already
    // cached, so only the JWKS document is re-fetched. Re-check the issuer
    // under the lock — a reload between the check above and here must not
    // fetch the previous provider's JWKS URI.
    let jwks_uri = {
        let inner = cache.inner.lock().expect("oidc cache lock");
        if inner.issuer.as_deref() != Some(issuer) {
            return Err(no_key(kid));
        }
        inner.discovery.clone().map(|discovery| discovery.jwks_uri)
    };
    if let Some(jwks_uri) = jwks_uri {
        let jwks = get_json(client, &jwks_uri, "JWKS document").await?;
        let lookup = select_key(Some(&jwks), kid, alg);
        let mut inner = cache.inner.lock().expect("oidc cache lock");
        // The reload may have switched the issuer while the fetch was in
        // flight: the document was fetched for the old issuer and must not
        // be installed as (or verified under) the current one.
        if inner.issuer.as_deref() != Some(issuer) {
            return Err(no_key(kid));
        }
        inner.jwks = Some(jwks);
        match lookup {
            KeyLookup::Found(key) => return Ok(key),
            KeyLookup::Unusable => return Err(key_not_usable(kid, alg)),
            KeyLookup::Absent => {}
        }
    }
    Err(no_key(kid))
}

/// The ID-token validation profile: the token's own (allowlisted) algorithm,
/// exact issuer and audience, and PyJWT's claim checks — no expiry leeway,
/// `nbf` honored when present.
fn id_token_validation(
    alg: jsonwebtoken::Algorithm,
    sso: &SsoSnapshot,
) -> jsonwebtoken::Validation {
    use jsonwebtoken::Validation;
    let mut validation = Validation::new(alg);
    // PyJWT's defaults, which the gateway verifies under: no expiry leeway,
    // `nbf` checked when present — jsonwebtoken's are 60 s and off.
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_issuer(std::slice::from_ref(&sso.issuer));
    validation.set_audience(std::slice::from_ref(&sso.client_id));
    validation.required_spec_claims = ["exp", "iss", "aud"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    validation
}

/// Verify signature, issuer, audience, expiry, and nonce; return the claims.
/// The allowlist mirrors the gateway exactly —
/// RS256/384/512 + ES256/384, EdDSA excluded.
pub async fn verify_id_token(
    client: &reqwest::Client,
    cache: &OidcCache,
    sso: &SsoSnapshot,
    token: &str,
    nonce: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, OidcError> {
    let (kid, alg) = unverified_header(token)?;
    // The token's own alg, gated by the exact allowlist first: anything
    // else (none, HS256, EdDSA, …) is rejected like PyJWT's
    // `InvalidAlgorithmError`, and `decode` then runs single-algorithm —
    // jsonwebtoken requires every listed algorithm to share the key's
    // family, so the allowlist can never be passed whole.
    let Some(alg) = alg.as_deref().and_then(allowed_algorithm) else {
        return Err(OidcError::new(
            "token_invalid",
            "ID token rejected: The specified alg value is not allowed",
        ));
    };
    let key = key_for(client, cache, &sso.issuer, kid.as_deref(), alg_name(alg)).await?;
    let validation = id_token_validation(alg, sso);
    let claims = jsonwebtoken::decode::<serde_json::Map<String, serde_json::Value>>(
        token,
        &key,
        &validation,
    )
    .map_err(|e| OidcError::new("token_invalid", format!("ID token rejected: {e}")))?
    .claims;
    if claims.get("nonce").and_then(serde_json::Value::as_str) != Some(nonce) {
        return Err(OidcError::new("token_invalid", "ID token nonce mismatch"));
    }
    Ok(claims)
}

/// The gateway identity derived from verified IdP claims
/// (`oidc.MappedIdentity`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedIdentity {
    pub user_id: String,
    /// `<client id>@<issuer>`: a provider may name the same person
    /// differently to each client, so a subject only means something here.
    pub provider: String,
    /// The ID token's `sub`, the account at the provider. The username can
    /// move to another person, this cannot.
    pub subject: String,
    pub email: Option<String>,
    pub org_id: String,
    pub teams: Vec<String>,
    /// Base role name (builtin or `settings.custom_roles`) — validated at
    /// config load. Applies in every team that has no role of its own.
    pub role: String,
    /// team id → the role that group mapping assigned for that team, or
    /// `None` when the mapping named no role.
    pub team_roles: BTreeMap<String, Option<String>>,
}

/// Map verified claims to (user, org, teams, role) per the DB mappings. A
/// mapping pointing at a deleted team is skipped — a login whose every mapped
/// team is gone fails with `no_mapped_group` (fail-closed).
///
/// `mappings` and `teams` (`team id → org id`) are database reads, like every
/// other tenancy lookup on this side.
pub fn map_identity(
    sso: &SsoSnapshot,
    mappings: &[GroupMapping],
    teams: &HashMap<String, String>,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Result<MappedIdentity, OidcError> {
    // The username claim is the gateway user id, so an unverified address
    // asserted under `email` would let whoever can set that claim (or
    // another account at the same IdP) claim a known user's id. Gate on the
    // IdP's own `email_verified` before the claim is even read; when the
    // operator switches the gate off the claim is taken as asserted.
    if sso.require_email_verified && sso.username_claim.eq_ignore_ascii_case("email") {
        match claims.get("email_verified") {
            Some(serde_json::Value::Bool(true)) => {}
            _ => {
                return Err(OidcError::new(
                    "claims_invalid",
                    format!(
                        "ID token does not assert email_verified for username claim {}",
                        crate::textfmt::quote(&sso.username_claim)
                    ),
                ))
            }
        }
    }
    let username = claims.get(&sso.username_claim).and_then(|v| match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    });
    let Some(username) = username else {
        return Err(OidcError::new(
            "claims_invalid",
            format!("missing username claim {:?}", sso.username_claim),
        ));
    };
    // Normalized, DB/log-friendly id: UPN/email casing is not significant.
    let user_id = username.trim().to_lowercase();
    if crate::auth::is_reserved_user_id(&user_id) {
        return Err(OidcError::new(
            "claims_invalid",
            format!(
                "username claim {} is reserved",
                crate::textfmt::quote(&sso.username_claim)
            ),
        ));
    }

    let subject = claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .filter(|sub| !sub.is_empty())
        .ok_or_else(|| OidcError::new("claims_invalid", "missing sub claim"))?;

    // Some IdPs emit a single group as a string; absent or an unexpected
    // type means no groups.
    let groups: std::collections::HashSet<&str> = match claims.get(&sso.groups_claim) {
        Some(serde_json::Value::String(s)) => [s.as_str()].into_iter().collect(),
        Some(serde_json::Value::Array(items)) => {
            items.iter().filter_map(serde_json::Value::as_str).collect()
        }
        _ => std::collections::HashSet::new(),
    };

    let mut ordered_teams: Vec<String> = Vec::new();
    let mut team_roles: BTreeMap<String, Option<String>> = BTreeMap::new();
    for mapping in mappings {
        if !teams.contains_key(&mapping.team) {
            continue; // deleted team: mapping is inert
        }
        if groups.contains(mapping.group.as_str()) {
            if !ordered_teams.contains(&mapping.team) {
                ordered_teams.push(mapping.team.clone());
                team_roles.insert(mapping.team.clone(), mapping.role.clone());
            } else if mapping.role.is_some() && team_roles.get(&mapping.team) == Some(&None) {
                // Two mapped groups pointing at the same team: the first
                // one naming a role wins for that team.
                team_roles.insert(mapping.team.clone(), mapping.role.clone());
            }
        }
    }
    // The mapping's role applies to ITS team only — a lead in one team is
    // no longer a lead everywhere. The base role stays the configured
    // default, so a mapping without a role behaves exactly as before.
    let role = sso.default_role.clone();

    if ordered_teams.is_empty() {
        // Only group members get in — a login without a mapped group is
        // denied.
        return Err(OidcError::new(
            "no_mapped_group",
            "no IdP group maps to a gateway team",
        ));
    }

    let orgs: std::collections::HashSet<&str> = ordered_teams
        .iter()
        .filter_map(|team| teams.get(team).map(String::as_str))
        .collect();
    if orgs.len() != 1 {
        // One user belongs to exactly one org (tenancy invariant).
        return Err(OidcError::new(
            "org_conflict",
            "mapped teams span multiple organizations",
        ));
    }

    let email = claims
        .get(&sso.email_claim)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(MappedIdentity {
        user_id,
        provider: format!("{}@{}", sso.client_id, sso.issuer),
        subject: subject.to_owned(),
        email,
        org_id: orgs.into_iter().next().expect("one org").to_owned(),
        teams: ordered_teams,
        role,
        team_roles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "bench-master";

    fn sso_fixture() -> SsoSnapshot {
        SsoSnapshot {
            issuer: "https://idp.test".to_owned(),
            client_id: "gateway-client".to_owned(),
            client_secret: None,
            redirect_url: None,
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            username_claim: "upn".to_owned(),
            groups_claim: "groups".to_owned(),
            email_claim: "email".to_owned(),
            default_role: "member".to_owned(),
            require_email_verified: true,
        }
    }

    fn mappings_fixture() -> Vec<GroupMapping> {
        vec![
            GroupMapping {
                group: "LLM-Platform".to_owned(),
                team: "platform".to_owned(),
                role: None,
            },
            GroupMapping {
                group: "LLM-Research".to_owned(),
                team: "research".to_owned(),
                role: Some("team_admin".to_owned()),
            },
        ]
    }

    fn teams_fixture() -> HashMap<String, String> {
        [("platform", "acme"), ("research", "acme")]
            .into_iter()
            .map(|(team, org)| (team.to_owned(), org.to_owned()))
            .collect()
    }

    fn claims_fixture() -> serde_json::Map<String, serde_json::Value> {
        serde_json::json!({
            "iss": "https://idp.test",
            "aud": "gateway-client",
            "nonce": "test-nonce-1",
            "sub": "idp-bob",
            "upn": "Bob@ACME.example",
            "email": "bob@acme.example",
            "groups": ["LLM-Platform"],
        })
        .as_object()
        .expect("object")
        .clone()
    }

    // A fixed reference cookie (computed independently with HMAC-SHA256 over
    // `"einfachllm:oidc-state:v1\0" || payload` at now=1790000000): format and
    // domain-separated signature must keep verifying.
    const REFERENCE_COOKIE: &str = "v1.62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf.s48ggK6oqieLvdtga3UOKcVMSr9K47nF.KR2s6QS_49XlwS8GTsMzQQYL2-8AEspOyKtu5YTNL5xdt00FAB4kiGOq8U0gj97B.1790000000.cca515c4c883e09512fa244315a9d673d26baf70aa195628bd3c5779f8deec53";
    // Same payload signed without domain separation — must no longer verify.
    const LEGACY_COOKIE: &str = "v1.62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf.s48ggK6oqieLvdtga3UOKcVMSr9K47nF.KR2s6QS_49XlwS8GTsMzQQYL2-8AEspOyKtu5YTNL5xdt00FAB4kiGOq8U0gj97B.1790000000.2043fb41a8e48f2e00fddb1392cce3c7f7e069331bdce4572adcd4c517c39938";

    #[test]
    fn reference_state_verifies() {
        let st = verify_state(
            REFERENCE_COOKIE,
            MASTER,
            "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf",
            Some(1_790_000_000),
        )
        .expect("reference cookie verifies");
        assert_eq!(st.state, "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf");
        assert_eq!(st.nonce, "s48ggK6oqieLvdtga3UOKcVMSr9K47nF");
        assert_eq!(
            st.verifier,
            "KR2s6QS_49XlwS8GTsMzQQYL2-8AEspOyKtu5YTNL5xdt00FAB4kiGOq8U0gj97B"
        );
        assert_eq!(
            verify_state(
                LEGACY_COOKIE,
                MASTER,
                "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf",
                Some(1_790_000_000),
            ),
            None,
            "un-separated legacy signature must be rejected"
        );
    }

    #[test]
    fn state_rejects_tampering_expiry_and_mismatch() {
        // Wrong key.
        assert_eq!(
            verify_state(
                REFERENCE_COOKIE,
                "other-key",
                "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf",
                Some(1_790_000_000)
            ),
            None
        );
        // Wrong state param (CSRF).
        assert_eq!(
            verify_state(REFERENCE_COOKIE, MASTER, "WRONG", Some(1_790_000_000)),
            None
        );
        // Expired (one second past the window).
        assert_eq!(
            verify_state(
                REFERENCE_COOKIE,
                MASTER,
                "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf",
                Some(1_790_000_000 + MAX_AGE_SECONDS + 1)
            ),
            None
        );
        // Future-dated.
        assert_eq!(
            verify_state(
                REFERENCE_COOKIE,
                MASTER,
                "62ag-Kuk6ndSBwX_9WygxVmftp_MsEbf",
                Some(1_790_000_000 - 1)
            ),
            None
        );
        // Malformed shapes.
        for malformed in ["", "v1.a.b.c", "v2.a.b.c.d.e", "v1.a.b.c.notanint.sig"] {
            assert_eq!(
                verify_state(malformed, MASTER, "a", Some(1_790_000_000)),
                None,
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn mint_roundtrips_and_challenge_matches_reference() {
        let (cookie, st) = mint_state(MASTER, Some(1_790_000_000));
        assert_eq!(
            verify_state(&cookie, MASTER, &st.state, Some(1_790_000_000)),
            Some(st.clone())
        );
        // The reference verifier's challenge.
        assert_eq!(
            pkce_challenge("KR2s6QS_49XlwS8GTsMzQQYL2-8AEspOyKtu5YTNL5xdt00FAB4kiGOq8U0gj97B"),
            "WG1iVpQTnmPikjr9ceyygIJAVdB0yuQknK94zcAHxjA"
        );
        // RFC 7636 Appendix B test vector.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    // Fixed reference ID token + JWK: self-signed RS256, kid
    // `fixture-rsa-1`.
    const RSA_JWK: &str = r#"{"kty": "RSA", "key_ops": ["verify"], "n": "zH9wrj4TxvAaPDVrisvwOocCLFqRIXlcbmngyM15OeaIQNbeAg8G5KZrQKm5b7nEtljl3gO_3omeyaR8y-ZmARrqzjBc5IUj2IYVk8lSfulIJYp8wKPpNMhs6nh8i7FpDv9jbXC8j4Vng9_BIu6V0ks3klQSHKVM_on9n0Qm-9TodEaltkCbjdE8JFQPWr-pcOdrBxrFbgLJqjHLN7V-T_sNI5_pMBCzLuJCJHSwUE9o6qqWrz9iQVIjVzLnWQUQULcM61ese_5hpEwHPT2hkZENnksPgy1naBJkUNuDJcZcxBYDPIcM9x_IvSORdtskfi4uepUvfpp6B5iD0xj9lQ", "e": "AQAB", "kid": "fixture-rsa-1"}"#;
    const RSA_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUtcnNhLTEiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0IiwiYXVkIjoiZ2F0ZXdheS1jbGllbnQiLCJleHAiOjIwMDAwMDAwMDAsImlhdCI6MTc5MDAwMDAwMCwibm9uY2UiOiJ0ZXN0LW5vbmNlLTEiLCJ1cG4iOiJCb2JAQUNNRS5leGFtcGxlIiwiZW1haWwiOiJib2JAYWNtZS5leGFtcGxlIiwiZ3JvdXBzIjpbIkxMTS1QbGF0Zm9ybSJdfQ.tA1USSzssv36--Ee8Vhf0m3f70iW5Na7aImSdOIymNXl6mzLC64MtP05fH09xZFHlnPXs53_SKt0AJfVjWm8bwRN5sf78bOkQR6evnm0ch_moakUwaelY8hapQStrN536HIcRkdfVlYDaJZeAG7U8xAoGYho28yQLe7FUw4tnb26MwVNl_Bgx3QWap8p5uwRNfuiz0kJjovipmmAbL62YhNe6cITnWyYxt9R_-BWxUZxS91jzrscXQPcc1FO8bcuZ0I6mTk8Xk12EFpBau6rXtFJq1F3LS48IDFlE5gDze33I5phM9H4FDATvN0zfMsKYMiqBXALmgNKuE6kX0epgw";
    // Same claims, ES256 / P-256, kid `fixture-ec-1`.
    const EC_JWK: &str = r#"{"kty": "EC", "crv": "P-256", "x": "VzdTE8rYdcAQu8BuYUNjzDu-FWlqAccw2x05ZfICWso", "y": "c-UI2ber1Yt5T8rqhPuU0h1RRVCim8VNazqMwVMPjKk", "kid": "fixture-ec-1"}"#;
    const EC_TOKEN: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpeHR1cmUtZWMtMSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0IiwiYXVkIjoiZ2F0ZXdheS1jbGllbnQiLCJleHAiOjIwMDAwMDAwMDAsImlhdCI6MTc5MDAwMDAwMCwibm9uY2UiOiJ0ZXN0LW5vbmNlLTIiLCJ1cG4iOiJCb2JAQUNNRS5leGFtcGxlIiwiZW1haWwiOiJib2JAYWNtZS5leGFtcGxlIiwiZ3JvdXBzIjpbIkxMTS1QbGF0Zm9ybSJdfQ.F_aJZj5q16DY0YnliE7lzjcu_4ovKzlELdbUaqLXYwzZRwmYKPhLWygjdpnan00HWZqF4gXntQ81oXsHCeI66g";

    fn jwks_cache(jwk: &str, issuer: &str) -> OidcCache {
        let cache = OidcCache::new();
        let jwk: serde_json::Value = serde_json::from_str(jwk).expect("jwk");
        cache.inner.lock().expect("lock").update(
            issuer,
            Discovery {
                authorization_endpoint: format!("{issuer}/authorize"),
                token_endpoint: format!("{issuer}/token"),
                jwks_uri: format!("{issuer}/jwks"),
                end_session_endpoint: None,
            },
            serde_json::json!({"keys": [jwk]}),
        );
        cache
    }

    #[test]
    fn id_token_validation_matches_pyjwt_defaults() {
        // The gateway decodes under PyJWT's defaults: a token expired even
        // one second ago is rejected (no leeway) and a future `nbf` is
        // honored. jsonwebtoken's own defaults are 60 s of leeway and no
        // `nbf` check — both would accept what the gateway rejects.
        let validation = id_token_validation(jsonwebtoken::Algorithm::RS256, &sso_fixture());
        assert_eq!(validation.leeway, 0);
        assert!(validation.validate_nbf);
        assert!(validation.validate_exp);
        assert_eq!(
            validation.iss,
            Some(["https://idp.test".to_owned()].into_iter().collect())
        );
        assert_eq!(
            validation.aud,
            Some(["gateway-client".to_owned()].into_iter().collect())
        );
        // Required claims, `nbf` validated but not required.
        assert_eq!(
            validation.required_spec_claims,
            ["exp", "iss", "aud"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
    }

    #[tokio::test]
    async fn reference_tokens_verify() {
        // No HTTP happens here: the JWKS is primed, so no client is needed —
        // but the API takes one, so hand it a client that must never fire.
        let client = reqwest::Client::new();
        let sso = sso_fixture();
        let cache = jwks_cache(RSA_JWK, &sso.issuer);
        let claims = verify_id_token(&client, &cache, &sso, RSA_TOKEN, "test-nonce-1")
            .await
            .expect("rsa token verifies");
        assert_eq!(
            claims.get("upn").and_then(serde_json::Value::as_str),
            Some("Bob@ACME.example")
        );

        let cache = jwks_cache(EC_JWK, &sso.issuer);
        let claims = verify_id_token(&client, &cache, &sso, EC_TOKEN, "test-nonce-2")
            .await
            .expect("ec token verifies");
        assert_eq!(
            claims.get("upn").and_then(serde_json::Value::as_str),
            Some("Bob@ACME.example")
        );
    }

    #[tokio::test]
    async fn token_gates_mirror_the_gateway() {
        let client = reqwest::Client::new();
        let sso = sso_fixture();
        let cache = jwks_cache(RSA_JWK, &sso.issuer);

        // Wrong nonce.
        let err = verify_id_token(&client, &cache, &sso, RSA_TOKEN, "not-the-nonce")
            .await
            .expect_err("nonce mismatch");
        assert_eq!(err.code, "token_invalid");

        // Unknown kid: no discovery fetch happens (the cache is primed, so
        // the one-shot refetch re-reads the same document) — still denied.
        let rogue = format!(
            "{}.{}.{}",
            RSA_TOKEN.split('.').next().unwrap_or(""),
            RSA_TOKEN.split('.').nth(1).unwrap_or(""),
            "bogus"
        );
        let err = verify_id_token(&client, &cache, &sso, &rogue, "test-nonce-1")
            .await
            .expect_err("bad signature");
        assert_eq!(err.code, "token_invalid");

        // Wrong audience.
        let mut aud = sso.clone();
        aud.client_id = "someone-else".to_owned();
        let err = verify_id_token(&client, &cache, &aud, RSA_TOKEN, "test-nonce-1")
            .await
            .expect_err("audience mismatch");
        assert_eq!(err.code, "token_invalid");

        // Disallowed algorithm (none): rejected before any key lookup.
        let none_token = format!(
            "{}.{}.",
            base64_nopad(b"{\"alg\":\"none\",\"kid\":\"fixture-rsa-1\"}"),
            RSA_TOKEN.split('.').nth(1).unwrap_or("")
        );
        let err = verify_id_token(&client, &cache, &sso, &none_token, "test-nonce-1")
            .await
            .expect_err("none algorithm");
        assert_eq!(err.code, "token_invalid");
    }

    #[tokio::test]
    async fn issuer_switch_discards_the_cached_provider() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Fake IdP B: serves its own discovery document + JWKS on loopback.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let issuer_b = format!("http://{}", listener.local_addr().expect("addr"));
        let discovery_b = serde_json::json!({
            "issuer": issuer_b,
            "authorization_endpoint": format!("{issuer_b}/authorize"),
            "token_endpoint": format!("{issuer_b}/token"),
            "jwks_uri": format!("{issuer_b}/jwks"),
        });
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.expect("read");
                let path = String::from_utf8_lossy(&buf[..n])
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let body = if path.ends_with("/.well-known/openid-configuration") {
                    discovery_b.to_string()
                } else {
                    serde_json::json!({"keys": []}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
            }
        });

        // Prime the cache with issuer A, then switch the snapshot to B: the
        // stale entry must be discarded and reloaded from B.
        let issuer_a = "https://idp-a.test";
        let cache = OidcCache::new();
        cache.inner.lock().expect("lock").update(
            issuer_a,
            Discovery {
                authorization_endpoint: format!("{issuer_a}/authorize"),
                token_endpoint: format!("{issuer_a}/token"),
                jwks_uri: format!("{issuer_a}/jwks"),
                end_session_endpoint: None,
            },
            serde_json::json!({"keys": []}),
        );
        assert!(cache.fresh(issuer_a).is_some());

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let mut sso = sso_fixture();
        sso.issuer = issuer_b.clone();
        let discovery = load_provider(&client, &sso, &cache)
            .await
            .expect("reload from issuer B");
        assert_eq!(
            discovery.authorization_endpoint,
            format!("{issuer_b}/authorize")
        );
        assert_eq!(discovery.token_endpoint, format!("{issuer_b}/token"));
        assert_eq!(discovery.jwks_uri, format!("{issuer_b}/jwks"));
        tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("server finishes")
            .expect("server ok");
    }

    /// A one-shot loopback IdP: serves `discovery(base)` and `jwks` for the
    /// first two requests (discovery, then JWKS) and returns the bound base
    /// URL.
    async fn fake_idp(
        discovery: impl FnOnce(&str) -> serde_json::Value + Send + 'static,
        jwks: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let discovery = discovery(&base);
        let server = tokio::spawn(async move {
            // Serve until the client stops asking: how many documents a
            // path fetches depends on the path under test (an issuer
            // mismatch returns after the discovery document alone), so the
            // connection count is not knowable up front. An idle timeout
            // ends the task once the test's client is done with it.
            while let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(std::time::Duration::from_millis(500), listener.accept()).await
            {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                let path = String::from_utf8_lossy(&buf[..n])
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let body = if path.ends_with("/.well-known/openid-configuration") {
                    discovery.to_string()
                } else {
                    jwks.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (base, server)
    }

    #[tokio::test]
    async fn a_discovery_issuer_mismatch_is_refused() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        // A document served for `http://<loopback>` that claims another
        // issuer must not be cached: endpoints and keys stay bound to the
        // operator's configured issuer.
        let (base, server) = fake_idp(
            |_base| {
                serde_json::json!({
                    "issuer": "https://other-idp.test",
                    "authorization_endpoint": "https://other-idp.test/authorize",
                    "token_endpoint": "https://other-idp.test/token",
                    "jwks_uri": "https://other-idp.test/jwks",
                })
            },
            serde_json::json!({"keys": []}),
        )
        .await;
        let cache = OidcCache::new();
        let mut sso = sso_fixture();
        sso.issuer = base.clone();
        let err = load_provider(&client, &sso, &cache)
            .await
            .expect_err("issuer mismatch is refused");
        assert_eq!(err.code, "idp_invalid");
        assert!(err.detail.contains("does not match"), "{}", err.detail);
        assert!(cache.fresh(&sso.issuer).is_none(), "nothing cached");
        server.abort();
    }

    #[tokio::test]
    async fn a_matching_discovery_issuer_is_accepted_and_a_missing_one_refused() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");

        // A document that names the issuer it was fetched from is cached.
        let (base, server) = fake_idp(
            |base| {
                serde_json::json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "jwks_uri": format!("{base}/jwks"),
                })
            },
            serde_json::json!({"keys": []}),
        )
        .await;
        let cache = OidcCache::new();
        let mut sso = sso_fixture();
        sso.issuer = base.clone();
        let discovery = load_provider(&client, &sso, &cache)
            .await
            .expect("a matching issuer is accepted");
        assert_eq!(discovery.token_endpoint, format!("{base}/token"));
        assert!(cache.fresh(&sso.issuer).is_some());
        server.abort();

        // `issuer` is mandatory (OIDC Discovery §4.3): a document without
        // one is refused rather than accepted as an implicit match.
        let (base, server) = fake_idp(
            |base| {
                serde_json::json!({
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "jwks_uri": format!("{base}/jwks"),
                })
            },
            serde_json::json!({"keys": []}),
        )
        .await;
        let cache = OidcCache::new();
        sso.issuer = base.clone();
        let err = load_provider(&client, &sso, &cache)
            .await
            .expect_err("a document without issuer is refused");
        assert_eq!(err.code, "idp_invalid");
        assert!(cache.fresh(&sso.issuer).is_none(), "nothing cached");
        server.abort();
    }

    #[test]
    fn a_jwk_is_usable_only_for_signature_use_and_its_own_alg() {
        let entry: serde_json::Value = serde_json::from_str(RSA_JWK).expect("jwk");
        // The fixture names neither `use` nor `alg`: both default to
        // unrestricted (RFC 7517).
        assert!(signing_use(&entry, Some("fixture-rsa-1"), "RS256"));
        // `use: enc` is an encryption key, never a verification key.
        let mut enc = entry.clone();
        enc["use"] = serde_json::json!("enc");
        assert!(!signing_use(&enc, Some("fixture-rsa-1"), "RS256"));
        // A present `alg` must be the token's algorithm.
        let mut alg = entry.clone();
        alg["alg"] = serde_json::json!("RS512");
        assert!(!signing_use(&alg, Some("fixture-rsa-1"), "RS256"));
        alg["alg"] = serde_json::json!("RS256");
        assert!(signing_use(&alg, Some("fixture-rsa-1"), "RS256"));
        // The kid still gates selection.
        assert!(!signing_use(&entry, Some("other"), "RS256"));
        assert!(!signing_use(&entry, None, "RS256"));
    }

    #[tokio::test]
    async fn a_non_signature_or_alg_mismatched_jwk_is_not_selected() {
        let client = reqwest::Client::new();
        let sso = sso_fixture();
        // An `enc` key under the right kid: no key found, so the token is
        // refused rather than verified under an encryption key.
        let mut enc: serde_json::Value = serde_json::from_str(RSA_JWK).expect("jwk");
        enc["use"] = serde_json::json!("enc");
        let cache = jwks_cache(&enc.to_string(), &sso.issuer);
        let err = verify_id_token(&client, &cache, &sso, RSA_TOKEN, "test-nonce-1")
            .await
            .expect_err("an enc key never verifies a signature");
        assert_eq!(err.code, "token_invalid");

        // A key that declares a different alg is not used for RS256.
        let mut wrong_alg: serde_json::Value = serde_json::from_str(RSA_JWK).expect("jwk");
        wrong_alg["alg"] = serde_json::json!("RS512");
        let cache = jwks_cache(&wrong_alg.to_string(), &sso.issuer);
        let err = verify_id_token(&client, &cache, &sso, RSA_TOKEN, "test-nonce-1")
            .await
            .expect_err("an alg-mismatched key is not selected");
        assert_eq!(err.code, "token_invalid");

        // Absent `use`/`alg` stays unrestricted: the same token verifies.
        let cache = jwks_cache(RSA_JWK, &sso.issuer);
        verify_id_token(&client, &cache, &sso, RSA_TOKEN, "test-nonce-1")
            .await
            .expect("a bare key still verifies");
    }

    #[tokio::test]
    async fn a_rotation_refetch_under_a_changed_issuer_is_discarded() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The JWKS request answers with a key set, but the configured issuer
        // changes while it is in flight (a reload clearing/switching the
        // cache): the fetched document belongs to the old issuer and must
        // not be installed.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let jwks_uri = format!("http://{}", listener.local_addr().expect("addr"));
        let cache = Arc::new(OidcCache::new());
        let issuer_a = "https://idp-a.test";
        cache.inner.lock().expect("lock").update(
            issuer_a,
            Discovery {
                authorization_endpoint: format!("{issuer_a}/authorize"),
                token_endpoint: format!("{issuer_a}/token"),
                jwks_uri: jwks_uri.clone(),
                end_session_endpoint: None,
            },
            serde_json::json!({"keys": []}),
        );
        let server = {
            let cache = Arc::clone(&cache);
            let foreign: serde_json::Value = serde_json::from_str(RSA_JWK).expect("jwk");
            let body = serde_json::json!({"keys": [foreign]}).to_string();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await.expect("read");
                // The reload lands while the fetch is in flight.
                cache.clear();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
            })
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let err = key_for(&client, &cache, issuer_a, Some("fixture-rsa-1"), "RS256")
            .await
            .expect_err("a JWKS fetched after the issuer changed is not installed");
        assert_eq!(err.code, "token_invalid");
        let inner = cache.inner.lock().expect("lock");
        assert!(
            inner.jwks.is_none() && inner.issuer.is_none(),
            "the foreign JWKS must not be installed"
        );
        drop(inner);
        server.abort();
    }

    fn base64_nopad(raw: &[u8]) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        URL_SAFE_NO_PAD.encode(raw)
    }

    #[test]
    fn an_end_session_endpoint_must_be_as_trustworthy_as_the_issuer() {
        let https = "https://idp.test";
        let http = "http://localhost:8080/realms/dev";
        assert!(safe_end_session_url("https://idp.test/logout", https));
        assert!(safe_end_session_url("https://idp.test/logout?x=1", http));
        // Cleartext is only acceptable when the operator's own issuer is
        // cleartext (a loopback dev IdP).
        assert!(safe_end_session_url("http://localhost:8080/logout", http));
        assert!(!safe_end_session_url("http://idp.test/logout", https));
        // No scheme, wrong scheme, and scheme-relative values are refused.
        assert!(!safe_end_session_url("//evil.test/logout", https));
        assert!(!safe_end_session_url("/logout", https));
        assert!(!safe_end_session_url("javascript:alert(1)", https));
        assert!(!safe_end_session_url("data:text/html,x", https));
        assert!(!safe_end_session_url("", https));
        // The cached Discovery never carries one that failed the check: a
        // rejected endpoint leaves the field `None`, which the logout path
        // reads as "no IdP hop, clear locally".
        let sso = sso_fixture();
        assert!(!safe_end_session_url("http://idp.test/logout", &sso.issuer));
        assert!(safe_end_session_url("https://idp.test/logout", &sso.issuer));
    }

    #[test]
    fn email_verified_gates_an_email_username_claim() {
        let mappings = mappings_fixture();
        let teams = teams_fixture();
        // `username_claim: email` and the gate on (the default): the token
        // must assert `email_verified: true`.
        let mut sso = sso_fixture();
        sso.username_claim = "email".to_owned();
        let mut claims = claims_fixture();
        claims.remove("email_verified");
        let err = map_identity(&sso, &mappings, &teams, &claims).expect_err("missing");
        assert_eq!(err.code, "claims_invalid");
        claims.insert("email_verified".to_owned(), serde_json::json!(false));
        let err = map_identity(&sso, &mappings, &teams, &claims).expect_err("false");
        assert_eq!(err.code, "claims_invalid");
        // A non-boolean value is not an assertion either.
        claims.insert("email_verified".to_owned(), serde_json::json!("true"));
        let err = map_identity(&sso, &mappings, &teams, &claims).expect_err("string");
        assert_eq!(err.code, "claims_invalid");
        claims.insert("email_verified".to_owned(), serde_json::json!(true));
        let identity = map_identity(&sso, &mappings, &teams, &claims).expect("verified email maps");
        assert_eq!(identity.user_id, "bob@acme.example");

        // The claim name compare is case-insensitive.
        sso.username_claim = "EMAIL".to_owned();
        claims.remove("email_verified");
        maps_or_rejects_email_verified(&sso, &mappings, &teams, &claims);
        claims.insert("email_verified".to_owned(), serde_json::json!(true));

        // With the gate off, an unverified email is taken as asserted.
        sso.username_claim = "email".to_owned();
        sso.require_email_verified = false;
        claims.remove("email_verified");
        map_identity(&sso, &mappings, &teams, &claims).expect("gate off");

        // Irrelevant for a non-email username claim, gate on or off.
        let mut upn = sso_fixture();
        upn.require_email_verified = true;
        assert_eq!(upn.username_claim, "upn");
        let mut no_flag = claims_fixture();
        no_flag.remove("email_verified");
        map_identity(&upn, &mappings, &teams, &no_flag).expect("upn needs no email_verified");
    }

    /// The `EMAIL` spelling with no `email_verified` claim must be refused:
    /// the case-insensitive compare gates the same as the lowercase one.
    fn maps_or_rejects_email_verified(
        sso: &SsoSnapshot,
        mappings: &[GroupMapping],
        teams: &HashMap<String, String>,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) {
        let err = map_identity(sso, mappings, teams, claims).expect_err("gate applies");
        assert_eq!(err.code, "claims_invalid");
    }

    #[test]
    fn identity_mapping_mirrors_the_gateway() {
        let sso = sso_fixture();
        let mappings = mappings_fixture();
        let teams = teams_fixture();
        let identity = map_identity(&sso, &mappings, &teams, &claims_fixture()).expect("mapped");
        assert_eq!(identity.user_id, "bob@acme.example");
        assert_eq!(identity.email.as_deref(), Some("bob@acme.example"));
        assert_eq!(identity.org_id, "acme");
        assert_eq!(identity.teams, vec!["platform".to_owned()]);
        assert_eq!(identity.role, "member");

        // The mapping's role applies inside its own team only.
        let mut research = claims_fixture();
        research.insert("groups".to_owned(), serde_json::json!(["LLM-Research"]));
        let identity = map_identity(&sso, &mappings, &teams, &research).expect("mapped");
        assert_eq!(identity.teams, vec!["research".to_owned()]);
        assert_eq!(identity.role, "member");
        assert_eq!(
            identity.team_roles.get("research"),
            Some(&Some("team_admin".to_owned()))
        );

        // A single group as a string (some IdPs emit it that way).
        let mut single = claims_fixture();
        single.insert("groups".to_owned(), serde_json::json!("LLM-Platform"));
        let identity = map_identity(&sso, &mappings, &teams, &single).expect("mapped");
        assert_eq!(identity.teams, vec!["platform".to_owned()]);

        // No mapped group → fail closed.
        let mut unmapped = claims_fixture();
        unmapped.insert("groups".to_owned(), serde_json::json!(["Unrelated-Group"]));
        let err = map_identity(&sso, &mappings, &teams, &unmapped).expect_err("denied");
        assert_eq!(err.code, "no_mapped_group");

        // Missing username claim.
        let mut no_upn = claims_fixture();
        no_upn.remove("upn");
        let err = map_identity(&sso, &mappings, &teams, &no_upn).expect_err("denied");
        assert_eq!(err.code, "claims_invalid");

        // The deployment credential's reserved identity cannot be a user id.
        let mut reserved = claims_fixture();
        reserved.insert("upn".to_owned(), serde_json::json!("<deployment>"));
        let err = map_identity(&sso, &mappings, &teams, &reserved).expect_err("reserved");
        assert_eq!(err.code, "claims_invalid");

        // Deleted team: the mapping is inert, the login fails closed.
        let gone: HashMap<String, String> = [("research", "acme")]
            .into_iter()
            .map(|(team, org)| (team.to_owned(), org.to_owned()))
            .collect();
        let err = map_identity(&sso, &mappings, &gone, &claims_fixture()).expect_err("denied");
        assert_eq!(err.code, "no_mapped_group");

        // Mapped teams spanning two orgs.
        let split: HashMap<String, String> = [("platform", "acme"), ("research", "other")]
            .into_iter()
            .map(|(team, org)| (team.to_owned(), org.to_owned()))
            .collect();
        let mut both = claims_fixture();
        both.insert(
            "groups".to_owned(),
            serde_json::json!(["LLM-Platform", "LLM-Research"]),
        );
        let err = map_identity(&sso, &mappings, &split, &both).expect_err("denied");
        assert_eq!(err.code, "org_conflict");
    }
}
