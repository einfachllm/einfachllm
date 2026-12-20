//! Workload tokens: a JWT from a trusted issuer (a Kubernetes cluster's
//! ServiceAccount issuer, typically) as the credential of a key bound to its
//! subject (`docs/workload-identity.md`).
//!
//! This module is the verifier and the per-pod store of the issuers' key
//! sets. It is built for the request path, unlike the SSO cache in
//! [`crate::oidc`]:
//!
//! - key sets are fetched when an issuer is configured (boot and reload) and
//!   refreshed in the background; a request never waits for a refresh;
//! - a failing refresh keeps the last good set for [`Timing::max_stale`],
//!   after which that issuer's tokens are refused;
//! - an unknown `kid` refetches at most once per issuer per
//!   [`Timing::kid_refetch`], single-flight, so random `kid`s cost no egress;
//! - keys come from the issuer's set only, never from the token (`jku`,
//!   `x5u` and an embedded `jwk` are ignored), and only the issuer's
//!   asymmetric algorithms are accepted.
//!
//! The unverified `iss` only selects which key set to verify against: a token
//! whose `iss` names no configured issuer is not a workload token at all and
//! goes the hashed-key way.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey};
use sha2::{Digest, Sha256};

use crate::config::snapshot::WorkloadIssuerSnapshot;

/// The `hashed_key` of a workload key: `wl:` + hex(SHA-256(issuer `\n`
/// subject)). A bearer always hashes to 64 hex characters, so no secret can
/// look a workload key up.
pub fn binding_hash(issuer: &str, subject: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(issuer.as_bytes());
    hasher.update(b"\n");
    hasher.update(subject.as_bytes());
    format!("wl:{}", hex::encode(hasher.finalize()))
}

/// Why a workload token was refused. Each reason is audited as its own
/// action, so the per-action metric counts them; the client always reads
/// `invalid API key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The header's `alg` is not one the issuer allows.
    Algorithm,
    /// No key in the issuer's set for the token's `kid`.
    UnknownKid,
    Signature,
    Audience,
    /// Expired, or not yet valid.
    Expired,
    /// `exp` − `iat` longer than the issuer allows, or `iat` in the future.
    Lifetime,
    /// A required claim missing or malformed (`exp`, `iat`, `sub`, `iss`).
    Claims,
    /// No key set yet, or the last good one is older than the staleness bound.
    IssuerUnavailable,
    /// A valid token whose subject no key is bound to.
    Unbound,
}

impl Refusal {
    /// The audit action (and metric label) for this refusal.
    pub fn action(self) -> &'static str {
        match self {
            Refusal::Algorithm => "auth.workload_algorithm",
            Refusal::UnknownKid => "auth.workload_unknown_kid",
            Refusal::Signature => "auth.workload_signature",
            Refusal::Audience => "auth.workload_audience",
            Refusal::Expired => "auth.workload_expired",
            Refusal::Lifetime => "auth.workload_lifetime",
            Refusal::Claims => "auth.workload_claims",
            Refusal::IssuerUnavailable => "auth.workload_issuer_unavailable",
            Refusal::Unbound => "auth.workload_unbound",
        }
    }
}

/// A verified token: the issuer and subject a key may be bound to.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    pub subject: String,
}

impl Verified {
    pub fn binding_hash(&self) -> String {
        binding_hash(&self.issuer, &self.subject)
    }
}

/// How often key sets are refreshed and how long a stale one is trusted.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub refresh: Duration,
    pub max_stale: Duration,
    pub kid_refetch: Duration,
    pub fetch_timeout: Duration,
    /// Clock skew allowed on `exp`, `nbf` and `iat`.
    pub leeway: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            refresh: Duration::from_secs(600),
            max_stale: Duration::from_secs(24 * 3600),
            kid_refetch: Duration::from_secs(60),
            fetch_timeout: Duration::from_secs(5),
            leeway: 30,
        }
    }
}

struct KeySet {
    /// `kid` → the key and the JWK's own `alg`, when it names one.
    keys: HashMap<String, (DecodingKey, Option<String>)>,
    fetched_at: Instant,
}

struct IssuerState {
    config: WorkloadIssuerSnapshot,
    algorithms: Vec<Algorithm>,
    keys: RwLock<Option<Arc<KeySet>>>,
    /// Held while an unknown-`kid` refetch runs (single-flight); holds the
    /// instant of the last such refetch.
    refetch: tokio::sync::Mutex<Option<Instant>>,
}

impl IssuerState {
    fn new(config: WorkloadIssuerSnapshot) -> Self {
        let algorithms = config
            .algorithms
            .iter()
            .filter_map(|name| crate::oidc::allowed_algorithm(name))
            .collect();
        Self {
            config,
            algorithms,
            keys: RwLock::new(None),
            refetch: tokio::sync::Mutex::new(None),
        }
    }

    fn is_static(&self) -> bool {
        self.config.jwks.is_some()
    }

    fn current(&self, timing: &Timing) -> Option<Arc<KeySet>> {
        let keys = self.keys.read().expect("workload keys lock").clone()?;
        if !self.is_static() && keys.fetched_at.elapsed() > timing.max_stale {
            return None;
        }
        Some(keys)
    }

    fn store(&self, set: KeySet) {
        *self.keys.write().expect("workload keys lock") = Some(Arc::new(set));
    }
}

/// The per-pod store of workload issuers and their key sets.
pub struct WorkloadStore {
    client: reqwest::Client,
    timing: Timing,
    /// Keyed by the exact `iss`.
    issuers: RwLock<HashMap<String, Arc<IssuerState>>>,
}

impl WorkloadStore {
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_timing(client, Timing::default())
    }

    pub fn with_timing(client: reqwest::Client, timing: Timing) -> Self {
        Self {
            client,
            timing,
            issuers: RwLock::new(HashMap::new()),
        }
    }

    /// Whether any issuer is configured (a quick gate for the request path).
    pub fn is_empty(&self) -> bool {
        self.issuers
            .read()
            .expect("workload issuers lock")
            .is_empty()
    }

    /// Bring the store in line with the configured issuers (boot and every
    /// reload): an unchanged issuer keeps its key set, a new or changed one
    /// is fetched now (bounded by the fetch timeout), a removed one is
    /// dropped and its tokens stop authenticating.
    pub async fn sync(&self, configured: &[WorkloadIssuerSnapshot]) {
        let mut fresh: Vec<Arc<IssuerState>> = Vec::new();
        {
            let mut issuers = self.issuers.write().expect("workload issuers lock");
            let mut next = HashMap::new();
            for config in configured {
                let kept = issuers
                    .remove(&config.issuer)
                    .filter(|state| state.config == *config);
                let state = kept.unwrap_or_else(|| {
                    let state = Arc::new(IssuerState::new(config.clone()));
                    fresh.push(Arc::clone(&state));
                    state
                });
                next.insert(config.issuer.clone(), state);
            }
            *issuers = next;
        }
        let fetches = fresh.iter().map(|state| self.refresh_one(state));
        futures_util::future::join_all(fetches).await;
    }

    /// One refresh pass over every fetched issuer; failures keep the old set.
    pub async fn refresh_all(&self) {
        let states: Vec<Arc<IssuerState>> = self
            .issuers
            .read()
            .expect("workload issuers lock")
            .values()
            .filter(|state| !state.is_static())
            .cloned()
            .collect();
        let fetches = states.iter().map(|state| self.refresh_one(state));
        futures_util::future::join_all(fetches).await;
    }

    /// Refresh key sets in the background for the life of the process.
    pub fn spawn_refresher(self: &Arc<Self>) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(store.timing.refresh);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                store.refresh_all().await;
            }
        });
    }

    async fn refresh_one(&self, state: &IssuerState) -> bool {
        match self.load_keys(&state.config).await {
            Some(set) => {
                state.store(set);
                true
            }
            None => false,
        }
    }

    async fn load_keys(&self, config: &WorkloadIssuerSnapshot) -> Option<KeySet> {
        let document = match (&config.jwks, &config.jwks_uri) {
            (Some(jwks), _) => jwks.clone(),
            (None, Some(uri)) => self.get_json(uri).await?,
            (None, None) => {
                let discovery_url = format!(
                    "{}/.well-known/openid-configuration",
                    config.issuer.trim_end_matches('/')
                );
                let discovery = self.get_json(&discovery_url).await?;
                // A discovery document for another issuer is not this one's.
                if let Some(named) = discovery.get("issuer").and_then(|v| v.as_str()) {
                    if named != config.issuer {
                        eprintln!(
                            "workload issuer {}: discovery names another issuer",
                            config.issuer
                        );
                        return None;
                    }
                }
                let uri = discovery.get("jwks_uri")?.as_str()?.to_owned();
                self.get_json(&uri).await?
            }
        };
        let keys = parse_jwks(&document);
        if keys.is_empty() {
            eprintln!(
                "workload issuer {}: JWKS holds no usable key",
                config.issuer
            );
            return None;
        }
        Some(KeySet {
            keys,
            fetched_at: Instant::now(),
        })
    }

    async fn get_json(&self, url: &str) -> Option<serde_json::Value> {
        let resp = self
            .client
            .get(url)
            .timeout(self.timing.fetch_timeout)
            .send()
            .await
            .map_err(|e| eprintln!("workload issuer fetch {url} failed: {e}"))
            .ok()?;
        if !resp.status().is_success() {
            eprintln!(
                "workload issuer fetch {url} failed: HTTP {}",
                resp.status().as_u16()
            );
            return None;
        }
        let value: serde_json::Value = resp.json().await.ok()?;
        value.is_object().then_some(value)
    }

    /// The configured issuer a bearer names, when it is shaped like a JWT
    /// and its unverified `iss` is one: `None` means "not a workload token".
    fn issuer_of(&self, token: &str) -> Option<Arc<IssuerState>> {
        let mut parts = token.split('.');
        let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
        let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let iss = claims.get("iss")?.as_str()?;
        self.issuers
            .read()
            .expect("workload issuers lock")
            .get(iss)
            .cloned()
    }

    /// `None` when `token` is not a workload token (go the hashed way);
    /// otherwise the verdict. A token that names a configured issuer is never
    /// handed back for the hashed lookup.
    pub async fn verify(&self, token: &str) -> Option<Result<Verified, Refusal>> {
        let state = self.issuer_of(token)?;
        Some(
            self.verify_with(&state, token)
                .await
                .map(|(verified, _)| verified),
        )
    }

    /// As [`verify`](Self::verify), with the verified claims: what a
    /// delegation reads its actor and its human from.
    pub async fn verify_claims(
        &self,
        token: &str,
    ) -> Option<Result<(Verified, serde_json::Map<String, serde_json::Value>), Refusal>> {
        let state = self.issuer_of(token)?;
        Some(self.verify_with(&state, token).await)
    }

    async fn verify_with(
        &self,
        state: &IssuerState,
        token: &str,
    ) -> Result<(Verified, serde_json::Map<String, serde_json::Value>), Refusal> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| Refusal::Claims)?;
        if !state.algorithms.contains(&header.alg) {
            return Err(Refusal::Algorithm);
        }
        let kid = header.kid.ok_or(Refusal::UnknownKid)?;
        let set = state
            .current(&self.timing)
            .ok_or(Refusal::IssuerUnavailable)?;
        let set = match set.keys.contains_key(&kid) {
            true => set,
            false => self.refetch_for_kid(state, &kid).await?,
        };
        let (key, jwk_alg) = set.keys.get(&kid).ok_or(Refusal::UnknownKid)?;
        if jwk_alg
            .as_deref()
            .is_some_and(|alg| alg != alg_name(header.alg))
        {
            return Err(Refusal::Algorithm);
        }
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.leeway = self.timing.leeway;
        validation.validate_nbf = true;
        validation.set_issuer(std::slice::from_ref(&state.config.issuer));
        validation.set_audience(std::slice::from_ref(&state.config.audience));
        validation.required_spec_claims = ["exp", "iat", "iss", "aud", "sub"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let claims = jsonwebtoken::decode::<serde_json::Map<String, serde_json::Value>>(
            token,
            key,
            &validation,
        )
        .map_err(|e| refusal_for(e.kind()))?
        .claims;
        let (Some(exp), Some(iat)) = (
            claims.get("exp").and_then(serde_json::Value::as_i64),
            claims.get("iat").and_then(serde_json::Value::as_i64),
        ) else {
            return Err(Refusal::Claims);
        };
        let now = jsonwebtoken::get_current_timestamp() as i64;
        let Some(lifetime) = exp.checked_sub(iat) else {
            return Err(Refusal::Lifetime);
        };
        if iat > now.saturating_add(self.timing.leeway as i64)
            || lifetime < 0
            || lifetime > state.config.max_token_lifetime_seconds
        {
            return Err(Refusal::Lifetime);
        }
        let subject = claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .filter(|sub| !sub.is_empty())
            .ok_or(Refusal::Claims)?;
        let verified = Verified {
            issuer: state.config.issuer.clone(),
            subject: subject.to_owned(),
        };
        Ok((verified, claims))
    }

    /// An unknown `kid`: the issuer may have rotated. One refetch per issuer
    /// per interval, single-flight; within the interval the `kid` is refused
    /// without a fetch. A static set is never refetched.
    async fn refetch_for_kid(
        &self,
        state: &IssuerState,
        kid: &str,
    ) -> Result<Arc<KeySet>, Refusal> {
        if state.is_static() {
            return Err(Refusal::UnknownKid);
        }
        let mut last = state.refetch.lock().await;
        // A concurrent request may have fetched while this one waited.
        if let Some(set) = state.current(&self.timing) {
            if set.keys.contains_key(kid) {
                return Ok(set);
            }
        }
        if last.is_some_and(|at| at.elapsed() < self.timing.kid_refetch) {
            return Err(Refusal::UnknownKid);
        }
        *last = Some(Instant::now());
        self.refresh_one(state).await;
        state
            .current(&self.timing)
            .ok_or(Refusal::IssuerUnavailable)
    }
}

fn alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        _ => "",
    }
}

fn refusal_for(kind: &jsonwebtoken::errors::ErrorKind) -> Refusal {
    use jsonwebtoken::errors::ErrorKind;
    match kind {
        ErrorKind::InvalidAudience => Refusal::Audience,
        ErrorKind::ExpiredSignature | ErrorKind::ImmatureSignature => Refusal::Expired,
        ErrorKind::InvalidSignature | ErrorKind::InvalidEcdsaKey | ErrorKind::InvalidRsaKey(_) => {
            Refusal::Signature
        }
        ErrorKind::InvalidAlgorithm => Refusal::Algorithm,
        ErrorKind::InvalidIssuer
        | ErrorKind::MissingRequiredClaim(_)
        | ErrorKind::InvalidSubject => Refusal::Claims,
        _ => Refusal::Signature,
    }
}

/// The usable keys of a JWKS document: RSA and EC signing keys with a `kid`.
fn parse_jwks(document: &serde_json::Value) -> HashMap<String, (DecodingKey, Option<String>)> {
    let mut keys = HashMap::new();
    let Some(entries) = document.get("keys").and_then(serde_json::Value::as_array) else {
        return keys;
    };
    for entry in entries {
        if entry
            .get("use")
            .and_then(|u| u.as_str())
            .is_some_and(|u| u != "sig")
        {
            continue;
        }
        let Some(kid) = entry.get("kid").and_then(|k| k.as_str()) else {
            continue;
        };
        let Some(key) = crate::oidc::decoding_key(entry) else {
            continue;
        };
        let alg = entry.get("alg").and_then(|a| a.as_str()).map(str::to_owned);
        keys.insert(kid.to_owned(), (key, alg));
    }
    keys
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;

    // A fixed P-256 test key pair (never used outside tests).
    pub const EC_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbZfrk5CrHLQ0uHsU
b2+hQjXGl1vVnRWjvw34vKtPVhihRANCAARlkh5HRV7WVDoD8Kuy183bulW+kpdL
fRc8XSt4XllsBoL7H56YjvlHJOkccbg+p6S7iMWgbnR7GX3h394eiq9l
-----END PRIVATE KEY-----";
    pub const EC_JWK_X: &str = "ZZIeR0Ve1lQ6A_CrstfN27pVvpKXS30XPF0reF5ZbAY";
    pub const EC_JWK_Y: &str = "gvsfnpiO-Uck6RxxuD6npLuIxaBudHsZfeHf3h6Kr2U";

    pub fn jwks(kid: &str) -> serde_json::Value {
        json!({"keys": [{"kty": "EC", "crv": "P-256", "x": EC_JWK_X, "y": EC_JWK_Y,
                         "kid": kid, "use": "sig", "alg": "ES256"}]})
    }

    fn issuer(jwks: Option<serde_json::Value>, jwks_uri: Option<String>) -> WorkloadIssuerSnapshot {
        WorkloadIssuerSnapshot {
            id: "test".into(),
            issuer: "https://oidc.test".into(),
            audience: "einfachllm".into(),
            discovery: false,
            jwks_uri,
            jwks,
            algorithms: vec!["RS256".into(), "ES256".into()],
            max_token_lifetime_seconds: 3600,
        }
    }

    fn sign(kid: &str, claims: serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.into());
        let key = EncodingKey::from_ec_pem(EC_PRIVATE_PEM.as_bytes()).expect("pem");
        jsonwebtoken::encode(&header, &claims, &key).expect("sign")
    }

    fn claims() -> serde_json::Value {
        let now = jsonwebtoken::get_current_timestamp() as i64;
        json!({"iss": "https://oidc.test", "aud": ["einfachllm"], "iat": now,
               "nbf": now, "exp": now + 600, "sub": "system:serviceaccount:agents:bot"})
    }

    fn with(mut base: serde_json::Value, patch: serde_json::Value) -> serde_json::Value {
        for (k, v) in patch.as_object().unwrap() {
            if v.is_null() {
                base.as_object_mut().unwrap().remove(k);
            } else {
                base[k] = v.clone();
            }
        }
        base
    }

    async fn static_store() -> WorkloadStore {
        let store = WorkloadStore::new(reqwest::Client::new());
        store.sync(&[issuer(Some(jwks("k1")), None)]).await;
        store
    }

    #[test]
    fn a_binding_hash_can_never_equal_a_bearer_hash() {
        let hash = binding_hash("https://oidc.test", "system:serviceaccount:a:b");
        assert!(hash.starts_with("wl:"));
        assert_ne!(hash.len(), 64);
    }

    #[tokio::test]
    async fn a_valid_token_names_its_issuer_and_subject() {
        let store = static_store().await;
        let verdict = store
            .verify(&sign("k1", claims()))
            .await
            .expect("workload token");
        assert_eq!(
            verdict,
            Ok(Verified {
                issuer: "https://oidc.test".into(),
                subject: "system:serviceaccount:agents:bot".into()
            })
        );
    }

    #[tokio::test]
    async fn anything_else_is_not_a_workload_token() {
        let store = static_store().await;
        assert!(store.verify("ein_abc").await.is_none());
        assert!(store.verify("a.b.c").await.is_none());
        let other = with(claims(), json!({"iss": "https://elsewhere"}));
        assert!(store.verify(&sign("k1", other)).await.is_none());
    }

    #[tokio::test]
    async fn each_failure_is_refused_with_its_reason() {
        let store = static_store().await;
        let now = jsonwebtoken::get_current_timestamp() as i64;
        let cases = [
            (
                with(claims(), json!({"aud": ["other"]})),
                "k1",
                Refusal::Audience,
            ),
            (
                with(claims(), json!({"exp": now - 600, "iat": now - 1200})),
                "k1",
                Refusal::Expired,
            ),
            (
                with(claims(), json!({"nbf": now + 600})),
                "k1",
                Refusal::Expired,
            ),
            (
                with(claims(), json!({"exp": now + 7200})),
                "k1",
                Refusal::Lifetime,
            ),
            (
                with(claims(), json!({"iat": now + 600, "exp": now + 900})),
                "k1",
                Refusal::Lifetime,
            ),
            (with(claims(), json!({"exp": null})), "k1", Refusal::Claims),
            (with(claims(), json!({"iat": null})), "k1", Refusal::Claims),
            (with(claims(), json!({"sub": null})), "k1", Refusal::Claims),
            (with(claims(), json!({"sub": ""})), "k1", Refusal::Claims),
            (claims(), "k2", Refusal::UnknownKid),
        ];
        for (claims, kid, want) in cases {
            let got = store
                .verify(&sign(kid, claims.clone()))
                .await
                .expect("workload token");
            assert_eq!(got, Err(want), "{claims}");
        }
        // A tampered payload breaks the signature.
        let token = sign("k1", claims());
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        parts[1] = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&with(claims(), json!({"sub": "system:serviceaccount:x:y"})))
                .unwrap(),
        );
        assert_eq!(
            store.verify(&parts.join(".")).await,
            Some(Err(Refusal::Signature))
        );
    }

    #[tokio::test]
    async fn only_the_issuers_asymmetric_algorithms_pass() {
        let store = static_store().await;
        // `alg: none` and HS256 signed with the public key's bytes.
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"k1"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims()).unwrap());
        assert_eq!(
            store.verify(&format!("{none_header}.{payload}.")).await,
            Some(Err(Refusal::Claims))
        );
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("k1".into());
        let hs = jsonwebtoken::encode(
            &header,
            &claims(),
            &EncodingKey::from_secret(EC_JWK_X.as_bytes()),
        )
        .unwrap();
        assert_eq!(store.verify(&hs).await, Some(Err(Refusal::Algorithm)));
        // An embedded key in the header is ignored: the issuer's set decides.
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("unlisted".into());
        header.jku = Some("https://attacker.example/jwks".into());
        let key = EncodingKey::from_ec_pem(EC_PRIVATE_PEM.as_bytes()).unwrap();
        let token = jsonwebtoken::encode(&header, &claims(), &key).unwrap();
        assert_eq!(store.verify(&token).await, Some(Err(Refusal::UnknownKid)));
    }

    /// A tiny JWKS server counting its fetches.
    async fn jwks_server(kid: &'static str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    axum::Json(jwks(kid))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/jwks"), hits)
    }

    #[tokio::test]
    async fn unknown_kids_cost_at_most_one_fetch_per_interval() {
        use std::sync::atomic::Ordering;
        let (uri, hits) = jwks_server("k1").await;
        let store = WorkloadStore::new(reqwest::Client::new());
        store.sync(&[issuer(None, Some(uri))]).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "fetched once when configured"
        );
        assert!(matches!(
            store.verify(&sign("k1", claims())).await,
            Some(Ok(_))
        ));
        for kid in ["r1", "r2", "r3", "r4"] {
            assert_eq!(
                store.verify(&sign(kid, claims())).await,
                Some(Err(Refusal::UnknownKid))
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2, "one refetch for the burst");
    }

    #[tokio::test]
    async fn a_failing_refresh_keeps_the_last_set_until_the_staleness_bound() {
        let (uri, _) = jwks_server("k1").await;
        let timing = Timing {
            max_stale: Duration::from_millis(200),
            ..Timing::default()
        };
        let store = WorkloadStore::with_timing(reqwest::Client::new(), timing);
        let mut config = issuer(None, Some(uri));
        store.sync(std::slice::from_ref(&config)).await;
        assert!(matches!(
            store.verify(&sign("k1", claims())).await,
            Some(Ok(_))
        ));
        // The issuer goes away: a refresh fails and the old set stays.
        let state = Arc::clone(
            store
                .issuers
                .read()
                .unwrap()
                .get("https://oidc.test")
                .unwrap(),
        );
        config.jwks_uri = Some("http://127.0.0.1:1/jwks".into());
        assert!(store.load_keys(&config).await.is_none());
        assert!(state.current(&store.timing).is_some());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            store.verify(&sign("k1", claims())).await,
            Some(Err(Refusal::IssuerUnavailable))
        );
    }

    #[tokio::test]
    async fn an_unreachable_issuer_refuses_and_a_removed_one_is_forgotten() {
        let store = WorkloadStore::new(reqwest::Client::new());
        store
            .sync(&[issuer(None, Some("http://127.0.0.1:1/jwks".into()))])
            .await;
        assert_eq!(
            store.verify(&sign("k1", claims())).await,
            Some(Err(Refusal::IssuerUnavailable))
        );
        store.sync(&[]).await;
        assert!(store.is_empty());
        assert!(store.verify(&sign("k1", claims())).await.is_none());
    }
}
