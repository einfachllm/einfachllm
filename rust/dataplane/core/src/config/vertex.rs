//! Vertex AI / Gemini for `protocol: vertex` targets.
//!
//! The upstream is Vertex AI's OpenAI-compatible Chat Completions endpoint:
//! the OpenAI wire format under `endpoints/openapi` of a project and
//! location
//! (`https://<region>-aiplatform.googleapis.com/v1/projects/P/locations/L/endpoints/openapi`).
//! Bodies, SSE chunks and usage blocks are the ones the OpenAI path already
//! relays; the model in the body names the model (`google/gemini-…`), and no
//! `api-version` or query parameter is sent. Only two things differ, and both
//! live here:
//!
//! - the URL: `base_url` is the project/location root
//!   (`…/v1/projects/P/locations/L`, or an API Gateway route ending in one),
//!   with or without `/endpoints/openapi` already on it, and it is joined so
//!   the compat prefix appears exactly once;
//! - the credential: a Google service-account key, service-account JSON
//!   only (no API key, no ADC). Its `private_key` signs an RS256 assertion
//!   — issuer and subject the service account, audience the key's
//!   `token_uri`, the Cloud Platform scope — which is exchanged for an
//!   OAuth2 access token with the JWT-bearer grant (RFC 7523) and cached
//!   per provider until shortly before it expires. The signing is the one
//!   the [`secrets`](super::secrets) GCP Secret Manager backend does, so a
//!   deployment reads the same kind of key in both places.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION};
use serde_json::Value;
use sha2::Digest;

use super::snapshot::{ProviderCfg, Target};

/// The OAuth2 token endpoint of a service-account key file when the file
/// does not name one — the one Google's own clients post the assertion to.
pub const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// The scope a Vertex AI request is served under. It is deliberately the
/// broad Cloud Platform one — the same scope the Secret Manager backend
/// mints with: Vertex's own surface has no published stable audience, and
/// the grants on the key decide what the service account may call.
pub const VERTEX_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// The assertion's lifetime. Google accepts at most an hour; every exchange
/// signs a fresh assertion, so it is only ever presented right after it is
/// signed.
const ASSERTION_LIFETIME_SECS: i64 = 3600;
/// A token is re-minted this long before Google says it expires, so one
/// minted at the edge never reaches Vertex already dead.
const REFRESH_MARGIN: Duration = Duration::from_secs(300);
/// Google answers `expires_in` on every grant; a body without it is read as
/// the shortest lifetime the OAuth2 server issues.
const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// The longest lifetime a minted token is trusted for, whatever `expires_in`
/// says: Google issues none longer. An absurd figure from the token endpoint
/// (or a proxy in front of it) is clamped, not trusted: past ~1.8e19 s it
/// would panic `Duration::from_secs_f64` on every mint, with no failure
/// backoff recorded, and a merely huge one would cache a token for good.
const MAX_TTL: Duration = Duration::from_secs(86_400);
/// After a failed mint, requests fail fast for this long instead of each
/// one hitting the token endpoint again.
const FAILURE_BACKOFF: Duration = Duration::from_secs(5);
/// The whole token request, connect to body: the shared client's read bound
/// is sized for generation, and a hung token endpoint must not hold a
/// request (or the probe) for that long.
const MINT_TIMEOUT: Duration = Duration::from_secs(10);
/// The path of the OpenAI-compatible surface under a project/location root.
const COMPAT_PREFIX: &str = "/endpoints/openapi";

/// The service-account key a Vertex provider authenticates with, as read
/// out of the key's JSON. The loader already requires a `service_account`
/// key carrying a non-empty `client_email` and `private_key`; what it finds
/// here instead is a credential that cannot be minted with, which is a
/// per-request error, not a boot error — and never a message naming the key.
#[derive(Clone)]
pub struct ServiceAccountJson {
    /// SHA-256 of the key JSON as configured: what a slot remembers, so a
    /// reload that swaps the key file mints anew. Never in a message, and
    /// compared instead of the key's own fields.
    fingerprint: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

/// Two keys are the same credential when their JSON is: the fingerprint is a
/// digest of all of it, so the private key is never compared directly.
impl PartialEq for ServiceAccountJson {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}
impl Eq for ServiceAccountJson {}

/// Never the private key: a `{:?}` of a cache entry or an error path must
/// not be able to print it.
impl std::fmt::Debug for ServiceAccountJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountJson")
            .field("client_email", &self.client_email)
            .field("token_uri", &self.token_uri)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ServiceAccountJson {
    /// Read the key out of a provider's `google_service_account_json`.
    /// `None` when none is configured (absent, empty or blank).
    fn of_json(provider_id: &str, json: &Option<String>) -> Option<ServiceAccountJson> {
        let json = json.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
        ServiceAccountJson::parse(provider_id, json).ok()
    }

    /// The key fields of the JSON, with the token endpoint defaulting to
    /// Google's. Errors name the provider and what the key lacks, never a
    /// field of it.
    pub fn parse(provider_id: &str, json: &str) -> Result<ServiceAccountJson, String> {
        let key: Value =
            serde_json::from_str(json).map_err(|_| key_error(provider_id, "is not JSON"))?;
        let field = |name: &str| -> Result<String, String> {
            key.get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| key_error(provider_id, &format!("has no {name}")))
        };
        let kind = key.get("type").and_then(Value::as_str).unwrap_or("").trim();
        if !kind.is_empty() && kind != "service_account" {
            return Err(key_error(
                provider_id,
                &format!("is not a service-account key (type '{kind}')"),
            ));
        }
        let token_uri = key
            .get("token_uri")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_TOKEN_URI)
            .to_owned();
        // The key's `token_uri` is admin-editable data and the gateway POSTs
        // the signed assertion to it: only an http(s) destination outside the
        // metadata/link-local ranges is allowed, exactly as for every other
        // configured upstream.
        //
        // The cheap half of `egress::check_endpoint` runs here, on a path
        // that also serves requests: scheme plus IP-literal address, no DNS.
        // A hostname is resolved by the guarded client actually connecting,
        // which refuses a metadata/link-local answer at that point — the full
        // `check_endpoint` would block on DNS on every request.
        if token_uri_problem(&token_uri).is_some() {
            return Err(key_error(
                provider_id,
                "has a token_uri that is not an allowed http(s) endpoint",
            ));
        }
        Ok(ServiceAccountJson {
            fingerprint: hex::encode(sha2::Sha256::digest(json.as_bytes())),
            client_email: field("client_email")?,
            private_key: field("private_key")?,
            token_uri,
        })
    }

    /// The key configured on a target; `None` when it carries none.
    pub fn of(target: &Target) -> Option<ServiceAccountJson> {
        ServiceAccountJson::of_json(&target.provider_id, &target.google_service_account_json)
    }

    /// The key configured on a provider entry; `None` when it carries none.
    pub fn of_provider(provider: &ProviderCfg) -> Option<ServiceAccountJson> {
        ServiceAccountJson::of_json(&provider.id, &provider.google_service_account_json)
    }
}

/// A `google_service_account_json` that is not a usable service-account key.
/// Names the provider and what is wrong, never the key or a field of it.
fn key_error(provider_id: &str, why: &str) -> String {
    format!("provider '{provider_id}' Vertex service-account key {why}")
}

/// Why a service-account key's `token_uri` cannot be dialled: not an absolute
/// http(s) URL, or an IP literal in the cloud-metadata/link-local ranges.
/// Hostnames are left to the guarded client (see `ServiceAccountJson::parse`).
pub fn token_uri_problem(token_uri: &str) -> Option<&'static str> {
    let Ok(url) = url::Url::parse(token_uri) else {
        return Some("must be an absolute http(s) URL");
    };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Some("must be an http(s) URL");
    }
    let forbidden = match url.host() {
        Some(url::Host::Ipv4(ip)) => crate::egress::forbidden(ip.into()),
        Some(url::Host::Ipv6(ip)) => crate::egress::forbidden(ip.into()),
        _ => false,
    };
    forbidden.then_some("must not target a cloud metadata or link-local address")
}

#[derive(Clone)]
struct Cached {
    key: ServiceAccountJson,
    token: String,
    usable_until: Instant,
}

#[derive(Default)]
struct Slot {
    cached: Option<Cached>,
    failed: Option<(ServiceAccountJson, Instant, String)>,
}

/// One provider's slot plus the "Vertex refused the cached token" mark. The
/// mark lives outside the lock so `forget` never waits on (or loses to) a
/// request holding the slot: the next request through the lock sees it and
/// drops the cached token.
#[derive(Default)]
struct SlotCell {
    stale: AtomicBool,
    slot: tokio::sync::Mutex<Slot>,
}

/// Minted Google OAuth2 tokens, per provider id. Each provider has its own
/// lock, so concurrent requests share one mint and a slow token endpoint for
/// one provider never holds up another. An entry is reused only for the exact
/// key it was minted for: a reload that rotates the key file mints anew, and
/// in-flight requests on the old key never get the new key's token. Cloning
/// shares the slots, like the azure adapter's cache: every holder of a clone
/// sees one mint per provider.
#[derive(Clone, Default)]
pub struct TokenCache {
    slots: Arc<Mutex<HashMap<String, Arc<SlotCell>>>>,
}

impl TokenCache {
    fn slot(&self, provider_id: &str) -> Arc<SlotCell> {
        self.slots
            .lock()
            .expect("vertex token lock")
            .entry(provider_id.to_owned())
            .or_default()
            .clone()
    }

    /// Drop a provider's cached token (Vertex answered 401 to it), so the
    /// next request mints a fresh one. Marks the slot rather than taking its
    /// lock, so a request holding it at that moment cannot make the 401 be
    /// forgotten. A no-op for providers with no slot yet.
    pub fn forget(&self, provider_id: &str) {
        let cell = self
            .slots
            .lock()
            .expect("vertex token lock")
            .get(provider_id)
            .cloned();
        if let Some(cell) = cell {
            cell.stale.store(true, Ordering::SeqCst);
        }
    }

    async fn token(
        &self,
        client: &reqwest::Client,
        provider_id: &str,
        key: &ServiceAccountJson,
    ) -> Result<String, String> {
        let cell = self.slot(provider_id);
        let mut slot = cell.slot.lock().await;
        if cell.stale.swap(false, Ordering::SeqCst) {
            slot.cached = None;
        }
        let now = Instant::now();
        if let Some(cached) = &slot.cached {
            if cached.key == *key && now < cached.usable_until {
                return Ok(cached.token.clone());
            }
        }
        if let Some((failed_for, at, message)) = &slot.failed {
            if failed_for == key && now.duration_since(*at) < FAILURE_BACKOFF {
                return Err(message.clone());
            }
        }
        // Every exchange signs its own assertion: Google never sees a JWT
        // twice, and none is presented close to its own expiry.
        let assertion = sign_assertion(provider_id, key)?;
        match mint(client, provider_id, key, &assertion).await {
            Ok((token, ttl)) => {
                slot.failed = None;
                slot.cached = Some(Cached {
                    key: key.clone(),
                    token: token.clone(),
                    usable_until: Instant::now() + ttl.saturating_sub(REFRESH_MARGIN),
                });
                Ok(token)
            }
            Err(message) => {
                slot.cached = None;
                slot.failed = Some((key.clone(), Instant::now(), message.clone()));
                Err(message)
            }
        }
    }
}

/// Sign the JWT-bearer assertion of the grant (RFC 7523): issuer and subject
/// are the service account, the audience is its token endpoint, the scope is
/// the Cloud Platform one Vertex serves under, valid for an hour from now.
/// RS256 over the key's `private_key` — the same signing the GCP Secret
/// Manager backend uses. Errors name the provider and the reason, never the
/// key.
fn sign_assertion(provider_id: &str, key: &ServiceAccountJson) -> Result<String, String> {
    let cannot_sign = || key_error(provider_id, "has a private_key that cannot sign");
    let encoding = jsonwebtoken::EncodingKey::from_rsa_pem(key.private_key.as_bytes())
        .map_err(|_| cannot_sign())?;
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": key.client_email,
        "sub": key.client_email,
        "scope": VERTEX_SCOPE,
        "aud": key.token_uri,
        "iat": now,
        "exp": now + ASSERTION_LIFETIME_SECS,
    });
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
        &claims,
        &encoding,
    )
    .map_err(|_| cannot_sign())
}

/// Run the JWT-bearer grant against the key's token endpoint.
/// Errors name the provider and the HTTP status or the OAuth error slug,
/// never the response's free text, the assertion or the key.
async fn mint(
    client: &reqwest::Client,
    provider_id: &str,
    key: &ServiceAccountJson,
    assertion: &str,
) -> Result<(String, Duration), String> {
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", assertion),
    ];
    let response = client
        .post(&key.token_uri)
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(MINT_TIMEOUT)
        .form(&form)
        .send()
        .await
        .map_err(|_| format!("provider '{provider_id}' Vertex token endpoint unreachable"))?;
    let status = response.status();
    let body: Option<Value> = response.json().await.ok();
    let slug = |body: &Option<Value>| -> Option<String> {
        body.as_ref()?
            .get("error")?
            .as_str()
            .map(|s| s.chars().take(64).collect())
    };
    if !status.is_success() {
        return Err(match slug(&body) {
            Some(slug) => format!("provider '{provider_id}' Vertex token request failed: {slug}"),
            None => format!(
                "provider '{provider_id}' Vertex token endpoint returned HTTP {}",
                status.as_u16()
            ),
        });
    }
    let body = body.ok_or_else(|| {
        format!("provider '{provider_id}' Vertex token endpoint sent a non-JSON body")
    })?;
    let token = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            format!("provider '{provider_id}' Vertex token response has no access_token")
        })?;
    Ok((token.to_owned(), ttl_of(&body)))
}

/// `expires_in` as Google sends it: a number on the OAuth2 endpoint, a
/// numeric string on a gateway in front of it.
fn ttl_of(body: &Value) -> Duration {
    let seconds = match body.get("expires_in") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    seconds
        .filter(|s| s.is_finite() && *s > 0.0)
        .map_or(DEFAULT_TTL, |s| {
            Duration::from_secs_f64(s.min(MAX_TTL.as_secs_f64()))
        })
}

/// The URL an OpenAI endpoint path (`/v1/chat/completions`, `/v1/embeddings`,
/// …) of a `vertex` target is sent to: the compatibility prefix
/// (`/endpoints/openapi`) under the project/location `base_url`, with the
/// endpoint's path minus its `/v1` joined once onto it. The base may carry a
/// trailing slash, and may already end in `/endpoints/openapi` (the URL
/// Google's samples hand the OpenAI SDK), so the request always lands on
/// `…/locations/L/endpoints/openapi/<endpoint>`.
pub fn openai_endpoint(base: &str, openai_path: &str) -> String {
    let root = base.trim_end_matches('/');
    let root = root.strip_suffix(COMPAT_PREFIX).unwrap_or(root);
    let root = root.trim_end_matches('/');
    let rest = openai_path.strip_prefix("/v1").unwrap_or(openai_path);
    format!("{root}{COMPAT_PREFIX}{rest}")
}

/// Why a `vertex` `base_url` cannot be a project/location root, or `None`
/// when it is one. Vertex serves the compat surface only under
/// `projects/<project>/locations/<location>`, so a bare regional host (or a
/// root without the project) would 404 on every request; the loader refuses
/// it instead. Only the path is read: an API Gateway route in front of
/// Vertex is fine as long as it ends in the project/location pair.
pub fn base_url_problem(base: &str) -> Option<&'static str> {
    let without_scheme = base.split_once("://").map_or(base, |(_, rest)| rest);
    let path = without_scheme
        .split_once('/')
        .map_or("", |(_, path)| path)
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(COMPAT_PREFIX).unwrap_or(path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        [.., "projects", project, "locations", location]
            if !project.is_empty() && !location.is_empty() =>
        {
            None
        }
        _ => Some(
            "must end in /projects/<project>/locations/<location> \
             (optionally followed by /endpoints/openapi)",
        ),
    }
}

/// The credential header for one request to a Vertex target:
/// `Authorization: Bearer` with a (cached) OAuth2 token minted from
/// `sa_json`. Marked sensitive, so it never reaches a debug log.
pub async fn auth_header(
    cache: &TokenCache,
    client: &reqwest::Client,
    target: &Target,
    sa_json: &str,
) -> Result<(HeaderName, HeaderValue), String> {
    credential(cache, client, &target.provider_id, sa_json).await
}

/// `auth_header` for a provider entry (the probe and the model list): the
/// key is read from the entry itself, the way dispatch reads it from its
/// target.
pub async fn provider_auth_header(
    cache: &TokenCache,
    client: &reqwest::Client,
    provider: &ProviderCfg,
) -> Result<(HeaderName, HeaderValue), String> {
    let Some(sa_json) = provider
        .google_service_account_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(no_credentials(&provider.id));
    };
    credential(cache, client, &provider.id, sa_json).await
}

/// The one message for "this provider cannot authenticate": a `vertex`
/// provider without a service-account key has no other credential to fall
/// back to.
fn no_credentials(provider_id: &str) -> String {
    format!("provider '{provider_id}' has no Vertex service-account credentials")
}

async fn credential(
    cache: &TokenCache,
    client: &reqwest::Client,
    provider_id: &str,
    sa_json: &str,
) -> Result<(HeaderName, HeaderValue), String> {
    if sa_json.trim().is_empty() {
        return Err(no_credentials(provider_id));
    }
    let key = ServiceAccountJson::parse(provider_id, sa_json)?;
    let token = cache.token(client, provider_id, &key).await?;
    let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
        format!("provider '{provider_id}' has a credential that is not a valid header value")
    })?;
    value.set_sensitive(true);
    Ok((AUTHORIZATION, value))
}

#[cfg(test)]
mod tests {
    use super::super::snapshot::Protocol;
    use super::*;

    fn sa_json_with(token_uri: &str, private_key: &str, client_email: &str) -> String {
        serde_json::json!({
            "type": "service_account",
            "project_id": "proj",
            "private_key_id": "0000000000000000000000000000000000000000",
            "private_key": private_key,
            "client_email": client_email,
            "token_uri": token_uri,
        })
        .to_string()
    }

    fn sa_json(token_uri: &str, private_key: &str) -> String {
        sa_json_with(token_uri, private_key, PRIMARY_EMAIL)
    }

    fn key(token_uri: &str, private_key: &str) -> ServiceAccountJson {
        let email = if private_key == TEST_SA_PRIVATE_KEY_ROTATED {
            ROTATED_EMAIL
        } else {
            PRIMARY_EMAIL
        };
        let json = sa_json_with(token_uri, private_key, email);
        ServiceAccountJson::parse("p", &json).expect("test key parses")
    }

    /// Every base form an admin pastes resolves to one compat URL, with the
    /// prefix and the endpoint path each joined exactly once — the path
    /// Google documents for the OpenAI-compatible Chat Completions API.
    #[test]
    fn openai_endpoint_joins_prefix_and_path_once() {
        let root =
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations/europe-west4";
        for (path, tail) in [
            ("/v1/chat/completions", "/chat/completions"),
            ("/v1/embeddings", "/embeddings"),
        ] {
            let want = format!("{root}/endpoints/openapi{tail}");
            for base in [
                root.to_owned(),
                format!("{root}/"),
                format!("{root}///"),
                format!("{root}/endpoints/openapi"),
                format!("{root}/endpoints/openapi/"),
            ] {
                assert_eq!(openai_endpoint(&base, path), want, "{base}");
            }
        }
        // The global endpoint and a gateway route in front of Vertex.
        assert_eq!(
            openai_endpoint(
                "https://aiplatform.googleapis.com/v1/projects/P/locations/global",
                "/v1/chat/completions"
            ),
            "https://aiplatform.googleapis.com/v1/projects/P/locations/global/endpoints/openapi/chat/completions"
        );
        assert_eq!(
            openai_endpoint(
                "https://gw.example.eu/vertex/v1/projects/P/locations/eu",
                "/v1/chat/completions"
            ),
            "https://gw.example.eu/vertex/v1/projects/P/locations/eu/endpoints/openapi/chat/completions"
        );
    }

    /// Only a project/location root can carry the compat surface; anything
    /// else would 404 on every request and is refused at load.
    #[test]
    fn base_url_must_be_a_project_location_root() {
        for ok in [
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations/europe-west4",
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations/europe-west4/",
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations/europe-west4/endpoints/openapi",
            "https://aiplatform.googleapis.com/v1/projects/P/locations/global",
            "https://gw.example.eu/vertex/v1/projects/P/locations/eu",
        ] {
            assert_eq!(base_url_problem(ok), None, "{ok}");
        }
        for bad in [
            "https://europe-west4-aiplatform.googleapis.com",
            "https://europe-west4-aiplatform.googleapis.com/v1",
            "https://europe-west4-aiplatform.googleapis.com/openai/v1",
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P",
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations",
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/P/locations/eu/endpoints/x",
        ] {
            assert!(base_url_problem(bad).is_some(), "{bad}");
        }
    }

    /// One mint serves every request until the token nears expiry; a
    /// rotated key, a 401 (`forget`) or a failure each mint anew, and a
    /// failure is not retried for every request inside the backoff.
    #[tokio::test]
    async fn token_cache_mints_once_and_re_mints_on_change() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static MINTS: AtomicU64 = AtomicU64::new(0);
        static AUD: Mutex<Vec<String>> = Mutex::new(Vec::new());
        /// Which service account each minted assertion was signed by.
        static SIGNERS: Mutex<Vec<String>> = Mutex::new(Vec::new());
        async fn token(
            axum::Form(form): axum::Form<HashMap<String, String>>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            let assertion = form.get("assertion").cloned().unwrap_or_default();
            assert_eq!(
                form["grant_type"],
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            );
            let decoded = decode_assertion_opt(&assertion)
                .or_else(|| decode_assertion_opt_with(&assertion, TEST_SA_PUBLIC_KEY_ROTATED))
                .expect("every assertion is signed by one of the throwaway keys");
            AUD.lock()
                .expect("aud")
                .push(decoded["aud"].as_str().expect("aud claim").to_owned());
            let sub = decoded["sub"].as_str().expect("sub claim").to_owned();
            SIGNERS.lock().expect("signers").push(sub.clone());
            if sub == REFUSED_EMAIL {
                return (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }
            let n = MINTS.fetch_add(1, Ordering::SeqCst) + 1;
            axum::Json(serde_json::json!({"access_token": format!("tok-{n}"), "expires_in": 3599}))
                .into_response()
        }
        let app = axum::Router::new().route("/token", axum::routing::post(token));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_uri = format!("http://{}/token", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = reqwest::Client::new();
        let cache = TokenCache::default();
        let good = key(&token_uri, TEST_SA_PRIVATE_KEY);
        let first = cache.token(&client, "p", &good).await.unwrap();
        assert_eq!(first, "tok-1");
        assert_eq!(cache.token(&client, "p", &good).await.unwrap(), "tok-1");
        assert_eq!(MINTS.load(Ordering::SeqCst), 1);
        // Another provider has its own slot.
        assert_eq!(cache.token(&client, "q", &good).await.unwrap(), "tok-2");
        // A rotated key is a different credential.
        let rotated = key(&token_uri, TEST_SA_PRIVATE_KEY_ROTATED);
        assert_eq!(cache.token(&client, "p", &rotated).await.unwrap(), "tok-3");
        cache.forget("p");
        assert_eq!(cache.token(&client, "p", &rotated).await.unwrap(), "tok-4");
        // A refused grant fails, and fails fast within the backoff. The
        // fake refuses any assertion for the `refused@` service account.
        let refused = ServiceAccountJson::parse(
            "p",
            &sa_json_with(&token_uri, TEST_SA_PRIVATE_KEY, REFUSED_EMAIL),
        )
        .expect("test key parses");
        let err = cache.token(&client, "p", &refused).await.unwrap_err();
        assert_eq!(
            err,
            "provider 'p' Vertex token request failed: invalid_grant"
        );
        assert!(cache.token(&client, "p", &refused).await.is_err());
        // After the backoff the grant is attempted again with a freshly
        // signed assertion (still refused, so a second refused signer).
        let cell = cache.slot("p");
        cell.slot.lock().await.failed = None;
        assert!(cache.token(&client, "p", &refused).await.is_err());
        // A good key mints regardless of the refused one's backoff.
        assert_eq!(cache.token(&client, "p", &good).await.unwrap(), "tok-5");
        // A `forget` while another request holds the slot is not lost: the
        // next request through the lock drops the cached token and mints.
        {
            let _held = cell.slot.lock().await;
            cache.forget("p");
        }
        assert_eq!(cache.token(&client, "p", &good).await.unwrap(), "tok-6");
        assert_eq!(cache.token(&client, "p", &good).await.unwrap(), "tok-6");
        // Only the six accepted mints are counted: the refused grants hit
        // the endpoint twice, and the backoff held the retry in between.
        assert_eq!(MINTS.load(Ordering::SeqCst), 6);
        // Every mint went to the key's own token endpoint with its own
        // service account's assertion, in order, refused ones included.
        let aud = AUD.lock().expect("aud").clone();
        assert_eq!(
            aud,
            vec![token_uri.clone(); 8],
            "one audience per grant attempt"
        );
        assert_eq!(
            SIGNERS.lock().expect("signers").clone(),
            vec![
                PRIMARY_EMAIL.to_owned(),
                PRIMARY_EMAIL.to_owned(),
                ROTATED_EMAIL.to_owned(),
                ROTATED_EMAIL.to_owned(),
                REFUSED_EMAIL.to_owned(),
                REFUSED_EMAIL.to_owned(),
                PRIMARY_EMAIL.to_owned(),
                PRIMARY_EMAIL.to_owned(),
            ],
            "each mint signed by the key it was minted for"
        );
    }

    /// The assertion Google must accept: RS256 by the key's own public half,
    /// issuer and subject the service account, audience the key's
    /// `token_uri`, the Cloud Platform scope, valid for an hour.
    #[test]
    fn assertion_is_a_verifiable_jwt_bearer_grant() {
        let token_uri = "https://oauth2.example/token";
        let assertion = sign_assertion("p", &key(token_uri, TEST_SA_PRIVATE_KEY)).expect("signed");
        let claims = decode_assertion(&assertion);
        assert_eq!(claims["iss"], PRIMARY_EMAIL);
        assert_eq!(claims["sub"], PRIMARY_EMAIL);
        assert_eq!(claims["scope"], VERTEX_SCOPE);
        assert_eq!(claims["aud"], token_uri);
        let iat = claims["iat"].as_i64().expect("iat");
        let exp = claims["exp"].as_i64().expect("exp");
        assert_eq!(exp - iat, ASSERTION_LIFETIME_SECS);
        // The rotated key's assertion does not verify under this key's
        // public half — a slot can never serve another key's token.
        let other =
            sign_assertion("p", &key(token_uri, TEST_SA_PRIVATE_KEY_ROTATED)).expect("signed");
        decode_assertion_err(&other, TEST_SA_PUBLIC_KEY).expect_err("wrong key");
        // A key file that names no token endpoint uses Google's own.
        let json = serde_json::json!({
            "type": "service_account",
            "client_email": "sa@proj.iam.gserviceaccount.com",
            "private_key": TEST_SA_PRIVATE_KEY,
        })
        .to_string();
        assert_eq!(
            ServiceAccountJson::parse("p", &json)
                .expect("key")
                .token_uri,
            DEFAULT_TOKEN_URI
        );
    }

    #[test]
    fn a_key_that_is_not_a_service_account_key_is_refused() {
        // Absent, empty and blank are all "no credentials", not an error.
        for json in [None, Some(String::new()), Some("   ".to_owned())] {
            assert!(
                ServiceAccountJson::of_json("p", &json).is_none(),
                "{json:?}"
            );
        }
        // Anything else the key cannot be used for is an error naming the
        // provider and the reason — never the key's content.
        let cases = [
            ("not json at all", "is not JSON"),
            (
                r#"{"type": "authorized_user", "client_email": "e", "private_key": "k"}"#,
                "is not a service-account key (type 'authorized_user')",
            ),
            (
                r#"{"type": "service_account", "private_key": "k"}"#,
                "has no client_email",
            ),
            (
                r#"{"type": "service_account", "client_email": "e"}"#,
                "has no private_key",
            ),
            (
                r#"{"type": "service_account", "client_email": " ", "private_key": "k"}"#,
                "has no client_email",
            ),
        ];
        for (json, why) in cases {
            let err = ServiceAccountJson::parse("p", json).unwrap_err();
            assert_eq!(
                err,
                format!("provider 'p' Vertex service-account key {why}"),
                "{json}"
            );
            assert!(
                !err.contains("PRIVATE KEY"),
                "the key never reaches the message"
            );
        }
        // Two key files differ by their fingerprint, so a rotation mints
        // anew even with the same client email; the same file does not.
        let a = ServiceAccountJson::parse("p", &sa_json(DEFAULT_TOKEN_URI, TEST_SA_PRIVATE_KEY))
            .expect("a");
        let b = ServiceAccountJson::parse(
            "p",
            &sa_json(DEFAULT_TOKEN_URI, TEST_SA_PRIVATE_KEY_ROTATED),
        )
        .expect("b");
        assert_ne!(a, b);
        assert_eq!(
            ServiceAccountJson::parse("p", &sa_json(DEFAULT_TOKEN_URI, TEST_SA_PRIVATE_KEY))
                .expect("a2"),
            a
        );
        // The fingerprint is a digest, never a slice of the key.
        assert_eq!(a.fingerprint.len(), 64);
        assert!(a.fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        // Nor does a debug print carry it.
        let debug = format!("{a:?}");
        assert!(!debug.contains("PRIVATE KEY"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    /// The key's `token_uri` is admin-editable, and the gateway POSTs the
    /// signed assertion to it: only an http(s) URL outside the
    /// metadata/link-local ranges may be dialled. The path is checked
    /// without DNS (that runs in the guarded client), so an IP literal is
    /// judged here and a hostname is left to connect time.
    #[test]
    fn a_token_uri_must_be_an_allowed_http_endpoint() {
        for url in [
            DEFAULT_TOKEN_URI,
            "https://oauth2.googleapis.com/token",
            "http://127.0.0.1:8080/token",
        ] {
            assert!(token_uri_problem(url).is_none(), "{url}");
            ServiceAccountJson::parse("p", &sa_json(url, TEST_SA_PRIVATE_KEY))
                .unwrap_or_else(|err| panic!("{url}: {err}"));
        }
        for url in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:4318",
            "not a url",
            "http://169.254.169.254/computeMetadata/v1/",
            "http://[fd00:ec2::254]/token",
        ] {
            assert!(token_uri_problem(url).is_some(), "{url}");
            let err =
                ServiceAccountJson::parse("p", &sa_json(url, TEST_SA_PRIVATE_KEY)).expect_err(url);
            assert_eq!(
                err,
                "provider 'p' Vertex service-account key has a token_uri that is not an \
                 allowed http(s) endpoint"
            );
            assert!(!err.contains("PRIVATE KEY"), "{err}");
        }
    }

    #[tokio::test]
    async fn without_a_service_account_key_there_is_no_credential() {
        let cache = TokenCache::default();
        let client = reqwest::Client::new();
        assert_eq!(
            provider_auth_header(&cache, &client, &provider(None))
                .await
                .unwrap_err(),
            "provider 'p' has no Vertex service-account credentials"
        );
        // A target's key is handed to `auth_header` by the caller; blank is
        // the same absence.
        assert_eq!(
            auth_header(&cache, &client, &target(), "")
                .await
                .unwrap_err(),
            "provider 'p' has no Vertex service-account credentials"
        );
        assert_eq!(
            auth_header(&cache, &client, &target(), "   ")
                .await
                .unwrap_err(),
            "provider 'p' has no Vertex service-account credentials"
        );
        // A key that is present but not a service-account key names the
        // provider and the reason.
        assert_eq!(
            provider_auth_header(&cache, &client, &provider(Some("{".to_owned())))
                .await
                .unwrap_err(),
            "provider 'p' Vertex service-account key is not JSON"
        );
    }

    /// The cache's shape is a contract with the gateway: one value lives on
    /// the shared state (`Send + Sync`), is handed to clones of the request
    /// state (`Clone`), and starts empty (`Default`).
    #[test]
    fn the_cache_is_a_shared_default_clone() {
        fn assert_cache<T: Clone + Send + Sync + Default>() {}
        assert_cache::<TokenCache>();
        let cache = TokenCache::default();
        cache.forget("nobody"); // forget on an unknown provider is a no-op
    }

    #[tokio::test]
    async fn the_credential_is_a_sensitive_bearer_header() {
        let app = axum::Router::new().route(
            "/token",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({"access_token": "ya29.test", "expires_in": 3599}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_uri = format!("http://{}/token", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let json = sa_json(&token_uri, TEST_SA_PRIVATE_KEY);

        let (name, value) = provider_auth_header(
            &TokenCache::default(),
            &reqwest::Client::new(),
            &provider(Some(json.clone())),
        )
        .await
        .expect("bearer");
        assert_eq!(name, AUTHORIZATION);
        assert_eq!(value.to_str().expect("ascii"), "Bearer ya29.test");
        assert!(value.is_sensitive());
        // The same mint through the target entry point.
        let (name, value) = auth_header(
            &TokenCache::default(),
            &reqwest::Client::new(),
            &target(),
            &json,
        )
        .await
        .expect("bearer");
        assert_eq!(name, AUTHORIZATION);
        assert_eq!(value.to_str().expect("ascii"), "Bearer ya29.test");
        assert!(value.is_sensitive());
    }

    /// A refused mint names the provider and the slug, never the key: the
    /// whole credential is in the request, so an echoing server is the test.
    #[tokio::test]
    async fn a_refused_mint_never_echoes_the_key() {
        let app = axum::Router::new().route(
            "/token",
            axum::routing::post(|body: String| async move {
                // Echo everything back: the only way to prove nothing of the
                // key or the assertion reaches the message.
                (
                    axum::http::StatusCode::UNAUTHORIZED,
                    [(reqwest::header::CONTENT_TYPE.as_str(), "application/json")],
                    body,
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_uri = format!("http://{}/token", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let err = provider_auth_header(
            &TokenCache::default(),
            &reqwest::Client::new(),
            &provider(Some(sa_json(&token_uri, TEST_SA_PRIVATE_KEY))),
        )
        .await
        .unwrap_err();
        assert_eq!(err, "provider 'p' Vertex token endpoint returned HTTP 401");
        assert!(!err.contains("PRIVATE KEY"), "{err}");
        assert!(!err.contains("ya29"), "{err}");
    }

    #[test]
    fn ttl_reads_numbers_and_numeric_strings() {
        assert_eq!(
            ttl_of(&serde_json::json!({"expires_in": 3599})),
            Duration::from_secs(3599)
        );
        assert_eq!(
            ttl_of(&serde_json::json!({"expires_in": "1800"})),
            Duration::from_secs(1800)
        );
        assert_eq!(ttl_of(&serde_json::json!({})), DEFAULT_TTL);
        assert_eq!(ttl_of(&serde_json::json!({"expires_in": -5})), DEFAULT_TTL);
        assert_eq!(ttl_of(&serde_json::json!({"expires_in": "x"})), DEFAULT_TTL);
        for absurd in [
            serde_json::json!(1e300),
            serde_json::json!("1e20"),
            serde_json::json!(1e10),
        ] {
            assert_eq!(ttl_of(&serde_json::json!({"expires_in": absurd})), MAX_TTL);
        }
    }

    /// Verify an assertion against the throwaway key's public half; the
    /// audience is not pinned here because the mint tests use a loopback
    /// token endpoint.
    fn decode_assertion(jwt: &str) -> Value {
        decode_assertion_err(jwt, TEST_SA_PUBLIC_KEY).expect("verifies with the public half")
    }

    /// The same, without panicking: `None` when the JWT does not verify
    /// under the primary key's public half at all.
    fn decode_assertion_opt(jwt: &str) -> Option<Value> {
        decode_assertion_err(jwt, TEST_SA_PUBLIC_KEY).ok()
    }

    /// The same against any public half, so the test fake can tell the two
    /// throwaway keys' assertions apart.
    fn decode_assertion_opt_with(jwt: &str, public_key: &str) -> Option<Value> {
        decode_assertion_err(jwt, public_key).ok()
    }

    fn decode_assertion_err(jwt: &str, public_key: &str) -> Result<Value, String> {
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.validate_aud = false;
        validation.validate_exp = false;
        jsonwebtoken::decode::<Value>(
            jwt,
            &jsonwebtoken::DecodingKey::from_rsa_pem(public_key.as_bytes()).expect("pub"),
            &validation,
        )
        .map(|data| data.claims)
        .map_err(|err| err.to_string())
    }

    // The snapshot's credential fields, built here so the module's tests
    // stand alone; `google_service_account_json` is the one this adapter
    // reads.
    fn provider(json: Option<String>) -> ProviderCfg {
        ProviderCfg {
            id: "p".to_owned(),
            provider_type: "cloud".to_owned(),
            region: "eu".to_owned(),
            protocol: Protocol::Vertex,
            base_url: "https://europe-west4-aiplatform.googleapis.com".to_owned(),
            has_api_key: false,
            api_key: None,
            max_concurrency: None,
            azure_tenant_id: None,
            azure_client_id: None,
            azure_client_secret: None,
            azure_authority_host: None,
            google_service_account_json: json,
        }
    }

    fn target() -> Target {
        Target {
            provider_id: "p".to_owned(),
            base_url: "https://europe-west4-aiplatform.googleapis.com".to_owned(),
            upstream_model: "gemini-2.5-pro".to_owned(),
            region: "eu".to_owned(),
            provider_type: "cloud".to_owned(),
            protocol: Protocol::Vertex,
            api_key: None,
            aws_region: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            aws_session_token: None,
            azure_tenant_id: None,
            azure_client_id: None,
            azure_client_secret: None,
            azure_authority_host: None,
            google_service_account_json: None,
            input_price: None,
            output_price: None,
            cached_input_price: None,
            cache_write_price: None,
            reasoning_output_price: None,
            reference_input_price: None,
            reference_output_price: None,
            cache_ratio: 1.0,
            parameter_drop: vec![],
            parameter_override: serde_json::Map::new(),
            weight: 1,
            max_concurrency: None,
            first_byte_timeout_secs: None,
            read_timeout_secs: None,
            degraded_after_secs: None,
            context_length: None,
            max_output_tokens: None,
            capabilities: vec![],
            decision_option: None,
        }
    }

    // A throwaway 2048-bit RSA pair generated for these tests; it signs
    // nothing but the assertions below. Same shape as the key `secrets`
    // uses for its GCP assertions: PKCS#8 with the `service_account` fields
    // around it.
    const TEST_SA_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQCqfoKo91wCOiGI
RPQswwdw9pjPcI1gauMHHAga1apr3gLFKLZ1USbxCLl6XRO1QwgIe8unsc9ROIru
+zYFzp5X3+NwLCm2pG/GNix65Ozj998Oqu7h8Oo/z5pS2/OObjzV6JabTo3BiwgG
rToArYX1ydQF4AuRk0bcqR7JPX2KEMotRfpdB2xhVPIgXpJhWx+FZFIY1BJO4Kle
0cn9ewcGn53/iOj6tq27S+MJYeOM8O8TK5WKUnODfcfGzwSW4DRReXQPpBTSNMax
AR30sqFcPp7AI3lpSZgX0T8yQnCBVgrgYVT9um0ptRF16Zgs6n2VHshLNpI9R5/d
rBI09Q9xAgMBAAECggEABALyBBO94HeJrnEg5aS5GhlTQx481VXufY5VSnxYhC03
F3h7workRauU4aIrAorPN5PiGNIANMMF0dWrUbuo0hx8d3kyig+YaauApGuaf0qn
vuqasEpA2LuDwAtY0bMaT1YnpQPWJgWlbLLKuJVcn4neKT06SHSUqEB6bvW5bHQq
1e//B6mYUJdhmGmfhStDpa5tV8EAXnfgij+HYfQhnF/M2E2p9jXTEeMSocjEHUaE
uwpGTSa/91am+fzthi51VvtAmAuTCSWzrRPszomPEJ1jUPT1GU1QD7Lt8HwG0u9f
tmfuoynVYZXIe5QlrEr0nKO3v8BG42Gsq+op9cBXoQKBgQDbLQqmSNYRO54bkczR
w4mbWYfgRLKS7qMX05TVKYjkM4DqvTCR0CQFTVtsIQfQVaB/b4Ho+0NCPqYzdk6v
XeOHwIQ2Xt/MA/etLCLdfHU/uZdyhlSbU7a4xh6boF9AkEA4hj1lXPEnTb338m8Q
VoIMfxmKxSwwUwZIfZLRP1tJRQKBgQDHI58cWnsSZoMCa4DUaDr35SACkQCbBeLB
VhnSYc5ZMdkaLFig5jV5qQSh7hiuRSeYOJSIdlBrB1AOZcR7OP1q6oJtSc666APa
TXv8/VNcoEDqweXEznMaQO53LJ88EUKKATawW/n952SpDylOUnw2twDb/ju/8CNz
AKpf2lLSPQKBgQDNzVNspIPtlo91z8gFR5iUuNLvcVJEybN3EgN0zRVvQjVRNei/
YjQQjnzD4ZgWtfCI+MmBXT3gnDcvp21nGcAmnk0HSLrYNPmCMClk1BK8jaZ5sU0M
tOSkR9RByarnUwwah2JrJYSDpWo1wf0r2C8xUL9JIK/HiI4jz1XnCZjMCQKBgQCO
q5Wt8aElAK6xyCVniDlfKxew3wQJDMF1dGNRl+MHgjAhkU36EJSVUiNQhE3IZSFF
7Jt13RYmZ/nSJtUK1zywIc1J0Uw8GkfQWh0PlsrnnKSFzF76jlJmp8hxN1Xp6g+6
4b21wl+rqeEzQfp885msdZY3BsD19WzgUsS9oaQenQKBgQCdxaSgR+Zgu9AsopO6
ZIqpQonWLfcDhEMPSliySchbM3KOTPQp9zgpbjqRMuXGHFZ80piExjB47YZPSi7W
jWIzpTlUWo0CMmtYTPMsDj8QoOtlXv2xGfKIjH7QqJ1xBqrLrAsJPb5PFIQvOv3v
OMYhe7gpgzmHWXP41ZPmv6nBxQ==
-----END PRIVATE KEY-----
";
    const TEST_SA_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqn6CqPdcAjohiET0LMMH
cPaYz3CNYGrjBxwIGtWqa94CxSi2dVEm8Qi5el0TtUMICHvLp7HPUTiK7vs2Bc6e
V9/jcCwptqRvxjYseuTs4/ffDqru4fDqP8+aUtvzjm481eiWm06NwYsIBq06AK2F
9cnUBeALkZNG3KkeyT19ihDKLUX6XQdsYVTyIF6SYVsfhWRSGNQSTuCpXtHJ/XsH
Bp+d/4jo+ratu0vjCWHjjPDvEyuVilJzg33Hxs8EluA0UXl0D6QU0jTGsQEd9LKh
XD6ewCN5aUmYF9E/MkJwgVYK4GFU/bptKbURdemYLOp9lR7ISzaSPUef3awSNPUP
cQIDAQAB
-----END PUBLIC KEY-----
";
    // A second throwaway pair, standing in for a rotated key file. Its
    // service account differs in its email, so a test can tell whose
    // assertion the token endpoint saw.
    const PRIMARY_EMAIL: &str = "sa@proj.iam.gserviceaccount.com";
    const ROTATED_EMAIL: &str = "rotated@proj.iam.gserviceaccount.com";
    /// A service account the test token endpoint refuses every grant for.
    const REFUSED_EMAIL: &str = "refused@proj.iam.gserviceaccount.com";
    const TEST_SA_PUBLIC_KEY_ROTATED: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlGhxY1EblClejjyBTKX5
npBBBpJqne7YZGIuIXQwpAswotGL26W3ZDc0aEA6FLGg0YHbvEnPhgEb1pRbvKtm
tQeqEN7+AuWfGbDpGNUISaE9zIQ6Q3Dlv6x/3oRF+IFg4gE+e57bu66NoXD6m6l1
EVKcNEJsrTD6+NVhMbzBMGxsFSjVxW5SfZiU1z/FA5FQqlFvp2mUYNxubNt+6OjO
kX2J8vEtrwsO7cXY5/UIxkAzc6Zixgmp6jon3YkqnSAWodOV2kQ7a5r+Gn0qY+c5
bN8WaMqR/029VnFY6YJ19ni2n2K0xwKOIgD0o75YhzC4lcB9uItASvEpClNRuIP5
YQIDAQAB
-----END PUBLIC KEY-----
";
    const TEST_SA_PRIVATE_KEY_ROTATED: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCUaHFjURuUKV6O
PIFMpfmekEEGkmqd7thkYi4hdDCkCzCi0YvbpbdkNzRoQDoUsaDRgdu8Sc+GARvW
lFu8q2a1B6oQ3v4C5Z8ZsOkY1QhJoT3MhDpDcOW/rH/ehEX4gWDiAT57ntu7ro2h
cPqbqXURUpw0QmytMPr41WExvMEwbGwVKNXFblJ9mJTXP8UDkVCqUW+naZRg3G5s
237o6M6RfYny8S2vCw7txdjn9QjGQDNzpmLGCanqOifdiSqdIBah05XaRDtrmv4a
fSpj5zls3xZoypH/Tb1WcVjpgnX2eLafYrTHAo4iAPSjvliHMLiVwH24i0BK8SkK
U1G4g/lhAgMBAAECggEACQAOhFXqZMFfhSPBOatFKKsZ7nKZuas+/1N+9bNssb4l
/HHV2APES/UXHg1rGE8vcBU+hLw7NCbED+7eY2JHr8nfs/c6E2XmkLHMaR+eSYzY
SRtpxyZFIKsu9Ak0jx4ViI9HwUqAi/DJkRVfdWpA+cR3SaoPmi9CwS17n/8Q/kU1
Ymt26k3DX5Jy+0C04YLOgK4ayewry9AXgIpuukJAWWiGpIraW9lKbIoiZ8EXPMPj
0rHIzqWqVyPD6Cfy82XD/QqTWkQfkV2H9vQeMiGyd6EIw/5/IWA+GTnp9ylDyxSV
CIdbZciI0OCHzlv6utVBbTu9T71GWNbqi6UJmV3neQKBgQDD949gOT02jFUgYeD4
PMuC6L7QddIfTFPMDC4ruq4Lc55UYuzG3jY5SW7aqvTSs4p4bVXGq4RD4k43hZHV
MznlTfi/Y4kGcze1vBcpuDYU5c2NDSub6RmfMF7UWDsJq33EEak5ldiZBMi57Pim
iGll+GX54aGA1j336jfSuC6ahQKBgQDB3yGBSQhC6+WKcRMsWQl/mD8VUi+dBA1E
hdifsCWpJh/fy6EmttUCnIrY4yX01Zuz911c69M9VgNAovMLIDtRk9e4fagvLI3W
O+72URK36Ql1tfje17vEpvUJoo70NZJemGQ9DxhVtByFX3o7hiNyA/svNI+Axuc1
/Ag4vEiQLQKBgQC8KB1MyYihsFonznLgRhctKWXU59uJW5L1zxghuotTyX5TDezE
ASXVGVHLuOt6xxKEEI6UQ6iqOUbafnAIYbgMGDJnKR2uyL/Lyb3/u7SJmiAjd2rQ
tx53v0y9271LypHlyQNPnDWsrnBAPGx+EWoJk1fudhrIhmxXdlaFB30PtQKBgBye
HUoCR8/pFmcLLfNb6UUGajlxeknJMVQuFb3suIJxeD8GxfD7CBJsnSpKzW2IooU8
PHHc9b+WFMDTzOCVj2wJUMyQ7+SWxREco7eEXCj9o0HW7LeoTLVIl98mOcfeqI6C
HDnPIp50Ccm+QELNGCpaYBelwJEXy0VywJvvXx65AoGAbJLfBKDh06Y29vSzTnkj
Xob4oMLnVh5Ahu4vMYPLpEPRsB4w1TF2L/aHADhdxzMyMnvp0yUhB62tmyDWf1mH
zXLaiXZInNFHV7gKQth/WfIg1O9ra/VVCBouldb/CiOoOyZ+pB91UT1TNHhgyk8S
VPg3EQRQMVXazPZHEADu0pE=
-----END PRIVATE KEY-----
";
}
