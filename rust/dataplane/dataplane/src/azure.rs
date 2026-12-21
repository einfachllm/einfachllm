//! Azure OpenAI (and Microsoft Foundry) for `protocol: azure` targets.
//!
//! The v1 API is the OpenAI wire format under `/openai/v1` on the
//! resource's own host (`https://<resource>.openai.azure.com/openai/v1`,
//! `https://<resource>.services.ai.azure.com/openai/v1`): bodies, SSE chunks
//! and usage blocks are the ones the OpenAI path already relays, the model
//! in the body names the deployment, and no `api-version` is sent. Only
//! two things differ, and both live here:
//!
//! - the URL: `base_url` may be the resource root, `…/openai` or
//!   `…/openai/v1`, and the endpoint's `/v1/…` path is joined onto it once;
//! - the credential: the resource key goes in `api-key` (never
//!   `Authorization`), or a Microsoft Entra ID service principal is minted
//!   into a bearer token with the client-credentials grant and cached per
//!   provider until shortly before it expires.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use einfachllm_core::config::{ProviderCfg, Target};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION};
use serde_json::Value;

/// Public-cloud Entra ID authority; sovereign clouds set
/// `azure_authority_host`.
pub const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// The audience of Azure OpenAI and Foundry model inference tokens in the
/// public cloud.
pub const SCOPE: &str = "https://cognitiveservices.azure.com/.default";
/// The sovereign clouds' authorities and their Cognitive Services audience:
/// a token for the public audience is refused there.
const SOVEREIGN_SCOPES: &[(&str, &str)] = &[
    (
        "login.microsoftonline.us",
        "https://cognitiveservices.azure.us/.default",
    ),
    (
        "login.chinacloudapi.cn",
        "https://cognitiveservices.azure.cn/.default",
    ),
];
/// A token is re-minted this long before Entra says it expires, so one
/// minted at the edge never reaches Azure already dead.
const REFRESH_MARGIN: Duration = Duration::from_secs(300);
/// Entra answers `expires_in` on every grant; a body without it is read as
/// the shortest lifetime Entra issues.
const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// The longest lifetime a minted token is trusted for, whatever `expires_in`
/// says: Entra issues none longer. An absurd figure from the token endpoint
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

/// The service principal an Entra-authenticated target carries; the loader
/// requires all three of tenant, client id and secret, or none.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Principal {
    pub authority: String,
    pub tenant: String,
    pub client_id: String,
    pub client_secret: String,
}

impl Principal {
    fn from_fields(
        authority: &Option<String>,
        tenant: &Option<String>,
        client_id: &Option<String>,
        client_secret: &Option<String>,
    ) -> Option<Principal> {
        Some(Principal {
            authority: authority
                .as_deref()
                .unwrap_or(DEFAULT_AUTHORITY)
                .trim_end_matches('/')
                .to_owned(),
            tenant: tenant.clone()?,
            client_id: client_id.clone()?,
            client_secret: client_secret.clone()?,
        })
    }

    pub fn of(target: &Target) -> Option<Principal> {
        Principal::from_fields(
            &target.azure_authority_host,
            &target.azure_tenant_id,
            &target.azure_client_id,
            &target.azure_client_secret,
        )
    }

    pub fn of_provider(provider: &ProviderCfg) -> Option<Principal> {
        Principal::from_fields(
            &provider.azure_authority_host,
            &provider.azure_tenant_id,
            &provider.azure_client_id,
            &provider.azure_client_secret,
        )
    }

    fn token_url(&self) -> String {
        format!("{}/{}/oauth2/v2.0/token", self.authority, self.tenant)
    }

    /// The audience the token is minted for: the sovereign cloud's own when
    /// the authority is one, the public cloud's otherwise.
    fn scope(&self) -> &'static str {
        let host = reqwest::Url::parse(&self.authority)
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
        SOVEREIGN_SCOPES
            .iter()
            .find(|(authority, _)| host.as_deref() == Some(*authority))
            .map_or(SCOPE, |(_, scope)| scope)
    }
}

/// The URL of an OpenAI endpoint path (`/v1/chat/completions`, …) on an
/// Azure `base_url`. A base ending in `/v1` already carries the version, a
/// bare resource host gets `/openai`, and anything else (`…/openai`, an
/// API Management route) is joined as given.
pub fn endpoint_url(base: &str, openai_path: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.ends_with("/v1") {
        let rest = openai_path.strip_prefix("/v1").unwrap_or(openai_path);
        return format!("{base}{rest}");
    }
    let bare_host = reqwest::Url::parse(base)
        .ok()
        .is_some_and(|url| url.path() == "/" || url.path().is_empty());
    if bare_host {
        format!("{base}/openai{openai_path}")
    } else {
        format!("{base}{openai_path}")
    }
}

#[derive(Clone)]
struct Cached {
    principal: Principal,
    token: String,
    usable_until: Instant,
}

#[derive(Default)]
struct Slot {
    cached: Option<Cached>,
    failed: Option<(Principal, Instant, String)>,
}

/// Minted Entra tokens, per provider id. Each provider has its own lock, so
/// concurrent requests share one mint and a slow token endpoint for one
/// provider never holds up another. An entry is reused only for the exact
/// principal it was minted for: a reload that rotates the secret mints anew.
#[derive(Default)]
pub struct TokenCache {
    slots: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Slot>>>>,
}

impl TokenCache {
    fn slot(&self, provider_id: &str) -> Arc<tokio::sync::Mutex<Slot>> {
        self.slots
            .lock()
            .expect("azure token lock")
            .entry(provider_id.to_owned())
            .or_default()
            .clone()
    }

    /// Drop a provider's cached token (Azure answered 401 to it), so the
    /// next request mints a fresh one. A no-op for key-authenticated or
    /// unknown providers.
    pub fn forget(&self, provider_id: &str) {
        let slot = self
            .slots
            .lock()
            .expect("azure token lock")
            .get(provider_id)
            .cloned();
        if let Some(slot) = slot {
            if let Ok(mut slot) = slot.try_lock() {
                slot.cached = None;
            }
        }
    }

    async fn token(
        &self,
        client: &reqwest::Client,
        provider_id: &str,
        principal: &Principal,
    ) -> Result<String, String> {
        let slot = self.slot(provider_id);
        let mut slot = slot.lock().await;
        let now = Instant::now();
        if let Some(cached) = &slot.cached {
            if cached.principal == *principal && now < cached.usable_until {
                return Ok(cached.token.clone());
            }
        }
        if let Some((failed_for, at, message)) = &slot.failed {
            if failed_for == principal && now.duration_since(*at) < FAILURE_BACKOFF {
                return Err(message.clone());
            }
        }
        match mint(client, provider_id, principal).await {
            Ok((token, ttl)) => {
                slot.failed = None;
                slot.cached = Some(Cached {
                    principal: principal.clone(),
                    token: token.clone(),
                    usable_until: Instant::now() + ttl.saturating_sub(REFRESH_MARGIN),
                });
                Ok(token)
            }
            Err(message) => {
                slot.cached = None;
                slot.failed = Some((principal.clone(), Instant::now(), message.clone()));
                Err(message)
            }
        }
    }
}

/// Run the client-credentials grant against the principal's tenant.
/// Errors name the provider and the HTTP status or the OAuth error slug,
/// never the response's free text or the secret.
async fn mint(
    client: &reqwest::Client,
    provider_id: &str,
    principal: &Principal,
) -> Result<(String, Duration), String> {
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", principal.client_id.as_str()),
        ("client_secret", principal.client_secret.as_str()),
        ("scope", principal.scope()),
    ];
    let response = client
        .post(principal.token_url())
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(MINT_TIMEOUT)
        .form(&form)
        .send()
        .await
        .map_err(|_| format!("provider '{provider_id}' Entra ID token endpoint unreachable"))?;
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
            Some(slug) => format!("provider '{provider_id}' Entra ID token request failed: {slug}"),
            None => format!(
                "provider '{provider_id}' Entra ID token endpoint returned HTTP {}",
                status.as_u16()
            ),
        });
    }
    let body = body.ok_or_else(|| {
        format!("provider '{provider_id}' Entra ID token endpoint sent a non-JSON body")
    })?;
    let token = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            format!("provider '{provider_id}' Entra ID token response has no access_token")
        })?;
    Ok((token.to_owned(), ttl_of(&body)))
}

/// `expires_in` as Entra sends it: a number on the v2 endpoint, a numeric
/// string on older ones.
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

/// The credential header for one request to an Azure target: `api-key`
/// with the resource key, or `Authorization: Bearer` with a (cached) Entra
/// token. Marked sensitive either way, so it never reaches a debug log.
pub async fn auth_header(
    cache: &TokenCache,
    client: &reqwest::Client,
    target: &Target,
) -> Result<(HeaderName, HeaderValue), String> {
    credential(
        cache,
        client,
        &target.provider_id,
        target.api_key.as_deref(),
        Principal::of(target),
    )
    .await
}

/// `auth_header` for a provider entry (the probe and the model list).
pub async fn provider_auth_header(
    cache: &TokenCache,
    client: &reqwest::Client,
    provider: &ProviderCfg,
) -> Result<(HeaderName, HeaderValue), String> {
    credential(
        cache,
        client,
        &provider.id,
        provider.api_key.as_deref(),
        Principal::of_provider(provider),
    )
    .await
}

async fn credential(
    cache: &TokenCache,
    client: &reqwest::Client,
    provider_id: &str,
    api_key: Option<&str>,
    principal: Option<Principal>,
) -> Result<(HeaderName, HeaderValue), String> {
    let (name, value) = match principal {
        Some(principal) => {
            let token = cache.token(client, provider_id, &principal).await?;
            (AUTHORIZATION, format!("Bearer {token}"))
        }
        None => match api_key {
            Some(key) => (HeaderName::from_static("api-key"), key.to_owned()),
            None => return Err(format!("provider '{provider_id}' has no Azure credentials")),
        },
    };
    let mut value = HeaderValue::from_str(&value).map_err(|_| {
        format!("provider '{provider_id}' has a credential that is not a valid header value")
    })?;
    value.set_sensitive(true);
    Ok((name, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_url_joins_each_base_form_once() {
        let chat = "/v1/chat/completions";
        for base in [
            "https://res.openai.azure.com",
            "https://res.openai.azure.com/",
            "https://res.openai.azure.com/openai",
            "https://res.openai.azure.com/openai/",
            "https://res.openai.azure.com/openai/v1",
            "https://res.openai.azure.com/openai/v1/",
        ] {
            assert_eq!(
                endpoint_url(base, chat),
                "https://res.openai.azure.com/openai/v1/chat/completions",
                "{base}"
            );
        }
        // An API Management route without the version is joined as given.
        assert_eq!(
            endpoint_url("https://apim.example.eu/aoai", "/v1/embeddings"),
            "https://apim.example.eu/aoai/v1/embeddings"
        );
        assert_eq!(
            endpoint_url("https://res.services.ai.azure.com/openai/v1", "/v1/models"),
            "https://res.services.ai.azure.com/openai/v1/models"
        );
    }

    /// One mint serves every request until the token nears expiry; a
    /// rotated secret, a 401 (`forget`) or a failure each mint anew, and a
    /// failure is not retried for every request inside the backoff.
    #[tokio::test]
    async fn token_cache_mints_once_and_re_mints_on_change() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static MINTS: AtomicU64 = AtomicU64::new(0);
        async fn token(
            axum::extract::Path(tenant): axum::extract::Path<String>,
            axum::Form(form): axum::Form<HashMap<String, String>>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            let n = MINTS.fetch_add(1, Ordering::SeqCst) + 1;
            if tenant != "t" || form.get("client_secret").map(String::as_str) == Some("bad") {
                return (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({"error": "invalid_client"})),
                )
                    .into_response();
            }
            assert_eq!(form["grant_type"], "client_credentials");
            assert_eq!(form["scope"], SCOPE);
            axum::Json(serde_json::json!({"access_token": format!("tok-{n}"), "expires_in": 3599}))
                .into_response()
        }
        let app =
            axum::Router::new().route("/{tenant}/oauth2/v2.0/token", axum::routing::post(token));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = reqwest::Client::new();
        let cache = TokenCache::default();
        let principal = |secret: &str| Principal {
            authority: authority.clone(),
            tenant: "t".into(),
            client_id: "c".into(),
            client_secret: secret.into(),
        };
        let first = cache.token(&client, "p", &principal("s")).await.unwrap();
        assert_eq!(first, "tok-1");
        assert_eq!(
            cache.token(&client, "p", &principal("s")).await.unwrap(),
            "tok-1"
        );
        assert_eq!(MINTS.load(Ordering::SeqCst), 1);
        // Another provider has its own slot.
        assert_eq!(
            cache.token(&client, "q", &principal("s")).await.unwrap(),
            "tok-2"
        );
        // A rotated secret is a different principal.
        assert_eq!(
            cache.token(&client, "p", &principal("s2")).await.unwrap(),
            "tok-3"
        );
        cache.forget("p");
        assert_eq!(
            cache.token(&client, "p", &principal("s2")).await.unwrap(),
            "tok-4"
        );
        // A refused grant fails, and fails fast within the backoff.
        let err = cache
            .token(&client, "p", &principal("bad"))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "provider 'p' Entra ID token request failed: invalid_client"
        );
        assert!(cache.token(&client, "p", &principal("bad")).await.is_err());
        assert_eq!(MINTS.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn sovereign_authorities_mint_for_their_own_audience() {
        let scope = |authority: &str| {
            Principal {
                authority: authority.into(),
                tenant: "t".into(),
                client_id: "c".into(),
                client_secret: "s".into(),
            }
            .scope()
        };
        assert_eq!(scope(DEFAULT_AUTHORITY), SCOPE);
        assert_eq!(
            scope("https://login.microsoftonline.us"),
            "https://cognitiveservices.azure.us/.default"
        );
        assert_eq!(
            scope("https://LOGIN.chinacloudapi.cn"),
            "https://cognitiveservices.azure.cn/.default"
        );
        // Anything else (a proxy, the test fake) keeps the public audience.
        assert_eq!(scope("http://127.0.0.1:9/entra"), SCOPE);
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
        for absurd in [
            serde_json::json!(1e300),
            serde_json::json!("1e20"),
            serde_json::json!(1e10),
        ] {
            assert_eq!(ttl_of(&serde_json::json!({"expires_in": absurd})), MAX_TTL);
        }
    }

    #[tokio::test]
    async fn credential_uses_api_key_and_refuses_missing_or_invalid_credentials() {
        let cache = TokenCache::default();
        let client = reqwest::Client::new();
        let (name, value) = credential(&cache, &client, "p", Some("key"), None)
            .await
            .expect("api-key credential");
        assert_eq!(name, HeaderName::from_static("api-key"));
        assert_eq!(value.to_str().unwrap(), "key");
        assert!(value.is_sensitive());
        assert_eq!(
            credential(&cache, &client, "p", None, None)
                .await
                .unwrap_err(),
            "provider 'p' has no Azure credentials"
        );
        assert_eq!(
            credential(&cache, &client, "p", Some("bad\nkey"), None)
                .await
                .unwrap_err(),
            "provider 'p' has a credential that is not a valid header value"
        );
    }
}
