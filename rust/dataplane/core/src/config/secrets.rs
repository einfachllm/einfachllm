//! Secret resolution for `${scheme:locator#field}` interpolation.
//!
//! A bare `${VAR}` is the historical `env` form. Backends are registered by
//! scheme; `env` is always available. The error contract matters: a backend
//! failure that may embed the locator (an ARN, a Vault path) is re-raised as
//! the generic `could not resolve a {scheme!r} secret reference` — the
//! locator never leaks — while conditions that are safe to surface (a missing
//! env var, a missing JSON field) raise their specific message.
//!
//! No cloud SDK is linked in:
//! - `awssm` signs SigV4 requests with `hmac`/`sha2` over `reqwest` instead
//!   of pulling the AWS SDK; credentials follow the standard chain (static
//!   env, IRSA web identity, ECS container, EC2 instance metadata) but
//!   `~/.aws/*` files are not read.
//! - `gcpsm` takes its token from a service-account key file named by
//!   `GOOGLE_APPLICATION_CREDENTIALS` (the JWT-bearer grant, signed here)
//!   or, without one, from the GCE metadata server (the in-cluster Workload
//!   Identity path); the other ADC sources (`gcloud` user credentials,
//!   external accounts) are not read.

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::Digest;

const DEFAULT_REGION: &str = "us-east-1";
/// Temporary credentials refresh this far before their expiry.
const CREDENTIAL_EARLY_REFRESH_SECS: i64 = 300;
/// Link-local metadata (IMDS, ECS agent) answers instantly or not at all;
/// colocated callers must never stall a config load on it.
const METADATA_TIMEOUT_SECS: u64 = 2;

/// A resolved secret or a safe error message.
pub type SecretResult = Result<String, String>;

/// One resolution scheme. `get` does synchronous, read-only I/O (the loader
/// runs it inside `spawn_blocking`-style contexts).
pub trait SecretBackend: Send + Sync {
    fn scheme(&self) -> &'static str;
    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult;
}

/// Pull a string `field` out of a JSON secret blob (AWS / GCP / Infisical).
fn extract_json_field(secret: &str, field: &str) -> SecretResult {
    let quote = |v: &str| crate::textfmt::quote(v);
    let data: serde_json::Value = serde_json::from_str(secret).map_err(|_| {
        format!(
            "a #field {} was requested but the secret is not JSON",
            quote(field)
        )
    })?;
    let value = match data.get(field) {
        Some(v) => v,
        None => {
            return Err(format!(
                "field {} not found in the secret JSON",
                quote(field)
            ))
        }
    };
    match value.as_str() {
        Some(s) => Ok(s.to_string()),
        None => Err(format!(
            "field {} in the secret JSON is not a string",
            quote(field)
        )),
    }
}

// ---------------------------------------------------------------------------
// env
// ---------------------------------------------------------------------------

pub struct EnvBackend;

/// The gateway's own control-plane secrets: the superadmin master key, the
/// database credentials, and the credentials the secret-manager backends sign
/// with. A `${env:...}` reference naming one of these is refused outright —
/// these are the gateway's identity, never a credential a provider, MCP
/// server, webhook or other upstream legitimately needs. Without this, a
/// principal that may only edit config (`config:write`, strictly below the
/// master key) could point a provider's `api_key` at `${env:EINFACHLLM_MASTER_KEY}`
/// and have the gateway resolve and send the master key to a `base_url` that
/// same principal controls — exfiltrating the key and escalating to full admin.
/// Matched case-insensitively so a differently-cased reference cannot slip
/// past. This blocks referencing the *name*; the bootstrap resolution of these
/// vars' own `${...}` values (`resolve_bootstrap_secrets`) is unaffected,
/// because that interpolates the value's locator, never the var name itself.
const DENIED_ENV_REFS: &[&str] = &[
    "EINFACHLLM_MASTER_KEY",
    "EINFACHLLM_ENCRYPTION_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "VAULT_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "INFISICAL_CLIENT_SECRET",
];

/// Whether a `${env:...}` locator names one of the gateway's own secrets and
/// must not be resolvable from a config field.
fn env_ref_denied(locator: &str) -> bool {
    DENIED_ENV_REFS
        .iter()
        .any(|denied| locator.eq_ignore_ascii_case(denied))
}

impl SecretBackend for EnvBackend {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        if let Some(field) = field {
            return Err(format!(
                "the env backend does not support a #field (got {})",
                crate::textfmt::quote(field)
            ));
        }
        if env_ref_denied(locator) {
            return Err(format!(
                "environment variable {} is a gateway credential and cannot be \
                 referenced from configuration",
                crate::textfmt::quote(locator)
            ));
        }
        std::env::var(locator).map_err(|_| {
            format!(
                "environment variable {} is not set",
                crate::textfmt::quote(locator)
            )
        })
    }
}

// ---------------------------------------------------------------------------
// AWS Secrets Manager (SigV4 over reqwest)
// ---------------------------------------------------------------------------

/// Temporary AWS credentials. Static env credentials never expire; IRSA,
/// ECS and IMDS credentials do and are refreshed a little early.
#[derive(Clone, Debug)]
struct AwsCredentials {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    /// Seconds since the Unix epoch after which these must be refreshed;
    /// `None` never expires.
    expires_at: Option<i64>,
}

pub struct AwsSecretsManagerBackend {
    cached: Mutex<Option<AwsCredentials>>,
}

impl AwsSecretsManagerBackend {
    pub fn new() -> Self {
        AwsSecretsManagerBackend {
            cached: Mutex::new(None),
        }
    }

    fn http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client, String> {
        reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())
    }

    fn region() -> String {
        std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| DEFAULT_REGION.to_string())
    }

    /// Credentials for signing: the cached set while fresh, else the first
    /// provider in the standard chain that yields any.
    fn credentials(&self) -> Result<AwsCredentials, String> {
        if let Some(cached) = self.cached.lock().expect("credential mutex").clone() {
            let fresh = cached.expires_at.is_none_or(|at| {
                chrono::Utc::now().timestamp() < at - CREDENTIAL_EARLY_REFRESH_SECS
            });
            if fresh {
                return Ok(cached);
            }
        }
        let resolved = Self::resolve_credentials()?;
        // Static env credentials are re-read every time (the environment is
        // the operator's live handle); only expiring sets are cached.
        if resolved.expires_at.is_some() {
            *self.cached.lock().expect("credential mutex") = Some(resolved.clone());
        }
        Ok(resolved)
    }

    /// The standard chain, boto3's order for these providers: static env,
    /// IRSA web identity, ECS container, EC2 instance metadata. A provider
    /// that is configured but broken errors; one that is not configured
    /// yields nothing and the next is tried.
    fn resolve_credentials() -> Result<AwsCredentials, String> {
        if let Some(static_creds) = Self::static_credentials()? {
            return Ok(static_creds);
        }
        let client = Self::http_client(10)?;
        if let Some(creds) = Self::web_identity_credentials(&client)? {
            return Ok(creds);
        }
        if let Some(creds) = Self::container_credentials(&client)? {
            return Ok(creds);
        }
        if let Some(creds) = Self::instance_credentials()? {
            return Ok(creds);
        }
        Err(
            "awssm credentials: no credentials in the environment, IRSA web identity, \
             ECS container, or EC2 instance metadata"
                .to_string(),
        )
    }

    /// `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (+ optional session
    /// token). `None` when neither is set; an error when only one is — the
    /// same messages as before, so a half-configured static pair still
    /// fails fast instead of falling through to IMDS.
    fn static_credentials() -> Result<Option<AwsCredentials>, String> {
        let access = std::env::var("AWS_ACCESS_KEY_ID").ok();
        let secret = std::env::var("AWS_SECRET_ACCESS_KEY").ok();
        match (access, secret) {
            (Some(access_key), Some(secret_key)) => Ok(Some(AwsCredentials {
                access_key,
                secret_key,
                session_token: std::env::var("AWS_SESSION_TOKEN").ok(),
                expires_at: None,
            })),
            (None, None) => Ok(None),
            (None, _) => Err("awssm credentials: AWS_ACCESS_KEY_ID is not set".to_string()),
            (_, None) => Err("awssm credentials: AWS_SECRET_ACCESS_KEY is not set".to_string()),
        }
    }

    /// EKS IRSA (and any OIDC web identity): `AWS_ROLE_ARN` plus the token
    /// file the platform projects, exchanged at STS without signing.
    /// `None` when neither variable is set.
    fn web_identity_credentials(
        client: &reqwest::blocking::Client,
    ) -> Result<Option<AwsCredentials>, String> {
        let role_arn = std::env::var("AWS_ROLE_ARN").ok();
        let token_file = std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE").ok();
        if role_arn.is_none() && token_file.is_none() {
            return Ok(None);
        }
        const FAIL: &str = "awssm credentials: the IRSA web-identity exchange failed";
        let (Some(role_arn), Some(token_file)) = (role_arn, token_file) else {
            return Err(FAIL.to_string());
        };
        let token = std::fs::read_to_string(&token_file)
            .map_err(|_| FAIL.to_string())?
            .trim()
            .to_string();
        if token.is_empty() {
            return Err(FAIL.to_string());
        }
        let region = Self::region();
        let body = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&WebIdentityToken={}&RoleSessionName=einfachllm-config",
            percent_encode(&role_arn),
            percent_encode(&token),
        );
        let response = client
            .post(format!("https://sts.{region}.amazonaws.com/"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .map_err(|_| FAIL.to_string())?;
        if !response.status().is_success() {
            return Err(FAIL.to_string());
        }
        let text = response.text().map_err(|_| FAIL.to_string())?;
        // STS answers XML; the error shape carries the role ARN, so only
        // the parsed credential tags are ever read out of it.
        parse_sts_credentials(&text)
            .ok_or_else(|| FAIL.to_string())
            .map(Some)
    }

    /// ECS task credentials: a full URI, or a relative one on the
    /// link-local agent endpoint. `None` when neither variable is set.
    fn container_credentials(
        client: &reqwest::blocking::Client,
    ) -> Result<Option<AwsCredentials>, String> {
        const FAIL: &str = "awssm credentials: the ECS container credential fetch failed";
        let uri = match std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            Ok(uri) => uri,
            Err(_) => match std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
                Ok(relative) => format!("http://169.254.170.2{relative}"),
                Err(_) => return Ok(None),
            },
        };
        let mut request = client.get(&uri);
        if let Ok(token) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN") {
            request = request.header("Authorization", token);
        }
        let response = request.send().map_err(|_| FAIL.to_string())?;
        if !response.status().is_success() {
            return Err(FAIL.to_string());
        }
        let text = response.text().map_err(|_| FAIL.to_string())?;
        parse_json_credentials(&text)
            .ok_or_else(|| FAIL.to_string())
            .map(Some)
    }

    /// EC2 instance profile over IMDSv2 (token handshake, then role name,
    /// then credentials). Unreachable metadata means "not on EC2": `None`,
    /// which resolves to the chain's final no-credentials error. Honors
    /// `AWS_EC2_METADATA_DISABLED` like boto3.
    fn instance_credentials() -> Result<Option<AwsCredentials>, String> {
        if std::env::var("AWS_EC2_METADATA_DISABLED").is_ok_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return Ok(None);
        }
        const FAIL: &str = "awssm credentials: the EC2 instance-metadata fetch failed";
        let client = Self::http_client(METADATA_TIMEOUT_SECS)?;
        let token: Option<String> = client
            .put("http://169.254.169.254/latest/api/token")
            .header("X-aws-ec2-metadata-token-ttl-seconds", "60")
            .send()
            .ok()
            .filter(|response| response.status().is_success())
            .and_then(|response| response.text().ok())
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty());
        let Some(token) = token else {
            return Ok(None);
        };
        let role: String = client
            .get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
            .header("X-aws-ec2-metadata-token", &token)
            .send()
            .map_err(|_| FAIL.to_string())?
            .error_for_status()
            .map_err(|_| FAIL.to_string())?
            .text()
            .map_err(|_| FAIL.to_string())?
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        if role.is_empty() {
            return Err(FAIL.to_string());
        }
        let text = client
            .get(format!(
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}"
            ))
            .header("X-aws-ec2-metadata-token", &token)
            .send()
            .map_err(|_| FAIL.to_string())?
            .error_for_status()
            .map_err(|_| FAIL.to_string())?
            .text()
            .map_err(|_| FAIL.to_string())?;
        parse_json_credentials(&text)
            .ok_or_else(|| FAIL.to_string())
            .map(Some)
    }
}

fn sigv4_sign(key: &[u8], msg: &str) -> Vec<u8> {
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac accepts any key");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The SigV4 canonical signature for one request (string-to-sign pieces).
fn sigv4_signature(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let k_date = sigv4_sign(format!("AWS4{secret_key}").as_bytes(), date_stamp);
    let k_region = sigv4_sign(&k_date, region);
    let k_service = sigv4_sign(&k_region, service);
    let k_signing = sigv4_sign(&k_service, "aws4_request");
    hex::encode(sigv4_sign(&k_signing, string_to_sign))
}

impl AwsSecretsManagerBackend {
    fn fetch(&self, locator: &str) -> Result<serde_json::Value, String> {
        let credentials = self.credentials()?;
        let access_key = credentials.access_key;
        let secret_key = credentials.secret_key;
        let session_token = credentials.session_token;
        let region = Self::region();
        let host = format!("secretsmanager.{region}.amazonaws.com");
        let endpoint = format!("https://{host}/");
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let body = serde_json::json!({ "SecretId": locator }).to_string();
        let payload_hash = hex::encode(sha2::Sha256::digest(body.as_bytes()));
        let credential_scope = format!("{date_stamp}/{region}/secretsmanager/aws4_request");
        // The JSON-RPC protocol dispatches on X-Amz-Target; it is a signed
        // header like the rest (canonical order is alphabetical, so the
        // token sorts before the target).
        let amz_target = "secretsmanager.GetSecretValue";
        let (canonical_headers, signed_headers) = match &session_token {
            Some(token) => (
                format!(
                    "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{token}\nx-amz-target:{amz_target}\n"
                ),
                "content-type;host;x-amz-date;x-amz-security-token;x-amz-target",
            ),
            None => (
                format!(
                    "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n"
                ),
                "content-type;host;x-amz-date;x-amz-target",
            ),
        };
        let canonical_request =
            format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            hex::encode(sha2::Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = sigv4_signature(
            &secret_key,
            &date_stamp,
            &region,
            "secretsmanager",
            &string_to_sign,
        );
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, \
             SignedHeaders={signed_headers}, Signature={signature}"
        );
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())?;
        let mut request = client
            .post(&endpoint)
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Date", &amz_date)
            .header("X-Amz-Target", amz_target)
            .header("Authorization", authorization)
            .body(body);
        if let Some(token) = &session_token {
            request = request.header("X-Amz-Security-Token", token);
        }
        let response = request
            .send()
            .map_err(|_| "could not reach AWS Secrets Manager".to_string())?;
        let status = response.status();
        let text = response
            .text()
            .map_err(|_| "could not read the AWS response".to_string())?;
        if !status.is_success() {
            return Err("the AWS request failed".to_string());
        }
        serde_json::from_str(&text).map_err(|_| "the AWS response is not JSON".to_string())
    }
}

impl Default for AwsSecretsManagerBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Percent-encoding for STS form bodies (RFC 3986 unreserved set).
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One XML tag's text out of an STS response. `None` when the shape is not
/// what a successful `AssumeRoleWithWebIdentity` returns (errors carry the
/// role ARN, so callers only surface a generic message).
fn xml_tag<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(open.as_str())? + open.len();
    let end = body[start..].find(close.as_str())?;
    Some(body[start..start + end].trim())
}

/// STS / ECS / IMDS expiry (`2026-09-04T12:00:00Z`) as epoch seconds; an
/// absent or unreadable value falls back to a short life so the set is
/// re-fetched rather than served stale.
fn parse_expiry(text: Option<&str>) -> i64 {
    let now = chrono::Utc::now().timestamp();
    match text {
        Some(text) => chrono::DateTime::parse_from_rfc3339(text.trim())
            .map(|dt| dt.timestamp())
            .unwrap_or(now + CREDENTIAL_EARLY_REFRESH_SECS),
        None => now + CREDENTIAL_EARLY_REFRESH_SECS,
    }
}

/// The ECS / IMDS credential document shape
/// (`AccessKeyId`, `SecretAccessKey`, optional `Token`/`Expiration`).
fn parse_json_credentials(text: &str) -> Option<AwsCredentials> {
    let body: serde_json::Value = serde_json::from_str(text).ok()?;
    Some(AwsCredentials {
        access_key: body.get("AccessKeyId")?.as_str()?.to_string(),
        secret_key: body.get("SecretAccessKey")?.as_str()?.to_string(),
        session_token: body
            .get("Token")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        expires_at: Some(parse_expiry(
            body.get("Expiration").and_then(|v| v.as_str()),
        )),
    })
}

/// The STS `AssumeRoleWithWebIdentity` credential tags.
fn parse_sts_credentials(text: &str) -> Option<AwsCredentials> {
    Some(AwsCredentials {
        access_key: xml_tag(text, "AccessKeyId")?.to_string(),
        secret_key: xml_tag(text, "SecretAccessKey")?.to_string(),
        session_token: xml_tag(text, "SessionToken").map(str::to_string),
        expires_at: Some(parse_expiry(xml_tag(text, "Expiration"))),
    })
}

impl SecretBackend for AwsSecretsManagerBackend {
    fn scheme(&self) -> &'static str {
        "awssm"
    }

    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        let response = self.fetch(locator)?;
        let secret = match response.get("SecretString").and_then(|v| v.as_str()) {
            Some(s) => s.to_string(),
            None => {
                return Err("secret has no SecretString (binary secrets are unsupported)".into())
            }
        };
        match field {
            None => Ok(secret),
            Some(field) => extract_json_field(&secret, field),
        }
    }
}

// ---------------------------------------------------------------------------
// Vault (KV v1/v2 over reqwest)
// ---------------------------------------------------------------------------

pub struct VaultBackend;

/// Reject path traversal, query/fragment injection, percent-encoding smuggling
/// and control/whitespace characters in a Vault KV path, then percent-encode
/// each segment.
fn validate_vault_locator(locator: &str) -> Result<String, String> {
    if locator.is_empty() || locator.starts_with('/') || locator.ends_with('/') {
        return Err("invalid vault secret locator".to_string());
    }
    let mut encoded = Vec::new();
    for segment in locator.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.chars().any(|c| {
                c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '&' | '%' | '\\')
            })
        {
            return Err("invalid vault secret locator".to_string());
        }
        encoded.push(percent_encode(segment));
    }
    Ok(encoded.join("/"))
}

impl SecretBackend for VaultBackend {
    fn scheme(&self) -> &'static str {
        "vault"
    }

    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        let Some(field) = field else {
            return Err(
                "vault references require a #field (a Vault KV secret is a set of key/value pairs)"
                    .to_string(),
            );
        };
        let safe_locator = validate_vault_locator(locator)?;
        let addr = std::env::var("VAULT_ADDR").unwrap_or_else(|_| "https://127.0.0.1:8200".into());
        let addr = addr.trim_end_matches('/');
        let token = std::env::var("VAULT_TOKEN").ok();
        let namespace = std::env::var("VAULT_NAMESPACE")
            .ok()
            .filter(|v| !v.is_empty());
        let url = format!("{addr}/v1/{safe_locator}");
        let client = vault_client()?;
        let mut request = client.get(&url);
        if let Some(token) = &token {
            request = request.header("X-Vault-Token", token);
        }
        if let Some(namespace) = &namespace {
            request = request.header("X-Vault-Namespace", namespace);
        }
        // The surfaced messages stay generic (the reference may end up in an
        // admin response); the cause goes to stderr for the operator.
        let response = request.send().map_err(|err| {
            eprintln!("vault: request to {addr} failed: {err}");
            "could not reach Vault".to_string()
        })?;
        let status = response.status();
        let body: serde_json::Value = match response.json() {
            Ok(v) => v,
            Err(err) => {
                eprintln!("vault: {status} from {addr} with a non-JSON body: {err}");
                return Err("vault path not found or unreadable".to_string());
            }
        };
        let Some(data) = body.get("data").filter(|d| d.is_object()) else {
            eprintln!(
                "vault: {status} from {addr} for the reference: {}",
                body.get("errors").unwrap_or(&serde_json::Value::Null)
            );
            return Err("vault path not found or unreadable".to_string());
        };
        // KV v2 nests the values under data.data; KV v1 is flat.
        let data = match data.get("data").filter(|d| d.is_object()) {
            Some(nested) => nested,
            None => data,
        };
        let value = data.get(field).ok_or_else(|| {
            format!(
                "field {} not found at the vault path",
                crate::textfmt::quote(field)
            )
        })?;
        value.as_str().map(str::to_string).ok_or_else(|| {
            format!(
                "field {} at the vault path is not a string",
                crate::textfmt::quote(field)
            )
        })
    }
}

/// The Vault HTTP client. `VAULT_CACERT` (a PEM file, as the Vault CLI reads
/// it) adds the operator's CA to the trust store: a self-hosted Vault behind
/// an internal CA is the common EU deployment, and the built-in roots alone
/// cannot verify it. Verification is never switched off.
fn vault_client() -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = std::env::var("VAULT_CACERT").ok().filter(|v| !v.is_empty()) {
        let pem = std::fs::read(&path).map_err(|err| format!("VAULT_CACERT {path}: {err}"))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .ok()
            .filter(|certs| !certs.is_empty())
            .ok_or_else(|| format!("VAULT_CACERT {path}: no PEM certificate found"))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|_| "could not build an HTTP client".to_string())
}

// ---------------------------------------------------------------------------
// GCP Secret Manager (service-account key or metadata-server credential + REST)
// ---------------------------------------------------------------------------

/// The OAuth scope Secret Manager accepts; the token endpoint of a
/// service-account key file when the file does not name one.
const GCP_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const GCP_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const GCP_ASSERTION_LIFETIME_SECS: i64 = 3600;

/// A bearer token with the instant it stops being usable.
#[derive(Clone, Debug)]
struct GcpToken {
    access_token: String,
    expires_at: i64,
}

pub struct GcpSecretManagerBackend {
    cached: Mutex<Option<GcpToken>>,
}

impl GcpSecretManagerBackend {
    pub fn new() -> Self {
        GcpSecretManagerBackend {
            cached: Mutex::new(None),
        }
    }

    /// Application Default Credentials, the two sources this binary reads:
    /// a service-account key file named by `GOOGLE_APPLICATION_CREDENTIALS`
    /// (signed JWT exchanged at the key's token endpoint), else the GCE
    /// metadata server (Workload Identity). Tokens are cached and refreshed
    /// a little before they expire, like the AWS chain's.
    fn access_token(&self) -> SecretResult {
        if let Some(cached) = self.cached.lock().expect("token mutex").clone() {
            if chrono::Utc::now().timestamp() < cached.expires_at - CREDENTIAL_EARLY_REFRESH_SECS {
                return Ok(cached.access_token);
            }
        }
        let token = match std::env::var("GOOGLE_APPLICATION_CREDENTIALS") {
            Ok(path) if !path.is_empty() => {
                Self::service_account_token(std::path::Path::new(&path))?
            }
            _ => Self::metadata_token()?,
        };
        *self.cached.lock().expect("token mutex") = Some(token.clone());
        Ok(token.access_token)
    }

    /// The JWT-bearer grant (RFC 7523) for a `service_account` key file:
    /// an RS256 assertion signed with the key, exchanged for an access token
    /// at the file's `token_uri`. The file's contents never appear in a
    /// message — only that it could not be used, and why.
    fn service_account_token(path: &std::path::Path) -> Result<GcpToken, String> {
        const FAIL: &str = "gcpsm credentials: GOOGLE_APPLICATION_CREDENTIALS";
        let text =
            std::fs::read_to_string(path).map_err(|_| format!("{FAIL} could not be read"))?;
        let key: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| format!("{FAIL} is not JSON"))?;
        let kind = key.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind != "service_account" {
            return Err(format!(
                "{FAIL} is not a service-account key (type {})",
                crate::textfmt::quote(kind)
            ));
        }
        let field = |name: &str| {
            key.get(name)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{FAIL} has no {name}"))
        };
        let client_email = field("client_email")?;
        let private_key = field("private_key")?;
        let token_uri = key
            .get("token_uri")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(GCP_TOKEN_URI);
        let now = chrono::Utc::now().timestamp();
        let assertion = gcp_assertion(client_email, private_key, token_uri, now)
            .map_err(|_| format!("{FAIL} has a private_key that cannot sign"))?;
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())?;
        let response = client
            .post(token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .map_err(|_| "gcpsm credentials: the token endpoint is unreachable".to_string())?;
        if !response.status().is_success() {
            return Err("gcpsm credentials: the token endpoint refused the assertion".to_string());
        }
        let body: serde_json::Value = response
            .json()
            .map_err(|_| "gcpsm credentials: the token response is not JSON".to_string())?;
        parse_gcp_token(&body, now)
            .ok_or_else(|| "gcpsm credentials: the token response has no access_token".to_string())
    }

    fn metadata_token() -> Result<GcpToken, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(METADATA_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())?;
        let response = client
            .get(
                "http://metadata.google.internal/computeMetadata/v1/instance/\
                 service-accounts/default/token",
            )
            .header("Metadata-Flavor", "Google")
            .send()
            .map_err(|_| "could not reach the GCP metadata server".to_string())?;
        let body: serde_json::Value = response
            .json()
            .map_err(|_| "the metadata response is not JSON".to_string())?;
        parse_gcp_token(&body, chrono::Utc::now().timestamp())
            .ok_or_else(|| "the metadata response has no access_token".to_string())
    }
}

impl Default for GcpSecretManagerBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// `{"access_token": …, "expires_in": …}` — the shape both the metadata
/// server and the OAuth token endpoint answer with. A missing `expires_in`
/// means "refresh next time".
fn parse_gcp_token(body: &serde_json::Value, now: i64) -> Option<GcpToken> {
    let access_token = body.get("access_token")?.as_str()?.to_string();
    let expires_in = body.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(0);
    Some(GcpToken {
        access_token,
        expires_at: now + expires_in,
    })
}

/// The signed JWT of the JWT-bearer grant: issuer and subject are the
/// service account, the audience is the token endpoint, the scope is the
/// one Secret Manager reads under, valid for an hour from `now`.
fn gcp_assertion(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
    now: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let claims = serde_json::json!({
        "iss": client_email,
        "sub": client_email,
        "scope": GCP_SCOPE,
        "aud": token_uri,
        "iat": now,
        "exp": now + GCP_ASSERTION_LIFETIME_SECS,
    });
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.as_bytes())?,
    )
}

/// Require the exact GCP Secret Manager version resource shape
/// `projects/<project>/secrets/<secret>/versions/<version>` with safe segment
/// characters so path traversal, query parameters or extra `:verb` suffixes
/// cannot be smuggled into the API URL.
fn validate_gcpsm_locator(locator: &str) -> Result<String, String> {
    let parts: Vec<&str> = locator.split('/').collect();
    if parts.len() != 6 || parts[0] != "projects" || parts[2] != "secrets" || parts[4] != "versions"
    {
        return Err("invalid gcpsm secret locator".to_string());
    }
    for segment in [parts[1], parts[3], parts[5]] {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("invalid gcpsm secret locator".to_string());
        }
    }
    Ok(format!(
        "projects/{}/secrets/{}/versions/{}",
        parts[1], parts[3], parts[5]
    ))
}

impl SecretBackend for GcpSecretManagerBackend {
    fn scheme(&self) -> &'static str {
        "gcpsm"
    }

    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        let safe_locator = validate_gcpsm_locator(locator)?;
        let token = self.access_token()?;
        let url = format!("https://secretmanager.googleapis.com/v1/{safe_locator}:access");
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())?;
        let response = client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .map_err(|_| "could not reach GCP Secret Manager".to_string())?;
        if !response.status().is_success() {
            return Err("the GCP request failed".to_string());
        }
        let body: serde_json::Value = response
            .json()
            .map_err(|_| "the GCP response is not JSON".to_string())?;
        let payload = body
            .pointer("/payload/data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "secret payload is not UTF-8 text".to_string())?;
        let payload =
            base64_decode(payload).ok_or_else(|| "secret payload is not UTF-8 text".to_string())?;
        let payload = String::from_utf8(payload)
            .map_err(|_| "secret payload is not UTF-8 text".to_string())?;
        match field {
            None => Ok(payload),
            Some(field) => extract_json_field(&payload, field),
        }
    }
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    // Standard base64 with padding, no external crate.
    fn value_of(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for b in text.bytes() {
        if b == b'=' || b == b'\n' {
            continue;
        }
        buffer = (buffer << 6) | value_of(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Infisical (REST, one 401 re-login)
// ---------------------------------------------------------------------------

pub struct InfisicalBackend {
    token: Mutex<Option<String>>,
}

const INFISICAL_LOGIN: &str = "/api/v1/auth/universal-auth/login";
const INFISICAL_SECRET: &str = "/api/v3/secrets/raw/";

impl InfisicalBackend {
    pub fn new() -> Self {
        InfisicalBackend {
            token: Mutex::new(None),
        }
    }

    fn host() -> String {
        std::env::var("INFISICAL_HOST")
            .unwrap_or_else(|_| "https://app.infisical.com".to_string())
            .trim_end_matches('/')
            .to_string()
    }

    fn login(&self, client: &reqwest::blocking::Client) -> SecretResult {
        let client_id = std::env::var("INFISICAL_CLIENT_ID").unwrap_or_default();
        let client_secret = std::env::var("INFISICAL_CLIENT_SECRET").unwrap_or_default();
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(
                "infisical requires INFISICAL_CLIENT_ID and INFISICAL_CLIENT_SECRET".to_string(),
            );
        }
        let response = client
            .post(format!("{}{}", Self::host(), INFISICAL_LOGIN))
            .json(&serde_json::json!({
                "clientId": client_id,
                "clientSecret": client_secret,
            }))
            .send()
            .map_err(|_| "could not reach Infisical".to_string())?;
        if !response.status().is_success() {
            return Err("infisical login failed".to_string());
        }
        let body: serde_json::Value = response
            .json()
            .map_err(|_| "the infisical login response is not JSON".to_string())?;
        body.get("accessToken")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| "infisical login returned no accessToken".to_string())
    }

    fn token(&self, client: &reqwest::blocking::Client, force_refresh: bool) -> SecretResult {
        let mut cached = self.token.lock().expect("token mutex");
        if force_refresh {
            *cached = None;
        }
        if cached.is_none() {
            *cached = Some(self.login(client)?);
        }
        Ok(cached.clone().expect("just set"))
    }
}

impl Default for InfisicalBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Infisical's raw-secret endpoint takes a single secret name path segment.
/// Reject traversal, slashes, query/fragment injection, percent-encoding
/// smuggling and whitespace/control characters, then percent-encode it.
fn validate_infisical_locator(locator: &str) -> Result<String, String> {
    if locator.is_empty()
        || locator == "."
        || locator == ".."
        || locator.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '&' | '%')
        })
    {
        return Err("invalid infisical secret locator".to_string());
    }
    Ok(percent_encode(locator))
}

impl SecretBackend for InfisicalBackend {
    fn scheme(&self) -> &'static str {
        "infisical"
    }

    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        let safe_locator = validate_infisical_locator(locator)?;
        let project = std::env::var("INFISICAL_PROJECT_ID").unwrap_or_default();
        let environment = std::env::var("INFISICAL_ENVIRONMENT").unwrap_or_default();
        if project.is_empty() || environment.is_empty() {
            return Err(
                "infisical requires INFISICAL_PROJECT_ID and INFISICAL_ENVIRONMENT".to_string(),
            );
        }
        let secret_path = std::env::var("INFISICAL_SECRET_PATH").unwrap_or_else(|_| "/".into());
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not build an HTTP client".to_string())?;
        let mut status_unauthorized = false;
        let value = loop {
            let token = self.token(&client, status_unauthorized)?;
            let response = client
                .get(format!(
                    "{}{}{}",
                    Self::host(),
                    INFISICAL_SECRET,
                    safe_locator
                ))
                .query(&[
                    ("workspaceId", project.as_str()),
                    ("environment", environment.as_str()),
                    ("secretPath", secret_path.as_str()),
                ])
                .header("Authorization", format!("Bearer {token}"))
                .send()
                .map_err(|_| "could not reach Infisical".to_string())?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED && !status_unauthorized {
                // A cached token may have expired; re-login once.
                status_unauthorized = true;
                continue;
            }
            if !response.status().is_success() {
                return Err("the infisical request failed".to_string());
            }
            let body: serde_json::Value = response
                .json()
                .map_err(|_| "the infisical response is not JSON".to_string())?;
            let value = body
                .pointer("/secret/secretValue")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            break value.ok_or_else(|| "infisical secret has no string secretValue".to_string())?;
        };
        match field {
            None => Ok(value),
            Some(field) => extract_json_field(&value, field),
        }
    }
}

// ---------------------------------------------------------------------------
// registry + resolution
// ---------------------------------------------------------------------------

struct Registry {
    backends: HashMap<String, Box<dyn SecretBackend>>,
}

fn registry() -> &'static std::sync::RwLock<Registry> {
    static REGISTRY: std::sync::OnceLock<std::sync::RwLock<Registry>> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut backends: HashMap<String, Box<dyn SecretBackend>> = HashMap::new();
        let env: Box<dyn SecretBackend> = Box::new(EnvBackend);
        backends.insert(env.scheme().to_string(), env);
        let local: Box<dyn SecretBackend> = Box::new(super::local_secrets::LocalBackend);
        backends.insert(local.scheme().to_string(), local);
        let encrypted: Box<dyn SecretBackend> =
            Box::new(super::encrypted_secrets::EncryptedBackend);
        backends.insert(encrypted.scheme().to_string(), encrypted);
        let awssm: Box<dyn SecretBackend> = Box::new(AwsSecretsManagerBackend::new());
        backends.insert(awssm.scheme().to_string(), awssm);
        let vault: Box<dyn SecretBackend> = Box::new(VaultBackend);
        backends.insert(vault.scheme().to_string(), vault);
        let gcpsm: Box<dyn SecretBackend> = Box::new(GcpSecretManagerBackend::new());
        backends.insert(gcpsm.scheme().to_string(), gcpsm);
        let infisical: Box<dyn SecretBackend> = Box::new(InfisicalBackend::new());
        backends.insert(infisical.scheme().to_string(), infisical);
        std::sync::RwLock::new(Registry { backends })
    })
}

/// Register (or replace) a backend by its scheme.
pub fn register_backend(backend: Box<dyn SecretBackend>) {
    registry()
        .write()
        .expect("registry lock")
        .backends
        .insert(backend.scheme().to_string(), backend);
}

type BootstrapRefKey = (String, String, Option<String>);

static BOOTSTRAP_DENIED_REFS: std::sync::OnceLock<
    std::sync::RwLock<std::collections::HashSet<BootstrapRefKey>>,
> = std::sync::OnceLock::new();

fn bootstrap_denied() -> &'static std::sync::RwLock<std::collections::HashSet<BootstrapRefKey>> {
    BOOTSTRAP_DENIED_REFS.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()))
}

/// Canonical identity of a secret locator for guard comparisons: spellings
/// that resolve the same external secret compare equal.
///
/// - `awssm`: full ARNs and partial ARNs (`<account>:secret:<name>`) reduce to
///   the secret name, and the 6-character random suffix AWS appends to an
///   ARN's name is dropped.
/// - `gcpsm`: every version number/alias of the same secret reduces to
///   `projects/<project>/secrets/<secret>` (the version is not the secret's
///   identity, and `latest` and `1` may name the same version).
/// - anything else (including malformed locators) is compared literally.
pub fn canonical_secret_locator(scheme: &str, locator: &str) -> String {
    match scheme.to_ascii_lowercase().as_str() {
        "awssm" => canonical_awssm_locator(locator),
        "gcpsm" => canonical_gcpsm_locator(locator),
        _ => locator.to_owned(),
    }
}

fn aws_secret_name(name: &str, from_arn: bool) -> String {
    if !from_arn {
        return name.to_owned();
    }
    // AWS appends a 6-character alphanumeric suffix to the name in an ARN.
    if let Some((base, suffix)) = name.rsplit_once('-') {
        if !base.is_empty()
            && suffix.len() == 6
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return base.to_owned();
        }
    }
    name.to_owned()
}

fn canonical_awssm_locator(locator: &str) -> String {
    if let Some(rest) = locator.strip_prefix("arn:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() >= 6 && parts[1] == "secretsmanager" && parts[4] == "secret" {
            return aws_secret_name(parts[5], true);
        }
        return locator.to_owned();
    }
    let parts: Vec<&str> = locator.split(':').collect();
    if parts.len() >= 3
        && parts[1] == "secret"
        && !parts[0].is_empty()
        && parts[0].bytes().all(|b| b.is_ascii_digit())
    {
        return aws_secret_name(parts[2], true);
    }
    locator.to_owned()
}

fn canonical_gcpsm_locator(locator: &str) -> String {
    let parts: Vec<&str> = locator.split('/').collect();
    if parts.len() == 6
        && parts[0] == "projects"
        && parts[2] == "secrets"
        && parts[4] == "versions"
        && !parts[1].is_empty()
        && !parts[3].is_empty()
    {
        format!("projects/{}/secrets/{}", parts[1], parts[3])
    } else {
        locator.to_owned()
    }
}

/// Whether two references read the same secret data: same canonical secret
/// (ignoring locator aliases) and the same `#field` — or at least one of them
/// names no field, which returns the whole secret JSON and therefore exposes
/// every field.
pub fn refs_overlap(
    a: &(String, String, Option<String>),
    b: &(String, String, Option<String>),
) -> bool {
    let sa = a.0.to_ascii_lowercase();
    let sb = b.0.to_ascii_lowercase();
    sa == sb
        && canonical_secret_locator(&sa, &a.1) == canonical_secret_locator(&sb, &b.1)
        && (a.2.is_none() || b.2.is_none() || a.2 == b.2)
}

/// Record a secret reference resolved during process bootstrap
/// (`EINFACHLLM_MASTER_KEY`, `DATABASE_URL`) so no editable config field may
/// later resolve the same external secret-manager locator. The locator is
/// canonicalized so a different spelling of the same secret (an ARN instead
/// of a name, a GCP version alias) is recognized too.
pub fn deny_bootstrap_ref(scheme: &str, locator: &str, field: Option<&str>) {
    let scheme = scheme.to_ascii_lowercase();
    bootstrap_denied()
        .write()
        .expect("bootstrap deny lock")
        .insert((
            scheme.clone(),
            canonical_secret_locator(&scheme, locator),
            field.map(str::to_owned),
        ));
}

/// Whether `(scheme, locator, field)` reads a bootstrap credential: the same
/// reference, or the same secret without a `#field` — `awssm`, `gcpsm` and
/// `infisical` then return the whole secret, which holds the bootstrap field.
/// A different `#field` of the same secret stays referencable.
pub fn is_denied_bootstrap_ref(scheme: &str, locator: &str, field: Option<&str>) -> bool {
    let scheme = scheme.to_ascii_lowercase();
    let locator = canonical_secret_locator(&scheme, locator);
    bootstrap_denied()
        .read()
        .expect("bootstrap deny lock")
        .iter()
        .any(|(s, l, f)| {
            *s == scheme && *l == locator && (field.is_none() || f.as_deref() == field)
        })
}

/// Resolve one reference; `scheme` `None` means `env`. The message is always
/// safe to surface — client-library failures are scrubbed to the generic
/// form so the locator (an ARN, a path) never leaks.
pub fn resolve(scheme: Option<&str>, locator: &str, field: Option<&str>) -> SecretResult {
    resolve_in_scope(scheme, locator, field, None)
}

/// Resolve one reference with an optional canonical config `enc_scope` for
/// `${enc:v2.…}` AEAD binding, refusing any locator registered as a gateway
/// bootstrap credential.
pub fn resolve_in_scope(
    scheme: Option<&str>,
    locator: &str,
    field: Option<&str>,
    enc_scope: Option<&str>,
) -> SecretResult {
    let name = scheme.unwrap_or("env");
    if is_denied_bootstrap_ref(name, locator, field) {
        return Err(
            "secret reference points to a gateway bootstrap credential and cannot be referenced from configuration"
                .to_owned(),
        );
    }
    let result = if name == "enc" {
        super::encrypted_secrets::decrypt_for(locator, field, enc_scope)
    } else {
        let backends = &registry().read().expect("registry lock").backends;
        let Some(backend) = backends.get(name) else {
            return Err(format!(
                "unknown secret scheme {}",
                crate::textfmt::quote(name)
            ));
        };
        backend.get(locator, field)
    };
    match result {
        Ok(value) => Ok(value),
        Err(message) => {
            // The backend-authored messages above are locator-free; anything
            // else is scrubbed.
            if is_safe_message(name, &message) {
                Err(message)
            } else {
                Err(format!(
                    "could not resolve a {} secret reference",
                    crate::textfmt::quote(name)
                ))
            }
        }
    }
}

/// The messages backends raise deliberately — safe to surface as-is.
fn is_safe_message(scheme: &str, message: &str) -> bool {
    // Every backend-authored message with the locator removed; matched by
    // prefix so a client-library text can never smuggle through.
    const SAFE: &[&str] = &[
        "the env backend does not support a #field",
        "environment variable ",
        "a #field ",
        "field ",
        "secret has no SecretString",
        "vault references require a #field",
        "vault path not found or unreadable",
        "invalid vault secret locator",
        "invalid gcpsm secret locator",
        "invalid infisical secret locator",
        "VAULT_CACERT ",
        "infisical requires ",
        "infisical login returned no accessToken",
        "infisical secret has no string secretValue",
        "awssm credentials: ",
        "gcpsm credentials: ",
        "encrypted secret ",
        "secret reference points to a gateway bootstrap credential",
    ];
    let _ = scheme;
    SAFE.iter().any(|prefix| message.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_agrees_with_the_reference_implementation() {
        // The AWS general-reference worked example (IAM, us-east-1,
        // 2012-02-15): its documented signing-key derivation (kSigning
        // f4780e2d…) and the string-to-sign below, with the final signature
        // cross-computed with an independent HMAC-SHA256.
        let string_to_sign = "AWS4-HMAC-SHA256\n20120215T000000Z\n20120215/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59";
        assert_eq!(
            sigv4_signature(
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                "20120215",
                "us-east-1",
                "iam",
                string_to_sign
            ),
            "5e86eae50a7d4a76985ff5b1fa8c90b54ee88bd9ecccee256db582def5eb56b2"
        );
    }

    struct Fixed(&'static str);

    impl SecretBackend for Fixed {
        fn scheme(&self) -> &'static str {
            "fixed"
        }

        fn get(&self, _locator: &str, _field: Option<&str>) -> SecretResult {
            Ok(self.0.to_string())
        }
    }

    #[test]
    fn env_resolves_and_reports_missing() {
        std::env::set_var("EINFACHLLM_TEST_SECRET_XYZ", "value");
        assert_eq!(
            resolve(Some("env"), "EINFACHLLM_TEST_SECRET_XYZ", None).unwrap(),
            "value"
        );
        std::env::remove_var("EINFACHLLM_TEST_SECRET_XYZ");
        assert_eq!(
            resolve(Some("env"), "EINFACHLLM_TEST_SECRET_XYZ", None).unwrap_err(),
            "environment variable 'EINFACHLLM_TEST_SECRET_XYZ' is not set"
        );
    }

    #[test]
    fn env_rejects_field() {
        assert_eq!(
            resolve(Some("env"), "VAR", Some("secret")).unwrap_err(),
            "the env backend does not support a #field (got 'secret')"
        );
    }

    #[test]
    fn env_refuses_gateway_credentials() {
        // A config field must not be able to exfiltrate the gateway's own
        // secrets. Set them in the environment to prove the refusal is on the
        // name, not on the value being absent.
        std::env::set_var("EINFACHLLM_MASTER_KEY", "super-secret");
        std::env::set_var("DATABASE_URL", "postgres://u:p@db/e");
        for (name, cased) in [
            ("EINFACHLLM_MASTER_KEY", "einfachllm_master_key"),
            ("DATABASE_URL", "database_url"),
            ("REDIS_URL", "redis_url"),
            ("VAULT_TOKEN", "vault_token"),
            ("AWS_SECRET_ACCESS_KEY", "aws_secret_access_key"),
            ("AWS_SESSION_TOKEN", "aws_session_token"),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                "aws_container_authorization_token",
            ),
            ("INFISICAL_CLIENT_SECRET", "infisical_client_secret"),
        ] {
            let err = resolve(Some("env"), name, None).unwrap_err();
            assert!(
                err.contains("cannot be referenced from configuration"),
                "{name} should be refused, got: {err}"
            );
            // Case-insensitive: a differently-cased reference is refused too.
            let err = resolve(Some("env"), cased, None).unwrap_err();
            assert!(
                err.contains("cannot be referenced from configuration"),
                "{cased} should be refused, got: {err}"
            );
        }
        std::env::remove_var("EINFACHLLM_MASTER_KEY");
        std::env::remove_var("DATABASE_URL");
        // A non-reserved variable still resolves normally.
        std::env::set_var("EINFACHLLM_TEST_UPSTREAM_KEY", "sk-upstream");
        assert_eq!(
            resolve(Some("env"), "EINFACHLLM_TEST_UPSTREAM_KEY", None).unwrap(),
            "sk-upstream"
        );
        std::env::remove_var("EINFACHLLM_TEST_UPSTREAM_KEY");
    }

    #[test]
    fn unknown_scheme() {
        assert_eq!(
            resolve(Some("nope"), "x", None).unwrap_err(),
            "unknown secret scheme 'nope'"
        );
    }

    #[test]
    fn third_party_registration() {
        register_backend(Box::new(Fixed("s3cret")));
        assert_eq!(resolve(Some("fixed"), "anything", None).unwrap(), "s3cret");
    }

    /// A throwaway self-signed CA (no key anywhere), enough to prove the
    /// bundle is parsed and installed.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBkjCCATegAwIBAgIUV/LK5EUXs3Qqv+8qc99lHEELGBYwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSZWluZmFjaGxsbSB0ZXN0IENBMCAXDTI2MDkxMDE0Mjg0OVoY
DzIxMjYwODE3MTQyODQ5WjAdMRswGQYDVQQDDBJlaW5mYWNobGxtIHRlc3QgQ0Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARIrgC6vgXBkwyVcZQoO1/rWOtaU2Yr
Z2GMYTwD7o5XUGdU2G41WzfeEJMxuz2FMoquB2usgMoXgYI/qUFvUoNjo1MwUTAd
BgNVHQ4EFgQUAEMGSqhazZZAERVVjgR2OdSKgukwHwYDVR0jBBgwFoAUAEMGSqha
zZZAERVVjgR2OdSKgukwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBG
AiEAhgc5Vn43h8dVQygN/ssjyPq72krih1AadKDaK/eHfxICIQDXRo+q1YB5mbgm
QNpWE/sk23w+Xe+cPhBAkTSd4zAj1w==
-----END CERTIFICATE-----
";

    /// One test for every `VAULT_*` variable: they are process-global, so
    /// the cases run in sequence rather than as parallel tests.
    #[test]
    fn vault_honours_cacert_namespace_and_both_kv_shapes() {
        let dir = std::env::temp_dir().join(format!("einfachllm-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");

        std::env::set_var("VAULT_CACERT", dir.join("missing.pem"));
        let err = resolve(Some("vault"), "secret/data/x", Some("k")).unwrap_err();
        assert!(err.starts_with("VAULT_CACERT "), "{err}");
        assert!(err.contains("missing.pem"), "{err}");

        let junk = dir.join("junk.pem");
        std::fs::write(&junk, "not a certificate").expect("write");
        std::env::set_var("VAULT_CACERT", &junk);
        let err = resolve(Some("vault"), "secret/data/x", Some("k")).unwrap_err();
        assert!(err.ends_with("no PEM certificate found"), "{err}");

        let ca = dir.join("ca.pem");
        std::fs::write(&ca, TEST_CA_PEM).expect("write");
        std::env::set_var("VAULT_CACERT", &ca);
        std::env::set_var("VAULT_TOKEN", "hvs.test");
        std::env::set_var("VAULT_NAMESPACE", "team-a");

        // KV v2 nests the values under data.data.
        let (url, server) = serve_once(r#"{"data": {"data": {"api_key": "v2-secret"}}}"#);
        std::env::set_var("VAULT_ADDR", url.trim_end_matches("/token"));
        assert_eq!(
            resolve(Some("vault"), "secret/data/x", Some("api_key")).unwrap(),
            "v2-secret"
        );
        let request = server.join().expect("server").to_lowercase();
        assert!(request.starts_with("get /v1/secret/data/x "), "{request}");
        assert!(request.contains("x-vault-token: hvs.test"), "{request}");
        assert!(request.contains("x-vault-namespace: team-a"), "{request}");

        // KV v1 is flat; a missing field names the field, never the path.
        let (url, server) = serve_once(r#"{"data": {"api_key": "v1-secret"}}"#);
        std::env::set_var("VAULT_ADDR", url.trim_end_matches("/token"));
        assert_eq!(
            resolve(Some("vault"), "kv/x", Some("api_key")).unwrap(),
            "v1-secret"
        );
        server.join().expect("server");
        let (url, server) = serve_once(r#"{"errors": ["permission denied"]}"#);
        std::env::set_var("VAULT_ADDR", url.trim_end_matches("/token"));
        assert_eq!(
            resolve(Some("vault"), "kv/x", Some("api_key")).unwrap_err(),
            "vault path not found or unreadable"
        );
        server.join().expect("server");

        for var in [
            "VAULT_CACERT",
            "VAULT_TOKEN",
            "VAULT_NAMESPACE",
            "VAULT_ADDR",
        ] {
            std::env::remove_var(var);
        }
    }

    #[test]
    fn vault_requires_field() {
        assert_eq!(
            resolve(Some("vault"), "secret/data/x", None).unwrap_err(),
            "vault references require a #field (a Vault KV secret is a set of key/value pairs)"
        );
    }

    struct FixedJson(&'static str);

    impl SecretBackend for FixedJson {
        fn scheme(&self) -> &'static str {
            "fixedjson"
        }

        fn get(&self, _locator: &str, field: Option<&str>) -> SecretResult {
            match field {
                Some(field) => extract_json_field(self.0, field),
                None => Ok(self.0.to_string()),
            }
        }
    }

    #[test]
    fn json_field_extraction() {
        register_backend(Box::new(FixedJson(r#"{"k": "v", "n": 1}"#)));
        assert_eq!(resolve(Some("fixedjson"), "x", Some("k")).unwrap(), "v");
        assert_eq!(
            resolve(Some("fixedjson"), "x", Some("missing")).unwrap_err(),
            "field 'missing' not found in the secret JSON"
        );
        assert_eq!(
            resolve(Some("fixedjson"), "x", Some("n")).unwrap_err(),
            "field 'n' in the secret JSON is not a string"
        );
        register_backend(Box::new(FixedJson("plain")));
        assert_eq!(
            resolve(Some("fixedjson"), "x", Some("k")).unwrap_err(),
            "a #field 'k' was requested but the secret is not JSON"
        );
    }

    #[test]
    fn locator_scrubbed_on_backend_crash() {
        struct Crashing;
        impl SecretBackend for Crashing {
            fn scheme(&self) -> &'static str {
                "crashing"
            }
            fn get(&self, _locator: &str, _field: Option<&str>) -> SecretResult {
                Err("arn:aws:secretsmanager:eu-central-1:123:secret:super-secret-arn".to_string())
            }
        }
        register_backend(Box::new(Crashing));
        assert_eq!(
            resolve(Some("crashing"), "locator/x", None).unwrap_err(),
            "could not resolve a 'crashing' secret reference"
        );
    }

    #[test]
    fn sts_response_parses_credentials() {
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</SecretAccessKey>
      <SessionToken>AQoDYXdzEPT//////////wEXAMPLE</SessionToken>
      <Expiration>2026-09-04T12:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;
        let creds = parse_sts_credentials(body).expect("parse");
        assert_eq!(creds.access_key, "ASIAIOSFODNN7EXAMPLE");
        assert_eq!(creds.secret_key, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        assert_eq!(
            creds.session_token.as_deref(),
            Some("AQoDYXdzEPT//////////wEXAMPLE")
        );
        assert_eq!(
            creds.expires_at,
            Some(
                chrono::DateTime::parse_from_rfc3339("2026-09-04T12:00:00Z")
                    .expect("fixture date")
                    .timestamp()
            )
        );
        assert!(parse_sts_credentials("<Error><Code>AccessDenied</Code></Error>").is_none());
    }

    #[test]
    fn container_document_parses_credentials() {
        let body = r#"{"AccessKeyId": "AKID", "SecretAccessKey": "SECRET",
            "Token": "TOKEN", "Expiration": "2026-09-04T12:00:00+00:00"}"#;
        let creds = parse_json_credentials(body).expect("parse");
        assert_eq!(creds.access_key, "AKID");
        assert_eq!(creds.session_token.as_deref(), Some("TOKEN"));
        assert!(creds.expires_at.is_some());
        assert!(parse_json_credentials(r#"{"AccessKeyId": "AKID"}"#).is_none());
        assert!(parse_json_credentials("not json").is_none());
    }

    #[test]
    fn sts_bodies_are_form_encoded() {
        assert_eq!(
            percent_encode("arn:aws:iam::123:role/x"),
            "arn%3Aaws%3Aiam%3A%3A123%3Arole%2Fx"
        );
        assert_eq!(percent_encode("abc-_.~XYZ019"), "abc-_.~XYZ019");
    }

    /// Save, set and restore process env around chain assertions (tests in
    /// this module already share the environment the same way). The chain
    /// tests all touch the same `AWS_*` names, so they hold a shared lock
    /// while asserting — Cargo runs tests on threads in one process.
    static CHAIN_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        fn hold(vars: &[&'static str]) -> Self {
            let lock = CHAIN_ENV_LOCK.lock().expect("env lock");
            EnvGuard {
                saved: vars.iter().map(|v| (*v, std::env::var(v).ok())).collect(),
                _lock: lock,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (var, value) in std::mem::take(&mut self.saved) {
                match value {
                    Some(value) => std::env::set_var(var, value),
                    None => std::env::remove_var(var),
                }
            }
        }
    }

    const CHAIN_VARS: &[&str] = &[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_EC2_METADATA_DISABLED",
    ];

    #[test]
    fn static_env_credentials_win() {
        let _guard = EnvGuard::hold(CHAIN_VARS);
        for var in CHAIN_VARS {
            std::env::remove_var(var);
        }
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKID");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET");
        let creds = AwsSecretsManagerBackend::resolve_credentials().expect("static");
        assert_eq!(creds.access_key, "AKID");
        assert_eq!(creds.secret_key, "SECRET");
        assert!(creds.session_token.is_none());
        assert!(creds.expires_at.is_none());
    }

    #[test]
    fn half_static_pair_fails_fast() {
        let _guard = EnvGuard::hold(CHAIN_VARS);
        for var in CHAIN_VARS {
            std::env::remove_var(var);
        }
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKID");
        assert_eq!(
            AwsSecretsManagerBackend::resolve_credentials().unwrap_err(),
            "awssm credentials: AWS_SECRET_ACCESS_KEY is not set"
        );
    }

    #[test]
    fn no_provider_means_no_credentials() {
        let _guard = EnvGuard::hold(CHAIN_VARS);
        for var in CHAIN_VARS {
            std::env::remove_var(var);
        }
        // Off EC2 the metadata probe must not stall the suite...
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
        assert_eq!(
            AwsSecretsManagerBackend::resolve_credentials().unwrap_err(),
            "awssm credentials: no credentials in the environment, IRSA web identity, \
             ECS container, or EC2 instance metadata"
        );
    }

    #[test]
    fn half_web_identity_fails() {
        let _guard = EnvGuard::hold(CHAIN_VARS);
        for var in CHAIN_VARS {
            std::env::remove_var(var);
        }
        std::env::set_var("AWS_ROLE_ARN", "arn:aws:iam::123:role/x");
        let client = AwsSecretsManagerBackend::http_client(10).expect("client");
        assert_eq!(
            AwsSecretsManagerBackend::web_identity_credentials(&client).unwrap_err(),
            "awssm credentials: the IRSA web-identity exchange failed"
        );
    }

    // A throwaway 2048-bit RSA pair generated for these tests; it signs
    // nothing but the assertions below.
    const TEST_SA_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCHN4T22vMhflOH
Wl2br1lU8si7Tt09pVZ1E2v2Ltvn336TzyQ1tIHHYKryActoIEwnrTjhyalY56NF
c8DdhdWyLWzwmvSHCRZbdE6JYMl04LriPsRNKvhjDu09v/t/6NUveWf5i2KFLjFp
RuBlJ/sJR+vFpSTtYolE1P6+IFzOnLuSU3m8ggP5kgLRNOFJNomYdL7Uzz1jhE+N
g5K6PddARG3+qpZYhnLwEdNDovM0YUckJoctsPNoHdTpm635ujiksCF2KmpWium/
PNwI692snRu7/5XaHOG0Yfh7zZca2P14JKcEj7wx4nO0uj4CaSuwyQ//8f29mTJT
76TM9DEFAgMBAAECggEAD4+OF7J+xF37UtpNZ3s4dpQyEYwz3cJHPtXrWLtvxzFr
Katu6VdKkB1Jzuvx8pu05+QBZcqFWJvfqEB384ZRX13m6ZGLjna3QfMSjrC6vl6W
Yy8B/DdzukKffrm3QbMTxZDdLFSkE9uLCCiF7l45f4ntUiN9Kmxqi6dPYaXryEMK
ZO33thgPMq27NeVtUoFAp1TzTdgI1du1h0XKWWl5p37fcgw0ev1p32+YZL4GOunF
eA+qHh9TI+kizDugMHUcySr9zhwa4y8zvkx5AhyyaoyKIpMYZTE5SS67OQZ3QePk
Q7T/5+CCMW0fD+aF/F/wawOUCHbxcP4jPQLxSTNqgQKBgQC+0RpoYXxZeRKh3/0/
1AJ6bpYXzQXJtCjG+wUi3GpCxp1Wz4mYzIIY1Yes2N/R9O53iS5ZeHwu0EXVRwIE
lD4SozVS+gdhWH2EvN/0rjasMwVKtwkJy49I6E5wo+7CpfL1HaOWd4kpltD5dzoi
H+nkQZ7KCwxkMKGSbd8eH563FQKBgQC1aDYgff3Qsm41CEbuguWcamAXJubBfI9a
CWLjTPZv/LlAkElMDRKlkItguFeh7cfteyj7nWWadimkWWd6sAxMFKGayTDrArvD
dM/tTvkyljVs/BiX2/2X5p6MZl/wwNMWSKzL9Kye5Tk+DuBgN0o7lvJd/KuyILPd
tEwwL1AOMQKBgGKUoPIAOz/2PtwGXk3VeBpMe5p8P1s/ijmSgcrK2NL6zVqGCe44
6ZVu65Mu0CMmSPTUmG98wZtl2k4fSzmWZKM4Ulo19g4iq2YiNgmw32oDSd6ZxT+c
PMBL1Ap5huZk2aosz9DynJgx5HCdWhk7J5jXFfQH1TUFstN1k+l6KIMpAoGALYUZ
1+tljkHHz7zk96KW9TnoJMcZLkIQQpqKWtkMGavD3ISYL+Iz5KGxp7J6IuLkwR2f
egvT2/98kYXxpmKYo1ql9o43nTERZolgR38CnwP8If3cOfb02nH/JOHnfyUTksrn
uUILMs/4Hi9jdCFLmkpVROpLNyZnm+FLIOguYXECgYAJA8+qLk27PBHMBdxjCbXW
3hhksLcbWm/VDZXh+VMxkZcm0gFGcvVuWF6QixIVuA0ooZVDEj/b7P5DmezROgHf
dlKt1RECg5lqnZoVfQPVaCbJpw3w+BI2CUZLDUD+fgg3n4QPqyf9yQMP/VsSrWGA
DRGTFmNxdMDeHDdrNyI5KQ==
-----END PRIVATE KEY-----
";
    const TEST_SA_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhzeE9trzIX5Th1pdm69Z
VPLIu07dPaVWdRNr9i7b599+k88kNbSBx2Cq8gHLaCBMJ6044cmpWOejRXPA3YXV
si1s8Jr0hwkWW3ROiWDJdOC64j7ETSr4Yw7tPb/7f+jVL3ln+YtihS4xaUbgZSf7
CUfrxaUk7WKJRNT+viBczpy7klN5vIID+ZIC0TThSTaJmHS+1M89Y4RPjYOSuj3X
QERt/qqWWIZy8BHTQ6LzNGFHJCaHLbDzaB3U6Zut+bo4pLAhdipqVorpvzzcCOvd
rJ0bu/+V2hzhtGH4e82XGtj9eCSnBI+8MeJztLo+AmkrsMkP//H9vZkyU++kzPQx
BQIDAQAB
-----END PUBLIC KEY-----
";

    #[test]
    fn gcp_assertion_is_a_verifiable_jwt_bearer_grant() {
        let token_uri = "https://oauth2.example/token";
        let assertion = gcp_assertion(
            "sa@proj.iam.gserviceaccount.com",
            TEST_SA_PRIVATE_KEY,
            token_uri,
            1_800_000_000,
        )
        .expect("signed");
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.set_audience(&[token_uri]);
        validation.validate_exp = false;
        let decoded = jsonwebtoken::decode::<serde_json::Value>(
            &assertion,
            &jsonwebtoken::DecodingKey::from_rsa_pem(TEST_SA_PUBLIC_KEY.as_bytes()).expect("pub"),
            &validation,
        )
        .expect("verifies with the public half");
        assert_eq!(decoded.claims["iss"], "sa@proj.iam.gserviceaccount.com");
        assert_eq!(decoded.claims["scope"], GCP_SCOPE);
        assert_eq!(decoded.claims["iat"], 1_800_000_000);
        assert_eq!(decoded.claims["exp"], 1_800_003_600);
    }

    /// One HTTP/1.1 request answered with a fixed JSON body; returns the
    /// request the server read.
    fn serve_once(body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/token", listener.local_addr().expect("addr"));
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = vec![0u8; 65536];
            let mut read = 0;
            loop {
                let n = stream.read(&mut buf[read..]).expect("read");
                read += n;
                let text = String::from_utf8_lossy(&buf[..read]).into_owned();
                if let Some(at) = text.find("\r\n\r\n") {
                    let declared = text[..at]
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if read >= at + 4 + declared || n == 0 {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&buf[..read]).into_owned();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).expect("write");
            request
        });
        (url, handle)
    }

    #[test]
    fn gcp_service_account_file_is_exchanged_at_its_token_uri() {
        let (token_uri, server) =
            serve_once(r#"{"access_token": "ya29.test", "expires_in": 3599}"#);
        let dir = std::env::temp_dir().join(format!("einfachllm-gcp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sa.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "type": "service_account",
                "client_email": "sa@proj.iam.gserviceaccount.com",
                "private_key": TEST_SA_PRIVATE_KEY,
                "token_uri": token_uri,
            })
            .to_string(),
        )
        .expect("write");
        let token = GcpSecretManagerBackend::service_account_token(&path).expect("token");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(token.access_token, "ya29.test");
        let request = server.join().expect("server");
        assert!(request.starts_with("POST /token HTTP/1.1"), "{request}");
        assert!(
            request.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"),
            "{request}"
        );
        assert!(request.contains("&assertion=eyJ"), "{request}");
    }

    #[test]
    fn gcp_service_account_file_must_be_a_service_account_key() {
        let dir = std::env::temp_dir().join(format!("einfachllm-gcp-user-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("adc.json");
        std::fs::write(&path, r#"{"type": "authorized_user", "client_id": "x"}"#).expect("write");
        let err = GcpSecretManagerBackend::service_account_token(&path).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            err,
            "gcpsm credentials: GOOGLE_APPLICATION_CREDENTIALS is not a service-account key \
             (type 'authorized_user')"
        );
        assert!(is_safe_message("gcpsm", &err), "the message names no path");
        assert_eq!(
            GcpSecretManagerBackend::service_account_token(&dir.join("missing.json")).unwrap_err(),
            "gcpsm credentials: GOOGLE_APPLICATION_CREDENTIALS could not be read"
        );
    }

    #[test]
    fn vault_locator_rejects_traversal_and_query_injection() {
        assert_eq!(
            validate_vault_locator("secret/data/einfachllm/mistral").unwrap(),
            "secret/data/einfachllm/mistral"
        );
        for bad in [
            "",
            "/secret/data/a",
            "secret/data/a/",
            "secret//data/a",
            "secret/../sys/health",
            "secret/./a",
            "secret/data/a?list=true",
            "secret/data/a#frag",
            "secret/data/a&b=c",
            "secret/data/%2e%2e/sys",
            "secret/data/a\\b",
            "secret/data/a b",
            "secret/data/a\nb",
        ] {
            let err = validate_vault_locator(bad).unwrap_err();
            assert_eq!(err, "invalid vault secret locator", "for {bad:?}");
            assert!(is_safe_message("vault", &err));
        }
        assert_eq!(
            VaultBackend.get("../sys/mounts", Some("k")).unwrap_err(),
            "invalid vault secret locator"
        );
    }

    #[test]
    fn gcpsm_locator_requires_exact_version_resource_shape() {
        assert_eq!(
            validate_gcpsm_locator("projects/my-proj/secrets/mistral_key/versions/latest").unwrap(),
            "projects/my-proj/secrets/mistral_key/versions/latest"
        );
        assert_eq!(
            validate_gcpsm_locator("projects/12345/secrets/s.1/versions/2").unwrap(),
            "projects/12345/secrets/s.1/versions/2"
        );
        for bad in [
            "",
            "projects/my-proj/secrets/mistral",
            "projects/../secrets/mistral/versions/latest",
            "projects/my-proj/secrets/mistral/versions/latest?alt=json",
            "projects/my-proj/secrets/mistral/versions/latest:destroy?",
            "projects/my-proj/secrets/%2e%2e/versions/1",
            "projects/my-proj/secrets/a/versions/1/extra",
            "other/my-proj/secrets/a/versions/1",
            "projects/my proj/secrets/a/versions/1",
        ] {
            let err = validate_gcpsm_locator(bad).unwrap_err();
            assert_eq!(err, "invalid gcpsm secret locator", "for {bad:?}");
            assert!(is_safe_message("gcpsm", &err));
        }
        assert_eq!(
            GcpSecretManagerBackend::new()
                .get("projects/../secrets/s/versions/latest", None)
                .unwrap_err(),
            "invalid gcpsm secret locator"
        );
    }

    #[test]
    fn infisical_locator_rejects_query_override_and_path_traversal() {
        assert_eq!(
            validate_infisical_locator("MISTRAL_API_KEY").unwrap(),
            "MISTRAL_API_KEY"
        );
        assert_eq!(
            validate_infisical_locator("my-secret.v1").unwrap(),
            "my-secret.v1"
        );
        for bad in [
            "",
            ".",
            "..",
            "../other",
            "a/b",
            "KEY?workspaceId=evil&environment=prod&secretPath=/",
            "KEY#frag",
            "KEY&workspaceId=evil",
            "%2e%2e",
            "KEY\\sub",
            "KEY NAME",
            "KEY\r\n",
        ] {
            let err = validate_infisical_locator(bad).unwrap_err();
            assert_eq!(err, "invalid infisical secret locator", "for {bad:?}");
            assert!(is_safe_message("infisical", &err));
        }
        assert_eq!(
            InfisicalBackend::new()
                .get("KEY?workspaceId=other", None)
                .unwrap_err(),
            "invalid infisical secret locator"
        );
    }

    #[test]
    fn canonical_locators_recognize_aliases() {
        let aws = |loc: &str| canonical_secret_locator("awssm", loc);
        assert_eq!(aws("prod/auth"), "prod/auth");
        assert_eq!(
            aws("arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/auth"),
            "prod/auth"
        );
        assert_eq!(
            aws("arn:aws-secretsmanager-cn:secretsmanager:cn-north-1:123456789012:secret:prod/auth-AbCdEf"),
            "prod/auth"
        );
        assert_eq!(aws("123456789012:secret:prod/auth"), "prod/auth");
        assert_eq!(aws("123456789012:secret:prod/auth-AbCdEf"), "prod/auth");
        // A name ending in a lowercase `-word` is not treated as a suffix.
        assert_eq!(aws("my-secret"), "my-secret");
        let gcp = |loc: &str| canonical_secret_locator("gcpsm", loc);
        assert_eq!(
            gcp("projects/p/secrets/s/versions/latest"),
            "projects/p/secrets/s"
        );
        assert_eq!(
            gcp("projects/p/secrets/s/versions/12"),
            "projects/p/secrets/s"
        );
        assert_eq!(gcp("not/a/valid/locator"), "not/a/valid/locator");
        // Unrelated schemes compare literally.
        assert_eq!(canonical_secret_locator("vault", "a/b"), "a/b");
    }

    #[test]
    fn bootstrap_deny_recognizes_locator_aliases() {
        deny_bootstrap_ref("awssm", "alias-test/db", Some("url"));
        for locator in [
            "alias-test/db",
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:alias-test/db",
            "123456789012:secret:alias-test/db",
        ] {
            assert!(is_denied_bootstrap_ref("awssm", locator, None), "{locator}");
            assert!(
                is_denied_bootstrap_ref("awssm", locator, Some("url")),
                "{locator}"
            );
            assert!(
                !is_denied_bootstrap_ref("awssm", locator, Some("other")),
                "{locator}"
            );
        }
        deny_bootstrap_ref(
            "gcpsm",
            "projects/alias-proj/secrets/alias-secret/versions/latest",
            Some("token"),
        );
        assert!(is_denied_bootstrap_ref(
            "gcpsm",
            "projects/alias-proj/secrets/alias-secret/versions/1",
            None
        ));
        assert!(!is_denied_bootstrap_ref(
            "gcpsm",
            "projects/alias-proj/secrets/alias-secret/versions/1",
            Some("other")
        ));
    }
}
