//! Developer CLI login (`einfachllm login`, `einfachllm token`, `einfachllm logout`).
//!
//! Uses RFC 8628 Device Authorization against a running `einfachllm` gateway
//! (`access.oauth.enabled: true`) and stores short-lived access + refresh
//! tokens in `~/.config/einfachllm/auth.json` (mode `0600` on Unix).
//!
//! `einfachllm token --url <URL>` prints a fresh access token to stdout
//! (auto-refreshing when near expiry) — drop-in compatible with Claude Code's
//! `apiKeyHelper` setting and shell scripts.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::{LoginArgs, LogoutArgs, TokenArgs};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredAuth {
    access_token: String,
    refresh_token: String,
    expires_at_epoch: i64,
    client_id: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct AuthFile {
    gateways: BTreeMap<String, StoredAuth>,
}

fn auth_file_path() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("EINFACHLLM_AUTH_FILE") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .ok_or_else(|| {
            "cannot determine config directory (set HOME or XDG_CONFIG_HOME)".to_owned()
        })?;
    Ok(base.join("einfachllm").join("auth.json"))
}

fn load_auth_file() -> Result<AuthFile, String> {
    let path = auth_file_path()?;
    if !path.exists() {
        return Ok(AuthFile::default());
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn save_auth_file(file: &AuthFile) -> Result<(), String> {
    let path = auth_file_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    std::fs::write(&path, body).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub(crate) fn normalize_url(raw: &str) -> String {
    raw.trim_end_matches('/').to_owned()
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

pub fn run_login(args: &LoginArgs) -> Result<(), String> {
    let base = normalize_url(&args.url);
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;

    // Discover OAuth endpoints (RFC 8414), falling back to standard paths.
    let meta: Option<Value> = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .ok()
        .filter(|r| r.status().is_success())
        .and_then(|r| r.json().ok());

    let device_endpoint = meta
        .as_ref()
        .and_then(|m| {
            m.get("device_authorization_endpoint")
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{base}/oauth/device/authorize"));
    let token_endpoint = meta
        .as_ref()
        .and_then(|m| m.get("token_endpoint").and_then(Value::as_str))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{base}/oauth/token"));
    let revocation_endpoint = meta
        .as_ref()
        .and_then(|m| m.get("revocation_endpoint").and_then(Value::as_str))
        .map(str::to_owned)
        .or_else(|| Some(format!("{base}/oauth/revoke")));

    let init_resp = client
        .post(&device_endpoint)
        .form(&[
            ("client_id", args.client_id.as_str()),
            ("scope", args.scope.as_str()),
        ])
        .send()
        .map_err(|e| format!("failed to contact {device_endpoint}: {e}"))?;
    if !init_resp.status().is_success() {
        let status = init_resp.status();
        let text = init_resp.text().unwrap_or_default();
        return Err(format!("device authorization failed ({status}): {text}"));
    }
    let init: Value = init_resp
        .json()
        .map_err(|e| format!("invalid device authorization response: {e}"))?;
    let device_code = init
        .get("device_code")
        .and_then(Value::as_str)
        .ok_or("missing device_code in response")?;
    let user_code = init
        .get("user_code")
        .and_then(Value::as_str)
        .ok_or("missing user_code in response")?;
    let verify_uri = init
        .get("verification_uri_complete")
        .or_else(|| init.get("verification_uri"))
        .and_then(Value::as_str)
        .ok_or("missing verification_uri in response")?;
    let mut interval = init
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .max(1);

    eprintln!("Open this URL in your browser to sign in:");
    eprintln!("  {verify_uri}");
    eprintln!("Verification code: {user_code}");
    if !args.no_browser {
        open_browser(verify_uri);
    }

    loop {
        std::thread::sleep(Duration::from_secs(interval));
        let poll = client
            .post(&token_endpoint)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device_code),
                ("client_id", args.client_id.as_str()),
            ])
            .send()
            .map_err(|e| format!("token poll failed: {e}"))?;
        let status = poll.status();
        let body: Value = poll
            .json()
            .map_err(|e| format!("invalid token response: {e}"))?;
        if status.is_success() {
            let access_token = body
                .get("access_token")
                .and_then(Value::as_str)
                .ok_or("missing access_token")?
                .to_owned();
            let refresh_token = body
                .get("refresh_token")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let expires_in = body
                .get("expires_in")
                .and_then(Value::as_i64)
                .unwrap_or(3600);
            let mut file = load_auth_file()?;
            file.gateways.insert(
                base.clone(),
                StoredAuth {
                    access_token,
                    refresh_token,
                    expires_at_epoch: Utc::now().timestamp() + expires_in,
                    client_id: args.client_id.clone(),
                    token_endpoint,
                    revocation_endpoint,
                },
            );
            save_auth_file(&file)?;
            eprintln!("Signed in to {base}.");
            return Ok(());
        }
        match body.get("error").and_then(Value::as_str) {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval += 5;
                continue;
            }
            Some("access_denied") => return Err("authorization denied by user".to_owned()),
            Some("expired_token") => return Err("device code expired — run login again".to_owned()),
            other => {
                let desc = body
                    .get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                return Err(format!(
                    "token exchange failed ({}): {desc}",
                    other.unwrap_or("unknown_error")
                ));
            }
        }
    }
}

pub fn run_token(args: &TokenArgs) -> Result<(), String> {
    let token = resolve_access_token(&args.url)?;
    println!("{token}");
    Ok(())
}

/// Return a valid OAuth access token for `gateway_url` from the local auth
/// store, refreshing it automatically when within 60 seconds of expiry.
pub(crate) fn resolve_access_token(gateway_url: &str) -> Result<String, String> {
    resolve_access_token_inner(gateway_url, false)
}

/// Force an OAuth refresh for `gateway_url` even if the locally recorded
/// expiry has not elapsed (e.g. after a `401` from the gateway).
pub(crate) fn force_refresh_access_token(gateway_url: &str) -> Result<String, String> {
    resolve_access_token_inner(gateway_url, true)
}

fn resolve_access_token_inner(gateway_url: &str, force_refresh: bool) -> Result<String, String> {
    let base = normalize_url(gateway_url);
    let mut file = load_auth_file()?;
    let Some(entry) = file.gateways.get(&base).cloned() else {
        return Err(format!(
            "not signed in to {base}; run `einfachllm login --url {base}`"
        ));
    };
    if !force_refresh && entry.expires_at_epoch > Utc::now().timestamp() + 60 {
        return Ok(entry.access_token);
    }
    if entry.refresh_token.is_empty() {
        return Err(format!(
            "token for {base} expired; run `einfachllm login --url {base}`"
        ));
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(&entry.token_endpoint)
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", entry.refresh_token.as_str()),
            ("client_id", entry.client_id.as_str()),
        ])
        .send()
        .map_err(|e| format!("token refresh failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "token refresh rejected; run `einfachllm login --url {base}`"
        ));
    }
    let body: Value = resp
        .json()
        .map_err(|e| format!("invalid refresh response: {e}"))?;
    let access_token = body
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or("missing access_token in refresh response")?
        .to_owned();
    let refresh_token = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or(&entry.refresh_token)
        .to_owned();
    let expires_in = body
        .get("expires_in")
        .and_then(Value::as_i64)
        .unwrap_or(3600);
    file.gateways.insert(
        base,
        StoredAuth {
            access_token: access_token.clone(),
            refresh_token,
            expires_at_epoch: Utc::now().timestamp() + expires_in,
            ..entry
        },
    );
    save_auth_file(&file)?;
    Ok(access_token)
}

pub fn run_logout(args: &LogoutArgs) -> Result<(), String> {
    let base = normalize_url(&args.url);
    let mut file = load_auth_file()?;
    let Some(entry) = file.gateways.remove(&base) else {
        eprintln!("Not signed in to {base}.");
        return Ok(());
    };
    if let Some(revoke_url) = entry.revocation_endpoint {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .ok();
        if let Some(c) = client {
            let _ = c
                .post(&revoke_url)
                .form(&[("token", entry.refresh_token.as_str())])
                .send();
        }
    }
    save_auth_file(&file)?;
    eprintln!("Signed out of {base}.");
    Ok(())
}
