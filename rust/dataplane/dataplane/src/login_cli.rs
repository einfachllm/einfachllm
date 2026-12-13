//! Developer CLI login (`einfachllm login`, `einfachllm token`, `einfachllm logout`).
//!
//! Uses RFC 8628 Device Authorization against a running `einfachllm` gateway
//! (`access.oauth.enabled: true`) and stores short-lived access + refresh
//! tokens in `~/.config/einfachllm/auth.json` (mode `0600` on Unix).
//!
//! `einfachllm token --url <URL>` prints a fresh access token to stdout
//! (auto-refreshing when near expiry) — drop-in compatible with Claude Code's
//! `apiKeyHelper` setting and shell scripts.
//!
//! Credentials travel only over `https` (plain `http` is accepted for a
//! loopback gateway, for local development), and the credential-bearing
//! requests never follow redirects. The file is replaced atomically, created
//! owner-only, and every read-modify-write of it holds an exclusive lock
//! file, so concurrent `token` runs cannot write back a rotated-out refresh
//! token.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use einfachllm_core::oauth::is_secure_or_loopback;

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

/// Create the credential directory if missing. Only sets `0700` when this
/// process created the directory, so a custom `EINFACHLLM_AUTH_FILE` inside an
/// existing directory (e.g. `.` or `/tmp`) never mutates that directory's mode.
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to restrict {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Replace the credential file atomically: the whole body goes to a fresh
/// owner-only temporary file in the same directory, which is renamed over the
/// live file only after the write succeeded. A failed write leaves the old
/// file (and every other gateway's credential in it) intact.
fn save_auth_file(file: &AuthFile) -> Result<(), String> {
    let path = auth_file_path()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let body = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("auth.json"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(&tmp)?;
        out.write_all(body.as_bytes())?;
        out.sync_all()?;
        std::fs::rename(&tmp, &path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to write {}: {e}", path.display())
    })
}

/// An exclusive OS-managed lock on the credential file for one
/// read-modify-write. On Unix, uses `flock(2)` on a sibling `.lock` file so
/// the kernel automatically releases the lock on process exit/crash without
/// any stale-lock unlinking race.
#[cfg(unix)]
struct AuthLock(std::fs::File);

#[cfg(not(unix))]
struct AuthLock(PathBuf);

const LOCK_WAIT: Duration = Duration::from_secs(30);
#[cfg(not(unix))]
const STALE_LOCK: Duration = Duration::from_secs(120);

impl AuthLock {
    #[cfg(unix)]
    fn acquire() -> Result<AuthLock, String> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let path = auth_file_path()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let mut lock = path.into_os_string();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock)
            .map_err(|err| format!("failed to open {}: {err}", lock.display()))?;
        let started = Instant::now();
        loop {
            // SAFETY: `file` is a valid open descriptor owned by this function.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(AuthLock(file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                if started.elapsed() > LOCK_WAIT {
                    return Err(format!(
                        "timed out waiting for {} (another einfachllm login/token/logout is running)",
                        lock.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            return Err(format!("failed to lock {}: {err}", lock.display()));
        }
    }

    #[cfg(not(unix))]
    fn acquire() -> Result<AuthLock, String> {
        let path = auth_file_path()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let mut lock = path.clone().into_os_string();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        let started = Instant::now();
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock)
            {
                Ok(_) => return Ok(AuthLock(lock)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(&lock)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > STALE_LOCK);
                    if stale {
                        let _ = std::fs::remove_file(&lock);
                        continue;
                    }
                    if started.elapsed() > LOCK_WAIT {
                        return Err(format!(
                            "timed out waiting for {} (another einfachllm login/token/logout is running)",
                            lock.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(err) => return Err(format!("failed to lock {}: {err}", lock.display())),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for AuthLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.0` is an open descriptor owned by `self`.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
impl Drop for AuthLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn normalize_url(raw: &str) -> String {
    raw.trim_end_matches('/').to_owned()
}

/// Refuse to send OAuth credentials to `url` unless it is `https` (or
/// `http` on loopback).
fn require_secure(what: &str, url: &str) -> Result<(), String> {
    if is_secure_or_loopback(url) {
        Ok(())
    } else {
        Err(format!(
            "refusing to use {what} {url}: OAuth credentials require https (http only for localhost)"
        ))
    }
}

/// A blocking client for the credential-bearing requests: no redirects, so
/// a form carrying a device code or refresh token is never re-sent elsewhere.
fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

/// Open the verification page in the default browser. The URL comes from
/// the gateway, so it must be `http(s)` and is handed to a launcher as one
/// argument, never through a shell (`cmd /C start` would run what follows a
/// `&`).
fn open_browser(url: &str) {
    let Ok(parsed) = url::Url::parse(url) else {
        return;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return;
    }
    let url = parsed.as_str();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
}

pub fn run_login(args: &LoginArgs) -> Result<(), String> {
    let base = normalize_url(&args.url);
    require_secure("gateway URL", &base)?;
    let client = http_client(Duration::from_secs(30))?;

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
    require_secure("device authorization endpoint", &device_endpoint)?;
    require_secure("token endpoint", &token_endpoint)?;
    if let Some(revoke) = revocation_endpoint.as_deref() {
        require_secure("revocation endpoint", revoke)?;
    }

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
            let _lock = AuthLock::acquire()?;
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
    // Held from the read to the write: a concurrent run waits and then reads
    // the token this one rotated in, instead of overwriting it.
    let _lock = AuthLock::acquire()?;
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
    require_secure("token endpoint", &entry.token_endpoint)?;
    let client = http_client(Duration::from_secs(30))?;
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

/// Revoke the stored grant at the gateway, then forget it. The server
/// retires the whole grant chain the presented token belongs to, so a
/// refresh that rotated it meanwhile is covered too. If the revocation is not
/// confirmed (unreachable, or not a 200) the credential is kept so the
/// command can be retried; `--force` forgets it locally anyway.
pub fn run_logout(args: &LogoutArgs) -> Result<(), String> {
    let base = normalize_url(&args.url);
    let _lock = AuthLock::acquire()?;
    let mut file = load_auth_file()?;
    let Some(entry) = file.gateways.get(&base).cloned() else {
        eprintln!("Not signed in to {base}.");
        return Ok(());
    };
    let token = if entry.refresh_token.is_empty() {
        entry.access_token.as_str()
    } else {
        entry.refresh_token.as_str()
    };
    let revoked = match entry.revocation_endpoint.as_deref() {
        None => Err("the gateway advertised no revocation endpoint".to_owned()),
        Some(revoke_url) => require_secure("revocation endpoint", revoke_url)
            .and_then(|()| http_client(Duration::from_secs(15)))
            .and_then(|client| {
                client
                    .post(revoke_url)
                    .form(&[("token", token)])
                    .send()
                    .map_err(|e| format!("revocation request failed: {e}"))
            })
            .and_then(|resp| {
                if resp.status().is_success() {
                    Ok(())
                } else {
                    Err(format!("revocation was refused ({})", resp.status()))
                }
            }),
    };
    if let Err(reason) = revoked {
        if !args.force {
            return Err(format!(
                "{reason}; the credential for {base} is kept — retry `einfachllm logout --url {base}`, \
                 or pass --force to forget it locally (it stays valid at the gateway until it expires)"
            ));
        }
        eprintln!("Warning: {reason}; forgetting the credential locally only.");
    }
    file.gateways.remove(&base);
    save_auth_file(&file)?;
    eprintln!("Signed out of {base}.");
    Ok(())
}
