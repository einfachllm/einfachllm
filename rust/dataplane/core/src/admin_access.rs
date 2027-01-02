//! Who is calling the admin surface, and from where.
//!
//! The binary resolves the client address of every request once, with the rule
//! of [`crate::clientip`] (the TCP peer, or the hop a trusted proxy names),
//! and holds it for the request's task. Two things read it:
//!
//! - the optional allowlist `access.admin_allowed_ips`, checked by [`check`]
//!   inside the admin authentication itself and at the start of every sign-in
//!   route, never by a layer that matches paths;
//! - the audit log, which stores the address with every admin event
//!   ([`admin_address`]). Data-plane rows carry none: a caller of `/v1` is
//!   identified by its key.
//!
//! **Lockout.** A list that does not contain the admin who saves or publishes
//! it is refused ([`publication_problem`]). When the list is wrong anyway (the
//! office address changed), [`OVERRIDE_ENV`] replaces it from outside the admin
//! API: `*` lifts the restriction until the list is corrected.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use axum::http::{HeaderMap, StatusCode};

use crate::adminauth::{AdminAuthError, AdminConfig};
use crate::audit::{Audit, AuditEvent};
use crate::clientip::ip_allowed;
use crate::net::Cidr;

/// Replaces `access.admin_allowed_ips` when set: comma-separated addresses and
/// networks, or `*` for no restriction.
pub const OVERRIDE_ENV: &str = "EINFACHLLM_ADMIN_ALLOWED_IPS";

/// The audit action of a refused address.
pub const DENIED_ACTION: &str = "auth.admin_ip_denied";

/// The client of one request, as the server established it.
#[derive(Debug)]
pub struct Caller {
    address: String,
    /// The request named another client in `X-Forwarded-For`, but came from a
    /// peer that is not a trusted proxy, so `address` may be the proxy's.
    forwarded_ignored: bool,
    /// `FORWARDED_ALLOW_IPS=*`: any client can name its own address.
    spoofable: bool,
    /// Set once the request reached the admin surface.
    admin: AtomicBool,
}

impl Caller {
    pub fn new(address: String, forwarded_ignored: bool, spoofable: bool) -> Caller {
        Caller {
            address,
            forwarded_ignored,
            spoofable,
            admin: AtomicBool::new(false),
        }
    }
}

tokio::task_local! {
    static CALLER: Arc<Caller>;
}

/// Run `future` as the request of `caller`.
pub async fn scope<F: std::future::Future>(caller: Caller, future: F) -> F::Output {
    CALLER.scope(Arc::new(caller), future).await
}

/// [`tokio::spawn`] for the part of a request that has to finish even when the
/// client disconnects: the task keeps the caller, so what it audits carries
/// the address.
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match caller() {
        Some(caller) => tokio::spawn(CALLER.scope(caller, future)),
        None => tokio::spawn(future),
    }
}

fn caller() -> Option<Arc<Caller>> {
    CALLER.try_with(Arc::clone).ok()
}

/// The client address of the running request, if it is one to the admin
/// surface.
pub fn admin_address() -> Option<String> {
    caller()
        .filter(|caller| caller.admin.load(Ordering::Relaxed))
        .map(|caller| caller.address.clone())
}

/// The client address of the running request.
pub fn address() -> Option<String> {
    caller().map(|caller| caller.address.clone())
}

fn parse_override(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim() == "*" {
        return Ok(Vec::new());
    }
    let entries: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect();
    if entries.is_empty() {
        return Err(format!(
            "{OVERRIDE_ENV} names no address: list addresses or networks, set * for no \
             restriction, or remove the variable"
        ));
    }
    match entries
        .iter()
        .find(|entry| Cidr::parse_loose(entry).is_none())
    {
        Some(bad) => Err(format!(
            "{OVERRIDE_ENV}: {} is not an IP address or network",
            crate::textfmt::quote(bad)
        )),
        None => Ok(entries),
    }
}

static OVERRIDE: OnceLock<Option<Vec<String>>> = OnceLock::new();

/// Read [`OVERRIDE_ENV`] once, at boot. A value that cannot be read refuses the
/// start: a typo must neither open the admin API nor close it for everyone.
pub fn init_override() -> Result<(), String> {
    let value = match std::env::var(OVERRIDE_ENV) {
        // An empty variable is how a compose file spells "not set".
        Ok(raw) if raw.trim().is_empty() => None,
        Ok(raw) => Some(parse_override(&raw)?),
        Err(std::env::VarError::NotPresent) => None,
        Err(err) => return Err(format!("{OVERRIDE_ENV}: {err}")),
    };
    let _ = OVERRIDE.set(value);
    Ok(())
}

fn overridden() -> Option<&'static Vec<String>> {
    OVERRIDE.get().and_then(Option::as_ref)
}

/// The list in force: the environment's, else the published one.
pub fn effective(published: &[String]) -> Vec<String> {
    overridden().map_or(published, Vec::as_slice).to_vec()
}

/// Count the running request to the admin surface, so its audit rows carry the
/// address, and say whether its address is allowed. For the two routes that
/// answer a refused address without an error (`/admin/session` as signed out,
/// a logout that always works); everything else calls [`check`].
pub fn admits(allowed: &[String]) -> bool {
    let caller = caller();
    if let Some(caller) = &caller {
        caller.admin.store(true, Ordering::Relaxed);
    }
    permits(caller.as_deref(), allowed)
}

/// Whether the environment replaces the published list.
pub fn is_overridden() -> bool {
    overridden().is_some()
}

fn permits(caller: Option<&Caller>, allowed: &[String]) -> bool {
    allowed.is_empty()
        || caller.is_some_and(|caller| !caller.spoofable && ip_allowed(&caller.address, allowed))
}

/// Refuse (403) a caller outside the admin allowlist, before any credential is
/// looked at. The answer is the same whatever was presented; the audit row's
/// actor is `master` when it was the right master key, because that one means
/// the key is in the wrong hands.
pub fn check(
    admin: &AdminConfig,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
) -> Result<(), AdminAuthError> {
    if admits(&admin.allowed_ips) {
        return Ok(());
    }
    let holds_master_key = !admin.master_key.is_empty()
        && crate::adminauth::extract_bearer(headers)
            .is_ok_and(|token| crate::adminauth::constant_time_eq(&token, &admin.master_key));
    audit.record(AuditEvent::new_error(
        if holds_master_key {
            "master"
        } else {
            "unknown"
        }
        .to_owned(),
        DENIED_ACTION.to_owned(),
        path.to_owned(),
        request_id.to_owned(),
    ));
    Err(AdminAuthError {
        status: StatusCode::FORBIDDEN,
        detail: "admin access is not allowed from this address".to_owned(),
        unhandled: false,
    })
}

/// Why the running request must not put `next` in force: its own caller would
/// be locked out, or the list could not be enforced. `None` when it may.
pub fn publication_problem(next: &[String]) -> Option<String> {
    // The environment's list is the one in force; the published one cannot
    // lock anybody out.
    if next.is_empty() || overridden().is_some() {
        return None;
    }
    problem(caller().as_deref(), next)
}

fn problem(caller: Option<&Caller>, next: &[String]) -> Option<String> {
    const FIELD: &str = "access.admin_allowed_ips";
    if caller.is_some_and(|caller| caller.spoofable) {
        return Some(format!(
            "{FIELD} needs a list of your proxies in FORWARDED_ALLOW_IPS: with *, the gateway \
             cannot tell where a request comes from"
        ));
    }
    if let Some(caller) = caller.filter(|caller| caller.forwarded_ignored) {
        return Some(format!(
            "{FIELD} cannot be set yet: this request came through a proxy at {} that the gateway \
             does not trust, so every caller seems to have that address. Add the proxy to \
             FORWARDED_ALLOW_IPS and restart first",
            caller.address
        ));
    }
    if permits(caller, next) {
        return None;
    }
    Some(match caller {
        Some(caller) => format!(
            "{FIELD} does not contain your own address {}: you would lock yourself out",
            caller.address
        ),
        None => format!("{FIELD} cannot be checked against your own address"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| (*entry).to_owned()).collect()
    }

    fn from(address: &str) -> Caller {
        Caller::new(address.to_owned(), false, false)
    }

    #[test]
    fn no_list_admits_everyone_and_a_list_only_its_members() {
        assert!(permits(None, &[]));
        assert!(permits(Some(&from("203.0.113.9")), &[]));
        let office = list(&["203.0.113.0/24", "2001:db8::/32"]);
        assert!(permits(Some(&from("203.0.113.9")), &office));
        assert!(permits(Some(&from("2001:db8::7")), &office));
        assert!(!permits(Some(&from("198.51.100.1")), &office));
        // Loopback has no exception: a proxy on the same host that sends no
        // forwarding header would make every caller look local.
        assert!(!permits(Some(&from("127.0.0.1")), &office));
    }

    #[test]
    fn an_address_that_cannot_be_established_is_refused() {
        let everyone = list(&["0.0.0.0/0", "::/0"]);
        assert!(!permits(None, &everyone));
        assert!(!permits(Some(&from("not-an-address")), &everyone));
        let spoofable = Caller::new("203.0.113.9".to_owned(), false, true);
        assert!(!permits(Some(&spoofable), &list(&["203.0.113.9"])));
    }

    #[test]
    fn a_list_that_locks_its_author_out_is_a_problem() {
        let office = list(&["203.0.113.0/24"]);
        assert_eq!(problem(Some(&from("203.0.113.9")), &office), None);
        let outside = problem(Some(&from("198.51.100.1")), &office).unwrap();
        assert!(outside.contains("198.51.100.1"), "{outside}");
        assert!(problem(None, &office).is_some());
        // Behind an unknown proxy the listed address would be everybody's.
        let proxied = Caller::new("172.18.0.1".to_owned(), true, false);
        let message = problem(Some(&proxied), &list(&["172.18.0.1"])).unwrap();
        assert!(message.contains("FORWARDED_ALLOW_IPS"), "{message}");
        let spoofable = Caller::new("203.0.113.9".to_owned(), false, true);
        assert!(problem(Some(&spoofable), &office).is_some());
    }

    #[test]
    fn the_override_is_a_list_or_a_star_and_never_a_typo() {
        assert_eq!(parse_override(" * ").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_override("10.0.0.0/8, 192.0.2.7").unwrap(),
            list(&["10.0.0.0/8", "192.0.2.7"])
        );
        assert!(parse_override("10.0.0.0/8, office").is_err());
        assert!(parse_override("10.0.0.0/8,*").is_err());
        assert!(parse_override(" , ").is_err());
    }

    #[tokio::test]
    async fn only_a_request_to_the_admin_surface_reports_its_address() {
        scope(from("203.0.113.9"), async {
            assert_eq!(address().as_deref(), Some("203.0.113.9"));
            assert_eq!(admin_address(), None);
            caller().unwrap().admin.store(true, Ordering::Relaxed);
            assert_eq!(admin_address().as_deref(), Some("203.0.113.9"));
            let spawned = spawn(async { admin_address() }).await.unwrap();
            assert_eq!(spawned.as_deref(), Some("203.0.113.9"));
        })
        .await;
        assert_eq!(address(), None);
    }
}
