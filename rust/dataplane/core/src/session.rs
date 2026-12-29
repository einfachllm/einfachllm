//! Signed admin-session tokens for the SPA login.
//!
//! The admin SPA can't send the master key on every request from the browser,
//! so on login the operator presents the master key once and the gateway hands
//! back an httpOnly cookie holding a short-lived, signed token. The token is
//! signed with HMAC-SHA256 under the server key ([`crate::server_keys`]), and
//! a master-key session under the master key as well ([`SessionKeys`]), so a
//! valid token was issued by this deployment and is not expired. Stateless (no
//! server-side session store), which suits the multi-pod deployment.
//!
//! The token carries a **subject** — the identity the session authenticates
//! as: `"master"` for a master-key login, or `"u:<user_id>"` for a tenancy
//! user who logged in with their API key. The subject is inside the signed
//! payload, so a holder cannot forge a different identity.
//!
//! Token format: `v2.<subject>.<issued_at_epoch>.<hex_hmac>` where the HMAC
//! covers `v2.<subject>.<issued_at_epoch>`. The subject MAY contain dots (SSO
//! user ids are UPNs/emails): parsing anchors on the prefix from the left and
//! the timestamp + signature from the right, which is unambiguous because
//! neither of those contains a dot.
//!
//! The format, the signature and the expiry window are pinned by reference
//! tokens, so sessions survive an upgrade.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const COOKIE_NAME: &str = "einfachllm_admin";
/// 12h: long enough for a working session, short enough to bound a stolen
/// cookie.
pub const MAX_AGE_SECONDS: i64 = 12 * 60 * 60;
pub const MAX_AGE_MILLIS: i64 = MAX_AGE_SECONDS * 1000;
/// Clock-skew leeway for millisecond-granular `v3` tokens: a fresh login
/// minted on one pod (or vCPU) and verified milliseconds later on another
/// must not fail with 401 because wall clocks differ by a few milliseconds.
pub const MAX_FUTURE_SKEW_MILLIS: i64 = 5_000;
const PREFIX_V2: &str = "v2";
const PREFIX_V3: &str = "v3";

/// The subject for a master-key login (superadmin). User logins use
/// `"u:<user_id>"`.
pub const MASTER_SUBJECT: &str = "master";

/// What session tokens are signed with: the server key, and for a master-key
/// session the master key as well.
///
/// Where one secret is both (no separate encryption key), every token is
/// signed with it alone. With two, a master session depends on the master key
/// too: changing or removing that key ends it, although the server key that
/// signs everybody's sessions stays.
#[derive(Clone, Copy)]
pub struct SessionKeys<'a> {
    pub server: &'a str,
    /// Empty when the deployment runs without a master key.
    pub master: &'a str,
}

/// One secret for both.
impl<'a> From<&'a str> for SessionKeys<'a> {
    fn from(key: &'a str) -> Self {
        Self {
            server: key,
            master: key,
        }
    }
}

impl SessionKeys<'_> {
    /// The MAC for `subject`'s tokens, `None` when no such session can exist.
    fn mac(&self, subject: &str) -> Option<Hmac<Sha256>> {
        let keyed =
            |key: &[u8]| Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        if self.server.is_empty() {
            return None;
        }
        if subject != MASTER_SUBJECT || self.server == self.master {
            return Some(keyed(self.server.as_bytes()));
        }
        if self.master.is_empty() {
            return None;
        }
        let mut derive = keyed(self.server.as_bytes());
        derive.update(b"einfachllm master session v1\n");
        derive.update(self.master.as_bytes());
        Some(keyed(&derive.finalize().into_bytes()))
    }

    fn sign(&self, subject: &str, payload: &str) -> String {
        let Some(mut mac) = self.mac(subject) else {
            // An empty signature verifies nowhere.
            return String::new();
        };
        mac.update(payload.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

/// Mint a signed session token for `subject`.
///
/// When `now` is `Some(secs)`, mints the legacy second-granular `v2` format
/// (pinned by reference tests). When `now` is `None`, mints the
/// millisecond-granular `v3` format so a fresh login right after a password
/// change or logout in the same second is never rejected by `issued <= revoked`.
pub fn issue_session<'a>(
    keys: impl Into<SessionKeys<'a>>,
    subject: &str,
    now: Option<i64>,
) -> String {
    let keys = keys.into();
    match now {
        Some(issued_at) => {
            let payload = format!("{PREFIX_V2}.{subject}.{issued_at}");
            format!("{payload}.{}", keys.sign(subject, &payload))
        }
        None => issue_session_ms(keys, subject, None),
    }
}

/// Mint a millisecond-granular `v3` session token (`now_ms`: epoch millis
/// override for tests; `None` = current UTC time).
pub fn issue_session_ms<'a>(
    keys: impl Into<SessionKeys<'a>>,
    subject: &str,
    now_ms: Option<i64>,
) -> String {
    let keys = keys.into();
    let issued_at_ms = now_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let payload = format!("{PREFIX_V3}.{subject}.{issued_at_ms}");
    format!("{payload}.{}", keys.sign(subject, &payload))
}

/// Return the token's **subject** iff it is well-formed, correctly signed, and
/// not expired; otherwise `None`. (A valid subject is non-empty, so
/// `verify_session(...).is_some()` reads as "is this a valid session".)
pub fn verify_session<'a>(
    token: &str,
    keys: impl Into<SessionKeys<'a>>,
    now: Option<i64>,
) -> Option<String> {
    verify_session_issued(token, keys, now).map(|(subject, _)| subject)
}

/// Like [`verify_session`], returning `(subject, issued_at_secs)`.
pub fn verify_session_issued<'a>(
    token: &str,
    keys: impl Into<SessionKeys<'a>>,
    now: Option<i64>,
) -> Option<(String, i64)> {
    let now_ms = now.and_then(|secs| secs.checked_mul(1000));
    let (subject, issued_ms) = verify_session_issued_ms(token, keys, now_ms)?;
    Some((subject, issued_ms.div_euclid(1000)))
}

/// Like [`verify_session`], returning `(subject, issued_at_epoch_millis)`.
/// Accepts both `v2` (seconds, scaled to start of second) and `v3` (millis).
pub fn verify_session_issued_ms<'a>(
    token: &str,
    keys: impl Into<SessionKeys<'a>>,
    now_ms: Option<i64>,
) -> Option<(String, i64)> {
    let current_ms = now_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let (head, tail) = token.split_once('.')?;
    if (head != PREFIX_V2 && head != PREFIX_V3) || tail.is_empty() {
        return None;
    }
    // Anchor the two right-most fields; whatever remains is the subject (which
    // may itself contain dots — SSO user ids are UPNs/emails).
    let parts: Vec<&str> = tail.rsplitn(3, '.').collect();
    if parts.len() != 3 {
        return None;
    }
    // rsplitn yields the pieces right to left.
    let [signature, issued_str, subject] = [parts[0], parts[1], parts[2]];
    if subject.is_empty() {
        return None;
    }
    let payload = format!("{head}.{subject}.{issued_str}");
    // Constant-time comparison.
    let mut expected = keys.into().mac(subject)?;
    expected.update(payload.as_bytes());
    let expected = expected.finalize().into_bytes();
    let signature = hex::decode(signature).ok()?;
    if !signature_matches(&signature, &expected) {
        return None;
    }
    // Reject future-dated (clock issues / tampering) and expired tokens.
    let Ok(raw_issued) = issued_str.parse::<i64>() else {
        return None;
    };
    let issued_ms = if head == PREFIX_V2 {
        let current_secs = current_ms.div_euclid(1000);
        let age = current_secs.checked_sub(raw_issued)?;
        if !(0..=MAX_AGE_SECONDS).contains(&age) {
            return None;
        }
        raw_issued.checked_mul(1000)?
    } else {
        let age = current_ms.checked_sub(raw_issued)?;
        if !(-MAX_FUTURE_SKEW_MILLIS..=MAX_AGE_MILLIS).contains(&age) {
            return None;
        }
        raw_issued
    };
    Some((subject.to_owned(), issued_ms))
}

/// Constant-time byte equality (`subtle`) on the hex signature.
fn signature_matches(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "bench-master";

    #[test]
    fn a_master_session_ends_with_its_master_key_and_a_user_session_does_not() {
        let keys = |master| SessionKeys {
            server: "server-key",
            master,
        };
        let master = issue_session(keys("master-one"), MASTER_SUBJECT, None);
        let user = issue_session(keys("master-one"), "u:ada", None);
        assert!(verify_session(&master, keys("master-one"), None).is_some());
        for changed in ["master-two", ""] {
            assert!(verify_session(&master, keys(changed), None).is_none());
            assert!(verify_session(&user, keys(changed), None).is_some());
        }
        // Without a master key no master session can be made either.
        let unsigned = issue_session(keys(""), MASTER_SUBJECT, None);
        assert!(verify_session(&unsigned, keys(""), None).is_none());
        // The server key alone does not sign one.
        let forged = issue_session("server-key", MASTER_SUBJECT, None);
        assert!(verify_session(&forged, keys("master-one"), None).is_none());
        assert!(verify_session(&forged, keys(""), None).is_none());
    }

    // Fixed reference tokens (from an independent implementation): the
    // format and the signature must keep matching byte for byte.
    #[test]
    fn issuance_matches_the_reference() {
        assert_eq!(
            issue_session(MASTER, MASTER_SUBJECT, Some(1_790_000_000)),
            "v2.master.1790000000.a3d366fca4a4eeaf2a1ef9fc4bc142e54eb23604e4aed28e9f0c78238accddd0"
        );
        assert_eq!(
            issue_session(MASTER, "u:alice@example.com", Some(1_790_000_000)),
            "v2.u:alice@example.com.1790000000.118f5a3ed8dd44d070afb810af7fceeec0eb5c9997003fe5e2d2e0adb4039059"
        );
    }

    #[test]
    fn reference_tokens_verify() {
        assert_eq!(
            verify_session(
                "v2.master.1790000000.a3d366fca4a4eeaf2a1ef9fc4bc142e54eb23604e4aed28e9f0c78238accddd0",
                MASTER,
                Some(1_790_000_000),
            )
            .as_deref(),
            Some("master")
        );
        // A subject with dots (SSO UPN) round-trips through the anchored parse.
        assert_eq!(
            verify_session(
                "v2.u:alice@example.com.1790000000.118f5a3ed8dd44d070afb810af7fceeec0eb5c9997003fe5e2d2e0adb4039059",
                MASTER,
                Some(1_790_000_000),
            )
            .as_deref(),
            Some("u:alice@example.com")
        );
    }

    #[test]
    fn roundtrip_and_expiry_boundaries() {
        let token = issue_session(MASTER, "u:u1", Some(1000));
        assert_eq!(
            verify_session(&token, MASTER, Some(1000 + MAX_AGE_SECONDS)).as_deref(),
            Some("u:u1")
        );
        // One second past the window: expired.
        assert_eq!(
            verify_session(&token, MASTER, Some(1000 + MAX_AGE_SECONDS + 1)),
            None
        );
        // Future-dated (clock issue or tampering): rejected.
        assert_eq!(verify_session(&token, MASTER, Some(999)), None);
    }

    #[test]
    fn wrong_key_tampering_and_malformed_are_rejected() {
        let token = issue_session(MASTER, "u:u1", Some(1000));
        assert_eq!(verify_session(&token, "other-key", Some(1000)), None);
        // A flipped signature nibble fails.
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        assert_eq!(verify_session(&tampered, MASTER, Some(1000)), None);
        // A re-signed payload under a different subject fails.
        let forged = format!(
            "v2.master.{}.{}",
            1000,
            SessionKeys::from(MASTER).sign(MASTER_SUBJECT, "v2.master.1000")
        );
        assert_eq!(
            verify_session(&forged, MASTER, Some(1000)).as_deref(),
            Some("master")
        );
        let forged = format!(
            "v2.u:other.{}.{}",
            1000,
            SessionKeys::from(MASTER).sign(MASTER_SUBJECT, "v2.master.1000")
        );
        assert_eq!(verify_session(&forged, MASTER, Some(1000)), None);
        for malformed in [
            "",
            "v2",
            "v2.",
            "v2.u:u1",
            "v2.u:u1.1000",
            "v1.u:u1.1000.deadbeef",
            "v2.u:u1.1000.not-hex",
            "v2.u:u1.nan.deadbeef",
            "v2..1000.deadbeef",
        ] {
            assert_eq!(
                verify_session(malformed, MASTER, Some(1000)),
                None,
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn v3_millisecond_tokens_roundtrip_and_preserve_subsecond_order() {
        let t1 = issue_session_ms(MASTER, "u:alice@example.com", Some(1_790_000_000_100));
        assert!(t1.starts_with("v3."));
        assert_eq!(
            verify_session_issued_ms(&t1, MASTER, Some(1_790_000_000_100)),
            Some(("u:alice@example.com".to_owned(), 1_790_000_000_100))
        );
        // Same second, 50 ms later: distinct ms timestamp.
        let t2 = issue_session_ms(MASTER, "u:alice@example.com", Some(1_790_000_000_150));
        assert_eq!(
            verify_session_issued_ms(&t2, MASTER, Some(1_790_000_000_150)),
            Some(("u:alice@example.com".to_owned(), 1_790_000_000_150))
        );
        // Small cross-pod/vCPU clock skew (within MAX_FUTURE_SKEW_MILLIS) is
        // tolerated; anything further in the future or 1 ms past expiry fails.
        assert_eq!(
            verify_session_issued_ms(
                &t1,
                MASTER,
                Some(1_790_000_000_100 - MAX_FUTURE_SKEW_MILLIS),
            ),
            Some(("u:alice@example.com".to_owned(), 1_790_000_000_100))
        );
        assert_eq!(
            verify_session_issued_ms(
                &t1,
                MASTER,
                Some(1_790_000_000_100 - MAX_FUTURE_SKEW_MILLIS - 1),
            ),
            None
        );
        assert_eq!(
            verify_session_issued_ms(&t1, MASTER, Some(1_790_000_000_100 + MAX_AGE_MILLIS + 1)),
            None
        );
        // Legacy v2 tokens scale cleanly to epoch milliseconds.
        let v2 = issue_session(MASTER, MASTER_SUBJECT, Some(1_790_000_000));
        assert_eq!(
            verify_session_issued_ms(&v2, MASTER, Some(1_790_000_000_500)),
            Some((MASTER_SUBJECT.to_owned(), 1_790_000_000_000))
        );
    }
}
