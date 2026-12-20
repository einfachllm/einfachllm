//! The signed state cookie for the MCP delegated-OAuth connect flow
//!.
//!
//! The callback arrives as a cross-site top-level GET, which the
//! `SameSite=strict` admin session cookie does not accompany — so this cookie
//! is the callback's only authorization proof. It is minted after the
//! `config:write` check, signed with the master key, short-lived, and bound
//! to *both* the server id and the CSRF `state` parameter, so a state minted
//! for one server cannot land tokens under another.

/// 10 minutes, like the SSO state: enough for an authorize plus a consent
/// prompt, short enough to bound replay.
pub const MAX_AGE_SECONDS: i64 = 600;
pub const STATE_COOKIE: &str = "einfachllm_mcp_oauth_state";
pub const COOKIE_PATH: &str = "/admin/mcp";
const PREFIX: &str = "v1";
const MCP_STATE_HMAC_DOMAIN: &str = "einfachllm:mcp-oauth-state:v1";

/// Fresh `(cookie_value, state, verifier)` for one authorize redirect.
///
/// The signed payload binds the flow to the server id and carries the
/// authorizing principal for the callback's audit line. Server ids contain no
/// `.` (the config enforces it) and the actor is base64url-encoded, so the
/// dot-separated cookie splits unambiguously.
pub fn mint_state(
    master: &str,
    server_id: &str,
    actor: &str,
    now: i64,
) -> (String, String, String) {
    use base64::Engine;
    let state = crate::keys::token_urlsafe(24);
    // RFC 7636: the verifier must be 43..128 chars; token_urlsafe(48) → 64.
    let verifier = crate::keys::token_urlsafe(48);
    let actor_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(actor.as_bytes());
    let payload = format!("{PREFIX}.{server_id}.{actor_b64}.{state}.{verifier}.{now}");
    let signature = crate::oidc::hmac_hex_domain(MCP_STATE_HMAC_DOMAIN, &payload, master);
    (format!("{payload}.{signature}"), state, verifier)
}

/// `(actor, verifier)` iff the cookie is authentic, fresh, minted for this
/// server, and matches the callback's `state` parameter; `None` otherwise.
pub fn verify_state(
    cookie: &str,
    master: &str,
    server_id: &str,
    state_param: &str,
    now: i64,
) -> Option<(String, String)> {
    verify_state_at(cookie, master, server_id, state_param, now)
        .map(|(actor, verifier, _)| (actor, verifier))
}

/// Like [`verify_state`], also returning the state's `issued_at` epoch
/// seconds so callers can compare it with an identity's revocation instant.
pub fn verify_state_at(
    cookie: &str,
    master: &str,
    server_id: &str,
    state_param: &str,
    now: i64,
) -> Option<(String, String, i64)> {
    use base64::Engine;
    use subtle::ConstantTimeEq;
    let parts: Vec<&str> = cookie.split('.').collect();
    let [prefix, sid, actor_b64, state, verifier, issued_str, signature] = parts.as_slice() else {
        return None;
    };
    if *prefix != PREFIX {
        return None;
    }
    let payload = format!("{prefix}.{sid}.{actor_b64}.{state}.{verifier}.{issued_str}");
    let expected = crate::oidc::hmac_hex_domain(MCP_STATE_HMAC_DOMAIN, &payload, master);
    if signature.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    let issued_at = issued_str.parse::<i64>().ok()?;
    if !(0..=MAX_AGE_SECONDS).contains(&(now - issued_at)) {
        return None;
    }
    if sid.as_bytes().ct_eq(server_id.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    if state.as_bytes().ct_eq(state_param.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    let actor = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(actor_b64)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())?;
    Some((actor, (*verifier).to_owned(), issued_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "test-master";

    #[test]
    fn a_state_round_trips_with_its_server_and_actor() {
        let (cookie, csrf, verifier) = mint_state(MASTER, "github", "user:u1", 1000);
        let (actor, back) = verify_state(&cookie, MASTER, "github", &csrf, 1000).expect("verifies");
        assert_eq!(actor, "user:u1");
        assert_eq!(back, verifier);
    }

    #[test]
    fn a_state_minted_for_one_server_cannot_land_tokens_under_another() {
        let (cookie, csrf, _) = mint_state(MASTER, "github", "master", 1000);
        assert!(verify_state(&cookie, MASTER, "notion", &csrf, 1000).is_none());
    }

    #[test]
    fn a_forged_or_stale_or_mismatched_state_is_refused() {
        let (cookie, csrf, _) = mint_state(MASTER, "github", "master", 1000);
        // Another master key cannot have signed it.
        assert!(verify_state(&cookie, "other-master", "github", &csrf, 1000).is_none());
        // The CSRF parameter must match the one inside the cookie.
        assert!(verify_state(&cookie, MASTER, "github", "wrong", 1000).is_none());
        // Expired, and not-yet-issued (a clock that went backwards).
        assert!(verify_state(&cookie, MASTER, "github", &csrf, 1000 + MAX_AGE_SECONDS).is_some());
        assert!(verify_state(&cookie, MASTER, "github", &csrf, 1001 + MAX_AGE_SECONDS).is_none());
        assert!(verify_state(&cookie, MASTER, "github", &csrf, 999).is_none());
        // A tampered payload breaks the signature.
        let tampered = cookie.replacen("v1.github", "v1.github2", 1);
        assert!(verify_state(&tampered, MASTER, "github2", &csrf, 1000).is_none());
        // Wrong shape entirely.
        assert!(verify_state("nope", MASTER, "github", &csrf, 1000).is_none());
    }

    #[test]
    fn an_actor_with_dots_survives_the_dot_separated_cookie() {
        // Base64url of the actor is what makes this safe; a raw actor
        // carrying a `.` would shift every field after it.
        let (cookie, csrf, _) = mint_state(MASTER, "gh", "user:first.last@example.com", 1000);
        let (actor, _) = verify_state(&cookie, MASTER, "gh", &csrf, 1000).expect("verifies");
        assert_eq!(actor, "user:first.last@example.com");
    }
}
