//! The `cache` policy kind: response caching for one team or one key.
//!
//! A team or a key that names a cache policy has its exact-match chat
//! answers stored (`crate::response_cache`) and replayed to identical later
//! requests without calling the provider. Nothing is cached without an
//! attachment. The key's attachment wins over its team's; the reserved name
//! [`CACHE_OFF`] on a key opts it out of its team's policy (an application
//! whose prompts carry personal data).
//!
//! `share` names who shares the stored answers: `key` (one application key,
//! across its rotations) or `team` (every key of the team). Answers are never
//! shared across teams: the scope is always the authenticated key's.

use crate::textfmt::quote;

/// The policy kind tag, on the policy row and in the API.
pub const KIND_CACHE: &str = "cache";

/// The attachment value that switches caching off for a key whose team has a
/// cache policy. Reserved: no cache policy may carry this name.
pub const CACHE_OFF: &str = "off";

/// The shortest and longest time an answer may be kept.
pub const MIN_TTL_SECONDS: i64 = 60;
pub const MAX_TTL_SECONDS: i64 = 30 * 24 * 3600;

/// The most answers one sharing scope may keep.
pub const MAX_ENTRIES: i64 = 1_000_000;

/// Who shares the stored answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Share {
    /// One application key (and the keys it is rotated into).
    #[default]
    Key,
    /// Every key of the team.
    Team,
}

impl Share {
    pub fn as_str(self) -> &'static str {
        match self {
            Share::Key => "key",
            Share::Team => "team",
        }
    }
}

/// The versioned half of a `cache` policy.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheBody {
    /// How long a stored answer is served, in seconds.
    pub ttl_seconds: i64,
    /// The most answers one sharing scope keeps; the oldest go first.
    pub max_entries: i64,
    #[serde(default)]
    pub share: Share,
}

impl CacheBody {
    /// Reject a body before it can be stored. Returns the first problem, in a
    /// form the SPA shows verbatim.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds) {
            return Err(format!(
                "ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
            ));
        }
        if !(1..=MAX_ENTRIES).contains(&self.max_entries) {
            return Err(format!("max_entries must be between 1 and {MAX_ENTRIES}"));
        }
        Ok(())
    }
}

/// The canonical hash of a version body.
pub fn body_hash(body: &CacheBody) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(body).expect("a CacheBody always serializes");
    hex::encode(Sha256::digest(bytes))
}

/// A cache policy's name may not be the reserved opt-out.
pub fn validate_cache_name(name: &str) -> Result<(), String> {
    if name == CACHE_OFF {
        return Err(format!(
            "{} is reserved: it switches caching off for a key",
            quote(CACHE_OFF)
        ));
    }
    Ok(())
}

/// A `cache_policy` attachment must name a cache policy (active or not) or,
/// on a key, the reserved opt-out. `None` detaches.
pub fn validate_attachment(
    names: &[String],
    name: Option<&str>,
    on_key: bool,
) -> Result<(), String> {
    let Some(name) = name else { return Ok(()) };
    if name == CACHE_OFF {
        return if on_key {
            Ok(())
        } else {
            Err(format!(
                "{} only applies to a key; detach the team's policy instead",
                quote(CACHE_OFF)
            ))
        };
    }
    if names.iter().any(|n| n == name) {
        return Ok(());
    }
    Err(format!(
        "unknown cache_policy {}: no cache policy of that name exists",
        quote(name)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(ttl: i64, max: i64) -> CacheBody {
        CacheBody {
            ttl_seconds: ttl,
            max_entries: max,
            share: Share::Key,
        }
    }

    #[test]
    fn bounds_are_enforced() {
        assert!(body(3600, 100).validate().is_ok());
        assert!(body(59, 100)
            .validate()
            .unwrap_err()
            .contains("ttl_seconds"));
        assert!(body(MAX_TTL_SECONDS + 1, 100).validate().is_err());
        assert!(body(3600, 0)
            .validate()
            .unwrap_err()
            .contains("max_entries"));
        assert!(body(3600, MAX_ENTRIES + 1).validate().is_err());
    }

    #[test]
    fn share_defaults_to_key_and_reads_lowercase() {
        let parsed: CacheBody =
            serde_json::from_str(r#"{"ttl_seconds":60,"max_entries":1}"#).unwrap();
        assert_eq!(parsed.share, Share::Key);
        let team: CacheBody =
            serde_json::from_str(r#"{"ttl_seconds":60,"max_entries":1,"share":"team"}"#).unwrap();
        assert_eq!(team.share, Share::Team);
        assert!(serde_json::from_str::<CacheBody>(
            r#"{"ttl_seconds":60,"max_entries":1,"share":"org"}"#
        )
        .is_err());
    }

    #[test]
    fn the_opt_out_is_a_key_only_attachment_and_never_a_name() {
        let names = vec!["faq".to_owned()];
        assert!(validate_attachment(&names, Some("faq"), false).is_ok());
        assert!(validate_attachment(&names, None, false).is_ok());
        assert!(validate_attachment(&names, Some(CACHE_OFF), true).is_ok());
        assert!(validate_attachment(&names, Some(CACHE_OFF), false).is_err());
        assert!(validate_attachment(&names, Some("nope"), true)
            .unwrap_err()
            .contains("unknown cache_policy"));
        assert!(validate_cache_name(CACHE_OFF).is_err());
        assert!(validate_cache_name("faq").is_ok());
    }
}
