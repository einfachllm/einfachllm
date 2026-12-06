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

/// Bounds for semantic cache configuration.
pub const MIN_SIMILARITY_THRESHOLD: f32 = 0.70;
pub const MAX_SIMILARITY_THRESHOLD: f32 = 0.999;
pub const DEFAULT_SIMILARITY_THRESHOLD: f32 = 0.95;
pub const MIN_EMBED_CHARS: usize = 16;
pub const MAX_EMBED_CHARS: usize = 32_768;
pub const DEFAULT_MAX_EMBED_CHARS: usize = 4_000;
pub const DEFAULT_MAX_TEMPERATURE: f64 = 0.3;

fn default_similarity_threshold() -> f32 {
    DEFAULT_SIMILARITY_THRESHOLD
}

fn default_max_embed_chars() -> usize {
    DEFAULT_MAX_EMBED_CHARS
}

fn default_max_temperature() -> f64 {
    DEFAULT_MAX_TEMPERATURE
}

/// Optional semantic-matching layer on a `cache` policy.
///
/// Exact-match lookup always runs first (zero embedding cost). Only on an
/// exact miss does the gateway embed the final user message via
/// `embedding_model` (a model configured in the gateway catalog) and search
/// cached entries within the same team, sharing scope, model, routing and
/// hard-partitioned context (system prompt, prior turns, generation params).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticCacheConfig {
    /// Model name or alias in the gateway catalog used for `/v1/embeddings`.
    pub embedding_model: String,
    /// Minimum cosine similarity in `[0.70, 0.999]` required for a hit.
    #[serde(default = "default_similarity_threshold")]
    pub similarity_threshold: f32,
    /// Skip semantic lookup/write when the user message exceeds this length
    /// (prevents false hits on long RAG prompts).
    #[serde(default = "default_max_embed_chars")]
    pub max_embed_chars: usize,
    /// Skip semantic lookup/write when `temperature` exceeds this value.
    #[serde(default = "default_max_temperature")]
    pub max_temperature: f64,
}

impl SemanticCacheConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.embedding_model.trim().is_empty() {
            return Err("semantic.embedding_model must not be empty".to_owned());
        }
        if !self.similarity_threshold.is_finite()
            || !(MIN_SIMILARITY_THRESHOLD..=MAX_SIMILARITY_THRESHOLD)
                .contains(&self.similarity_threshold)
        {
            return Err(format!(
                "semantic.similarity_threshold must be between {MIN_SIMILARITY_THRESHOLD} and {MAX_SIMILARITY_THRESHOLD}"
            ));
        }
        if !(MIN_EMBED_CHARS..=MAX_EMBED_CHARS).contains(&self.max_embed_chars) {
            return Err(format!(
                "semantic.max_embed_chars must be between {MIN_EMBED_CHARS} and {MAX_EMBED_CHARS}"
            ));
        }
        if !self.max_temperature.is_finite() || !(0.0..=2.0).contains(&self.max_temperature) {
            return Err("semantic.max_temperature must be between 0.0 and 2.0".to_owned());
        }
        Ok(())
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
    /// Optional semantic-matching layer evaluated on exact-cache misses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<SemanticCacheConfig>,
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
        if let Some(semantic) = &self.semantic {
            semantic.validate()?;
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
            semantic: None,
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
        assert!(parsed.semantic.is_none());
        // Exact-only policy omits `semantic` on serialization so existing hashes stay stable.
        assert!(!serde_json::to_string(&parsed).unwrap().contains("semantic"));
        let team: CacheBody =
            serde_json::from_str(r#"{"ttl_seconds":60,"max_entries":1,"share":"team"}"#).unwrap();
        assert_eq!(team.share, Share::Team);
        assert!(serde_json::from_str::<CacheBody>(
            r#"{"ttl_seconds":60,"max_entries":1,"share":"org"}"#
        )
        .is_err());
    }

    #[test]
    fn semantic_config_defaults_and_validation() {
        let parsed: CacheBody = serde_json::from_str(
            r#"{"ttl_seconds":3600,"max_entries":500,"semantic":{"embedding_model":"text-embed"}}"#,
        )
        .unwrap();
        let sem = parsed.semantic.as_ref().unwrap();
        assert_eq!(sem.embedding_model, "text-embed");
        assert!((sem.similarity_threshold - DEFAULT_SIMILARITY_THRESHOLD).abs() < 1e-6);
        assert_eq!(sem.max_embed_chars, DEFAULT_MAX_EMBED_CHARS);
        assert!((sem.max_temperature - DEFAULT_MAX_TEMPERATURE).abs() < 1e-9);
        assert!(parsed.validate().is_ok());

        let mut bad = parsed.clone();
        bad.semantic.as_mut().unwrap().embedding_model = "   ".to_owned();
        assert!(bad.validate().unwrap_err().contains("embedding_model"));

        let mut bad_thresh = parsed.clone();
        bad_thresh.semantic.as_mut().unwrap().similarity_threshold = 0.5;
        assert!(bad_thresh
            .validate()
            .unwrap_err()
            .contains("similarity_threshold"));

        let mut bad_chars = parsed.clone();
        bad_chars.semantic.as_mut().unwrap().max_embed_chars = 5;
        assert!(bad_chars
            .validate()
            .unwrap_err()
            .contains("max_embed_chars"));

        let mut bad_temp = parsed;
        bad_temp.semantic.as_mut().unwrap().max_temperature = 2.5;
        assert!(bad_temp.validate().unwrap_err().contains("max_temperature"));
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
