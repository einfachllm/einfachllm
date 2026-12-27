//! Rate limits and named limit policies.
//!
//! The gateway meters every per-minute limit through one token-bucket store
//! (`buckets`), reached behind an async contract (`store`) that is either the
//! per-pod map or, when a Redis URL is configured, one shared keyspace so a
//! configured limit means the same number regardless of replica count. The
//! limiter (`scoped`) only builds check batches and decodes denials.

pub mod buckets;
pub mod cooldowns;
pub mod cost;
pub mod redis_store;
pub mod scoped;
pub mod session_targets;
pub mod store;
