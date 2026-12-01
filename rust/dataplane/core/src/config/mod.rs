//! The gateway's configuration, both halves.
//!
//! - [`snapshot`]: the routing snapshot (`DpConfig`) — the hot path's view of
//!   routing, prices, gates; [`snapshot_builder`] derives it from a loaded
//!   [`schema::Config`].
//! - the validator: [`yaml`] parses with YAML 1.1 scalar rules, [`checks`]
//!   holds the error model and coercions, [`schema`] is the strict model
//!   itself, [`layout`] is the single-file layout, [`secrets`]
//!   resolves `${scheme:locator#field}`, [`loader`] reads a directory into a
//!   [`schema::Config`], and [`validation`] holds the mutation-time checks.
//!
//! The split is a directory only so the snapshot keeps its import path
//! (`einfachllm_core::config::DpConfig`).

pub mod snapshot;
pub mod snapshot_builder;

pub use snapshot::*;

pub mod checks;
pub mod encrypted_secrets;
pub mod entries;
pub mod guardrails;
pub mod layout;
pub mod loader;
pub mod local_secrets;
pub mod schema;
pub mod secrets;
pub mod store;
pub mod validation;
pub mod vertex;
pub mod yaml;
