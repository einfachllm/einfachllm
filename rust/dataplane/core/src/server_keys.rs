//! The two secrets the gateway itself is started with, and which one does what.
//!
//! - `EINFACHLLM_MASTER_KEY` is an admin credential: it signs in to the admin
//!   UI and authenticates the admin API. Unset, nothing accepts it.
//! - `EINFACHLLM_ENCRYPTION_KEY` encrypts what is stored in the database and
//!   signs sessions and short-lived state. Nobody can sign in with it.
//!
//! A deployment that sets only the master key uses it for both. One that sets
//! both still *reads* values written under the master key, so the encryption
//! key can be added first and the values moved afterwards (`einfachllm rekey`).

use crate::adminauth::MASTER_KEY_ENV;
use crate::config::loader::runtime_env;

/// Environment variable the encryption key is read from.
pub const ENCRYPTION_KEY_ENV: &str = "EINFACHLLM_ENCRYPTION_KEY";

fn non_empty(name: &str) -> Option<String> {
    runtime_env(name).filter(|value| !value.is_empty())
}

/// The master key, where one is set.
pub fn master_key() -> Option<String> {
    non_empty(MASTER_KEY_ENV)
}

/// The separate encryption key, where one is set.
pub fn encryption_key() -> Option<String> {
    non_empty(ENCRYPTION_KEY_ENV)
}

/// The secret new values are encrypted and signed with.
pub fn server_key() -> Option<String> {
    encryption_key().or_else(master_key)
}

/// Every secret a stored value may be encrypted under, the current one first.
pub fn read_keys() -> Vec<String> {
    encryption_key().into_iter().chain(master_key()).collect()
}
