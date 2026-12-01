//! Password hashing for admin login.

use scrypt::{scrypt as scrypt_kdf, Params as ScryptParams};

pub const MAX_PASSWORD_LENGTH: usize = 1024;
pub const MIN_PASSWORD_LENGTH: usize = 12;
// scrypt log-partition params: log_n=14 (N=2^14), r=8, p=1.
const LOG_N: u8 = 14;
const R: u32 = 8;
const P: u32 = 1;
const SALT_BYTES: usize = 16;
const DKLEN: usize = 32;

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.chars().count() > MAX_PASSWORD_LENGTH {
        return Err(format!("password exceeds {MAX_PASSWORD_LENGTH} characters"));
    }
    let mut salt = [0u8; SALT_BYTES];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut salt);
    }
    let params = ScryptParams::new(LOG_N, R, P).expect("fixed params valid");
    let mut digest = [0u8; DKLEN];
    scrypt_kdf(password.as_bytes(), &salt, &params, &mut digest)
        .map_err(|_| "password hashing failed".to_string())?;
    Ok(format!(
        "scrypt$16384$8$1${}${}",
        hex::encode(salt),
        hex::encode(digest)
    ))
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    if password.chars().count() > MAX_PASSWORD_LENGTH {
        return false;
    }
    let parts: Vec<&str> = encoded.split('$').collect();
    let [scheme, n_s, r_s, p_s, salt_hex, hash_hex] = parts.as_slice() else {
        return false;
    };
    if *scheme != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (n_s.parse::<u32>(), r_s.parse::<u32>(), p_s.parse::<u32>()) else {
        return false;
    };
    // The crate takes log_n; the stored form carries N. Reject non-powers
    // of two (including N < 2) instead of rounding them.
    if n < 2 || !n.is_power_of_two() {
        return false;
    }
    let log_n = n.trailing_zeros() as u8;
    let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(hash_hex)) else {
        return false;
    };
    // scrypt 0.12 takes the output length from the buffer; keep the 10..=64
    // bytes the 0.11 constructor enforced, so a malformed stored hash (a
    // one-byte digest) is refused rather than compared.
    if !(10..=64).contains(&expected.len()) {
        return false;
    }
    let Ok(params) = ScryptParams::new(log_n, r, p) else {
        return false;
    };
    let mut digest = vec![0u8; expected.len()];
    if scrypt_kdf(password.as_bytes(), &salt, &params, &mut digest).is_err() {
        return false;
    }
    use subtle::ConstantTimeEq;
    bool::from(digest.as_slice().ct_eq(expected.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_reference_vectors() {
        assert!(verify_password(
            "correct horse battery staple",
            "scrypt$16384$8$1$000102030405060708090a0b0c0d0e0f$d7590aca2c9801cf06eeba772a69dc31ce3862591d96522ac4e6bba6ad1f31a5"
        ));
        assert!(verify_password(
            "Tr0ub4dor&3",
            "scrypt$16384$8$1$ffffffffffffffffffffffffffffffff$4dbc5d25faa70f63b6ca9ee062fa013b22d7fcd69cb2957da9d711c6b870d798"
        ));
        assert!(!verify_password("wrong", "scrypt$16384$8$1$000102030405060708090a0b0c0d0e0f$d7590aca2c9801cf06eeba772a69dc31ce3862591d96522ac4e6bba6ad1f31a5"));
        assert!(!verify_password("x", "not-a-hash"));
        assert!(!verify_password("x", "scrypt$1$1$1$00$00")); // absurd N must not panic

        // Digest lengths outside 10..=64 bytes are refused, as scrypt 0.11 did.
        let salt = "000102030405060708090a0b0c0d0e0f";
        for len in [1usize, 9, 65] {
            let stored = format!("scrypt$16384$8$1${salt}${}", "00".repeat(len));
            assert!(
                !verify_password("correct horse battery staple", &stored),
                "{len}"
            );
        }
        assert!(!verify_password(
            &"a".repeat(1025),
            "scrypt$16384$8$1$00$00"
        ));
    }

    #[test]
    fn hash_roundtrips() {
        let hash = hash_password("a sufficiently long password").expect("hash");
        assert!(hash.starts_with("scrypt$16384$8$1$"));
        assert!(verify_password("a sufficiently long password", &hash));
        assert_eq!(
            hash_password(&"a".repeat(1025)).unwrap_err(),
            "password exceeds 1024 characters"
        );
        let multi = "é".repeat(600);
        let multi_hash = hash_password(&multi).expect("multibyte within char limit");
        assert!(verify_password(&multi, &multi_hash));
    }
}
