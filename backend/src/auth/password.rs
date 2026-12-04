use crate::error::{AppError, AppResult};
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};

pub const MIN_PASSWORD_LEN: usize = 12;
/// Bahut lamba password hash karna server ko dheema kar sakta hai, isliye upar ki hadd.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Password ki lambai check karta hai.
pub fn validate_password(password: &str) -> AppResult<()> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at least {} characters",
            MIN_PASSWORD_LEN
        )));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at most {} characters",
            MAX_PASSWORD_LEN
        )));
    }
    Ok(())
}

/// Password ko Argon2id se hash karta hai. Random salt apne aap judta hai.
pub fn hash_password(password: &str) -> AppResult<String> {
    validate_password(password)?;

    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| AppError::Internal("password hashing failed".to_string()))
}

/// Password sahi hai ya nahi. Kuch bhi gadbad ho (kharab hash bhi), to jawab `false`.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let parsed = match PasswordHash::new(stored_hash) {
        Ok(parsed) => parsed,
        Err(_) => {
            tracing::warn!("a stored password hash could not be parsed");
            return false;
        }
    };

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_PASSWORD: &str = "correct horse battery";

    #[test]
    fn hash_is_argon2id_and_not_plaintext() {
        let hash = hash_password(GOOD_PASSWORD).unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!hash.contains(GOOD_PASSWORD));
    }

    #[test]
    fn correct_password_verifies() {
        let hash = hash_password(GOOD_PASSWORD).unwrap();
        assert!(verify_password(GOOD_PASSWORD, &hash));
    }

    #[test]
    fn wrong_password_fails() {
        let hash = hash_password(GOOD_PASSWORD).unwrap();
        assert!(!verify_password("a completely different one", &hash));
    }

    #[test]
    fn same_password_gives_different_hashes() {
        let first = hash_password(GOOD_PASSWORD).unwrap();
        let second = hash_password(GOOD_PASSWORD).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn malformed_hash_fails_closed() {
        assert!(!verify_password(GOOD_PASSWORD, "this-is-not-a-hash"));
        assert!(!verify_password(GOOD_PASSWORD, ""));
    }

    #[test]
    fn accepts_password_of_minimum_length() {
        assert!(validate_password(&"a".repeat(MIN_PASSWORD_LEN)).is_ok());
    }

    #[test]
    fn rejects_short_password() {
        assert!(validate_password(&"a".repeat(MIN_PASSWORD_LEN - 1)).is_err());
    }

    #[test]
    fn rejects_too_long_password() {
        assert!(validate_password(&"a".repeat(MAX_PASSWORD_LEN + 1)).is_err());
    }
}