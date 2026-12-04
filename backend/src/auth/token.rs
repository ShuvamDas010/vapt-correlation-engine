use crate::error::{AppError, AppResult};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Token kitni der chalega: 8 ghante.
pub const TOKEN_TTL_SECONDS: u64 = 8 * 60 * 60;

/// Token ke andar ki jaankari.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Kis user ka token hai (user ki ID).
    pub sub: String,
    /// admin ya analyst.
    pub role: String,
    /// Kab khatam hoga (Unix seconds).
    pub exp: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Naya token banata hai jo abhi se 8 ghante chalega.
pub fn create_token(secret: &str, user_id: Uuid, role: &str) -> AppResult<String> {
    create_token_at(secret, user_id, role, now_unix(), TOKEN_TTL_SECONDS)
}

/// Asli kaam yahan hota hai. Time bahar se milta hai taaki test mein purana time de sakein.
fn create_token_at(
    secret: &str,
    user_id: Uuid,
    role: &str,
    issued_at: u64,
    ttl_seconds: u64,
) -> AppResult<String> {
    let claims = Claims {
        sub: user_id.to_string(),
        role: role.to_string(),
        exp: issued_at + ttl_seconds,
    };

    let key = EncodingKey::from_secret(secret.as_bytes())
        .map_err(|_| AppError::Internal("invalid signing key".to_string()))?;

    encode(&Header::default(), &claims, &key)
        .map_err(|_| AppError::Internal("could not create token".to_string()))
}

/// Token check karta hai: signature, algorithm (sirf HS256) aur expiry.
/// Kisi bhi gadbad par ek hi saaf jawab, andar ki wajah bahar nahi jaati.
pub fn verify_token(secret: &str, token: &str) -> AppResult<Claims> {
    let unauthorized = || AppError::Unauthorized("invalid or expired token".to_string());

    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(|_| unauthorized())?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;

    decode::<Claims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|_| unauthorized())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "unit-test-secret-that-is-long-enough-0000";

    fn test_user() -> Uuid {
        Uuid::from_u128(1)
    }

    /// Signature ka pehla akshar badal deta hai.
    fn tamper_signature(token: &str) -> String {
        let (head, sig) = token.rsplit_once('.').unwrap();
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        format!("{}.{}", head, chars.into_iter().collect::<String>())
    }

    #[test]
    fn token_round_trip_keeps_claims() {
        let token = create_token(SECRET, test_user(), "admin").unwrap();
        let claims = verify_token(SECRET, &token).unwrap();

        assert_eq!(claims.sub, test_user().to_string());
        assert_eq!(claims.role, "admin");
        assert!(claims.exp > now_unix());
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let token = create_token(SECRET, test_user(), "admin").unwrap();
        let other_secret = "a-different-secret-that-is-also-long-enough";

        assert!(matches!(
            verify_token(other_secret, &token),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn garbage_token_is_rejected() {
        assert!(verify_token(SECRET, "not-a-token").is_err());
        assert!(verify_token(SECRET, "").is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        // 2 ghante pehle bana, aur sirf 60 second chalne wala tha.
        let token =
            create_token_at(SECRET, test_user(), "admin", now_unix() - 7200, 60).unwrap();

        assert!(matches!(
            verify_token(SECRET, &token),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let token = create_token(SECRET, test_user(), "admin").unwrap();
        let tampered = tamper_signature(&token);

        assert!(verify_token(SECRET, &tampered).is_err());
    }
}