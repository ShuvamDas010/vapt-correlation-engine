use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::fmt;
use uuid::Uuid;

pub const ALLOWED_ROLES: [&str; 2] = ["admin", "analyst"];
pub const MIN_USERNAME_LEN: usize = 3;
pub const MAX_USERNAME_LEN: usize = 32;

/// Database mein jo user save hai. Isko Serialize nahi kiya gaya, taaki
/// password_hash galti se kisi JSON jawab mein na ja sake.
#[derive(Clone, FromRow)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Log ya debug print mein password_hash nahi dikhta.
impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<hidden>")
            .field("role", &self.role)
            .finish()
    }
}

/// Bahar bhejne wali shakl: isme password ya hash hota hi nahi.
#[derive(Debug, Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        UserResponse {
            id: user.id,
            username: user.username,
            role: user.role,
            created_at: user.created_at,
        }
    }
}

/// Naya user banane ke liye. Debug jaan boojhkar nahi lagaya, kyunki
/// usme password hai aur wo print ho sakta tha.
#[derive(Deserialize)]
pub struct NewUser {
    pub username: String,
    pub password: String,
    pub role: Option<String>,
}

/// Login ke liye. Isme bhi Debug nahi, wahi wajah.
#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// Username sirf akshar, number, `_`, `-` aur `.` ho sakta hai.
pub fn validate_username(username: &str) -> AppResult<()> {
    let username = username.trim();
    let len = username.chars().count();

    if len < MIN_USERNAME_LEN || len > MAX_USERNAME_LEN {
        return Err(AppError::Validation(format!(
            "username must be {} to {} characters",
            MIN_USERNAME_LEN, MAX_USERNAME_LEN
        )));
    }

    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    if !username.chars().all(allowed) {
        return Err(AppError::Validation(
            "username may only contain letters, numbers, '_', '-' and '.'".to_string(),
        ));
    }

    Ok(())
}

pub fn validate_role(role: &str) -> AppResult<()> {
    if !ALLOWED_ROLES.contains(&role) {
        return Err(AppError::Validation(format!(
            "role must be one of: {}",
            ALLOWED_ROLES.join(", ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_usernames() {
        assert!(validate_username("alice").is_ok());
        assert!(validate_username("soc.analyst-1_a").is_ok());
    }

    #[test]
    fn rejects_too_short_username() {
        assert!(validate_username("ab").is_err());
    }

    #[test]
    fn rejects_too_long_username() {
        assert!(validate_username(&"a".repeat(MAX_USERNAME_LEN + 1)).is_err());
    }

    #[test]
    fn rejects_unsafe_characters() {
        assert!(validate_username("bad name").is_err());
        assert!(validate_username("x@y.com").is_err());
        assert!(validate_username("drop;table").is_err());
    }

    #[test]
    fn accepts_only_known_roles() {
        assert!(validate_role("admin").is_ok());
        assert!(validate_role("analyst").is_ok());
        assert!(validate_role("root").is_err());
    }
}