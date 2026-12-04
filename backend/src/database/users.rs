use crate::error::{AppError, AppResult};
use crate::models::user::{validate_role, validate_username, User};
use sqlx::PgPool;

/// Ek hi username do baar daalne par saaf message milta hai.
fn map_db_error(err: sqlx::Error) -> AppError {
    match err {
        sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
            AppError::Validation("this username is already taken".to_string())
        }
        other => AppError::Database(other),
    }
}

/// Naya user save karta hai. `password_hash` pehle se hash hua hona chahiye,
/// asli password yahan kabhi nahi aata.
pub async fn create(
    pool: &PgPool,
    username: &str,
    password_hash: &str,
    role: &str,
) -> AppResult<User> {
    validate_username(username)?;
    validate_role(role)?;

    sqlx::query_as::<_, User>(
        "INSERT INTO users (username, password_hash, role) \
         VALUES ($1, $2, $3) \
         RETURNING *",
    )
    .bind(username.trim())
    .bind(password_hash)
    .bind(role)
    .fetch_one(pool)
    .await
    .map_err(map_db_error)
}

/// Username se user dhundta hai. Bade ya chhote akshar se fark nahi padta.
pub async fn find_by_username(pool: &PgPool, username: &str) -> AppResult<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        "SELECT * FROM users WHERE lower(username) = lower($1)",
    )
    .bind(username.trim())
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Kitne users hain. Pehla admin banane ke liye kaam aayega.
pub async fn count(pool: &PgPool) -> AppResult<i64> {
    let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;

    Ok(total)
}