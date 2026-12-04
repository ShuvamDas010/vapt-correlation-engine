use crate::error::{AppError, AppResult};
use crate::models::asset::{Asset, NewAsset};
use sqlx::PgPool;
use uuid::Uuid;

/// Database ke error ko hamare error mein badalta hai.
/// Ek hi IP do baar daalne par saaf message milta hai.
fn map_db_error(err: sqlx::Error) -> AppError {
    match err {
        sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
            AppError::Validation("an asset with this IP address already exists".to_string())
        }
        other => AppError::Database(other),
    }
}

/// Naya asset save karta hai. Pehle data ki jaanch hoti hai.
pub async fn create(pool: &PgPool, input: &NewAsset) -> AppResult<Asset> {
    input.validate()?;
    let criticality = input.criticality.as_deref().unwrap_or("medium");

    sqlx::query_as::<_, Asset>(
        "INSERT INTO assets (name, ip_address, hostname, criticality, description) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING *",
    )
    .bind(input.name.trim())
    .bind(input.ip_address.trim())
    .bind(&input.hostname)
    .bind(criticality)
    .bind(&input.description)
    .fetch_one(pool)
    .await
    .map_err(map_db_error)
}

/// Saare assets, sabse naya pehle.
pub async fn list(pool: &PgPool) -> AppResult<Vec<Asset>> {
    let assets = sqlx::query_as::<_, Asset>("SELECT * FROM assets ORDER BY created_at DESC")
        .fetch_all(pool)
        .await?;
    Ok(assets)
}

/// Ek asset. Na mile to NotFound error.
pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Asset> {
    sqlx::query_as::<_, Asset>("SELECT * FROM assets WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("asset {}", id)))
}

/// Asset ke saare fields badalta hai.
pub async fn update(pool: &PgPool, id: Uuid, input: &NewAsset) -> AppResult<Asset> {
    input.validate()?;
    let criticality = input.criticality.as_deref().unwrap_or("medium");

    sqlx::query_as::<_, Asset>(
        "UPDATE assets \
         SET name = $2, ip_address = $3, hostname = $4, criticality = $5, \
             description = $6, updated_at = now() \
         WHERE id = $1 \
         RETURNING *",
    )
    .bind(id)
    .bind(input.name.trim())
    .bind(input.ip_address.trim())
    .bind(&input.hostname)
    .bind(criticality)
    .bind(&input.description)
    .fetch_optional(pool)
    .await
    .map_err(map_db_error)?
    .ok_or_else(|| AppError::NotFound(format!("asset {}", id)))
}

/// Asset hatata hai. Na mile to NotFound error.
pub async fn delete(pool: &PgPool, id: Uuid) -> AppResult<()> {
    let result = sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound(format!("asset {}", id)));
    }
    Ok(())
}