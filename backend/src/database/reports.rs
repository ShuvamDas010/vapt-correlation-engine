use crate::error::{AppError, AppResult};
use crate::models::report::{NewReport, ReportMeta};
use sqlx::PgPool;
use uuid::Uuid;

const MAX_HTML_BYTES: usize = 5 * 1024 * 1024;
const MAX_TITLE_CHARS: usize = 200;

/// Report save karta hai. Asset na ho to `NotFound`.
pub async fn insert(pool: &PgPool, input: &NewReport) -> AppResult<ReportMeta> {
    let title_len = input.title.trim().chars().count();
    if title_len == 0 || title_len > MAX_TITLE_CHARS {
        return Err(AppError::Validation(format!(
            "title must be 1 to {} characters",
            MAX_TITLE_CHARS
        )));
    }
    if input.html.len() > MAX_HTML_BYTES {
        return Err(AppError::Validation("report is too large".to_string()));
    }

    let result = sqlx::query_as::<_, ReportMeta>(
        "INSERT INTO reports \
         (kind, asset_id, title, html, risk_score, open_findings, incident_count, generated_by) \
         VALUES ('asset', $1, $2, $3, $4, $5, $6, $7) \
         RETURNING id, kind, asset_id, title, risk_score, open_findings, incident_count, \
                   generated_by, created_at",
    )
    .bind(input.asset_id)
    .bind(input.title.trim())
    .bind(&input.html)
    .bind(input.risk_score)
    .bind(input.open_findings)
    .bind(input.incident_count)
    .bind(input.generated_by)
    .fetch_one(pool)
    .await;

    match result {
        Ok(meta) => Ok(meta),
        Err(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation() => {
            Err(AppError::NotFound(format!("asset {}", input.asset_id)))
        }
        Err(other) => Err(AppError::Database(other)),
    }
}

/// Sabse naye reports pehle. `limit` 1 se 200 ke beech rakha jaata hai.
pub async fn list(pool: &PgPool, limit: i64) -> AppResult<Vec<ReportMeta>> {
    let reports = sqlx::query_as::<_, ReportMeta>(
        "SELECT id, kind, asset_id, title, risk_score, open_findings, incident_count, \
                generated_by, created_at \
         FROM reports ORDER BY created_at DESC LIMIT $1",
    )
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;

    Ok(reports)
}

pub async fn get_meta(pool: &PgPool, id: Uuid) -> AppResult<ReportMeta> {
    sqlx::query_as::<_, ReportMeta>(
        "SELECT id, kind, asset_id, title, risk_score, open_findings, incident_count, \
                generated_by, created_at \
         FROM reports WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("report {}", id)))
}

pub async fn get_html(pool: &PgPool, id: Uuid) -> AppResult<String> {
    sqlx::query_scalar::<_, String>("SELECT html FROM reports WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("report {}", id)))
}