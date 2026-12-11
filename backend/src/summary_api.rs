use crate::auth::extractor::AuthUser;
use crate::error::AppError;
use crate::state::AppState;
use axum::{extract::State, routing::get, Json, Router};
use serde::Serialize;
use sqlx::PgPool;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct Summary {
    pub assets: i64,
    pub scans: i64,
    pub events: i64,
    pub open_findings: i64,
    pub active_incidents: i64,
    pub open_findings_by_severity: BTreeMap<String, i64>,
    pub active_incidents_by_severity: BTreeMap<String, i64>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/", get(summary))
}

async fn count(pool: &PgPool, sql: &'static str) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar::<_, i64>(sql).fetch_one(pool).await?)
}

async fn grouped(pool: &PgPool, sql: &'static str) -> Result<BTreeMap<String, i64>, AppError> {
    let rows = sqlx::query_as::<_, (String, i64)>(sql).fetch_all(pool).await?;
    Ok(rows.into_iter().collect())
}

/// Dashboard ke liye gintiyan. "Active" incident ka matlab open ya investigating.
async fn summary(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Summary>, AppError> {
    let pool = &state.db;

    Ok(Json(Summary {
        assets: count(pool, "SELECT COUNT(*) FROM assets").await?,
        scans: count(pool, "SELECT COUNT(*) FROM scans").await?,
        events: count(pool, "SELECT COUNT(*) FROM events").await?,
        open_findings: count(pool, "SELECT COUNT(*) FROM findings WHERE status = 'open'").await?,
        active_incidents: count(
            pool,
            "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating')",
        )
        .await?,
        open_findings_by_severity: grouped(
            pool,
            "SELECT severity, COUNT(*) FROM findings WHERE status = 'open' GROUP BY severity",
        )
        .await?,
        active_incidents_by_severity: grouped(
            pool,
            "SELECT severity, COUNT(*) FROM incidents \
             WHERE status IN ('open', 'investigating') GROUP BY severity",
        )
        .await?,
    }))
}