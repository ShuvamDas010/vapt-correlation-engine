use crate::analysis::rules::evaluate;
use crate::database::{findings, scans};
use crate::error::{AppError, AppResult};
use crate::models::finding::Finding;
use sqlx::PgPool;
use uuid::Uuid;

/// Ek khatam hue scan ke ports par rules lagake findings save karta hai.
/// Jo host "up" nahi tha, uske liye koi finding nahi banti.
pub async fn analyze_scan(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<Finding>> {
    let scan = scans::get(pool, scan_id).await?;

    if scan.status != "completed" {
        return Err(AppError::Validation(
            "only a completed scan can be analyzed".to_string(),
        ));
    }
    if scan.host_state.as_deref() != Some("up") {
        return Ok(Vec::new());
    }

    let ports = scans::ports(pool, scan_id).await?;

    let mut saved = Vec::new();
    for draft in evaluate(scan.asset_id, scan.id, &ports) {
        saved.push(findings::upsert(pool, &draft).await?);
    }

    Ok(saved)
}