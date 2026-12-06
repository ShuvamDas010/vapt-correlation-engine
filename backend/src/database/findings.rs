use crate::error::{AppError, AppResult};
use crate::models::finding::{validate_status, Finding, NewFinding};
use sqlx::PgPool;
use uuid::Uuid;

/// Finding save karta hai. Wahi cheez dobara mile to nayi nahi banti: purani ka
/// `last_seen` aur `last_scan` badal jaata hai. `resolved` finding dobara dikhe to
/// wapas `open` ho jaati hai, aur `accepted` waisi hi rehti hai.
pub async fn upsert(pool: &PgPool, input: &NewFinding) -> AppResult<Finding> {
    input.validate()?;

    let port = input.port.map(i32::from).unwrap_or(0);
    let protocol = input.protocol.clone().unwrap_or_default();

    let result = sqlx::query_as::<_, Finding>(
        "INSERT INTO findings \
         (asset_id, first_scan_id, last_scan_id, source, rule_id, title, description, \
          severity, cvss_score, cve_id, certainty, port, protocol, evidence, remediation) \
         VALUES ($1, $2, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         ON CONFLICT (asset_id, source, rule_id, port, protocol) DO UPDATE SET \
             last_scan_id = COALESCE(EXCLUDED.last_scan_id, findings.last_scan_id), \
             last_seen_at = now(), \
             title = EXCLUDED.title, \
             description = EXCLUDED.description, \
             severity = EXCLUDED.severity, \
             cvss_score = EXCLUDED.cvss_score, \
             cve_id = EXCLUDED.cve_id, \
             certainty = EXCLUDED.certainty, \
             evidence = EXCLUDED.evidence, \
             remediation = EXCLUDED.remediation, \
             status = CASE WHEN findings.status = 'resolved' THEN 'open' \
                           ELSE findings.status END \
         RETURNING *",
    )
    .bind(input.asset_id)
    .bind(input.scan_id)
    .bind(input.source.trim())
    .bind(input.rule_id.trim())
    .bind(input.title.trim())
    .bind(input.description.trim())
    .bind(&input.severity)
    .bind(input.cvss_score)
    .bind(&input.cve_id)
    .bind(&input.certainty)
    .bind(port)
    .bind(protocol)
    .bind(input.evidence.trim())
    .bind(input.remediation.trim())
    .fetch_one(pool)
    .await;

    match result {
        Ok(finding) => Ok(finding),
        Err(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation() => Err(
            AppError::NotFound(format!("asset {}", input.asset_id)),
        ),
        Err(other) => Err(AppError::Database(other)),
    }
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Finding> {
    sqlx::query_as::<_, Finding>("SELECT * FROM findings WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("finding {}", id)))
}

/// Findings, sabse gambhir pehle, phir sabse haal mein dikhe hue. Asset aur status se
/// chhaanta ja sakta hai.
pub async fn list(
    pool: &PgPool,
    asset_id: Option<Uuid>,
    status: Option<&str>,
) -> AppResult<Vec<Finding>> {
    if let Some(status) = status {
        validate_status(status)?;
    }

    let findings = sqlx::query_as::<_, Finding>(
        "SELECT * FROM findings \
         WHERE ($1::uuid IS NULL OR asset_id = $1) \
           AND ($2::text IS NULL OR status = $2) \
         ORDER BY CASE severity \
                    WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 \
                    WHEN 'low' THEN 2 ELSE 1 END DESC, \
                  last_seen_at DESC",
    )
    .bind(asset_id)
    .bind(status)
    .fetch_all(pool)
    .await?;

    Ok(findings)
}

pub async fn set_status(pool: &PgPool, id: Uuid, status: &str) -> AppResult<Finding> {
    validate_status(status)?;

    sqlx::query_as::<_, Finding>("UPDATE findings SET status = $2 WHERE id = $1 RETURNING *")
        .bind(id)
        .bind(status)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("finding {}", id)))
}