use crate::error::{AppError, AppResult};
use crate::models::incident::{validate_incident_status, Evidence, Incident, NewIncident};
use sqlx::PgPool;
use uuid::Uuid;

/// Incident dhoondhne ke filter.
#[derive(Debug, Clone)]
pub struct IncidentFilter {
    pub status: Option<String>,
    pub asset_id: Option<Uuid>,
    pub limit: i64,
}

impl Default for IncidentFilter {
    fn default() -> Self {
        IncidentFilter {
            status: None,
            asset_id: None,
            limit: 100,
        }
    }
}

/// Incident save karta hai, saboot ke saath, ek hi transaction mein.
///
/// Wahi `dedup_key` dobara aaye to naya incident nahi banta: purane ka title, explanation,
/// severity aur risk score naya ho jaata hai, naye saboot jud jaate hain, par uska **status
/// nahi badalta**. Wapas `(incident, naya_bana_ya_nahi)` deta hai.
pub async fn upsert(pool: &PgPool, input: NewIncident) -> AppResult<(Incident, bool)> {
    let input = input.validated()?;
    let mut tx = pool.begin().await?;

    let inserted = sqlx::query_as::<_, Incident>(
        "INSERT INTO incidents \
         (rule_key, asset_id, title, explanation, severity, risk_score, source_ip, username, \
          dedup_key, first_event_at, last_event_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (dedup_key) DO NOTHING \
         RETURNING *",
    )
    .bind(&input.rule_key)
    .bind(input.asset_id)
    .bind(&input.title)
    .bind(&input.explanation)
    .bind(&input.severity)
    .bind(input.risk_score)
    .bind(&input.source_ip)
    .bind(&input.username)
    .bind(&input.dedup_key)
    .bind(input.first_event_at)
    .bind(input.last_event_at)
    .fetch_optional(&mut *tx)
    .await;

    let inserted = match inserted {
        Ok(row) => row,
        Err(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation() => {
            return Err(AppError::NotFound("asset".to_string()));
        }
        Err(other) => return Err(AppError::Database(other)),
    };

    let (incident, created) = match inserted {
        Some(incident) => (incident, true),
        None => {
            let updated = sqlx::query_as::<_, Incident>(
                "UPDATE incidents \
                 SET title = $2, explanation = $3, severity = $4, risk_score = $5, \
                     first_event_at = LEAST(first_event_at, $6), \
                     last_event_at = GREATEST(last_event_at, $7), \
                     updated_at = now() \
                 WHERE dedup_key = $1 \
                 RETURNING *",
            )
            .bind(&input.dedup_key)
            .bind(&input.title)
            .bind(&input.explanation)
            .bind(&input.severity)
            .bind(input.risk_score)
            .bind(input.first_event_at)
            .bind(input.last_event_at)
            .fetch_one(&mut *tx)
            .await?;

            (updated, false)
        }
    };

    for item in &input.evidence {
        sqlx::query(
            "INSERT INTO incident_evidence (incident_id, kind, ref_id, occurred_at, summary) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (incident_id, kind, ref_id) DO NOTHING",
        )
        .bind(incident.id)
        .bind(&item.kind)
        .bind(item.ref_id)
        .bind(item.occurred_at)
        .bind(&item.summary)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok((incident, created))
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Incident> {
    sqlx::query_as::<_, Incident>("SELECT * FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("incident {}", id)))
}

/// Incident ke saboot, jo pehle hua wo pehle.
pub async fn evidence(pool: &PgPool, incident_id: Uuid) -> AppResult<Vec<Evidence>> {
    let items = sqlx::query_as::<_, Evidence>(
        "SELECT * FROM incident_evidence WHERE incident_id = $1 ORDER BY occurred_at, id",
    )
    .bind(incident_id)
    .fetch_all(pool)
    .await?;

    Ok(items)
}

/// Sabse gambhir pehle, phir sabse haal ka. `limit` 1 se 500 ke beech rakha jaata hai.
pub async fn list(pool: &PgPool, filter: &IncidentFilter) -> AppResult<Vec<Incident>> {
    if let Some(status) = &filter.status {
        validate_incident_status(status)?;
    }

    let incidents = sqlx::query_as::<_, Incident>(
        "SELECT * FROM incidents \
         WHERE ($1::uuid IS NULL OR asset_id = $1) \
           AND ($2::text IS NULL OR status = $2) \
         ORDER BY CASE severity \
                    WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 \
                    WHEN 'low' THEN 2 ELSE 1 END DESC, \
                  last_event_at DESC \
         LIMIT $3",
    )
    .bind(filter.asset_id)
    .bind(&filter.status)
    .bind(filter.limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;

    Ok(incidents)
}

pub async fn set_status(pool: &PgPool, id: Uuid, status: &str) -> AppResult<Incident> {
    validate_incident_status(status)?;

    sqlx::query_as::<_, Incident>(
        "UPDATE incidents SET status = $2, updated_at = now() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .bind(status)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("incident {}", id)))
}