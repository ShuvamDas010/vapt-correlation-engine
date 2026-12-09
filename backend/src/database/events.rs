use crate::error::{AppError, AppResult};
use crate::models::event::{Event, NewEvent, EVENT_TYPES};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

/// Event dhoondhne ke filter. Jo khaali hai, uspar filter nahi lagta.
#[derive(Debug, Clone)]
pub struct EventFilter {
    pub asset_id: Option<Uuid>,
    pub event_type: Option<String>,
    pub source_ip: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i64,
}

impl Default for EventFilter {
    fn default() -> Self {
        EventFilter {
            asset_id: None,
            event_type: None,
            source_ip: None,
            since: None,
            until: None,
            limit: 100,
        }
    }
}

/// Event save karta hai. Pehle jaanch aur safai hoti hai.
/// Naya event ban gaya to `Some(event)`, wahi event pehle se tha to `None`.
pub async fn insert(pool: &PgPool, input: NewEvent) -> AppResult<Option<Event>> {
    let event = input.validated()?;

    let result = sqlx::query_as::<_, Event>(
        "INSERT INTO events \
         (fingerprint, event_time, source, host, asset_id, source_ip, destination_ip, \
          username, event_type, severity, description, raw_event) \
         VALUES ( \
             encode(sha256(convert_to($1 || chr(10) || COALESCE($2::uuid::text, '') \
                                      || chr(10) || $3, 'UTF8')), 'hex'), \
             $4, $1, $5, $2, $6, $7, $8, $9, $10, $11, $3) \
         ON CONFLICT (fingerprint) DO NOTHING \
         RETURNING *",
    )
    .bind(&event.source)
    .bind(event.asset_id)
    .bind(&event.raw_event)
    .bind(event.event_time)
    .bind(&event.host)
    .bind(&event.source_ip)
    .bind(&event.destination_ip)
    .bind(&event.username)
    .bind(&event.event_type)
    .bind(&event.severity)
    .bind(&event.description)
    .fetch_optional(pool)
    .await;

    match result {
        Ok(saved) => Ok(saved),
        Err(sqlx::Error::Database(db_err)) if db_err.is_foreign_key_violation() => Err(
            AppError::NotFound("asset".to_string()),
        ),
        Err(other) => Err(AppError::Database(other)),
    }
}

/// Events, sabse naye pehle. `limit` 1 se 500 ke beech rakha jaata hai.
pub async fn list(pool: &PgPool, filter: &EventFilter) -> AppResult<Vec<Event>> {
    if let Some(kind) = &filter.event_type {
        if !EVENT_TYPES.contains(&kind.as_str()) {
            return Err(AppError::Validation(format!(
                "event_type must be one of: {}",
                EVENT_TYPES.join(", ")
            )));
        }
    }

    let source_ip = match &filter.source_ip {
        Some(value) => Some(
            value
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| AppError::Validation("source_ip is not a valid IP address".to_string()))?
                .to_string(),
        ),
        None => None,
    };

    let events = sqlx::query_as::<_, Event>(
        "SELECT * FROM events \
         WHERE ($1::uuid IS NULL OR asset_id = $1) \
           AND ($2::text IS NULL OR event_type = $2) \
           AND ($3::text IS NULL OR source_ip = $3) \
           AND ($4::timestamptz IS NULL OR event_time >= $4) \
           AND ($5::timestamptz IS NULL OR event_time <= $5) \
         ORDER BY event_time DESC, received_at DESC \
         LIMIT $6",
    )
    .bind(filter.asset_id)
    .bind(&filter.event_type)
    .bind(source_ip)
    .bind(filter.since)
    .bind(filter.until)
    .bind(filter.limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;

    Ok(events)
}

/// Correlation engine ke liye: `since` ke baad ke, diye gaye kism ke events, purane pehle.
pub async fn for_correlation(
    pool: &PgPool,
    since: DateTime<Utc>,
    kinds: &[&str],
    limit: i64,
) -> AppResult<Vec<Event>> {
    let kinds: Vec<String> = kinds.iter().map(|kind| kind.to_string()).collect();

    let events = sqlx::query_as::<_, Event>(
        "SELECT * FROM events \
         WHERE event_time >= $1 AND event_type = ANY($2) \
         ORDER BY event_time ASC, id ASC \
         LIMIT $3",
    )
    .bind(since)
    .bind(&kinds)
    .bind(limit.clamp(1, 100_000))
    .fetch_all(pool)
    .await?;

    Ok(events)
}