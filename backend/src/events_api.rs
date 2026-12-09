use crate::auth::extractor::AuthUser;
use crate::collector::ingest::{self, parse_utc_offset, IngestReport, LogFormat};
use crate::collector::ParseContext;
use crate::database::events::{self, EventFilter};
use crate::error::AppError;
use crate::models::event::Event;
use crate::state::AppState;
use axum::{
    extract::{DefaultBodyLimit, Query, State},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, FixedOffset, Utc};
use serde::Deserialize;
use uuid::Uuid;

/// Ek baar mein bheji ja sakne wali log ki adhiktam size.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
pub struct IngestParams {
    pub format: String,
    pub asset_id: Option<Uuid>,
    pub utc_offset: Option<String>,
}

#[derive(Deserialize)]
pub struct ListParams {
    pub asset_id: Option<Uuid>,
    pub event_type: Option<String>,
    pub source_ip: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_events))
        .route(
            "/ingest",
            post(ingest_events).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        )
}

/// Raw log text (body mein) ko padhkar events banata hai.
async fn ingest_events(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<IngestParams>,
    body: String,
) -> Result<Json<IngestReport>, AppError> {
    let format = LogFormat::parse(&params.format)?;

    let utc_offset = match &params.utc_offset {
        Some(value) => parse_utc_offset(value)?,
        None => FixedOffset::east_opt(0)
            .ok_or_else(|| AppError::Internal("invalid default offset".to_string()))?,
    };

    let ctx = ParseContext {
        now: Utc::now(),
        utc_offset,
        asset_id: params.asset_id,
    };

    let report = ingest::ingest(&state.db, format, &body, &ctx).await?;
    Ok(Json(report))
}

async fn list_events(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Event>>, AppError> {
    let filter = EventFilter {
        asset_id: params.asset_id,
        event_type: params.event_type,
        source_ip: params.source_ip,
        since: params.since,
        until: params.until,
        limit: params.limit.unwrap_or(100),
    };

    let found = events::list(&state.db, &filter).await?;
    Ok(Json(found))
}