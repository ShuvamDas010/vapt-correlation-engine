use crate::auth::extractor::AuthUser;
use crate::correlation::service::{self, CorrelationReport};
use crate::database::incidents::{self, IncidentFilter};
use crate::database::rules;
use crate::error::AppError;
use crate::models::incident::{Evidence, Incident};
use crate::models::rule::{CorrelationRule, RuleUpdate};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_LOOKBACK_HOURS: i64 = 720;
pub const MAX_LOOKBACK_HOURS: i64 = 2160;

#[derive(Deserialize)]
pub struct RunParams {
    pub lookback_hours: Option<i64>,
}

#[derive(Deserialize)]
pub struct IncidentListParams {
    pub status: Option<String>,
    pub asset_id: Option<Uuid>,
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct StatusChange {
    pub status: String,
}

/// Ek incident aur uske saare saboot.
#[derive(Serialize)]
pub struct IncidentDetail {
    #[serde(flatten)]
    pub incident: Incident,
    pub evidence: Vec<Evidence>,
}

pub fn run_router() -> Router<AppState> {
    Router::new().route("/run", post(run_correlation))
}

pub fn incidents_router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_incidents))
        .route("/{id}", get(get_incident).patch(change_status))
}

pub fn rules_router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_rules))
        .route("/{id}", axum::routing::patch(update_rule))
}

/// Engine chalata hai. Wahi hamla dobara mile to naya incident nahi banta.
async fn run_correlation(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<RunParams>,
) -> Result<Json<CorrelationReport>, AppError> {
    let hours = params.lookback_hours.unwrap_or(DEFAULT_LOOKBACK_HOURS);
    if !(1..=MAX_LOOKBACK_HOURS).contains(&hours) {
        return Err(AppError::Validation(format!(
            "lookback_hours must be between 1 and {}",
            MAX_LOOKBACK_HOURS
        )));
    }

    let report = service::run(&state.db, Utc::now(), Duration::hours(hours)).await?;
    Ok(Json(report))
}

async fn list_incidents(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<IncidentListParams>,
) -> Result<Json<Vec<Incident>>, AppError> {
    let filter = IncidentFilter {
        status: params.status,
        asset_id: params.asset_id,
        limit: params.limit.unwrap_or(100),
    };

    Ok(Json(incidents::list(&state.db, &filter).await?))
}

async fn get_incident(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<IncidentDetail>, AppError> {
    let incident = incidents::get(&state.db, id).await?;
    let evidence = incidents::evidence(&state.db, id).await?;

    Ok(Json(IncidentDetail { incident, evidence }))
}

async fn change_status(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<StatusChange>,
) -> Result<Json<Incident>, AppError> {
    Ok(Json(incidents::set_status(&state.db, id, &input.status).await?))
}

async fn list_rules(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<CorrelationRule>>, AppError> {
    Ok(Json(rules::list(&state.db).await?))
}

/// Rule ki setting badalna sirf admin ka kaam hai.
async fn update_rule(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(change): Json<RuleUpdate>,
) -> Result<Json<CorrelationRule>, AppError> {
    if user.role != "admin" {
        return Err(AppError::Forbidden(
            "only an admin can change correlation rules".to_string(),
        ));
    }

    Ok(Json(rules::update(&state.db, id, &change).await?))
}