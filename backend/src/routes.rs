use crate::assets_api;
use crate::auth_api;
use crate::correlation_api;
use crate::events_api;
use crate::findings_api;
use crate::reports_api;
use crate::risk_api;
use crate::scans_api;
use crate::state::AppState;
use crate::summary_api;
use axum::{extract::State, routing::get, Json, Router};
use serde::Serialize;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Serialize)]
pub struct InfoResponse {
    pub name: String,
    pub version: &'static str,
}

/// Sirf ye batata hai ki server zinda hai. Database ko haath nahi lagata.
async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// Application ka naam aur version batata hai.
async fn info(State(state): State<AppState>) -> Json<InfoResponse> {
    Json(InfoResponse {
        name: state.config.app_name.clone(),
        version: env!("CARGO_PKG_VERSION"),
    })
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/info", get(info))
        .nest("/api/v1/assets", assets_api::router())
        .nest("/api/v1/auth", auth_api::router())
        .nest("/api/v1/correlation", correlation_api::run_router())
        .nest("/api/v1/events", events_api::router())
        .nest("/api/v1/findings", findings_api::router())
        .nest("/api/v1/incidents", correlation_api::incidents_router())
        .nest("/api/v1/reports", reports_api::router())
        .nest("/api/v1/risk", risk_api::router())
        .nest("/api/v1/rules", correlation_api::rules_router())
        .nest("/api/v1/scans", scans_api::router())
        .nest("/api/v1/summary", summary_api::router())
        .with_state(state)
}