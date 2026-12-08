use crate::auth::extractor::AuthUser;
use crate::database::findings;
use crate::error::AppError;
use crate::models::finding::Finding;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ListParams {
    pub asset_id: Option<Uuid>,
    pub status: Option<String>,
}

#[derive(Deserialize)]
pub struct StatusChange {
    pub status: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_findings))
        .route("/{id}", get(get_finding).patch(change_status))
}

async fn list_findings(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Finding>>, AppError> {
    let all = findings::list(&state.db, params.asset_id, params.status.as_deref()).await?;
    Ok(Json(all))
}

async fn get_finding(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Finding>, AppError> {
    let finding = findings::get(&state.db, id).await?;
    Ok(Json(finding))
}

/// Status badalta hai. "accepted" (risk maan liya) sirf admin kar sakta hai.
async fn change_status(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<StatusChange>,
) -> Result<Json<Finding>, AppError> {
    if input.status == "accepted" && user.role != "admin" {
        return Err(AppError::Forbidden(
            "only an admin can accept a risk".to_string(),
        ));
    }

    let finding = findings::set_status(&state.db, id, &input.status).await?;
    Ok(Json(finding))
}