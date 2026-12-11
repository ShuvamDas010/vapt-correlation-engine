use crate::auth::extractor::AuthUser;
use crate::database::reports;
use crate::error::AppError;
use crate::models::report::ReportMeta;
use crate::reports::service;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::get,
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct NewReportRequest {
    pub asset_id: Uuid,
}

#[derive(Deserialize)]
pub struct ListParams {
    pub limit: Option<i64>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_reports).post(create_report))
        .route("/{id}", get(get_report))
        .route("/{id}/html", get(get_report_html))
}

async fn create_report(
    user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<NewReportRequest>,
) -> Result<(StatusCode, Json<ReportMeta>), AppError> {
    let meta = service::generate(&state.db, input.asset_id, Some(user.user_id), Utc::now()).await?;
    Ok((StatusCode::CREATED, Json(meta)))
}

async fn list_reports(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<ReportMeta>>, AppError> {
    Ok(Json(reports::list(&state.db, params.limit.unwrap_or(50)).await?))
}

async fn get_report(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ReportMeta>, AppError> {
    Ok(Json(reports::get_meta(&state.db, id).await?))
}

/// Report ka HTML. Content-Security-Policy ke saath: koi script nahi chalega,
/// chahe kisi galti se kuch escape hone se reh jaye.
async fn get_report_html(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let page = reports::get_html(&state.db, id).await?;

    Ok((
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(page),
    ))
}