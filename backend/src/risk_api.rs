use crate::analysis::risk::{compute_risk, RiskAssessment};
use crate::auth::extractor::AuthUser;
use crate::database::{assets, findings};
use crate::error::AppError;
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    routing::get,
    Json, Router,
};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_risks))
        .route("/{asset_id}", get(asset_risk))
}

/// Ek asset ka risk, poore hisaab ke saath.
async fn asset_risk(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(asset_id): Path<Uuid>,
) -> Result<Json<RiskAssessment>, AppError> {
    let asset = assets::get(&state.db, asset_id).await?;
    let own = findings::list(&state.db, Some(asset_id), None).await?;

    Ok(Json(compute_risk(&asset, &own)))
}

/// Saare assets, sabse zyada risk wala pehle.
async fn list_risks(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<RiskAssessment>>, AppError> {
    let all_assets = assets::list(&state.db).await?;
    let all_findings = findings::list(&state.db, None, None).await?;

    let mut risks: Vec<RiskAssessment> = all_assets
        .iter()
        .map(|asset| {
            let own: Vec<_> = all_findings
                .iter()
                .filter(|f| f.asset_id == asset.id)
                .cloned()
                .collect();
            compute_risk(asset, &own)
        })
        .collect();

    risks.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.asset_name.cmp(&b.asset_name))
    });

    Ok(Json(risks))
}