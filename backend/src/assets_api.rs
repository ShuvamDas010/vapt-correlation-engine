use crate::auth::extractor::AuthUser;
use crate::database::assets;
use crate::error::AppError;
use crate::models::asset::{Asset, NewAsset};
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_assets).post(create_asset))
        .route(
            "/{id}",
            get(get_asset).put(update_asset).delete(delete_asset),
        )
}

// Har handler mein `_user: AuthUser` sabse pehle hai. Isi se bina sahi token
// ke request 401 par hi ruk jaati hai, aur baaki code chalta hi nahi.

async fn create_asset(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<NewAsset>,
) -> Result<(StatusCode, Json<Asset>), AppError> {
    let asset = assets::create(&state.db, &input).await?;
    Ok((StatusCode::CREATED, Json(asset)))
}

async fn list_assets(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<Asset>>, AppError> {
    let all = assets::list(&state.db).await?;
    Ok(Json(all))
}

async fn get_asset(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Asset>, AppError> {
    let asset = assets::get(&state.db, id).await?;
    Ok(Json(asset))
}

async fn update_asset(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<NewAsset>,
) -> Result<Json<Asset>, AppError> {
    let asset = assets::update(&state.db, id, &input).await?;
    Ok(Json(asset))
}

async fn delete_asset(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    assets::delete(&state.db, id).await?;
    Ok(StatusCode::NO_CONTENT)
}