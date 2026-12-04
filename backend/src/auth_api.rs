use crate::auth::extractor::{bearer_token, AuthUser};
use crate::auth::password::{hash_password, verify_password};
use crate::auth::token::{create_token, verify_token, TOKEN_TTL_SECONDS};
use crate::database::users;
use crate::error::AppError;
use crate::models::user::{
    validate_role, validate_username, LoginRequest, NewUser, UserResponse,
};
use crate::state::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
}

#[derive(Serialize)]
pub struct MeResponse {
    pub id: Uuid,
    pub role: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/me", get(me))
}

/// Pehla user bina login ke ban jata hai aur admin hota hai.
/// Uske baad sirf admin naye users bana sakta hai.
async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<UserResponse>), AppError> {
    let NewUser {
        username,
        password,
        role: requested_role,
    } = input;

    let first_user = users::count(&state.db).await? == 0;

    let role = if first_user {
        "admin".to_string()
    } else {
        let token = bearer_token(&headers)
            .ok_or_else(|| AppError::Unauthorized("login required".to_string()))?;
        let claims = verify_token(&state.config.jwt_secret, token)?;

        if claims.role != "admin" {
            return Err(AppError::Forbidden(
                "only an admin can create users".to_string(),
            ));
        }

        requested_role.unwrap_or_else(|| "analyst".to_string())
    };

    // Dheema hashing shuru karne se pehle sasti jaanch.
    validate_username(&username)?;
    validate_role(&role)?;

    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| AppError::Internal("hashing task failed".to_string()))??;

    let user = users::create(&state.db, &username, &password_hash, &role).await?;

    Ok((StatusCode::CREATED, Json(UserResponse::from(user))))
}

/// Sahi username aur password par token deta hai.
/// Galat username ya galat password, dono par ek hi jawab aur lagbhag ek hi time.
async fn login(
    State(state): State<AppState>,
    Json(input): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let invalid = || AppError::Unauthorized("invalid username or password".to_string());

    let LoginRequest { username, password } = input;

    let user = match users::find_by_username(&state.db, &username).await? {
        Some(user) => user,
        None => {
            // User nahi mila, phir bhi utna hi dheema kaam karo, taaki
            // jawab ke time se username ka pata na chale.
            let _ = tokio::task::spawn_blocking(move || {
                hash_password("dummy-password-for-timing")
            })
            .await;
            return Err(invalid());
        }
    };

    let stored_hash = user.password_hash.clone();
    let password_ok = tokio::task::spawn_blocking(move || verify_password(&password, &stored_hash))
        .await
        .map_err(|_| AppError::Internal("password check task failed".to_string()))?;

    if !password_ok {
        return Err(invalid());
    }

    let token = create_token(&state.config.jwt_secret, user.id, &user.role)?;

    Ok(Json(LoginResponse {
        token,
        token_type: "Bearer",
        expires_in: TOKEN_TTL_SECONDS,
    }))
}

/// Token se batata hai ki login kaun hai.
async fn me(user: AuthUser) -> Json<MeResponse> {
    Json(MeResponse {
        id: user.user_id,
        role: user.role,
    })
}