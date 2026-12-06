use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{auth::token::create_token, config::Config, routes::build_router, state::AppState};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

const TEST_SECRET: &str = "test-secret-for-automated-tests-only-0000";

/// Asli router banata hai, par server chalaye bina.
/// connect_lazy ki wajah se yahan Postgres ki zaroorat nahi padti.
fn test_app() -> Router {
    let config = Config {
        app_name: "test-app".to_string(),
        host: "127.0.0.1".to_string(),
        port: 0,
        database_url: "postgres://user:pass@localhost:5432/test".to_string(),
        jwt_secret: TEST_SECRET.to_string(),
        nmap_path: "unused".to_string(),
        scan_timeout_secs: 30,
    };

    let pool = PgPoolOptions::new()
        .connect_lazy(&config.database_url)
        .expect("lazy pool should be created without a live database");

    build_router(AppState::new(config, pool))
}

/// Ek sahi token wali Authorization header.
fn valid_bearer() -> String {
    let token = create_token(TEST_SECRET, Uuid::nil(), "admin").unwrap();
    format!("Bearer {}", token)
}

/// Ek GET request bhejta hai aur (status code, JSON jawab) wapas deta hai.
async fn get_json(path: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();
    let status = response.status();

    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();

    (status, json)
}

#[tokio::test]
async fn health_returns_ok() {
    let (status, json) = get_json("/health").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn info_returns_app_name_and_version() {
    let (status, json) = get_json("/api/v1/info").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["name"], "test-app");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn unknown_route_returns_404() {
    let request = Request::builder()
        .uri("/does-not-exist")
        .body(Body::empty())
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn listing_assets_without_token_returns_401() {
    let request = Request::builder()
        .uri("/api/v1/assets")
        .body(Body::empty())
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn creating_asset_without_token_returns_401() {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/assets")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"Server","ip_address":"10.0.0.1"}"#))
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn assets_with_garbage_token_returns_401() {
    let request = Request::builder()
        .uri("/api/v1/assets")
        .header("authorization", "Bearer garbage")
        .body(Body::empty())
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn creating_asset_with_invalid_ip_returns_400() {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/assets")
        .header("content-type", "application/json")
        .header("authorization", valid_bearer())
        .body(Body::from(r#"{"name":"Server","ip_address":"not-an-ip"}"#))
        .unwrap();

    let response = test_app().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}