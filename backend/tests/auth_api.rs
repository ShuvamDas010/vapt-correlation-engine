use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{config::Config, routes::build_router, state::AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const PASSWORD: &str = "a-long-enough-password";
const REGISTER: &str = "/api/v1/auth/register";
const LOGIN: &str = "/api/v1/auth/login";
const ME: &str = "/api/v1/auth/me";

fn app(pool: PgPool) -> Router {
    let config = Config {
        app_name: "test-app".to_string(),
        host: "127.0.0.1".to_string(),
        port: 0,
        database_url: "unused".to_string(),
        jwt_secret: "test-secret-for-automated-tests-only-0000".to_string(),
        nmap_path: "unused".to_string(),
        scan_timeout_secs: 30,
    };
    build_router(AppState::new(config, pool))
}

/// Ek request bhejta hai aur (status, JSON jawab) wapas deta hai.
async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {}", token));
    }

    let request = match body {
        Some(json) => builder
            .header("content-type", "application/json")
            .body(Body::from(json.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };

    (status, json)
}

async fn login(app: &Router, username: &str, password: &str) -> String {
    let (status, json) = send(
        app,
        "POST",
        LOGIN,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    json["token"].as_str().unwrap().to_string()
}

#[sqlx::test]
async fn first_user_becomes_admin_and_hash_never_leaks(pool: PgPool) {
    let app = app(pool);

    let (status, json) = send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(json["role"], "admin");
    assert_eq!(json["username"], "boss");
    assert!(json.get("password_hash").is_none());
    assert!(json.get("password").is_none());
}

#[sqlx::test]
async fn register_without_token_is_rejected_after_first_user(pool: PgPool) {
    let app = app(pool);

    let (status, _) = send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "intruder", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn analyst_cannot_create_users(pool: PgPool) {
    let app = app(pool);

    send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;
    let admin_token = login(&app, "boss", PASSWORD).await;

    let (status, json) = send(
        &app,
        "POST",
        REGISTER,
        Some(&admin_token),
        Some(json!({ "username": "junior", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(json["role"], "analyst");

    let analyst_token = login(&app, "junior", PASSWORD).await;

    let (status, _) = send(
        &app,
        "POST",
        REGISTER,
        Some(&analyst_token),
        Some(json!({ "username": "third", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn login_failures_do_not_reveal_which_part_was_wrong(pool: PgPool) {
    let app = app(pool);

    send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;

    let (wrong_pw_status, wrong_pw_json) = send(
        &app,
        "POST",
        LOGIN,
        None,
        Some(json!({ "username": "boss", "password": "not-the-right-password" })),
    )
    .await;

    let (no_user_status, no_user_json) = send(
        &app,
        "POST",
        LOGIN,
        None,
        Some(json!({ "username": "nobody", "password": PASSWORD })),
    )
    .await;

    assert_eq!(wrong_pw_status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_user_status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_pw_json, no_user_json);
}

#[sqlx::test]
async fn me_endpoint_needs_a_valid_token(pool: PgPool) {
    let app = app(pool);

    send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;
    let token = login(&app, "boss", PASSWORD).await;

    let (status, _) = send(&app, "GET", ME, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(&app, "GET", ME, Some("not-a-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, json) = send(&app, "GET", ME, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["role"], "admin");
}

#[sqlx::test]
async fn short_password_is_rejected(pool: PgPool) {
    let app = app(pool);

    let (status, _) = send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": "short" })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn assets_need_login_and_work_with_a_token(pool: PgPool) {
    let app = app(pool);

    send(
        &app,
        "POST",
        REGISTER,
        None,
        Some(json!({ "username": "boss", "password": PASSWORD })),
    )
    .await;
    let token = login(&app, "boss", PASSWORD).await;

    let (status, _) = send(&app, "GET", "/api/v1/assets", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, created) = send(
        &app,
        "POST",
        "/api/v1/assets",
        Some(&token),
        Some(json!({ "name": "Web", "ip_address": "10.0.0.9" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["id"].as_str().unwrap().to_string();

    let (status, list) = send(&app, "GET", "/api/v1/assets", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);

    let uri = format!("/api/v1/assets/{}", id);
    let (status, _) = send(&app, "DELETE", &uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}