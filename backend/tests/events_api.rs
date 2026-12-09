use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{
    auth::token::create_token,
    config::Config,
    database::{assets, users},
    models::asset::{Asset, NewAsset},
    routes::build_router,
    state::AppState,
};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "test-secret-for-automated-tests-only-0000";

const SSH_LOG: &str = "Dec  8 02:14:06 kali sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2\n\
Dec  8 02:14:09 kali sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2\n\
Dec  8 02:14:25 kali sshd[2]: Accepted password for kali from 203.0.113.50 port 2 ssh2\n";

fn app(pool: PgPool) -> Router {
    let config = Config {
        app_name: "test-app".to_string(),
        host: "127.0.0.1".to_string(),
        port: 0,
        database_url: "unused".to_string(),
        jwt_secret: SECRET.to_string(),
        nmap_path: "unused".to_string(),
        scan_timeout_secs: 30,
    };
    build_router(AppState::new(config, pool))
}

async fn token(pool: &PgPool) -> String {
    let user = users::create(pool, "operator", "stored-hash-value", "analyst")
        .await
        .unwrap();
    create_token(SECRET, user.id, "analyst").unwrap()
}

async fn make_asset(pool: &PgPool) -> Asset {
    let input = NewAsset {
        name: "Kali".to_string(),
        ip_address: "192.168.0.238".to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

async fn request(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<String>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {}", token));
    }

    let request = match body {
        Some(text) => builder
            .header("content-type", "text/plain")
            .body(Body::from(text))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    // Kuch jawab (jaise 413) JSON nahi hote, unhe Null maante hain.
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    (status, json)
}

#[sqlx::test]
async fn event_endpoints_need_login(pool: PgPool) {
    let app = app(pool);

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/events/ingest?format=json",
        None,
        Some("{}".to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = request(&app, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn ingest_then_list_with_filters_and_a_safe_second_upload(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let asset = make_asset(&pool).await;
    let uri = format!(
        "/api/v1/events/ingest?format=linux-auth&asset_id={}&utc_offset=%2B05%3A30",
        asset.id
    );

    let (status, report) =
        request(&app, "POST", &uri, Some(&token), Some(SSH_LOG.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["stored"], 3);
    assert_eq!(report["duplicates"], 0);
    assert_eq!(report["malformed_lines"], 0);
    assert_eq!(report["format"], "linux-auth");

    let list_uri = format!("/api/v1/events?asset_id={}", asset.id);
    let (status, all) = request(&app, "GET", &list_uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all.as_array().unwrap().len(), 3);
    assert_eq!(all[0]["asset_id"], asset.id.to_string().as_str());

    let (_, failures) = request(
        &app,
        "GET",
        "/api/v1/events?event_type=auth_failure",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(failures.as_array().unwrap().len(), 2);

    let (_, by_ip) = request(
        &app,
        "GET",
        "/api/v1/events?source_ip=203.0.113.50",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(by_ip.as_array().unwrap().len(), 3);

    let (_, one) = request(&app, "GET", "/api/v1/events?limit=1", Some(&token), None).await;
    assert_eq!(one.as_array().unwrap().len(), 1);

    let (status, again) =
        request(&app, "POST", &uri, Some(&token), Some(SSH_LOG.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["stored"], 0);
    assert_eq!(again["duplicates"], 3);
}

#[sqlx::test]
async fn bad_format_and_bad_offset_are_rejected(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/events/ingest?format=nonsense",
        Some(&token),
        Some("x".to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/events/ingest?format=json&utc_offset=banana",
        Some(&token),
        Some("x".to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn unknown_asset_is_not_found(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let uri = format!("/api/v1/events/ingest?format=json&asset_id={}", Uuid::nil());
    let line = r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout"}"#;

    let (status, _) = request(&app, "POST", &uri, Some(&token), Some(line.to_string())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, list) = request(&app, "GET", "/api/v1/events", Some(&token), None).await;
    assert!(list.as_array().unwrap().is_empty());
}

#[sqlx::test]
async fn invalid_filters_are_rejected(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;

    let (status, _) = request(
        &app,
        "GET",
        "/api/v1/events?event_type=nonsense",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(
        &app,
        "GET",
        "/api/v1/events?source_ip=999.9.9.9",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn oversized_body_is_rejected(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let too_big = "a".repeat(2 * 1024 * 1024 + 10);

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/events/ingest?format=app-log",
        Some(&token),
        Some(too_big),
    )
    .await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}