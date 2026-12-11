use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use backend::{
    auth::token::create_token,
    config::Config,
    correlation::service::run,
    database::{assets, events, findings, rules, users},
    models::asset::{Asset, NewAsset},
    models::event::NewEvent,
    models::finding::{NewFinding, SOURCE_EXPOSURE_RULES},
    routes::build_router,
    state::AppState,
};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "test-secret-for-automated-tests-only-0000";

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

async fn make_asset(pool: &PgPool, name: &str) -> Asset {
    let input = NewAsset {
        name: name.to_string(),
        ip_address: "192.168.0.238".to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

async fn add_finding(pool: &PgPool, asset_id: Uuid) {
    findings::upsert(
        pool,
        &NewFinding {
            asset_id,
            scan_id: None,
            source: SOURCE_EXPOSURE_RULES.to_string(),
            rule_id: "UNENCRYPTED-HTTP".to_string(),
            title: "Web service without encryption".to_string(),
            description: "A web service answering over plain HTTP.".to_string(),
            severity: "low".to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: "potential".to_string(),
            port: Some(8000),
            protocol: Some("tcp".to_string()),
            evidence: "8000/tcp was open".to_string(),
            remediation: "Serve the site over HTTPS.".to_string(),
        },
    )
    .await
    .unwrap();
}

/// 6 galat logins is asset se jude hue, ek private address se.
async fn add_failures(pool: &PgPool, asset_id: Uuid) {
    let first = Utc::now() - Duration::minutes(30);
    for i in 0..6 {
        let event = NewEvent {
            event_time: first + Duration::seconds(i * 10),
            source: "linux-auth".to_string(),
            host: None,
            asset_id: Some(asset_id),
            source_ip: Some("10.0.0.9".to_string()),
            destination_ip: None,
            username: Some("root".to_string()),
            event_type: "auth_failure".to_string(),
            severity: "low".to_string(),
            description: "Failed SSH password login for user 'root' from 10.0.0.9".to_string(),
            raw_event: format!("report seed failure #{}", i),
        };
        events::insert(pool, event).await.unwrap();
    }
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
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
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes().to_vec();

    (status, headers, bytes)
}

fn as_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

#[sqlx::test]
async fn report_endpoints_need_login(pool: PgPool) {
    let app = app(pool);
    let id = Uuid::nil();

    for (method, uri) in [
        ("POST", "/api/v1/reports".to_string()),
        ("GET", "/api/v1/reports".to_string()),
        ("GET", format!("/api/v1/reports/{}", id)),
        ("GET", format!("/api/v1/reports/{}/html", id)),
    ] {
        let body = if method == "POST" {
            Some(json!({ "asset_id": id }))
        } else {
            None
        };
        let (status, _, _) = send(&app, method, &uri, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{} {}", method, uri);
    }
}

#[sqlx::test]
async fn generate_list_and_read_a_report(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let asset = make_asset(&pool, "Kali VM").await;
    add_finding(&pool, asset.id).await;
    add_failures(&pool, asset.id).await;
    run(&pool, Utc::now(), Duration::hours(24)).await.unwrap();
    let app = app(pool.clone());
    let token = token(&pool).await;

    let (status, _, bytes) = send(
        &app,
        "POST",
        "/api/v1/reports",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let meta = as_json(&bytes);
    assert_eq!(meta["asset_id"], asset.id.to_string().as_str());
    assert_eq!(meta["open_findings"], 1);
    assert_eq!(meta["incident_count"], 2);
    assert!(meta["title"].as_str().unwrap().contains("Kali VM"));
    assert!(meta.get("html").is_none());
    let id = meta["id"].as_str().unwrap().to_string();

    let (status, _, bytes) = send(&app, "GET", "/api/v1/reports", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&bytes).as_array().unwrap().len(), 1);

    let (status, _, bytes) = send(
        &app,
        "GET",
        &format!("/api/v1/reports/{}", id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&bytes)["id"], id.as_str());

    let (status, headers, bytes) = send(
        &app,
        "GET",
        &format!("/api/v1/reports/{}/html", id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = String::from_utf8(bytes).unwrap();
    assert!(page.starts_with("<!DOCTYPE html>"));
    assert!(page.contains("Security assessment: Kali VM"));
    assert!(page.contains("Repeated failed logins from 10.0.0.9"));
    assert!(page.contains("Suspicious activity against Kali VM"));
    assert!(page.contains("Serve the site over HTTPS."));
    assert!(headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/html"));
    assert!(headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

#[sqlx::test]
async fn unknown_asset_and_unknown_report_are_not_found(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;

    let (status, _, _) = send(
        &app,
        "POST",
        "/api/v1/reports",
        Some(&token),
        Some(json!({ "asset_id": Uuid::nil() })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for uri in [
        format!("/api/v1/reports/{}", Uuid::nil()),
        format!("/api/v1/reports/{}/html", Uuid::nil()),
    ] {
        let (status, _, _) = send(&app, "GET", &uri, Some(&token), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{}", uri);
    }
}

#[sqlx::test]
async fn untrusted_asset_names_are_escaped_in_the_report(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let asset = make_asset(&pool, "<script>alert(1)</script>").await;

    let (_, _, bytes) = send(
        &app,
        "POST",
        "/api/v1/reports",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    let id = as_json(&bytes)["id"].as_str().unwrap().to_string();
    let (_, _, bytes) = send(
        &app,
        "GET",
        &format!("/api/v1/reports/{}/html", id),
        Some(&token),
        None,
    )
    .await;
    let page = String::from_utf8(bytes).unwrap();

    assert!(!page.contains("<script"));
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[sqlx::test]
async fn deleting_an_asset_keeps_its_reports(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let asset = make_asset(&pool, "Kali VM").await;
    let (_, _, bytes) = send(
        &app,
        "POST",
        "/api/v1/reports",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    let id = as_json(&bytes)["id"].as_str().unwrap().to_string();

    assets::delete(&pool, asset.id).await.unwrap();

    let (status, _, bytes) = send(
        &app,
        "GET",
        &format!("/api/v1/reports/{}", id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(as_json(&bytes)["asset_id"].is_null());
}