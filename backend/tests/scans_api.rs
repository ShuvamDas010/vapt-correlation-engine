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
    scanner::nmap::NmapRunner,
    state::AppState,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "test-secret-for-automated-tests-only-0000";

#[allow(dead_code)]
const REPORT: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -sV" start="1" version="7.80">
<host><status state="up" reason="syn-ack"/>
<address addr="192.168.56.101" addrtype="ipv4"/>
<ports>
<extraports state="filtered" count="96"><extrareasons reason="no-responses" count="96"/></extraports>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" method="table" conf="3"/></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6" method="probed" conf="10"/></port>
</ports>
</host>
<runstats><finished elapsed="12.5" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"##;

fn app_with(pool: PgPool, runner: Option<NmapRunner>) -> Router {
    let config = Config {
        app_name: "test-app".to_string(),
        host: "127.0.0.1".to_string(),
        port: 0,
        database_url: "unused".to_string(),
        jwt_secret: SECRET.to_string(),
        nmap_path: "unused".to_string(),
        scan_timeout_secs: 30,
    };

    let mut state = AppState::new(config, pool);
    if let Some(runner) = runner {
        state = state.with_scanner(runner);
    }
    build_router(state)
}

/// Ek user banata hai aur uska token deta hai (hashing ke bina, taaki test tez rahe).
async fn login_token(pool: &PgPool) -> String {
    let user = users::create(pool, "operator", "stored-hash-value", "analyst")
        .await
        .unwrap();
    create_token(SECRET, user.id, "analyst").unwrap()
}

async fn make_asset(pool: &PgPool, name: &str, ip: &str) -> Asset {
    let input = NewAsset {
        name: name.to_string(),
        ip_address: ip.to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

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

/// Scan ke `completed` ya `failed` hone tak intezaar karta hai.
async fn wait_for_finish(app: &Router, token: &str, scan_id: &str) -> Value {
    let uri = format!("/api/v1/scans/{}", scan_id);

    for _ in 0..80 {
        let (status, json) = send(app, "GET", &uri, Some(token), None).await;
        assert_eq!(status, StatusCode::OK);

        let state = json["status"].as_str().unwrap();
        if state == "completed" || state == "failed" {
            return json;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    panic!("scan did not finish in time");
}

#[sqlx::test]
async fn scan_endpoints_need_login(pool: PgPool) {
    let app = app_with(pool, None);

    let (status, _) = send(&app, "GET", "/api/v1/scans", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let uri = format!("/api/v1/scans/{}", Uuid::nil());
    let (status, _) = send(&app, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/scans",
        None,
        Some(json!({ "asset_id": Uuid::nil() })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn scan_of_a_public_ip_asset_is_forbidden(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = login_token(&pool).await;
    let asset = make_asset(&pool, "Public", "8.8.8.8").await;

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/scans",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, list) = send(&app, "GET", "/api/v1/scans", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list.as_array().unwrap().is_empty());
}

#[sqlx::test]
async fn scan_of_an_unknown_asset_is_not_found(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = login_token(&pool).await;

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/scans",
        Some(&token),
        Some(json!({ "asset_id": Uuid::nil() })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn unknown_scan_is_not_found(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = login_token(&pool).await;

    let uri = format!("/api/v1/scans/{}", Uuid::nil());
    let (status, _) = send(&app, "GET", &uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn scanner_that_cannot_start_marks_the_scan_failed(pool: PgPool) {
    let runner = NmapRunner::new("definitely-not-a-real-program-xyz", Duration::from_secs(10));
    let app = app_with(pool.clone(), Some(runner));
    let token = login_token(&pool).await;
    let asset = make_asset(&pool, "Kali", "192.168.56.101").await;

    let (status, started) = send(
        &app,
        "POST",
        "/api/v1/scans",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let id = started["id"].as_str().unwrap().to_string();
    let done = wait_for_finish(&app, &token, &id).await;

    assert_eq!(done["status"], "failed");
    assert_eq!(done["error_message"], "scanner could not be started");
    assert_eq!(done["ports"].as_array().unwrap().len(), 0);
}

/// Nakli Nmap (ek .cmd script jo saved XML chhapti hai) se poora raasta:
/// request, background scan, parse, aur database mein save.
#[cfg(windows)]
#[sqlx::test]
async fn scan_runs_in_background_and_stores_results(pool: PgPool) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap();
    let xml_path = dir.join("fake-nmap-report.xml");
    let script_path = dir.join("fake-nmap.cmd");
    std::fs::write(&xml_path, REPORT).unwrap();
    std::fs::write(
        &script_path,
        format!("@echo off\r\ntype \"{}\"\r\n", xml_path.display()),
    )
    .unwrap();

    let runner = NmapRunner::new(script_path, Duration::from_secs(30));
    let app = app_with(pool.clone(), Some(runner));
    let token = login_token(&pool).await;
    let asset = make_asset(&pool, "Kali", "192.168.56.101").await;

    let (status, started) = send(
        &app,
        "POST",
        "/api/v1/scans",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(started["status"], "pending");
    assert_eq!(started["target_ip"], "192.168.56.101");

    let id = started["id"].as_str().unwrap().to_string();
    let done = wait_for_finish(&app, &token, &id).await;

    assert_eq!(done["status"], "completed");
    assert_eq!(done["host_state"], "up");
    assert_eq!(done["ports_not_shown"], 96);
    assert_eq!(done["not_shown_state"], "filtered");

    let ports = done["ports"].as_array().unwrap();
    assert_eq!(ports.len(), 2);
    assert_eq!(ports[0]["port"], 22);
    assert_eq!(ports[0]["product"], "OpenSSH");
    assert_eq!(ports[1]["port"], 445);
    assert_eq!(ports[1]["detection_method"], "table");
}