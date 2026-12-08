use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{
    auth::token::create_token,
    config::Config,
    database::{assets, scans, users},
    models::asset::{Asset, NewAsset},
    routes::build_router,
    scanner::nmap::NmapRunner,
    scanner::parser::parse_nmap_xml,
    state::AppState,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "test-secret-for-automated-tests-only-0000";

const REPORT: &str = r#"<nmaprun version="7.80"><host><status state="up" reason="syn-ack"/><address addr="192.168.0.50" addrtype="ipv4"/><ports>
<extraports state="filtered" count="98"/>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="table" conf="3"/></port>
<port protocol="tcp" portid="8000"><state state="open"/><service name="http" product="SimpleHTTPServer" version="0.6" method="probed" conf="10"/></port>
</ports></host></nmaprun>"#;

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
async fn token_for(pool: &PgPool, username: &str, role: &str) -> String {
    let user = users::create(pool, username, "stored-hash-value", role)
        .await
        .unwrap();
    create_token(SECRET, user.id, role).unwrap()
}

async fn make_asset(pool: &PgPool) -> Asset {
    let input = NewAsset {
        name: "Kali".to_string(),
        ip_address: "192.168.0.50".to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

/// Ek scan jo `REPORT` ke nateeje ke saath khatam ho chuka hai.
async fn completed_scan(pool: &PgPool, asset_id: Uuid) -> Uuid {
    let scan = scans::create_for_asset(pool, asset_id, None).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();
    scans::complete(pool, scan.id, &report).await.unwrap();
    scan.id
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

#[sqlx::test]
async fn findings_endpoints_need_login(pool: PgPool) {
    let app = app_with(pool, None);
    let finding_uri = format!("/api/v1/findings/{}", Uuid::nil());
    let analyze_uri = format!("/api/v1/scans/{}/analyze", Uuid::nil());

    let (status, _) = send(&app, "GET", "/api/v1/findings", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(&app, "GET", &finding_uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &app,
        "PATCH",
        &finding_uri,
        None,
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(&app, "POST", &analyze_uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn analyze_endpoint_creates_findings_for_a_completed_scan(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = token_for(&pool, "operator", "analyst").await;
    let asset = make_asset(&pool).await;
    let scan_id = completed_scan(&pool, asset.id).await;

    let uri = format!("/api/v1/scans/{}/analyze", scan_id);
    let (status, saved) = send(&app, "POST", &uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved.as_array().unwrap().len(), 2);

    let list_uri = format!("/api/v1/findings?asset_id={}", asset.id);
    let (status, list) = send(&app, "GET", &list_uri, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["rule_id"], "EXPOSED-TELNET");
    assert_eq!(list[0]["severity"], "high");
    assert_eq!(list[0]["certainty"], "potential");
    assert!(list[0]["cve_id"].is_null());
    assert!(list[0]["cvss_score"].is_null());

    let (_, resolved) = send(
        &app,
        "GET",
        "/api/v1/findings?status=resolved",
        Some(&token),
        None,
    )
    .await;
    assert!(resolved.as_array().unwrap().is_empty());
}

#[sqlx::test]
async fn analyze_endpoint_rejects_a_scan_that_is_not_completed(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = token_for(&pool, "operator", "analyst").await;
    let asset = make_asset(&pool).await;
    let pending = scans::create_for_asset(&pool, asset.id, None).await.unwrap();

    let uri = format!("/api/v1/scans/{}/analyze", pending.id);
    let (status, _) = send(&app, "POST", &uri, Some(&token), None).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn get_one_finding_and_unknown_id(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = token_for(&pool, "operator", "analyst").await;
    let asset = make_asset(&pool).await;
    let scan_id = completed_scan(&pool, asset.id).await;
    let analyze = format!("/api/v1/scans/{}/analyze", scan_id);
    let (_, saved) = send(&app, "POST", &analyze, Some(&token), None).await;
    let id = saved[0]["id"].as_str().unwrap().to_string();

    let (status, one) = send(
        &app,
        "GET",
        &format!("/api/v1/findings/{}", id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one["id"], id.as_str());

    let (status, _) = send(
        &app,
        "GET",
        &format!("/api/v1/findings/{}", Uuid::nil()),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn analyst_can_resolve_but_only_admin_can_accept(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let analyst = token_for(&pool, "analyst1", "analyst").await;
    let admin = token_for(&pool, "admin1", "admin").await;
    let asset = make_asset(&pool).await;
    let scan_id = completed_scan(&pool, asset.id).await;
    let analyze = format!("/api/v1/scans/{}/analyze", scan_id);
    let (_, saved) = send(&app, "POST", &analyze, Some(&analyst), None).await;
    let uri = format!("/api/v1/findings/{}", saved[0]["id"].as_str().unwrap());

    let (status, resolved) = send(
        &app,
        "PATCH",
        &uri,
        Some(&analyst),
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resolved["status"], "resolved");

    let (status, _) = send(
        &app,
        "PATCH",
        &uri,
        Some(&analyst),
        Some(json!({ "status": "accepted" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, accepted) = send(
        &app,
        "PATCH",
        &uri,
        Some(&admin),
        Some(json!({ "status": "accepted" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(accepted["status"], "accepted");
}

#[sqlx::test]
async fn unknown_status_values_are_rejected(pool: PgPool) {
    let app = app_with(pool.clone(), None);
    let token = token_for(&pool, "operator", "analyst").await;
    let asset = make_asset(&pool).await;
    let scan_id = completed_scan(&pool, asset.id).await;
    let analyze = format!("/api/v1/scans/{}/analyze", scan_id);
    let (_, saved) = send(&app, "POST", &analyze, Some(&token), None).await;
    let uri = format!("/api/v1/findings/{}", saved[0]["id"].as_str().unwrap());

    let (status, _) = send(
        &app,
        "PATCH",
        &uri,
        Some(&token),
        Some(json!({ "status": "deleted" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send(
        &app,
        "GET",
        "/api/v1/findings?status=deleted",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Nakli Nmap (ek .cmd script jo saved XML chhapti hai) se poora raasta:
/// scan, parse, save, aur phir apne aap findings.
#[cfg(windows)]
#[sqlx::test]
async fn background_scan_creates_findings_automatically(pool: PgPool) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap();
    let xml_path = dir.join("fake-nmap-findings.xml");
    let script_path = dir.join("fake-nmap-findings.cmd");
    std::fs::write(&xml_path, REPORT).unwrap();
    std::fs::write(
        &script_path,
        format!("@echo off\r\ntype \"{}\"\r\n", xml_path.display()),
    )
    .unwrap();

    let runner = NmapRunner::new(script_path, Duration::from_secs(30));
    let app = app_with(pool.clone(), Some(runner));
    let token = token_for(&pool, "operator", "analyst").await;
    let asset = make_asset(&pool).await;

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/scans",
        Some(&token),
        Some(json!({ "asset_id": asset.id })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Scan `completed` pehle hota hai, aur findings uske turant baad banti hain.
    let uri = format!("/api/v1/findings?asset_id={}", asset.id);
    let mut found = Vec::new();
    for _ in 0..80 {
        let (status, list) = send(&app, "GET", &uri, Some(&token), None).await;
        assert_eq!(status, StatusCode::OK);
        found = list.as_array().unwrap().clone();
        if found.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    assert_eq!(found.len(), 2, "findings did not appear in time");
    assert_eq!(found[0]["rule_id"], "EXPOSED-TELNET");
    assert_eq!(found[1]["rule_id"], "UNENCRYPTED-HTTP");
}