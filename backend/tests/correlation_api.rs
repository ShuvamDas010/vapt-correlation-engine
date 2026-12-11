use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{
    auth::token::create_token,
    config::Config,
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

async fn token(pool: &PgPool, name: &str, role: &str) -> String {
    let user = users::create(pool, name, "stored-hash-value", role).await.unwrap();
    create_token(SECRET, user.id, role).unwrap()
}

async fn make_asset(pool: &PgPool) -> Asset {
    let input = NewAsset {
        name: "Kali VM".to_string(),
        ip_address: "192.168.0.238".to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

/// 6 galat logins, 10 second ke fark se, ek hi private address se.
async fn seed_failures(pool: &PgPool) {
    let first = Utc::now() - Duration::minutes(30);
    for i in 0..6 {
        let event = NewEvent {
            event_time: first + Duration::seconds(i * 10),
            source: "linux-auth".to_string(),
            host: None,
            asset_id: None,
            source_ip: Some("10.0.0.9".to_string()),
            destination_ip: None,
            username: Some("root".to_string()),
            event_type: "auth_failure".to_string(),
            severity: "low".to_string(),
            description: "Failed SSH password login for user 'root' from 10.0.0.9".to_string(),
            raw_event: format!("seed failure #{}", i),
        };
        events::insert(pool, event).await.unwrap();
    }
}

async fn request(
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
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    (status, json)
}

#[sqlx::test]
async fn all_these_endpoints_need_login(pool: PgPool) {
    let app = app(pool);
    let id = Uuid::nil();

    for (method, uri) in [
        ("GET", "/api/v1/incidents".to_string()),
        ("GET", format!("/api/v1/incidents/{}", id)),
        ("PATCH", format!("/api/v1/incidents/{}", id)),
        ("GET", "/api/v1/rules".to_string()),
        ("PATCH", format!("/api/v1/rules/{}", id)),
        ("POST", "/api/v1/correlation/run".to_string()),
        ("GET", "/api/v1/summary".to_string()),
    ] {
        let body = if method == "PATCH" {
            Some(json!({ "status": "resolved" }))
        } else {
            None
        };
        let (status, _) = request(&app, method, &uri, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{} {}", method, uri);
    }
}

#[sqlx::test]
async fn run_then_list_and_open_one_incident(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    seed_failures(&pool).await;
    let app = app(pool.clone());
    let token = token(&pool, "operator", "analyst").await;

    let (status, report) = request(&app, "POST", "/api/v1/correlation/run", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["rules_run"], 3);
    assert_eq!(report["incidents_created"], 1);

    let (status, list) = request(&app, "GET", "/api/v1/incidents", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["rule_key"], "ssh-bruteforce-attempt");
    assert_eq!(list[0]["severity"], "medium");
    assert_eq!(list[0]["risk_score"], 45);
    assert_eq!(list[0]["status"], "open");

    let id = list[0]["id"].as_str().unwrap().to_string();
    let (status, detail) = request(
        &app,
        "GET",
        &format!("/api/v1/incidents/{}", id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["id"], id.as_str());
    assert_eq!(detail["evidence"].as_array().unwrap().len(), 6);
    assert!(detail["explanation"].as_str().unwrap().contains("password guessing"));

    let (_, open) = request(&app, "GET", "/api/v1/incidents?status=open", Some(&token), None).await;
    assert_eq!(open.as_array().unwrap().len(), 1);
    let (_, resolved) =
        request(&app, "GET", "/api/v1/incidents?status=resolved", Some(&token), None).await;
    assert!(resolved.as_array().unwrap().is_empty());
    let (status, _) =
        request(&app, "GET", "/api/v1/incidents?status=nonsense", Some(&token), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(
        &app,
        "GET",
        &format!("/api/v1/incidents/{}", Uuid::nil()),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn incident_status_can_be_changed(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    seed_failures(&pool).await;
    let app = app(pool.clone());
    let token = token(&pool, "operator", "analyst").await;
    request(&app, "POST", "/api/v1/correlation/run", Some(&token), None).await;
    let (_, list) = request(&app, "GET", "/api/v1/incidents", Some(&token), None).await;
    let uri = format!("/api/v1/incidents/{}", list[0]["id"].as_str().unwrap());

    let (status, changed) = request(
        &app,
        "PATCH",
        &uri,
        Some(&token),
        Some(json!({ "status": "investigating" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["status"], "investigating");

    let (status, changed) = request(
        &app,
        "PATCH",
        &uri,
        Some(&token),
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["status"], "resolved");

    let (status, _) = request(
        &app,
        "PATCH",
        &uri,
        Some(&token),
        Some(json!({ "status": "closed" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(
        &app,
        "PATCH",
        &format!("/api/v1/incidents/{}", Uuid::nil()),
        Some(&token),
        Some(json!({ "status": "resolved" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn rules_can_be_listed_by_anyone_but_changed_only_by_an_admin(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let app = app(pool.clone());
    let analyst = token(&pool, "analyst1", "analyst").await;
    let admin = token(&pool, "admin1", "admin").await;

    let (status, list) = request(&app, "GET", "/api/v1/rules", Some(&analyst), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 3);
    let id = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule_key"] == "ssh-bruteforce-attempt")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let uri = format!("/api/v1/rules/{}", id);

    let (status, _) = request(&app, "PATCH", &uri, Some(&analyst), Some(json!({ "threshold": 8 }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, changed) =
        request(&app, "PATCH", &uri, Some(&admin), Some(json!({ "threshold": 8 }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["threshold"], 8);
    assert_eq!(changed["window_minutes"], 10);

    let (status, _) = request(&app, "PATCH", &uri, Some(&admin), Some(json!({ "threshold": 1 }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(&app, "PATCH", &uri, Some(&admin), Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = request(
        &app,
        "PATCH",
        &format!("/api/v1/rules/{}", Uuid::nil()),
        Some(&admin),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn lookback_hours_must_be_in_range(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool, "operator", "analyst").await;

    for bad in ["0", "99999", "-5"] {
        let (status, _) = request(
            &app,
            "POST",
            &format!("/api/v1/correlation/run?lookback_hours={}", bad),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "lookback_hours={}", bad);
    }

    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/correlation/run?lookback_hours=24",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test]
async fn summary_counts_the_main_things(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let asset = make_asset(&pool).await;
    findings::upsert(
        &pool,
        &NewFinding {
            asset_id: asset.id,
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
    seed_failures(&pool).await;
    let app = app(pool.clone());
    let token = token(&pool, "operator", "analyst").await;
    request(&app, "POST", "/api/v1/correlation/run", Some(&token), None).await;

    let (status, summary) = request(&app, "GET", "/api/v1/summary", Some(&token), None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["assets"], 1);
    assert_eq!(summary["scans"], 0);
    assert_eq!(summary["events"], 6);
    assert_eq!(summary["open_findings"], 1);
    assert_eq!(summary["active_incidents"], 1);
    assert_eq!(summary["open_findings_by_severity"]["low"], 1);
    assert_eq!(summary["active_incidents_by_severity"]["medium"], 1);
}