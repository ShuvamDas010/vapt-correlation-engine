use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use backend::{
    analysis::service::analyze_scan,
    auth::token::create_token,
    config::Config,
    database::{assets, findings, scans, users},
    models::asset::{Asset, NewAsset},
    routes::build_router,
    scanner::parser::parse_nmap_xml,
    state::AppState,
};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "test-secret-for-automated-tests-only-0000";

const REPORT: &str = r#"<nmaprun version="7.80"><host><status state="up" reason="syn-ack"/><address addr="192.168.0.50" addrtype="ipv4"/><ports>
<extraports state="filtered" count="98"/>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="table" conf="3"/></port>
<port protocol="tcp" portid="8000"><state state="open"/><service name="http" product="SimpleHTTPServer" version="0.6" method="probed" conf="10"/></port>
</ports></host></nmaprun>"#;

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

async fn make_asset(pool: &PgPool, name: &str, ip: &str, criticality: &str) -> Asset {
    let input = NewAsset {
        name: name.to_string(),
        ip_address: ip.to_string(),
        hostname: None,
        criticality: Some(criticality.to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

/// Asset (IP 192.168.0.50) par ek khatam hua scan, aur uski analysis.
async fn scanned_and_analyzed(pool: &PgPool, asset_id: Uuid) {
    let scan = scans::create_for_asset(pool, asset_id, None).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();
    scans::complete(pool, scan.id, &report).await.unwrap();
    analyze_scan(pool, scan.id).await.unwrap();
}

async fn get(app: &Router, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::builder().uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {}", token));
    }

    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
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
async fn risk_endpoints_need_login(pool: PgPool) {
    let app = app(pool);

    let (status, _) = get(&app, "/api/v1/risk", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = get(&app, &format!("/api/v1/risk/{}", Uuid::nil()), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn unknown_asset_risk_is_not_found(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;

    let (status, _) = get(&app, &format!("/api/v1/risk/{}", Uuid::nil()), Some(&token)).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn asset_without_findings_has_zero_risk(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let asset = make_asset(&pool, "Quiet", "192.168.0.51", "critical").await;

    let (status, risk) = get(&app, &format!("/api/v1/risk/{}", asset.id), Some(&token)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(risk["score"], 0);
    assert_eq!(risk["rating"], "none");
    assert_eq!(risk["open_findings"], 0);
}

#[sqlx::test]
async fn risk_follows_open_findings_and_criticality(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let asset = make_asset(&pool, "Kali", "192.168.0.50", "high").await;
    scanned_and_analyzed(&pool, asset.id).await;
    let uri = format!("/api/v1/risk/{}", asset.id);

    // Telnet (high, potential) = 25 x 0.6 = 15, http (low, potential) = 3 x 0.6 = 1.8,
    // jod 16.8, asset "high" x 1.25 = 21.
    let (status, risk) = get(&app, &uri, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(risk["score"], 21);
    assert_eq!(risk["rating"], "medium");
    assert_eq!(risk["open_findings"], 2);
    assert_eq!(risk["contributions"][0]["rule_id"], "EXPOSED-TELNET");
    assert!(risk["explanation"].as_str().unwrap().contains("21/100"));

    // Telnet resolve karo: sirf http bacha, 1.8 x 1.25 = 2.25 -> 2.
    let telnet = findings::list(&pool, Some(asset.id), None)
        .await
        .unwrap()
        .into_iter()
        .find(|f| f.rule_id == "EXPOSED-TELNET")
        .unwrap();
    findings::set_status(&pool, telnet.id, "resolved").await.unwrap();

    let (_, risk) = get(&app, &uri, Some(&token)).await;
    assert_eq!(risk["score"], 2);
    assert_eq!(risk["rating"], "low");
    assert_eq!(risk["open_findings"], 1);
}

#[sqlx::test]
async fn risk_list_puts_the_riskiest_asset_first(pool: PgPool) {
    let app = app(pool.clone());
    let token = token(&pool).await;
    let quiet = make_asset(&pool, "Quiet", "192.168.0.51", "critical").await;
    let busy = make_asset(&pool, "Busy", "192.168.0.50", "medium").await;
    scanned_and_analyzed(&pool, busy.id).await;

    let (status, list) = get(&app, "/api/v1/risk", Some(&token)).await;

    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["asset_id"], busy.id.to_string().as_str());
    assert_eq!(list[1]["asset_id"], quiet.id.to_string().as_str());
    assert!(list[0]["score"].as_u64().unwrap() > list[1]["score"].as_u64().unwrap());
}