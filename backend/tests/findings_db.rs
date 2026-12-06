use backend::database::{assets, findings, scans};
use backend::error::AppError;
use backend::models::asset::{Asset, NewAsset};
use backend::models::finding::{NewFinding, SOURCE_EXPOSURE_RULES};
use sqlx::PgPool;
use uuid::Uuid;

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

async fn new_scan(pool: &PgPool, asset_id: Uuid) -> Uuid {
    scans::create_for_asset(pool, asset_id, None).await.unwrap().id
}

fn rule_finding(
    asset_id: Uuid,
    scan_id: Option<Uuid>,
    rule_id: &str,
    port: u16,
    severity: &str,
) -> NewFinding {
    NewFinding {
        asset_id,
        scan_id,
        source: SOURCE_EXPOSURE_RULES.to_string(),
        rule_id: rule_id.to_string(),
        title: format!("Exposed service on port {}", port),
        description: "A network service is reachable from the scanning host.".to_string(),
        severity: severity.to_string(),
        cvss_score: None,
        cve_id: None,
        certainty: "potential".to_string(),
        port: Some(port),
        protocol: Some("tcp".to_string()),
        evidence: format!("{}/tcp was open in the scan", port),
        remediation: "Close the port or restrict access with a firewall.".to_string(),
    }
}

#[sqlx::test]
async fn upsert_creates_a_finding(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let scan = new_scan(&pool, asset.id).await;

    let finding = findings::upsert(
        &pool,
        &rule_finding(asset.id, Some(scan), "EXPOSED-TELNET", 23, "high"),
    )
    .await
    .unwrap();

    assert_eq!(finding.asset_id, asset.id);
    assert_eq!(finding.rule_id, "EXPOSED-TELNET");
    assert_eq!(finding.severity, "high");
    assert_eq!(finding.certainty, "potential");
    assert_eq!(finding.status, "open");
    assert_eq!(finding.port, 23);
    assert_eq!(finding.protocol, "tcp");
    assert_eq!(finding.first_scan_id, Some(scan));
    assert_eq!(finding.last_scan_id, Some(scan));
    assert!(finding.cve_id.is_none());
    assert!(finding.cvss_score.is_none());
}

#[sqlx::test]
async fn same_finding_twice_is_deduplicated(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let first_scan = new_scan(&pool, asset.id).await;
    let second_scan = new_scan(&pool, asset.id).await;

    let first = findings::upsert(
        &pool,
        &rule_finding(asset.id, Some(first_scan), "EXPOSED-TELNET", 23, "high"),
    )
    .await
    .unwrap();
    let second = findings::upsert(
        &pool,
        &rule_finding(asset.id, Some(second_scan), "EXPOSED-TELNET", 23, "high"),
    )
    .await
    .unwrap();

    assert_eq!(first.id, second.id);
    assert_eq!(second.first_scan_id, Some(first_scan));
    assert_eq!(second.last_scan_id, Some(second_scan));
    assert!(second.last_seen_at >= first.last_seen_at);
    assert_eq!(findings::list(&pool, Some(asset.id), None).await.unwrap().len(), 1);
}

#[sqlx::test]
async fn resolved_finding_reopens_when_seen_again(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let input = rule_finding(asset.id, None, "EXPOSED-TELNET", 23, "high");

    let created = findings::upsert(&pool, &input).await.unwrap();
    let resolved = findings::set_status(&pool, created.id, "resolved").await.unwrap();
    assert_eq!(resolved.status, "resolved");

    let again = findings::upsert(&pool, &input).await.unwrap();

    assert_eq!(again.id, created.id);
    assert_eq!(again.status, "open");
}

#[sqlx::test]
async fn accepted_finding_stays_accepted(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let input = rule_finding(asset.id, None, "EXPOSED-TELNET", 23, "high");

    let created = findings::upsert(&pool, &input).await.unwrap();
    findings::set_status(&pool, created.id, "accepted").await.unwrap();

    let again = findings::upsert(&pool, &input).await.unwrap();

    assert_eq!(again.status, "accepted");
}

#[sqlx::test]
async fn different_ports_are_different_findings(pool: PgPool) {
    let asset = make_asset(&pool).await;

    findings::upsert(&pool, &rule_finding(asset.id, None, "EXPOSED-FTP", 21, "medium"))
        .await
        .unwrap();
    findings::upsert(&pool, &rule_finding(asset.id, None, "EXPOSED-FTP", 2121, "medium"))
        .await
        .unwrap();

    assert_eq!(findings::list(&pool, Some(asset.id), None).await.unwrap().len(), 2);
}

#[sqlx::test]
async fn list_sorts_by_severity_and_filters_by_status(pool: PgPool) {
    let asset = make_asset(&pool).await;

    let low = findings::upsert(&pool, &rule_finding(asset.id, None, "LOW-ONE", 8000, "low"))
        .await
        .unwrap();
    findings::upsert(&pool, &rule_finding(asset.id, None, "HIGH-ONE", 23, "high"))
        .await
        .unwrap();
    findings::upsert(&pool, &rule_finding(asset.id, None, "MED-ONE", 21, "medium"))
        .await
        .unwrap();

    let all = findings::list(&pool, None, None).await.unwrap();
    let order: Vec<&str> = all.iter().map(|f| f.severity.as_str()).collect();
    assert_eq!(order, vec!["high", "medium", "low"]);

    findings::set_status(&pool, low.id, "resolved").await.unwrap();

    let open = findings::list(&pool, None, Some("open")).await.unwrap();
    assert_eq!(open.len(), 2);
    let resolved = findings::list(&pool, None, Some("resolved")).await.unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].id, low.id);

    assert!(matches!(
        findings::list(&pool, None, Some("deleted")).await,
        Err(AppError::Validation(_))
    ));
}

#[sqlx::test]
async fn rule_finding_with_a_cve_is_rejected_before_the_database(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let mut input = rule_finding(asset.id, None, "EXPOSED-TELNET", 23, "high");
    input.cve_id = Some("CVE-2021-44228".to_string());

    let result = findings::upsert(&pool, &input).await;

    assert!(matches!(result, Err(AppError::Validation(_))));
    assert!(findings::list(&pool, None, None).await.unwrap().is_empty());
}

#[sqlx::test]
async fn finding_for_an_unknown_asset_is_not_found(pool: PgPool) {
    let input = rule_finding(Uuid::nil(), None, "EXPOSED-TELNET", 23, "high");

    let result = findings::upsert(&pool, &input).await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
}

#[sqlx::test]
async fn deleting_an_asset_removes_its_findings(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let created = findings::upsert(
        &pool,
        &rule_finding(asset.id, None, "EXPOSED-TELNET", 23, "high"),
    )
    .await
    .unwrap();

    assets::delete(&pool, asset.id).await.unwrap();

    assert!(matches!(
        findings::get(&pool, created.id).await,
        Err(AppError::NotFound(_))
    ));
}

#[sqlx::test]
async fn set_status_rejects_unknown_values_and_unknown_ids(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let created = findings::upsert(
        &pool,
        &rule_finding(asset.id, None, "EXPOSED-TELNET", 23, "high"),
    )
    .await
    .unwrap();

    assert!(matches!(
        findings::set_status(&pool, created.id, "deleted").await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        findings::set_status(&pool, Uuid::nil(), "resolved").await,
        Err(AppError::NotFound(_))
    ));
}