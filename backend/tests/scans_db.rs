use backend::database::{assets, scans, users};
use backend::error::AppError;
use backend::models::asset::NewAsset;
use backend::scanner::parser::parse_nmap_xml;
use sqlx::PgPool;
use uuid::Uuid;

const KALI_IP: &str = "192.168.56.101";

const REPORT: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -sV" start="1" version="7.80">
<host><status state="up" reason="syn-ack"/>
<address addr="192.168.56.101" addrtype="ipv4"/>
<ports>
<extraports state="filtered" count="96"><extrareasons reason="no-responses" count="96"/></extraports>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" method="table" conf="3"/></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6" extrainfo="protocol 2.0" method="probed" conf="10"/></port>
</ports>
</host>
<runstats><finished elapsed="12.5" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"##;

fn new_asset(name: &str, ip: &str) -> NewAsset {
    NewAsset {
        name: name.to_string(),
        ip_address: ip.to_string(),
        hostname: None,
        criticality: Some("medium".to_string()),
        description: None,
    }
}

#[sqlx::test]
async fn creating_a_scan_uses_the_assets_ip_and_starts_pending(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let user = users::create(&pool, "operator", "hash-value", "analyst")
        .await
        .unwrap();

    let scan = scans::create_for_asset(&pool, asset.id, Some(user.id))
        .await
        .unwrap();

    assert_eq!(scan.asset_id, asset.id);
    assert_eq!(scan.target_ip, KALI_IP);
    assert_eq!(scan.status, "pending");
    assert_eq!(scan.requested_by, Some(user.id));
    assert!(scan.started_at.is_none());
    assert!(scan.finished_at.is_none());
}

#[sqlx::test]
async fn scan_for_a_public_ip_asset_is_forbidden(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Public", "8.8.8.8"))
        .await
        .unwrap();

    let result = scans::create_for_asset(&pool, asset.id, None).await;

    assert!(matches!(result, Err(AppError::Forbidden(_))));
    assert!(scans::list(&pool, 10).await.unwrap().is_empty());
}

#[sqlx::test]
async fn scan_for_an_unknown_asset_is_not_found(pool: PgPool) {
    let result = scans::create_for_asset(&pool, Uuid::nil(), None).await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
}

#[sqlx::test]
async fn completing_a_scan_stores_ports_and_summary(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    scans::mark_running(&pool, scan.id).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();

    let done = scans::complete(&pool, scan.id, &report).await.unwrap();

    assert_eq!(done.status, "completed");
    assert_eq!(done.host_state.as_deref(), Some("up"));
    assert_eq!(done.nmap_version.as_deref(), Some("7.80"));
    assert_eq!(done.elapsed_seconds, Some(12.5));
    assert_eq!(done.ports_not_shown, 96);
    assert_eq!(done.not_shown_state.as_deref(), Some("filtered"));
    assert!(done.started_at.is_some());
    assert!(done.finished_at.is_some());

    let ports = scans::ports(&pool, scan.id).await.unwrap();
    assert_eq!(ports.len(), 2);

    // Port number ke hisaab se: pehle 22, phir 445.
    assert_eq!(ports[0].port, 22);
    assert_eq!(ports[0].product.as_deref(), Some("OpenSSH"));
    assert_eq!(ports[0].detection_method.as_deref(), Some("probed"));
    assert_eq!(ports[0].confidence, Some(10));

    assert_eq!(ports[1].port, 445);
    assert_eq!(ports[1].detection_method.as_deref(), Some("table"));
    assert_eq!(ports[1].confidence, Some(3));
}

#[sqlx::test]
async fn report_without_the_host_marks_it_down(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Quiet", "10.0.0.5")).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let report = parse_nmap_xml(
        r#"<nmaprun version="7.80"><runstats><finished elapsed="3.0" exit="success"/></runstats></nmaprun>"#,
    )
    .unwrap();

    let done = scans::complete(&pool, scan.id, &report).await.unwrap();

    assert_eq!(done.status, "completed");
    assert_eq!(done.host_state.as_deref(), Some("down"));
    assert!(scans::ports(&pool, scan.id).await.unwrap().is_empty());
}

#[sqlx::test]
async fn failing_a_scan_records_the_message(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();

    let failed = scans::fail(&pool, scan.id, "scan timed out after 300 seconds")
        .await
        .unwrap();

    assert_eq!(failed.status, "failed");
    assert_eq!(
        failed.error_message.as_deref(),
        Some("scan timed out after 300 seconds")
    );
    assert!(failed.finished_at.is_some());
    assert!(scans::ports(&pool, scan.id).await.unwrap().is_empty());
}

#[sqlx::test]
async fn a_finished_scan_cannot_be_changed_again(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();
    scans::complete(&pool, scan.id, &report).await.unwrap();

    let again = scans::fail(&pool, scan.id, "too late").await;
    let running = scans::mark_running(&pool, scan.id).await;

    assert!(matches!(again, Err(AppError::Validation(_))));
    assert!(matches!(running, Err(AppError::Validation(_))));
    assert_eq!(scans::get(&pool, scan.id).await.unwrap().status, "completed");
}

#[sqlx::test]
async fn deleting_an_asset_removes_its_scans_and_ports(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();
    scans::complete(&pool, scan.id, &report).await.unwrap();

    assets::delete(&pool, asset.id).await.unwrap();

    assert!(matches!(
        scans::get(&pool, scan.id).await,
        Err(AppError::NotFound(_))
    ));
    assert!(scans::ports(&pool, scan.id).await.unwrap().is_empty());
}

#[sqlx::test]
async fn list_returns_newest_first_and_respects_the_limit(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let first = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let second = scans::create_for_asset(&pool, asset.id, None).await.unwrap();

    let all = scans::list(&pool, 10).await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, second.id);
    assert_eq!(all[1].id, first.id);

    let one = scans::list(&pool, 1).await.unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].id, second.id);
}

#[sqlx::test]
async fn stale_scans_are_failed_on_startup(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Kali", KALI_IP)).await.unwrap();
    let pending = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let running = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    scans::mark_running(&pool, running.id).await.unwrap();
    let finished = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let report = parse_nmap_xml(REPORT).unwrap();
    scans::complete(&pool, finished.id, &report).await.unwrap();

    let changed = scans::fail_stale(&pool).await.unwrap();

    assert_eq!(changed, 2);
    assert_eq!(scans::get(&pool, pending.id).await.unwrap().status, "failed");
    assert_eq!(scans::get(&pool, running.id).await.unwrap().status, "failed");
    assert_eq!(
        scans::get(&pool, finished.id).await.unwrap().status,
        "completed"
    );
}

#[sqlx::test]
async fn assumed_up_host_with_no_response_is_unknown(pool: PgPool) {
    let asset = assets::create(&pool, &new_asset("Quiet", "10.0.0.5")).await.unwrap();
    let scan = scans::create_for_asset(&pool, asset.id, None).await.unwrap();
    let report = parse_nmap_xml(
        r#"<nmaprun version="7.80"><host><status state="up" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/><ports><extraports state="filtered" count="100"/></ports></host></nmaprun>"#,
    )
    .unwrap();

    let done = scans::complete(&pool, scan.id, &report).await.unwrap();

    assert_eq!(done.host_state.as_deref(), Some("unknown"));
    assert_eq!(done.ports_not_shown, 100);
    assert_eq!(done.not_shown_state.as_deref(), Some("filtered"));
}