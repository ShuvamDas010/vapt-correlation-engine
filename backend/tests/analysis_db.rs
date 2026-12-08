use backend::analysis::service::analyze_scan;
use backend::database::{assets, findings, scans};
use backend::error::AppError;
use backend::models::asset::{Asset, NewAsset};
use backend::models::scan::Scan;
use backend::scanner::parser::parse_nmap_xml;
use sqlx::PgPool;
use uuid::Uuid;

const REPORT: &str = r#"<nmaprun version="7.80"><host><status state="up" reason="syn-ack"/><address addr="192.168.0.50" addrtype="ipv4"/><ports>
<extraports state="filtered" count="97"/>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="table" conf="3"/></port>
<port protocol="tcp" portid="8000"><state state="open"/><service name="http" product="SimpleHTTPServer" version="0.6" method="probed" conf="10"/></port>
<port protocol="tcp" portid="21"><state state="closed"/><service name="ftp" method="table" conf="3"/></port>
</ports></host></nmaprun>"#;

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

/// Ek scan banata hai aur `xml` ke nateeje ke saath use khatam karta hai.
async fn completed_scan(pool: &PgPool, asset_id: Uuid, xml: &str) -> Scan {
    let scan = scans::create_for_asset(pool, asset_id, None).await.unwrap();
    let report = parse_nmap_xml(xml).unwrap();
    scans::complete(pool, scan.id, &report).await.unwrap()
}

#[sqlx::test]
async fn analysis_of_a_completed_scan_creates_findings(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let scan = completed_scan(&pool, asset.id, REPORT).await;

    let saved = analyze_scan(&pool, scan.id).await.unwrap();

    assert_eq!(saved.len(), 2);

    let all = findings::list(&pool, Some(asset.id), None).await.unwrap();
    // Sabse gambhir pehle: telnet (high), phir http (low).
    assert_eq!(all[0].rule_id, "EXPOSED-TELNET");
    assert_eq!(all[0].severity, "high");
    assert_eq!(all[0].certainty, "potential");
    assert_eq!(all[0].last_scan_id, Some(scan.id));
    assert!(all[0].evidence.contains("guess"));
    assert!(all[0].cve_id.is_none());

    assert_eq!(all[1].rule_id, "UNENCRYPTED-HTTP");
    assert_eq!(all[1].port, 8000);
    assert!(all[1].evidence.contains("SimpleHTTPServer 0.6"));
}

#[sqlx::test]
async fn analyzing_twice_does_not_duplicate(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let scan = completed_scan(&pool, asset.id, REPORT).await;

    analyze_scan(&pool, scan.id).await.unwrap();
    analyze_scan(&pool, scan.id).await.unwrap();

    assert_eq!(findings::list(&pool, Some(asset.id), None).await.unwrap().len(), 2);
}

#[sqlx::test]
async fn a_second_scan_refreshes_last_seen_but_keeps_the_first_scan(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let first = completed_scan(&pool, asset.id, REPORT).await;
    analyze_scan(&pool, first.id).await.unwrap();
    let before = findings::list(&pool, Some(asset.id), None).await.unwrap();

    let second = completed_scan(&pool, asset.id, REPORT).await;
    analyze_scan(&pool, second.id).await.unwrap();
    let after = findings::list(&pool, Some(asset.id), None).await.unwrap();

    assert_eq!(after.len(), 2);
    assert_eq!(after[0].id, before[0].id);
    assert_eq!(after[0].first_scan_id, Some(first.id));
    assert_eq!(after[0].last_scan_id, Some(second.id));
}

#[sqlx::test]
async fn a_scan_that_is_not_completed_is_rejected(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let pending = scans::create_for_asset(&pool, asset.id, None).await.unwrap();

    let result = analyze_scan(&pool, pending.id).await;

    assert!(matches!(result, Err(AppError::Validation(_))));
}

#[sqlx::test]
async fn a_host_that_is_not_up_creates_no_findings(pool: PgPool) {
    let asset = make_asset(&pool).await;
    // Nmap ne host ko report mein diya hi nahi, to host "down" save hota hai.
    let scan = completed_scan(&pool, asset.id, r#"<nmaprun version="7.80"/>"#).await;
    assert_eq!(scan.host_state.as_deref(), Some("down"));

    let saved = analyze_scan(&pool, scan.id).await.unwrap();

    assert!(saved.is_empty());
    assert!(findings::list(&pool, None, None).await.unwrap().is_empty());
}

#[sqlx::test]
async fn only_open_ports_create_findings(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let closed_only = r#"<nmaprun version="7.80"><host><status state="up"/><address addr="192.168.0.50" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet" method="table" conf="3"/></port>
</ports></host></nmaprun>"#;
    let scan = completed_scan(&pool, asset.id, closed_only).await;

    let saved = analyze_scan(&pool, scan.id).await.unwrap();

    assert!(saved.is_empty());
}

#[sqlx::test]
async fn unknown_scan_is_not_found(pool: PgPool) {
    let result = analyze_scan(&pool, Uuid::nil()).await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
}