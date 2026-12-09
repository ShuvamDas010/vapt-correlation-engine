use backend::collector::ingest::{ingest, LogFormat};
use backend::collector::ParseContext;
use backend::correlation::service::{run, CorrelationReport};
use backend::database::incidents::{self, IncidentFilter};
use backend::database::{assets, events, findings, rules};
use backend::models::asset::{Asset, NewAsset};
use backend::models::event::NewEvent;
use backend::models::finding::{NewFinding, SOURCE_EXPOSURE_RULES};
use backend::models::incident::Incident;
use backend::models::rule::RuleUpdate;
use chrono::{DateTime, Duration, FixedOffset, TimeZone, Utc};
use sqlx::PgPool;
use uuid::Uuid;

fn sample(name: &str) -> String {
    let path = format!("{}/../sample-data/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} is missing", path))
}

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap()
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

fn open_finding(asset_id: Uuid) -> NewFinding {
    NewFinding {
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
    }
}

async fn add_event(
    pool: &PgPool,
    asset_id: Option<Uuid>,
    kind: &str,
    user: &str,
    ip: &str,
    when: DateTime<Utc>,
    raw: String,
) {
    let event = NewEvent {
        event_time: when,
        source: "linux-auth".to_string(),
        host: None,
        asset_id,
        source_ip: Some(ip.to_string()),
        destination_ip: None,
        username: Some(user.to_string()),
        event_type: kind.to_string(),
        severity: "low".to_string(),
        description: format!("{} for {}", kind, user),
        raw_event: raw,
    };
    events::insert(pool, event).await.unwrap();
}

/// `count` galat logins, 10 second ke fark se, `first` se shuru.
async fn add_failures(
    pool: &PgPool,
    asset_id: Option<Uuid>,
    count: i64,
    ip: &str,
    first: DateTime<Utc>,
    tag: &str,
) {
    for i in 0..count {
        add_event(
            pool,
            asset_id,
            "auth_failure",
            "root",
            ip,
            first + Duration::seconds(i * 10),
            format!("{} failure #{}", tag, i),
        )
        .await;
    }
}

async fn run_now(pool: &PgPool) -> CorrelationReport {
    run(pool, Utc::now(), Duration::hours(24)).await.unwrap()
}

async fn all_incidents(pool: &PgPool) -> Vec<Incident> {
    incidents::list(pool, &IncidentFilter::default()).await.unwrap()
}

#[sqlx::test]
async fn the_sample_log_produces_two_incidents(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let asset = make_asset(&pool).await;
    findings::upsert(&pool, &open_finding(asset.id)).await.unwrap();
    let ctx = ParseContext {
        now: fixed_now(),
        utc_offset: FixedOffset::east_opt(19_800).unwrap(),
        asset_id: Some(asset.id),
    };
    let report = ingest(&pool, LogFormat::LinuxAuth, &sample("linux-auth-bruteforce.log"), &ctx)
        .await
        .unwrap();
    assert_eq!(report.stored, 11);

    let result = run(&pool, fixed_now(), Duration::days(30)).await.unwrap();

    assert_eq!(result.rules_run, 3);
    assert_eq!(result.incidents_created, 2);
    assert_eq!(result.incidents_updated, 0);
    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 2);
    // Safal login wala incident hai, to "sirf koshish" wala dobara nahi aata.
    assert!(all.iter().all(|i| i.rule_key != "ssh-bruteforce-attempt"));

    let success = all
        .iter()
        .find(|i| i.rule_key == "ssh-bruteforce-then-success")
        .expect("the success incident should exist");
    assert_eq!(success.severity, "high");
    assert_eq!(success.risk_score, 75);
    assert_eq!(success.status, "open");
    assert_eq!(success.asset_id, Some(asset.id));
    assert_eq!(success.source_ip.as_deref(), Some("203.0.113.50"));
    assert_eq!(success.username.as_deref(), Some("kali"));
    assert!(success.explanation.contains("8 failed login attempts"));
    let evidence = incidents::evidence(&pool, success.id).await.unwrap();
    assert_eq!(evidence.len(), 9);
    assert!(evidence.iter().all(|e| e.kind == "event"));

    let vulnerable = all
        .iter()
        .find(|i| i.rule_key == "attack-on-vulnerable-asset")
        .expect("the vulnerable-asset incident should exist");
    assert_eq!(vulnerable.severity, "high");
    assert_eq!(vulnerable.risk_score, 75);
    let evidence = incidents::evidence(&pool, vulnerable.id).await.unwrap();
    assert_eq!(evidence.len(), 9);
    assert_eq!(evidence.iter().filter(|e| e.kind == "finding").count(), 1);
}

#[sqlx::test]
async fn running_again_changes_nothing(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let asset = make_asset(&pool).await;
    findings::upsert(&pool, &open_finding(asset.id)).await.unwrap();
    let ctx = ParseContext {
        now: fixed_now(),
        utc_offset: FixedOffset::east_opt(19_800).unwrap(),
        asset_id: Some(asset.id),
    };
    ingest(&pool, LogFormat::LinuxAuth, &sample("linux-auth-bruteforce.log"), &ctx)
        .await
        .unwrap();
    run(&pool, fixed_now(), Duration::days(30)).await.unwrap();

    let second = run(&pool, fixed_now(), Duration::days(30)).await.unwrap();

    assert_eq!(second.incidents_created, 0);
    assert_eq!(second.incidents_updated, 2);
    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 2);
    for incident in all {
        assert_eq!(incidents::evidence(&pool, incident.id).await.unwrap().len(), 9);
    }
}

#[sqlx::test]
async fn failures_without_a_success_make_an_attempt_incident(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    add_failures(&pool, None, 6, "10.0.0.9", Utc::now() - Duration::minutes(30), "t3").await;

    let result = run_now(&pool).await;

    assert_eq!(result.incidents_created, 1);
    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rule_key, "ssh-bruteforce-attempt");
    assert_eq!(all[0].severity, "medium");
    assert_eq!(all[0].risk_score, 45);
    assert_eq!(all[0].source_ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(all[0].asset_id, None);
    assert_eq!(incidents::evidence(&pool, all[0].id).await.unwrap().len(), 6);
}

#[sqlx::test]
async fn too_few_failures_make_no_incident(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    add_failures(&pool, None, 4, "10.0.0.9", Utc::now() - Duration::minutes(30), "t4").await;

    let result = run_now(&pool).await;

    assert_eq!(result.incidents_created, 0);
    assert!(all_incidents(&pool).await.is_empty());
}

#[sqlx::test]
async fn slow_failures_outside_the_window_make_no_incident(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let start = Utc::now() - Duration::hours(3);
    for i in 0..6 {
        add_event(
            &pool,
            None,
            "auth_failure",
            "root",
            "10.0.0.9",
            start + Duration::minutes(i * 11),
            format!("t5 failure #{}", i),
        )
        .await;
    }

    let result = run_now(&pool).await;

    assert_eq!(result.incidents_created, 0);
}

#[sqlx::test]
async fn a_success_after_the_window_does_not_link_to_the_failures(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let start = Utc::now() - Duration::minutes(40);
    add_failures(&pool, None, 6, "10.0.0.9", start, "t6").await;
    add_event(
        &pool,
        None,
        "auth_success",
        "root",
        "10.0.0.9",
        start + Duration::seconds(50) + Duration::minutes(11),
        "t6 success".to_string(),
    )
    .await;

    run_now(&pool).await;

    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rule_key, "ssh-bruteforce-attempt");
}

#[sqlx::test]
async fn a_disabled_rule_makes_no_incident(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let rule = rules::get_by_key(&pool, "ssh-bruteforce-attempt").await.unwrap();
    rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            enabled: Some(false),
            ..RuleUpdate::default()
        },
    )
    .await
    .unwrap();
    add_failures(&pool, None, 6, "10.0.0.9", Utc::now() - Duration::minutes(30), "t7").await;

    let result = run_now(&pool).await;

    assert_eq!(result.rules_run, 2);
    assert_eq!(result.incidents_created, 0);
}

#[sqlx::test]
async fn the_vulnerable_asset_rule_needs_an_open_finding(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let asset = make_asset(&pool).await;
    add_failures(&pool, Some(asset.id), 3, "10.0.0.9", Utc::now() - Duration::minutes(30), "t8").await;

    // Asset par koi finding nahi: kuch nahi.
    assert_eq!(run_now(&pool).await.incidents_created, 0);

    findings::upsert(&pool, &open_finding(asset.id)).await.unwrap();
    let result = run_now(&pool).await;

    assert_eq!(result.incidents_created, 1);
    let all = all_incidents(&pool).await;
    assert_eq!(all[0].rule_key, "attack-on-vulnerable-asset");
    assert_eq!(all[0].severity, "high");
    assert_eq!(all[0].risk_score, 65);
    assert_eq!(all[0].asset_id, Some(asset.id));
    let evidence = incidents::evidence(&pool, all[0].id).await.unwrap();
    assert_eq!(evidence.len(), 4);
    assert_eq!(evidence.iter().filter(|e| e.kind == "finding").count(), 1);
}

#[sqlx::test]
async fn a_resolved_incident_stays_resolved(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    add_failures(&pool, None, 6, "10.0.0.9", Utc::now() - Duration::minutes(30), "t9").await;
    run_now(&pool).await;
    let incident = all_incidents(&pool).await.remove(0);
    incidents::set_status(&pool, incident.id, "resolved").await.unwrap();

    let again = run_now(&pool).await;

    assert_eq!(again.incidents_created, 0);
    assert_eq!(again.incidents_updated, 1);
    let after = incidents::get(&pool, incident.id).await.unwrap();
    assert_eq!(after.status, "resolved");
}

#[sqlx::test]
async fn events_older_than_the_lookback_are_ignored(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    add_failures(&pool, None, 6, "10.0.0.9", Utc::now() - Duration::days(3), "t10").await;

    let result = run_now(&pool).await;

    assert_eq!(result.events_examined, 0);
    assert_eq!(result.incidents_created, 0);
}

#[sqlx::test]
async fn a_success_after_failures_gives_one_incident_not_two(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let start = Utc::now() - Duration::minutes(30);
    add_failures(&pool, None, 6, "203.0.113.50", start, "t11").await;
    add_event(
        &pool,
        None,
        "auth_success",
        "kali",
        "203.0.113.50",
        start + Duration::seconds(65),
        "t11 success".to_string(),
    )
    .await;

    let result = run_now(&pool).await;

    assert_eq!(result.incidents_created, 1);
    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rule_key, "ssh-bruteforce-then-success");
    assert_eq!(incidents::evidence(&pool, all[0].id).await.unwrap().len(), 7);
}

#[sqlx::test]
async fn without_the_success_rule_the_attempt_rule_still_reports(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let rule = rules::get_by_key(&pool, "ssh-bruteforce-then-success").await.unwrap();
    rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            enabled: Some(false),
            ..RuleUpdate::default()
        },
    )
    .await
    .unwrap();
    let start = Utc::now() - Duration::minutes(30);
    add_failures(&pool, None, 6, "203.0.113.50", start, "t12").await;
    add_event(
        &pool,
        None,
        "auth_success",
        "kali",
        "203.0.113.50",
        start + Duration::seconds(65),
        "t12 success".to_string(),
    )
    .await;

    run_now(&pool).await;

    let all = all_incidents(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].rule_key, "ssh-bruteforce-attempt");
}