use backend::database::incidents::{self, IncidentFilter};
use backend::database::assets;
use backend::error::AppError;
use backend::models::asset::{Asset, NewAsset};
use backend::models::incident::{NewEvidence, NewIncident};
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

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

fn evidence(n: u128, minutes_ago: i64) -> NewEvidence {
    NewEvidence {
        kind: "event".to_string(),
        ref_id: Uuid::from_u128(n),
        occurred_at: Utc::now() - Duration::minutes(minutes_ago),
        summary: format!("Failed SSH login #{}", n),
    }
}

fn incident(key: &str, severity: &str, evidence: Vec<NewEvidence>) -> NewIncident {
    let last: DateTime<Utc> = Utc::now();
    NewIncident {
        rule_key: "ssh-bruteforce-then-success".to_string(),
        asset_id: None,
        title: "Possible account compromise".to_string(),
        explanation: "6 failed logins, then a successful login".to_string(),
        severity: severity.to_string(),
        risk_score: 70,
        source_ip: Some("203.0.113.50".to_string()),
        username: Some("kali".to_string()),
        dedup_key: key.to_string(),
        first_event_at: last - Duration::minutes(20),
        last_event_at: last,
        evidence,
    }
}

#[sqlx::test]
async fn upsert_creates_an_incident_with_its_evidence(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let mut input = incident("key-1", "high", vec![evidence(1, 10), evidence(2, 5)]);
    input.asset_id = Some(asset.id);

    let (created, is_new) = incidents::upsert(&pool, input).await.unwrap();

    assert!(is_new);
    assert_eq!(created.status, "open");
    assert_eq!(created.severity, "high");
    assert_eq!(created.risk_score, 70);
    assert_eq!(created.asset_id, Some(asset.id));
    assert_eq!(created.source_ip.as_deref(), Some("203.0.113.50"));
    assert_eq!(created.rule_key, "ssh-bruteforce-then-success");

    let saved = incidents::evidence(&pool, created.id).await.unwrap();
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0].ref_id, Uuid::from_u128(1));
    assert_eq!(saved[1].ref_id, Uuid::from_u128(2));
    assert_eq!(saved[0].kind, "event");
}

#[sqlx::test]
async fn the_same_incident_again_updates_it_and_adds_only_new_evidence(pool: PgPool) {
    let (first, _) = incidents::upsert(
        &pool,
        incident("same-key", "high", vec![evidence(1, 10), evidence(2, 8), evidence(3, 6)]),
    )
    .await
    .unwrap();

    let mut again = incident("same-key", "critical", vec![evidence(3, 6), evidence(4, 2)]);
    again.risk_score = 90;
    again.title = "Account compromise confirmed by a success".to_string();
    let (second, is_new) = incidents::upsert(&pool, again).await.unwrap();

    assert!(!is_new);
    assert_eq!(second.id, first.id);
    assert_eq!(second.severity, "critical");
    assert_eq!(second.risk_score, 90);
    assert_eq!(second.title, "Account compromise confirmed by a success");
    assert!(second.last_event_at >= first.last_event_at);

    assert_eq!(incidents::evidence(&pool, first.id).await.unwrap().len(), 4);
    assert_eq!(
        incidents::list(&pool, &IncidentFilter::default()).await.unwrap().len(),
        1
    );
}

#[sqlx::test]
async fn a_resolved_status_is_kept_when_the_same_incident_is_seen_again(pool: PgPool) {
    let (created, _) = incidents::upsert(&pool, incident("k", "high", vec![evidence(1, 5)]))
        .await
        .unwrap();
    incidents::set_status(&pool, created.id, "resolved").await.unwrap();

    let (again, is_new) = incidents::upsert(&pool, incident("k", "high", vec![evidence(2, 1)]))
        .await
        .unwrap();

    assert!(!is_new);
    assert_eq!(again.status, "resolved");
}

#[sqlx::test]
async fn different_keys_are_different_incidents(pool: PgPool) {
    incidents::upsert(&pool, incident("key-a", "high", vec![evidence(1, 5)]))
        .await
        .unwrap();
    incidents::upsert(&pool, incident("key-b", "high", vec![evidence(1, 5)]))
        .await
        .unwrap();

    assert_eq!(
        incidents::list(&pool, &IncidentFilter::default()).await.unwrap().len(),
        2
    );
}

#[sqlx::test]
async fn bad_incidents_are_rejected_before_the_database(pool: PgPool) {
    let no_evidence = incident("k", "high", vec![]);
    assert!(matches!(
        incidents::upsert(&pool, no_evidence).await,
        Err(AppError::Validation(_))
    ));

    let bad_severity = incident("k", "urgent", vec![evidence(1, 5)]);
    assert!(matches!(
        incidents::upsert(&pool, bad_severity).await,
        Err(AppError::Validation(_))
    ));

    let mut bad_risk = incident("k", "high", vec![evidence(1, 5)]);
    bad_risk.risk_score = 150;
    assert!(matches!(
        incidents::upsert(&pool, bad_risk).await,
        Err(AppError::Validation(_))
    ));

    assert!(incidents::list(&pool, &IncidentFilter::default()).await.unwrap().is_empty());
}

#[sqlx::test]
async fn an_unknown_asset_is_not_found_and_nothing_is_stored(pool: PgPool) {
    let mut orphan = incident("k", "high", vec![evidence(1, 5)]);
    orphan.asset_id = Some(Uuid::nil());

    let result = incidents::upsert(&pool, orphan).await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
    assert!(incidents::list(&pool, &IncidentFilter::default()).await.unwrap().is_empty());
}

#[sqlx::test]
async fn list_sorts_by_severity_and_filters_by_status_and_asset(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let (low, _) = incidents::upsert(&pool, incident("low", "low", vec![evidence(1, 5)]))
        .await
        .unwrap();
    incidents::upsert(&pool, incident("critical", "critical", vec![evidence(2, 5)]))
        .await
        .unwrap();
    let mut with_asset = incident("medium", "medium", vec![evidence(3, 5)]);
    with_asset.asset_id = Some(asset.id);
    incidents::upsert(&pool, with_asset).await.unwrap();

    let all = incidents::list(&pool, &IncidentFilter::default()).await.unwrap();
    let order: Vec<&str> = all.iter().map(|i| i.severity.as_str()).collect();
    assert_eq!(order, vec!["critical", "medium", "low"]);

    incidents::set_status(&pool, low.id, "resolved").await.unwrap();
    let open = incidents::list(
        &pool,
        &IncidentFilter {
            status: Some("open".to_string()),
            ..IncidentFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(open.len(), 2);

    let by_asset = incidents::list(
        &pool,
        &IncidentFilter {
            asset_id: Some(asset.id),
            ..IncidentFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(by_asset.len(), 1);
    assert_eq!(by_asset[0].severity, "medium");

    assert!(matches!(
        incidents::list(
            &pool,
            &IncidentFilter {
                status: Some("closed".to_string()),
                ..IncidentFilter::default()
            }
        )
        .await,
        Err(AppError::Validation(_))
    ));
}

#[sqlx::test]
async fn set_status_validates_and_unknown_ids_are_not_found(pool: PgPool) {
    let (created, _) = incidents::upsert(&pool, incident("k", "high", vec![evidence(1, 5)]))
        .await
        .unwrap();

    let investigating = incidents::set_status(&pool, created.id, "investigating").await.unwrap();
    assert_eq!(investigating.status, "investigating");

    assert!(matches!(
        incidents::set_status(&pool, created.id, "closed").await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        incidents::set_status(&pool, Uuid::nil(), "resolved").await,
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        incidents::get(&pool, Uuid::nil()).await,
        Err(AppError::NotFound(_))
    ));
}

#[sqlx::test]
async fn deleting_an_asset_keeps_its_incidents(pool: PgPool) {
    let asset = make_asset(&pool).await;
    let mut input = incident("k", "high", vec![evidence(1, 5)]);
    input.asset_id = Some(asset.id);
    let (created, _) = incidents::upsert(&pool, input).await.unwrap();

    assets::delete(&pool, asset.id).await.unwrap();

    let kept = incidents::get(&pool, created.id).await.unwrap();
    assert_eq!(kept.asset_id, None);
    assert_eq!(incidents::evidence(&pool, created.id).await.unwrap().len(), 1);
}