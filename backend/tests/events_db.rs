use backend::database::events::{self, EventFilter};
use backend::database::assets;
use backend::error::AppError;
use backend::models::asset::{Asset, NewAsset};
use backend::models::event::NewEvent;
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

async fn make_asset(pool: &PgPool, ip: &str) -> Asset {
    let input = NewAsset {
        name: "Kali".to_string(),
        ip_address: ip.to_string(),
        hostname: None,
        criticality: Some("low".to_string()),
        description: None,
    };
    assets::create(pool, &input).await.unwrap()
}

fn event(asset_id: Option<Uuid>, raw: &str, kind: &str, source_ip: &str, time: DateTime<Utc>) -> NewEvent {
    NewEvent {
        event_time: time,
        source: "linux-auth".to_string(),
        host: Some("kali".to_string()),
        asset_id,
        source_ip: Some(source_ip.to_string()),
        destination_ip: None,
        username: Some("root".to_string()),
        event_type: kind.to_string(),
        severity: "low".to_string(),
        description: "Example event".to_string(),
        raw_event: raw.to_string(),
    }
}

#[sqlx::test]
async fn insert_stores_all_fields(pool: PgPool) {
    let asset = make_asset(&pool, "192.168.0.50").await;
    let when = Utc::now();

    let saved = events::insert(
        &pool,
        event(Some(asset.id), "raw line one", "auth_failure", "192.168.0.111", when),
    )
    .await
    .unwrap()
    .expect("a new event should be stored");

    assert_eq!(saved.asset_id, Some(asset.id));
    assert_eq!(saved.source, "linux-auth");
    assert_eq!(saved.host.as_deref(), Some("kali"));
    assert_eq!(saved.source_ip.as_deref(), Some("192.168.0.111"));
    assert_eq!(saved.username.as_deref(), Some("root"));
    assert_eq!(saved.event_type, "auth_failure");
    assert_eq!(saved.severity, "low");
    assert_eq!(saved.raw_event, "raw line one");
    assert_eq!(saved.fingerprint.len(), 64);
}

#[sqlx::test]
async fn same_event_twice_is_stored_once(pool: PgPool) {
    let asset = make_asset(&pool, "192.168.0.50").await;
    let when = Utc::now();

    let first = events::insert(
        &pool,
        event(Some(asset.id), "same raw line", "auth_failure", "10.0.0.5", when),
    )
    .await
    .unwrap();
    let second = events::insert(
        &pool,
        event(Some(asset.id), "same raw line", "auth_failure", "10.0.0.5", when),
    )
    .await
    .unwrap();

    assert!(first.is_some());
    assert!(second.is_none());
    assert_eq!(events::list(&pool, &EventFilter::default()).await.unwrap().len(), 1);
}

#[sqlx::test]
async fn same_raw_line_for_different_assets_is_stored_twice(pool: PgPool) {
    let first_asset = make_asset(&pool, "192.168.0.50").await;
    let second_asset = make_asset(&pool, "192.168.0.51").await;
    let when = Utc::now();

    let first = events::insert(
        &pool,
        event(Some(first_asset.id), "identical", "auth_failure", "10.0.0.5", when),
    )
    .await
    .unwrap();
    let second = events::insert(
        &pool,
        event(Some(second_asset.id), "identical", "auth_failure", "10.0.0.5", when),
    )
    .await
    .unwrap();

    assert!(first.is_some());
    assert!(second.is_some());
}

#[sqlx::test]
async fn invalid_event_is_rejected_before_the_database(pool: PgPool) {
    let bad = event(None, "raw", "nonsense", "10.0.0.5", Utc::now());

    let result = events::insert(&pool, bad).await;

    assert!(matches!(result, Err(AppError::Validation(_))));
    assert!(events::list(&pool, &EventFilter::default()).await.unwrap().is_empty());
}

#[sqlx::test]
async fn event_for_an_unknown_asset_is_not_found(pool: PgPool) {
    let orphan = event(Some(Uuid::nil()), "raw", "auth_failure", "10.0.0.5", Utc::now());

    let result = events::insert(&pool, orphan).await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
}

#[sqlx::test]
async fn list_filters_by_type_ip_and_time(pool: PgPool) {
    let now = Utc::now();
    events::insert(&pool, event(None, "a", "auth_failure", "10.0.0.5", now - Duration::minutes(30)))
        .await
        .unwrap();
    events::insert(&pool, event(None, "b", "auth_success", "10.0.0.5", now - Duration::minutes(20)))
        .await
        .unwrap();
    events::insert(&pool, event(None, "c", "auth_failure", "10.0.0.9", now - Duration::minutes(10)))
        .await
        .unwrap();

    let by_type = EventFilter {
        event_type: Some("auth_failure".to_string()),
        ..EventFilter::default()
    };
    assert_eq!(events::list(&pool, &by_type).await.unwrap().len(), 2);

    let by_ip = EventFilter {
        source_ip: Some("10.0.0.5".to_string()),
        ..EventFilter::default()
    };
    assert_eq!(events::list(&pool, &by_ip).await.unwrap().len(), 2);

    let by_time = EventFilter {
        since: Some(now - Duration::minutes(25)),
        until: Some(now - Duration::minutes(15)),
        ..EventFilter::default()
    };
    let in_window = events::list(&pool, &by_time).await.unwrap();
    assert_eq!(in_window.len(), 1);
    assert_eq!(in_window[0].raw_event, "b");

    let bad_type = EventFilter {
        event_type: Some("nonsense".to_string()),
        ..EventFilter::default()
    };
    assert!(matches!(
        events::list(&pool, &bad_type).await,
        Err(AppError::Validation(_))
    ));

    let bad_ip = EventFilter {
        source_ip: Some("999.9.9.9".to_string()),
        ..EventFilter::default()
    };
    assert!(matches!(
        events::list(&pool, &bad_ip).await,
        Err(AppError::Validation(_))
    ));
}

#[sqlx::test]
async fn list_returns_newest_first_and_respects_the_limit(pool: PgPool) {
    let now = Utc::now();
    for (raw, minutes) in [("old", 30), ("middle", 20), ("new", 10)] {
        events::insert(
            &pool,
            event(None, raw, "auth_failure", "10.0.0.5", now - Duration::minutes(minutes)),
        )
        .await
        .unwrap();
    }

    let all = events::list(&pool, &EventFilter::default()).await.unwrap();
    let order: Vec<&str> = all.iter().map(|e| e.raw_event.as_str()).collect();
    assert_eq!(order, vec!["new", "middle", "old"]);

    let one = events::list(
        &pool,
        &EventFilter {
            limit: 1,
            ..EventFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].raw_event, "new");
}

#[sqlx::test]
async fn deleting_an_asset_keeps_its_events(pool: PgPool) {
    let asset = make_asset(&pool, "192.168.0.50").await;
    events::insert(
        &pool,
        event(Some(asset.id), "kept", "auth_failure", "10.0.0.5", Utc::now()),
    )
    .await
    .unwrap();

    assets::delete(&pool, asset.id).await.unwrap();

    let left = events::list(&pool, &EventFilter::default()).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].asset_id, None);
}

#[sqlx::test]
async fn sql_looking_text_is_stored_as_plain_text(pool: PgPool) {
    let mut sneaky = event(None, "raw'); DROP TABLE events;--", "auth_failure", "10.0.0.5", Utc::now());
    sneaky.username = Some("x'; DROP TABLE events;--".to_string());

    events::insert(&pool, sneaky).await.unwrap();

    let all = events::list(&pool, &EventFilter::default()).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].username.as_deref(), Some("x'; DROP TABLE events;--"));
    assert_eq!(all[0].raw_event, "raw'); DROP TABLE events;--");
}