use backend::collector::ingest::{ingest, LogFormat};
use backend::collector::ParseContext;
use backend::database::events::{self, EventFilter};
use backend::database::assets;
use backend::error::AppError;
use backend::models::asset::{Asset, NewAsset};
use chrono::{FixedOffset, Utc};
use sqlx::PgPool;
use uuid::Uuid;

fn sample(name: &str) -> String {
    let path = format!("{}/../sample-data/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} is missing", path))
}

fn ctx(asset_id: Option<Uuid>) -> ParseContext {
    ParseContext {
        now: Utc::now(),
        utc_offset: FixedOffset::east_opt(19_800).unwrap(),
        asset_id,
    }
}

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

#[sqlx::test]
async fn linux_auth_sample_is_stored_and_a_second_run_changes_nothing(pool: PgPool) {
    let text = sample("linux-auth-bruteforce.log");

    let first = ingest(&pool, LogFormat::LinuxAuth, &text, &ctx(None)).await.unwrap();

    assert_eq!(first.format, "linux-auth");
    assert_eq!(first.stored, 11);
    assert_eq!(first.duplicates, 0);
    assert_eq!(first.ignored_lines, 3);
    assert_eq!(first.malformed_lines, 0);
    assert!(!first.truncated);
    assert_eq!(events::list(&pool, &EventFilter::default()).await.unwrap().len(), 11);

    let second = ingest(&pool, LogFormat::LinuxAuth, &text, &ctx(None)).await.unwrap();

    assert_eq!(second.stored, 0);
    assert_eq!(second.duplicates, 11);
    assert_eq!(events::list(&pool, &EventFilter::default()).await.unwrap().len(), 11);
}

#[sqlx::test]
async fn json_and_app_log_samples_are_stored(pool: PgPool) {
    let json = ingest(&pool, LogFormat::Json, &sample("security-events.jsonl"), &ctx(None))
        .await
        .unwrap();
    assert_eq!(json.stored, 3);
    assert_eq!(json.malformed_lines, 1);

    let app = ingest(&pool, LogFormat::AppLog, &sample("app.log"), &ctx(None))
        .await
        .unwrap();
    assert_eq!(app.stored, 5);
    assert_eq!(app.ignored_lines, 2);

    assert_eq!(events::list(&pool, &EventFilter::default()).await.unwrap().len(), 8);
}

#[sqlx::test]
async fn events_are_linked_to_the_asset_in_the_context(pool: PgPool) {
    let asset = make_asset(&pool).await;

    ingest(
        &pool,
        LogFormat::Json,
        &sample("security-events.jsonl"),
        &ctx(Some(asset.id)),
    )
    .await
    .unwrap();

    let filter = EventFilter {
        asset_id: Some(asset.id),
        ..EventFilter::default()
    };
    let linked = events::list(&pool, &filter).await.unwrap();
    assert_eq!(linked.len(), 3);
    assert!(linked.iter().all(|e| e.asset_id == Some(asset.id)));
}

#[sqlx::test]
async fn unknown_asset_is_not_found_and_nothing_is_stored(pool: PgPool) {
    let result = ingest(
        &pool,
        LogFormat::Json,
        &sample("security-events.jsonl"),
        &ctx(Some(Uuid::nil())),
    )
    .await;

    assert!(matches!(result, Err(AppError::NotFound(_))));
    assert!(events::list(&pool, &EventFilter::default()).await.unwrap().is_empty());
}

#[sqlx::test]
async fn garbage_text_stores_nothing(pool: PgPool) {
    let report = ingest(
        &pool,
        LogFormat::LinuxAuth,
        "complete garbage\nmore garbage",
        &ctx(None),
    )
    .await
    .unwrap();

    assert_eq!(report.stored, 0);
    assert_eq!(report.malformed_lines, 2);
    assert!(events::list(&pool, &EventFilter::default()).await.unwrap().is_empty());
}