use backend::database::assets;
use backend::error::AppError;
use backend::models::asset::NewAsset;
use sqlx::PgPool;
use uuid::Uuid;

fn new_asset(name: &str, ip: &str) -> NewAsset {
    NewAsset {
        name: name.to_string(),
        ip_address: ip.to_string(),
        hostname: None,
        criticality: Some("high".to_string()),
        description: None,
    }
}

#[sqlx::test]
async fn create_then_get_returns_same_asset(pool: PgPool) {
    let created = assets::create(&pool, &new_asset("Web Server", "10.0.0.5"))
        .await
        .unwrap();

    let fetched = assets::get(&pool, created.id).await.unwrap();

    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.name, "Web Server");
    assert_eq!(fetched.ip_address, "10.0.0.5");
    assert_eq!(fetched.criticality, "high");
}

#[sqlx::test]
async fn duplicate_ip_is_rejected(pool: PgPool) {
    assets::create(&pool, &new_asset("First", "10.0.0.6"))
        .await
        .unwrap();

    let result = assets::create(&pool, &new_asset("Second", "10.0.0.6")).await;

    assert!(matches!(result, Err(AppError::Validation(_))));
}

#[sqlx::test]
async fn update_changes_fields(pool: PgPool) {
    let created = assets::create(&pool, &new_asset("Old Name", "10.0.0.7"))
        .await
        .unwrap();

    let updated = assets::update(&pool, created.id, &new_asset("New Name", "10.0.0.7"))
        .await
        .unwrap();

    assert_eq!(updated.id, created.id);
    assert_eq!(updated.name, "New Name");
}

#[sqlx::test]
async fn delete_removes_asset_and_unknown_id_is_not_found(pool: PgPool) {
    let created = assets::create(&pool, &new_asset("Temp", "10.0.0.8"))
        .await
        .unwrap();

    assets::delete(&pool, created.id).await.unwrap();

    let after_delete = assets::get(&pool, created.id).await;
    assert!(matches!(after_delete, Err(AppError::NotFound(_))));

    let unknown = assets::get(&pool, Uuid::nil()).await;
    assert!(matches!(unknown, Err(AppError::NotFound(_))));
}