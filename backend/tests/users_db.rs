use backend::database::users;
use backend::error::AppError;
use sqlx::PgPool;

#[sqlx::test]
async fn create_then_find_ignores_case(pool: PgPool) {
    let created = users::create(&pool, "Alice", "stored-hash-value", "analyst")
        .await
        .unwrap();

    let found = users::find_by_username(&pool, "alice")
        .await
        .unwrap()
        .expect("user should exist");

    assert_eq!(found.id, created.id);
    assert_eq!(found.username, "Alice");
    assert_eq!(found.role, "analyst");
    assert_eq!(found.password_hash, "stored-hash-value");
}

#[sqlx::test]
async fn username_differing_only_by_case_is_rejected(pool: PgPool) {
    users::create(&pool, "bob", "hash-one", "analyst")
        .await
        .unwrap();

    let result = users::create(&pool, "BOB", "hash-two", "analyst").await;

    assert!(matches!(result, Err(AppError::Validation(_))));
}

#[sqlx::test]
async fn unknown_username_returns_none(pool: PgPool) {
    let found = users::find_by_username(&pool, "nobody").await.unwrap();
    assert!(found.is_none());
}

#[sqlx::test]
async fn count_counts_users(pool: PgPool) {
    assert_eq!(users::count(&pool).await.unwrap(), 0);

    users::create(&pool, "carol", "some-hash", "admin")
        .await
        .unwrap();

    assert_eq!(users::count(&pool).await.unwrap(), 1);
}

#[sqlx::test]
async fn unknown_role_is_rejected_before_touching_the_database(pool: PgPool) {
    let result = users::create(&pool, "dave", "some-hash", "root").await;

    assert!(matches!(result, Err(AppError::Validation(_))));
    assert_eq!(users::count(&pool).await.unwrap(), 0);
}