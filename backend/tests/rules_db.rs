use backend::database::rules;
use backend::error::AppError;
use backend::models::rule::{RuleUpdate, DEFAULT_RULES};
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test]
async fn defaults_are_inserted_only_once(pool: PgPool) {
    let first = rules::ensure_defaults(&pool).await.unwrap();
    assert_eq!(first as usize, DEFAULT_RULES.len());

    let second = rules::ensure_defaults(&pool).await.unwrap();
    assert_eq!(second, 0);

    let all = rules::list(&pool).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|rule| rule.enabled));
}

#[sqlx::test]
async fn default_values_match_the_documented_rules(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();

    let brute = rules::get_by_key(&pool, "ssh-bruteforce-then-success").await.unwrap();
    assert_eq!(brute.rule_type, "bruteforce_success");
    assert_eq!(brute.window_minutes, 10);
    assert_eq!(brute.threshold, 5);
    assert_eq!(brute.severity, "high");

    let vulnerable = rules::get_by_key(&pool, "attack-on-vulnerable-asset").await.unwrap();
    assert_eq!(vulnerable.rule_type, "attack_on_vulnerable_asset");
    assert_eq!(vulnerable.window_minutes, 60);
    assert_eq!(vulnerable.threshold, 3);
}

#[sqlx::test]
async fn update_changes_only_the_given_fields(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let rule = rules::get_by_key(&pool, "ssh-bruteforce-attempt").await.unwrap();

    let disabled = rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            enabled: Some(false),
            ..RuleUpdate::default()
        },
    )
    .await
    .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.window_minutes, rule.window_minutes);
    assert_eq!(disabled.threshold, rule.threshold);
    assert_eq!(disabled.severity, rule.severity);

    let tuned = rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            window_minutes: Some(30),
            threshold: Some(8),
            ..RuleUpdate::default()
        },
    )
    .await
    .unwrap();
    assert!(!tuned.enabled);
    assert_eq!(tuned.window_minutes, 30);
    assert_eq!(tuned.threshold, 8);
    assert_eq!(tuned.severity, rule.severity);
    assert!(tuned.updated_at >= rule.updated_at);
}

#[sqlx::test]
async fn invalid_updates_are_rejected_and_nothing_changes(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let rule = rules::get_by_key(&pool, "ssh-bruteforce-attempt").await.unwrap();

    let bad_window = rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            window_minutes: Some(0),
            ..RuleUpdate::default()
        },
    )
    .await;
    assert!(matches!(bad_window, Err(AppError::Validation(_))));

    let empty = rules::update(&pool, rule.id, &RuleUpdate::default()).await;
    assert!(matches!(empty, Err(AppError::Validation(_))));

    let after = rules::get(&pool, rule.id).await.unwrap();
    assert_eq!(after.window_minutes, rule.window_minutes);
}

#[sqlx::test]
async fn unknown_rules_are_not_found(pool: PgPool) {
    assert!(matches!(
        rules::get(&pool, Uuid::nil()).await,
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        rules::get_by_key(&pool, "nope").await,
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        rules::update(
            &pool,
            Uuid::nil(),
            &RuleUpdate {
                enabled: Some(false),
                ..RuleUpdate::default()
            }
        )
        .await,
        Err(AppError::NotFound(_))
    ));
}

#[sqlx::test]
async fn an_edited_rule_is_not_overwritten_by_the_defaults(pool: PgPool) {
    rules::ensure_defaults(&pool).await.unwrap();
    let rule = rules::get_by_key(&pool, "ssh-bruteforce-then-success").await.unwrap();
    rules::update(
        &pool,
        rule.id,
        &RuleUpdate {
            threshold: Some(9),
            ..RuleUpdate::default()
        },
    )
    .await
    .unwrap();

    rules::ensure_defaults(&pool).await.unwrap();

    let after = rules::get(&pool, rule.id).await.unwrap();
    assert_eq!(after.threshold, 9);
}