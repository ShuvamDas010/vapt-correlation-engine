use crate::error::{AppError, AppResult};
use crate::models::rule::{CorrelationRule, RuleUpdate, DEFAULT_RULES};
use sqlx::PgPool;
use uuid::Uuid;

/// Jo default rule table mein nahi hain, unhe daalta hai. Jo pehle se hain (chahe
/// tumne unki setting badli ho) unhe haath nahi lagata. Kitne naye bane, wo wapas deta hai.
pub async fn ensure_defaults(pool: &PgPool) -> AppResult<u64> {
    let mut inserted = 0;

    for rule in DEFAULT_RULES {
        let result = sqlx::query(
            "INSERT INTO correlation_rules \
             (rule_key, name, description, rule_type, window_minutes, threshold, severity) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (rule_key) DO NOTHING",
        )
        .bind(rule.key)
        .bind(rule.name)
        .bind(rule.description)
        .bind(rule.rule_type)
        .bind(rule.window_minutes)
        .bind(rule.threshold)
        .bind(rule.severity)
        .execute(pool)
        .await?;

        inserted += result.rows_affected();
    }

    Ok(inserted)
}

pub async fn list(pool: &PgPool) -> AppResult<Vec<CorrelationRule>> {
    let rules =
        sqlx::query_as::<_, CorrelationRule>("SELECT * FROM correlation_rules ORDER BY rule_key")
            .fetch_all(pool)
            .await?;

    Ok(rules)
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<CorrelationRule> {
    sqlx::query_as::<_, CorrelationRule>("SELECT * FROM correlation_rules WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("rule {}", id)))
}

pub async fn get_by_key(pool: &PgPool, key: &str) -> AppResult<CorrelationRule> {
    sqlx::query_as::<_, CorrelationRule>("SELECT * FROM correlation_rules WHERE rule_key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("rule {}", key)))
}

/// Sirf wahi fields badalta hai jo diye gaye hain.
pub async fn update(pool: &PgPool, id: Uuid, change: &RuleUpdate) -> AppResult<CorrelationRule> {
    change.validate()?;

    sqlx::query_as::<_, CorrelationRule>(
        "UPDATE correlation_rules \
         SET enabled = COALESCE($2, enabled), \
             window_minutes = COALESCE($3, window_minutes), \
             threshold = COALESCE($4, threshold), \
             severity = COALESCE($5, severity), \
             updated_at = now() \
         WHERE id = $1 \
         RETURNING *",
    )
    .bind(id)
    .bind(change.enabled)
    .bind(change.window_minutes)
    .bind(change.threshold)
    .bind(&change.severity)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("rule {}", id)))
}