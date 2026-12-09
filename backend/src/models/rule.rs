use crate::error::{AppError, AppResult};
use crate::models::finding::SEVERITIES;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

pub const RULE_TYPES: [&str; 3] = [
    "bruteforce_success",
    "bruteforce_attempt",
    "attack_on_vulnerable_asset",
];

pub const MIN_WINDOW_MINUTES: i32 = 1;
pub const MAX_WINDOW_MINUTES: i32 = 1440;
pub const MIN_THRESHOLD: i32 = 2;
pub const MAX_THRESHOLD: i32 = 1000;

/// Database mein saved rule ki setting.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CorrelationRule {
    pub id: Uuid,
    pub rule_key: String,
    pub name: String,
    pub description: String,
    pub rule_type: String,
    pub enabled: bool,
    pub window_minutes: i32,
    pub threshold: i32,
    pub severity: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Code mein likha hua default rule. Server shuru hone par ye table mein aa jaate hain
/// (jo pehle se hai use badla nahi jaata).
pub struct DefaultRule {
    pub key: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub rule_type: &'static str,
    pub window_minutes: i32,
    pub threshold: i32,
    pub severity: &'static str,
}

pub const DEFAULT_RULES: &[DefaultRule] = &[
    DefaultRule {
        key: "ssh-bruteforce-then-success",
        name: "Repeated login failures followed by a success",
        description: "Several failed logins from one address, followed by a successful login from the same address within the time window. Possible account compromise.",
        rule_type: "bruteforce_success",
        window_minutes: 10,
        threshold: 5,
        severity: "high",
    },
    DefaultRule {
        key: "ssh-bruteforce-attempt",
        name: "Repeated login failures",
        description: "Several failed logins from one address within the time window. Possible password guessing.",
        rule_type: "bruteforce_attempt",
        window_minutes: 10,
        threshold: 5,
        severity: "medium",
    },
    DefaultRule {
        key: "attack-on-vulnerable-asset",
        name: "Suspicious activity against an asset with open findings",
        description: "Suspicious activity (failed logins or web requests) against an asset that already has open findings. The existing weakness makes the activity more serious.",
        rule_type: "attack_on_vulnerable_asset",
        window_minutes: 60,
        threshold: 3,
        severity: "high",
    },
];

/// Rule ki setting badalne ke liye. Jo `None` hai, wo nahi badlega.
#[derive(Debug, Default, Deserialize)]
pub struct RuleUpdate {
    pub enabled: Option<bool>,
    pub window_minutes: Option<i32>,
    pub threshold: Option<i32>,
    pub severity: Option<String>,
}

pub fn validate_window(minutes: i32) -> AppResult<()> {
    if !(MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES).contains(&minutes) {
        return Err(AppError::Validation(format!(
            "window_minutes must be between {} and {}",
            MIN_WINDOW_MINUTES, MAX_WINDOW_MINUTES
        )));
    }
    Ok(())
}

pub fn validate_threshold(threshold: i32) -> AppResult<()> {
    if !(MIN_THRESHOLD..=MAX_THRESHOLD).contains(&threshold) {
        return Err(AppError::Validation(format!(
            "threshold must be between {} and {}",
            MIN_THRESHOLD, MAX_THRESHOLD
        )));
    }
    Ok(())
}

pub fn validate_rule_severity(severity: &str) -> AppResult<()> {
    if !SEVERITIES.contains(&severity) {
        return Err(AppError::Validation(format!(
            "severity must be one of: {}",
            SEVERITIES.join(", ")
        )));
    }
    Ok(())
}

impl RuleUpdate {
    pub fn validate(&self) -> AppResult<()> {
        if self.enabled.is_none()
            && self.window_minutes.is_none()
            && self.threshold.is_none()
            && self.severity.is_none()
        {
            return Err(AppError::Validation("nothing to change".to_string()));
        }
        if let Some(minutes) = self.window_minutes {
            validate_window(minutes)?;
        }
        if let Some(threshold) = self.threshold {
            validate_threshold(threshold)?;
        }
        if let Some(severity) = &self.severity {
            validate_rule_severity(severity)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn default_rules_are_valid_and_unique() {
        let keys: HashSet<&str> = DEFAULT_RULES.iter().map(|r| r.key).collect();
        assert_eq!(keys.len(), DEFAULT_RULES.len());

        for rule in DEFAULT_RULES {
            assert!(RULE_TYPES.contains(&rule.rule_type), "{}", rule.key);
            assert!(validate_window(rule.window_minutes).is_ok(), "{}", rule.key);
            assert!(validate_threshold(rule.threshold).is_ok(), "{}", rule.key);
            assert!(validate_rule_severity(rule.severity).is_ok(), "{}", rule.key);
            assert!(!rule.name.is_empty() && !rule.description.is_empty());
        }
    }

    #[test]
    fn an_update_must_change_something() {
        assert!(RuleUpdate::default().validate().is_err());
    }

    #[test]
    fn limits_for_window_threshold_and_severity() {
        for good in [1, 10, 1440] {
            assert!(validate_window(good).is_ok(), "{}", good);
        }
        for bad in [0, -5, 1441] {
            assert!(validate_window(bad).is_err(), "{}", bad);
        }

        for good in [2, 5, 1000] {
            assert!(validate_threshold(good).is_ok(), "{}", good);
        }
        for bad in [0, 1, 1001] {
            assert!(validate_threshold(bad).is_err(), "{}", bad);
        }

        assert!(validate_rule_severity("high").is_ok());
        assert!(validate_rule_severity("urgent").is_err());
    }

    #[test]
    fn partial_updates_are_accepted_and_bad_values_are_not() {
        let only_enabled = RuleUpdate {
            enabled: Some(false),
            ..RuleUpdate::default()
        };
        assert!(only_enabled.validate().is_ok());

        let bad_window = RuleUpdate {
            enabled: Some(true),
            window_minutes: Some(0),
            ..RuleUpdate::default()
        };
        assert!(bad_window.validate().is_err());

        let bad_severity = RuleUpdate {
            severity: Some("urgent".to_string()),
            ..RuleUpdate::default()
        };
        assert!(bad_severity.validate().is_err());
    }
}