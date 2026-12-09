use crate::error::{AppError, AppResult};
use crate::models::finding::SEVERITIES;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use std::net::IpAddr;
use uuid::Uuid;

pub const INCIDENT_STATUSES: [&str; 4] = ["open", "investigating", "resolved", "false_positive"];
pub const EVIDENCE_KINDS: [&str; 3] = ["event", "finding", "scan"];

const MAX_TITLE_LEN: usize = 200;
const MAX_EXPLANATION_LEN: usize = 4000;
const MAX_SUMMARY_LEN: usize = 500;
const MAX_KEY_LEN: usize = 300;
const MAX_NAME_LEN: usize = 128;
const MAX_EVIDENCE: usize = 500;

/// Database mein saved incident.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub rule_key: String,
    pub asset_id: Option<Uuid>,
    pub title: String,
    pub explanation: String,
    pub severity: String,
    pub risk_score: i32,
    pub status: String,
    pub source_ip: Option<String>,
    pub username: Option<String>,
    pub dedup_key: String,
    pub first_event_at: DateTime<Utc>,
    pub last_event_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Incident ka ek saboot.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Evidence {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub kind: String,
    pub ref_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct NewEvidence {
    pub kind: String,
    pub ref_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub summary: String,
}

/// Engine jo incident banata hai. `validated()` se saaf karke hi save hota hai.
#[derive(Debug, Clone)]
pub struct NewIncident {
    pub rule_key: String,
    pub asset_id: Option<Uuid>,
    pub title: String,
    pub explanation: String,
    pub severity: String,
    pub risk_score: i32,
    pub source_ip: Option<String>,
    pub username: Option<String>,
    pub dedup_key: String,
    pub first_event_at: DateTime<Utc>,
    pub last_event_at: DateTime<Utc>,
    pub evidence: Vec<NewEvidence>,
}

pub fn validate_incident_status(status: &str) -> AppResult<()> {
    if !INCIDENT_STATUSES.contains(&status) {
        return Err(AppError::Validation(format!(
            "status must be one of: {}",
            INCIDENT_STATUSES.join(", ")
        )));
    }
    Ok(())
}

/// Control characters hatata hai. `keep_newlines` ho to naya line rehne deta hai.
fn clean(text: &str, keep_newlines: bool) -> String {
    text.chars()
        .filter(|c| !c.is_control() || (keep_newlines && *c == '\n'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn required(field: &str, value: &str, max: usize, keep_newlines: bool) -> AppResult<String> {
    let cleaned = clean(value, keep_newlines);
    let len = cleaned.chars().count();
    if len == 0 || len > max {
        return Err(AppError::Validation(format!(
            "{} must be 1 to {} characters",
            field, max
        )));
    }
    Ok(cleaned)
}

fn optional(field: &str, value: &Option<String>, max: usize) -> AppResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let cleaned = clean(value, false);
    if cleaned.is_empty() {
        return Ok(None);
    }
    if cleaned.chars().count() > max {
        return Err(AppError::Validation(format!(
            "{} must be at most {} characters",
            field, max
        )));
    }
    Ok(Some(cleaned))
}

fn normalize_ip(value: &Option<String>) -> AppResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| Some(ip.to_string()))
        .map_err(|_| AppError::Validation("source_ip is not a valid IP address".to_string()))
}

impl NewIncident {
    /// Saari jaanch karke saaf kiya hua incident wapas deta hai.
    pub fn validated(self) -> AppResult<NewIncident> {
        let rule_key = required("rule_key", &self.rule_key, 100, false)?;
        if !rule_key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::Validation(
                "rule_key may only contain letters, numbers, '-', '_' and '.'".to_string(),
            ));
        }

        let title = required("title", &self.title, MAX_TITLE_LEN, false)?;
        let explanation = required("explanation", &self.explanation, MAX_EXPLANATION_LEN, true)?;
        let dedup_key = required("dedup_key", &self.dedup_key, MAX_KEY_LEN, false)?;

        if !SEVERITIES.contains(&self.severity.as_str()) {
            return Err(AppError::Validation(format!(
                "severity must be one of: {}",
                SEVERITIES.join(", ")
            )));
        }
        if !(0..=100).contains(&self.risk_score) {
            return Err(AppError::Validation(
                "risk_score must be between 0 and 100".to_string(),
            ));
        }
        if self.first_event_at > self.last_event_at {
            return Err(AppError::Validation(
                "first_event_at must not be after last_event_at".to_string(),
            ));
        }

        // Bina saboot ka incident nahi ban sakta.
        if self.evidence.is_empty() || self.evidence.len() > MAX_EVIDENCE {
            return Err(AppError::Validation(format!(
                "an incident needs 1 to {} pieces of evidence",
                MAX_EVIDENCE
            )));
        }
        let mut evidence = Vec::with_capacity(self.evidence.len());
        for item in &self.evidence {
            if !EVIDENCE_KINDS.contains(&item.kind.as_str()) {
                return Err(AppError::Validation(format!(
                    "evidence kind must be one of: {}",
                    EVIDENCE_KINDS.join(", ")
                )));
            }
            evidence.push(NewEvidence {
                kind: item.kind.clone(),
                ref_id: item.ref_id,
                occurred_at: item.occurred_at,
                summary: required("evidence summary", &item.summary, MAX_SUMMARY_LEN, false)?,
            });
        }

        Ok(NewIncident {
            rule_key,
            asset_id: self.asset_id,
            title,
            explanation,
            severity: self.severity,
            risk_score: self.risk_score,
            source_ip: normalize_ip(&self.source_ip)?,
            username: optional("username", &self.username, MAX_NAME_LEN)?,
            dedup_key,
            first_event_at: self.first_event_at,
            last_event_at: self.last_event_at,
            evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn evidence(n: u128) -> NewEvidence {
        NewEvidence {
            kind: "event".to_string(),
            ref_id: Uuid::from_u128(n),
            occurred_at: Utc::now(),
            summary: format!("Failed SSH login #{}", n),
        }
    }

    fn valid() -> NewIncident {
        let now = Utc::now();
        NewIncident {
            rule_key: "ssh-bruteforce-then-success".to_string(),
            asset_id: None,
            title: "Possible account compromise".to_string(),
            explanation: "6 failed logins, then a success".to_string(),
            severity: "high".to_string(),
            risk_score: 80,
            source_ip: Some("203.0.113.50".to_string()),
            username: Some("kali".to_string()),
            dedup_key: "ssh-bruteforce-then-success|asset|203.0.113.50|1".to_string(),
            first_event_at: now - Duration::minutes(10),
            last_event_at: now,
            evidence: vec![evidence(1), evidence(2)],
        }
    }

    #[test]
    fn valid_incident_is_accepted_and_cleaned() {
        let mut incident = valid();
        incident.title = "Possible\u{1b} compromise\n".to_string();
        incident.source_ip = Some(" FE80::1 ".to_string());

        let incident = incident.validated().unwrap();

        assert_eq!(incident.title, "Possible compromise");
        assert_eq!(incident.source_ip.as_deref(), Some("fe80::1"));
        assert_eq!(incident.evidence.len(), 2);
    }

    #[test]
    fn an_incident_without_evidence_is_rejected() {
        let mut incident = valid();
        incident.evidence.clear();

        assert!(incident.validated().is_err());
    }

    #[test]
    fn bad_severity_risk_and_time_order_are_rejected() {
        let mut severity = valid();
        severity.severity = "urgent".to_string();
        assert!(severity.validated().is_err());

        for score in [-1, 101] {
            let mut risk = valid();
            risk.risk_score = score;
            assert!(risk.validated().is_err(), "score {}", score);
        }

        let mut order = valid();
        order.first_event_at = order.last_event_at + Duration::seconds(1);
        assert!(order.validated().is_err());
    }

    #[test]
    fn empty_or_too_long_text_is_rejected() {
        let mut no_title = valid();
        no_title.title = "  ".to_string();
        assert!(no_title.validated().is_err());

        let mut long_title = valid();
        long_title.title = "a".repeat(MAX_TITLE_LEN + 1);
        assert!(long_title.validated().is_err());

        let mut long_explanation = valid();
        long_explanation.explanation = "a".repeat(MAX_EXPLANATION_LEN + 1);
        assert!(long_explanation.validated().is_err());

        let mut no_key = valid();
        no_key.dedup_key = String::new();
        assert!(no_key.validated().is_err());

        let mut long_key = valid();
        long_key.dedup_key = "a".repeat(MAX_KEY_LEN + 1);
        assert!(long_key.validated().is_err());

        let mut long_summary = valid();
        long_summary.evidence[0].summary = "a".repeat(MAX_SUMMARY_LEN + 1);
        assert!(long_summary.validated().is_err());
    }

    #[test]
    fn unknown_evidence_kind_and_too_much_evidence_are_rejected() {
        let mut kind = valid();
        kind.evidence[0].kind = "rumour".to_string();
        assert!(kind.validated().is_err());

        let mut many = valid();
        many.evidence = (0..(MAX_EVIDENCE as u128 + 1)).map(evidence).collect();
        assert!(many.validated().is_err());
    }

    #[test]
    fn invalid_ip_is_rejected() {
        let mut incident = valid();
        incident.source_ip = Some("999.1.1.1".to_string());

        assert!(incident.validated().is_err());
    }

    #[test]
    fn rule_key_must_be_simple() {
        let mut spaced = valid();
        spaced.rule_key = "bad key!".to_string();
        assert!(spaced.validated().is_err());
    }

    #[test]
    fn explanation_keeps_its_line_breaks() {
        let mut incident = valid();
        incident.explanation = "line one\nline two".to_string();

        let incident = incident.validated().unwrap();

        assert_eq!(incident.explanation, "line one\nline two");
    }

    #[test]
    fn incident_status_values() {
        for good in ["open", "investigating", "resolved", "false_positive"] {
            assert!(validate_incident_status(good).is_ok(), "{}", good);
        }
        assert!(validate_incident_status("closed").is_err());
    }
}