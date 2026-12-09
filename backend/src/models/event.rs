use crate::error::{AppError, AppResult};
use crate::models::finding::SEVERITIES;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::FromRow;
use std::net::IpAddr;
use uuid::Uuid;

pub const EVENT_TYPES: [&str; 11] = [
    "auth_failure",
    "auth_success",
    "invalid_user",
    "logout",
    "privilege_escalation",
    "account_change",
    "service_change",
    "network_connection",
    "web_request",
    "error",
    "other",
];

const MAX_SOURCE_LEN: usize = 50;
const MAX_NAME_LEN: usize = 128;
const MAX_DESCRIPTION_LEN: usize = 1000;
const MAX_RAW_LEN: usize = 8192;

/// Database mein saved event.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Event {
    pub id: Uuid,
    pub fingerprint: String,
    pub event_time: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub source: String,
    pub host: Option<String>,
    pub asset_id: Option<Uuid>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub username: Option<String>,
    pub event_type: String,
    pub severity: String,
    pub description: String,
    pub raw_event: String,
}

/// Naya event banane ke liye data. Ise `validated()` se saaf karke hi save kiya jaata hai.
#[derive(Debug, Clone)]
pub struct NewEvent {
    pub event_time: DateTime<Utc>,
    pub source: String,
    pub host: Option<String>,
    pub asset_id: Option<Uuid>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub username: Option<String>,
    pub event_type: String,
    pub severity: String,
    pub description: String,
    pub raw_event: String,
}

/// Control characters (naya line, escape codes) hatata hai aur kinare ke space bhi.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_optional(field: &str, value: &Option<String>, max: usize) -> AppResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };

    let cleaned = clean(value);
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

/// IP ko Rust se jaanchkar ek hi shakl mein likhta hai. Khaali text ka matlab "nahi diya".
fn normalize_ip(field: &str, value: &Option<String>) -> AppResult<Option<String>> {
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
        .map_err(|_| AppError::Validation(format!("{} is not a valid IP address", field)))
}

/// Text jo ek hi cheez ho, lambai ki hadd ke saath, aur khaali nahi.
fn required_text(field: &str, value: &str, max: usize) -> AppResult<String> {
    let cleaned = clean(value);
    let len = cleaned.chars().count();
    if len == 0 || len > max {
        return Err(AppError::Validation(format!(
            "{} must be 1 to {} characters",
            field, max
        )));
    }
    Ok(cleaned)
}

impl NewEvent {
    /// Saari jaanch karke saaf kiya hua event wapas deta hai.
    pub fn validated(self) -> AppResult<NewEvent> {
        let earliest = DateTime::<Utc>::from_timestamp(946_684_800, 0)
            .expect("2000-01-01 is a valid timestamp");
        let latest = Utc::now() + Duration::hours(24);
        if self.event_time < earliest || self.event_time > latest {
            return Err(AppError::Validation(
                "event_time must be between the year 2000 and tomorrow".to_string(),
            ));
        }

        let source = required_text("source", &self.source, MAX_SOURCE_LEN)?;
        if !source
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::Validation(
                "source may only contain letters, numbers, '-', '_' and '.'".to_string(),
            ));
        }

        if !EVENT_TYPES.contains(&self.event_type.as_str()) {
            return Err(AppError::Validation(format!(
                "event_type must be one of: {}",
                EVENT_TYPES.join(", ")
            )));
        }
        if !SEVERITIES.contains(&self.severity.as_str()) {
            return Err(AppError::Validation(format!(
                "severity must be one of: {}",
                SEVERITIES.join(", ")
            )));
        }

        let description = required_text("description", &self.description, MAX_DESCRIPTION_LEN)?;

        // Asli log jaisa tha waisa rehta hai (naya line waghera bhi), bas lambai aur NUL ki jaanch.
        let raw_len = self.raw_event.chars().count();
        if self.raw_event.trim().is_empty() || raw_len > MAX_RAW_LEN {
            return Err(AppError::Validation(format!(
                "raw_event must be 1 to {} characters",
                MAX_RAW_LEN
            )));
        }
        if self.raw_event.contains('\0') {
            return Err(AppError::Validation(
                "raw_event must not contain NUL characters".to_string(),
            ));
        }

        Ok(NewEvent {
            event_time: self.event_time,
            source,
            host: clean_optional("host", &self.host, MAX_NAME_LEN)?,
            asset_id: self.asset_id,
            source_ip: normalize_ip("source_ip", &self.source_ip)?,
            destination_ip: normalize_ip("destination_ip", &self.destination_ip)?,
            username: clean_optional("username", &self.username, MAX_NAME_LEN)?,
            event_type: self.event_type,
            severity: self.severity,
            description,
            raw_event: self.raw_event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> NewEvent {
        NewEvent {
            event_time: Utc::now(),
            source: "linux-auth".to_string(),
            host: Some("kali".to_string()),
            asset_id: None,
            source_ip: Some("192.168.0.111".to_string()),
            destination_ip: None,
            username: Some("root".to_string()),
            event_type: "auth_failure".to_string(),
            severity: "low".to_string(),
            description: "Failed SSH password for root".to_string(),
            raw_event: "Dec  8 10:00:01 kali sshd[1]: Failed password for root".to_string(),
        }
    }

    #[test]
    fn valid_event_is_accepted() {
        let event = valid().validated().unwrap();

        assert_eq!(event.source, "linux-auth");
        assert_eq!(event.source_ip.as_deref(), Some("192.168.0.111"));
        assert_eq!(event.username.as_deref(), Some("root"));
    }

    #[test]
    fn ip_addresses_are_normalized() {
        let mut event = valid();
        event.source_ip = Some("  192.168.0.5 ".to_string());
        event.destination_ip = Some("FE80::1".to_string());

        let event = event.validated().unwrap();

        assert_eq!(event.source_ip.as_deref(), Some("192.168.0.5"));
        assert_eq!(event.destination_ip.as_deref(), Some("fe80::1"));
    }

    #[test]
    fn invalid_ip_is_rejected_but_empty_means_none() {
        for bad in ["999.1.1.1", "not-an-ip", "1.2.3.4; drop table events"] {
            let mut event = valid();
            event.source_ip = Some(bad.to_string());
            assert!(event.validated().is_err(), "{:?} should be rejected", bad);
        }

        let mut event = valid();
        event.source_ip = Some("   ".to_string());
        assert_eq!(event.validated().unwrap().source_ip, None);
    }

    #[test]
    fn unknown_event_type_or_severity_is_rejected() {
        let mut bad_type = valid();
        bad_type.event_type = "hacked".to_string();
        assert!(bad_type.validated().is_err());

        let mut bad_severity = valid();
        bad_severity.severity = "urgent".to_string();
        assert!(bad_severity.validated().is_err());
    }

    #[test]
    fn control_characters_are_removed_from_names_and_description() {
        let mut event = valid();
        event.username = Some("ro\u{1b}[31mot\n".to_string());
        event.description = "line one\nline two\r".to_string();

        let event = event.validated().unwrap();

        assert_eq!(event.username.as_deref(), Some("ro[31mot"));
        assert_eq!(event.description, "line oneline two");
    }

    #[test]
    fn too_long_values_are_rejected() {
        let mut long_name = valid();
        long_name.username = Some("a".repeat(MAX_NAME_LEN + 1));
        assert!(long_name.validated().is_err());

        let mut long_description = valid();
        long_description.description = "a".repeat(MAX_DESCRIPTION_LEN + 1);
        assert!(long_description.validated().is_err());

        let mut long_raw = valid();
        long_raw.raw_event = "a".repeat(MAX_RAW_LEN + 1);
        assert!(long_raw.validated().is_err());
    }

    #[test]
    fn empty_description_and_raw_event_are_rejected() {
        let mut no_description = valid();
        no_description.description = "  \n ".to_string();
        assert!(no_description.validated().is_err());

        let mut no_raw = valid();
        no_raw.raw_event = "   ".to_string();
        assert!(no_raw.validated().is_err());
    }

    #[test]
    fn nul_in_raw_event_is_rejected() {
        let mut event = valid();
        event.raw_event = "bad\0line".to_string();

        assert!(event.validated().is_err());
    }

    #[test]
    fn raw_event_keeps_its_original_form() {
        let mut event = valid();
        event.raw_event = "first line\nsecond line".to_string();

        let event = event.validated().unwrap();

        assert_eq!(event.raw_event, "first line\nsecond line");
    }

    #[test]
    fn time_outside_the_sane_range_is_rejected() {
        let mut future = valid();
        future.event_time = Utc::now() + Duration::days(2);
        assert!(future.validated().is_err());

        let mut ancient = valid();
        ancient.event_time = DateTime::<Utc>::from_timestamp(915_148_800, 0).unwrap();
        assert!(ancient.validated().is_err());
    }

    #[test]
    fn source_name_must_be_simple() {
        let mut spaced = valid();
        spaced.source = "Linux Auth!".to_string();
        assert!(spaced.validated().is_err());

        let mut simple = valid();
        simple.source = "windows-security.v2".to_string();
        assert!(simple.validated().is_ok());
    }
}