use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

/// Hamare apne rules (port aur service dekhkar). Inme CVE ya CVSS kabhi nahi hota.
pub const SOURCE_EXPOSURE_RULES: &str = "exposure-rules";

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
pub const CERTAINTIES: [&str; 2] = ["potential", "confirmed"];
pub const STATUSES: [&str; 3] = ["open", "resolved", "accepted"];

const MAX_TITLE_LEN: usize = 200;
const MAX_TEXT_LEN: usize = 2000;

/// Database mein saved finding.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Finding {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub first_scan_id: Option<Uuid>,
    pub last_scan_id: Option<Uuid>,
    pub source: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub cve_id: Option<String>,
    pub certainty: String,
    pub status: String,
    /// 0 ka matlab kisi khaas port se nahi jura.
    pub port: i32,
    pub protocol: String,
    pub evidence: String,
    pub remediation: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

/// Naya finding banane ke liye jo data chahiye.
#[derive(Debug, Clone)]
pub struct NewFinding {
    pub asset_id: Uuid,
    pub scan_id: Option<Uuid>,
    pub source: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub cve_id: Option<String>,
    pub certainty: String,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub evidence: String,
    pub remediation: String,
}

/// CVSS v3 ke hisaab se score ka severity label.
pub fn severity_from_cvss(score: f64) -> &'static str {
    if score <= 0.0 {
        "info"
    } else if score < 4.0 {
        "low"
    } else if score < 7.0 {
        "medium"
    } else if score < 9.0 {
        "high"
    } else {
        "critical"
    }
}

/// `CVE-2021-44228` jaisa format: CVE, 4 ankon ka saal, aur 4 se 10 ankon ka number.
pub fn is_valid_cve_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };

    year.len() == 4
        && year.chars().all(|c| c.is_ascii_digit())
        && (4..=10).contains(&number.len())
        && number.chars().all(|c| c.is_ascii_digit())
}

pub fn validate_status(status: &str) -> AppResult<()> {
    if !STATUSES.contains(&status) {
        return Err(AppError::Validation(format!(
            "status must be one of: {}",
            STATUSES.join(", ")
        )));
    }
    Ok(())
}

fn non_empty(field: &str, value: &str, max: usize) -> AppResult<()> {
    let len = value.trim().chars().count();
    if len == 0 || len > max {
        return Err(AppError::Validation(format!(
            "{} must be 1 to {} characters",
            field, max
        )));
    }
    Ok(())
}

impl NewFinding {
    pub fn validate(&self) -> AppResult<()> {
        non_empty("source", &self.source, 50)?;
        non_empty("rule_id", &self.rule_id, 100)?;
        non_empty("title", &self.title, MAX_TITLE_LEN)?;
        non_empty("description", &self.description, MAX_TEXT_LEN)?;
        non_empty("evidence", &self.evidence, MAX_TEXT_LEN)?;
        non_empty("remediation", &self.remediation, MAX_TEXT_LEN)?;

        if !SEVERITIES.contains(&self.severity.as_str()) {
            return Err(AppError::Validation(format!(
                "severity must be one of: {}",
                SEVERITIES.join(", ")
            )));
        }
        if !CERTAINTIES.contains(&self.certainty.as_str()) {
            return Err(AppError::Validation(format!(
                "certainty must be one of: {}",
                CERTAINTIES.join(", ")
            )));
        }

        if let Some(score) = self.cvss_score {
            // NaN is range mein nahi aata, to wo bhi yahin reject hota hai.
            if !(0.0..=10.0).contains(&score) {
                return Err(AppError::Validation(
                    "cvss_score must be between 0 and 10".to_string(),
                ));
            }
            if severity_from_cvss(score) != self.severity {
                return Err(AppError::Validation(
                    "severity must match the CVSS score".to_string(),
                ));
            }
        }

        if let Some(cve) = &self.cve_id {
            if !is_valid_cve_id(cve) {
                return Err(AppError::Validation(
                    "cve_id must look like CVE-2021-44228".to_string(),
                ));
            }
        }

        // Hamare apne rules na CVE bana sakte hain, na CVSS, na kuch "confirmed" keh sakte hain.
        if self.source == SOURCE_EXPOSURE_RULES {
            if self.cve_id.is_some() || self.cvss_score.is_some() {
                return Err(AppError::Validation(
                    "rule-based findings cannot carry a CVE or CVSS score".to_string(),
                ));
            }
            if self.certainty != "potential" {
                return Err(AppError::Validation(
                    "rule-based findings can only be 'potential'".to_string(),
                ));
            }
        }

        match (self.port, &self.protocol) {
            (Some(0), _) => {
                return Err(AppError::Validation("port must not be 0".to_string()));
            }
            (Some(_), None) => {
                return Err(AppError::Validation(
                    "a port needs a protocol (tcp or udp)".to_string(),
                ));
            }
            (None, Some(_)) => {
                return Err(AppError::Validation(
                    "a protocol needs a port".to_string(),
                ));
            }
            (Some(_), Some(protocol)) if !["tcp", "udp"].contains(&protocol.as_str()) => {
                return Err(AppError::Validation(
                    "protocol must be tcp or udp".to_string(),
                ));
            }
            _ => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_based() -> NewFinding {
        NewFinding {
            asset_id: Uuid::nil(),
            scan_id: None,
            source: SOURCE_EXPOSURE_RULES.to_string(),
            rule_id: "EXPOSED-TELNET".to_string(),
            title: "Telnet service exposed".to_string(),
            description: "Telnet sends data, including passwords, in clear text.".to_string(),
            severity: "high".to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: "potential".to_string(),
            port: Some(23),
            protocol: Some("tcp".to_string()),
            evidence: "23/tcp was open".to_string(),
            remediation: "Disable Telnet and use SSH instead.".to_string(),
        }
    }

    fn from_scanner() -> NewFinding {
        NewFinding {
            source: "openvas".to_string(),
            rule_id: "1.3.6.1.4.1.25623.1.0.000000".to_string(),
            title: "Example scanner finding".to_string(),
            severity: "critical".to_string(),
            cvss_score: Some(9.8),
            cve_id: Some("CVE-2021-44228".to_string()),
            certainty: "confirmed".to_string(),
            port: Some(8080),
            ..rule_based()
        }
    }

    #[test]
    fn valid_rule_based_finding_is_accepted() {
        assert!(rule_based().validate().is_ok());
    }

    #[test]
    fn valid_scanner_finding_with_cve_is_accepted() {
        assert!(from_scanner().validate().is_ok());
    }

    #[test]
    fn cve_id_format() {
        for good in ["CVE-2024-3094", "CVE-2021-44228", "CVE-2023-1234567"] {
            assert!(is_valid_cve_id(good), "{} should be valid", good);
        }
        for bad in [
            "cve-2024-3094",
            "CVE-24-3094",
            "CVE-2024-12",
            "CVE-2024-abcd",
            "CVE-2024-3094 ",
            "CVE-2024-3094; DROP",
            "CVE-2024",
            "",
        ] {
            assert!(!is_valid_cve_id(bad), "{:?} should be invalid", bad);
        }
    }

    #[test]
    fn cvss_bands() {
        let cases = [
            (0.0, "info"),
            (0.1, "low"),
            (3.9, "low"),
            (4.0, "medium"),
            (6.9, "medium"),
            (7.0, "high"),
            (8.9, "high"),
            (9.0, "critical"),
            (10.0, "critical"),
        ];
        for (score, label) in cases {
            assert_eq!(severity_from_cvss(score), label, "score {}", score);
        }
    }

    #[test]
    fn severity_must_match_cvss() {
        let mut finding = from_scanner();
        finding.severity = "low".to_string();
        assert!(finding.validate().is_err());

        let mut out_of_range = from_scanner();
        out_of_range.cvss_score = Some(10.5);
        assert!(out_of_range.validate().is_err());

        let mut not_a_number = from_scanner();
        not_a_number.cvss_score = Some(f64::NAN);
        assert!(not_a_number.validate().is_err());
    }

    #[test]
    fn rule_based_finding_cannot_carry_cve_or_cvss() {
        let mut with_cve = rule_based();
        with_cve.cve_id = Some("CVE-2021-44228".to_string());
        assert!(with_cve.validate().is_err());

        let mut with_cvss = rule_based();
        with_cvss.cvss_score = Some(7.5);
        with_cvss.severity = "high".to_string();
        assert!(with_cvss.validate().is_err());
    }

    #[test]
    fn rule_based_finding_cannot_be_confirmed() {
        let mut finding = rule_based();
        finding.certainty = "confirmed".to_string();

        assert!(finding.validate().is_err());
    }

    #[test]
    fn port_and_protocol_must_go_together() {
        let mut zero = rule_based();
        zero.port = Some(0);
        assert!(zero.validate().is_err());

        let mut no_protocol = rule_based();
        no_protocol.protocol = None;
        assert!(no_protocol.validate().is_err());

        let mut no_port = rule_based();
        no_port.port = None;
        assert!(no_port.validate().is_err());

        let mut bad_protocol = rule_based();
        bad_protocol.protocol = Some("icmp".to_string());
        assert!(bad_protocol.validate().is_err());

        let mut asset_wide = rule_based();
        asset_wide.port = None;
        asset_wide.protocol = None;
        assert!(asset_wide.validate().is_ok());
    }

    #[test]
    fn empty_or_unknown_values_are_rejected() {
        let mut empty_title = rule_based();
        empty_title.title = "   ".to_string();
        assert!(empty_title.validate().is_err());

        let mut long_title = rule_based();
        long_title.title = "a".repeat(MAX_TITLE_LEN + 1);
        assert!(long_title.validate().is_err());

        let mut bad_severity = rule_based();
        bad_severity.severity = "urgent".to_string();
        assert!(bad_severity.validate().is_err());

        let mut bad_certainty = rule_based();
        bad_certainty.certainty = "sure".to_string();
        assert!(bad_certainty.validate().is_err());

        assert!(validate_status("open").is_ok());
        assert!(validate_status("resolved").is_ok());
        assert!(validate_status("accepted").is_ok());
        assert!(validate_status("deleted").is_err());
    }
}