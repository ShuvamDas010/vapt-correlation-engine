use crate::models::finding::Finding;
use crate::scanner::target::is_allowed_target;
use std::net::IpAddr;

/// Risk score mein ek jodne wali baat, aur wajah.
#[derive(Debug, Clone, PartialEq)]
pub struct Factor {
    pub points: i32,
    pub reason: String,
}

/// Rule ki severity ke hisaab se shuruaati points.
pub fn base_points(severity: &str) -> i32 {
    match severity {
        "critical" => 85,
        "high" => 65,
        "medium" => 45,
        "low" => 25,
        _ => 10,
    }
}

fn raw_total(severity: &str, factors: &[Factor]) -> i32 {
    base_points(severity) + factors.iter().map(|factor| factor.points).sum::<i32>()
}

/// Kul score, 0 se 100 ke beech.
pub fn total(severity: &str, factors: &[Factor]) -> i32 {
    raw_total(severity, factors).clamp(0, 100)
}

/// Score 90 ya zyada ho to severity `critical` ho jaati hai, warna rule wali hi rehti hai.
pub fn final_severity(rule_severity: &str, score: i32) -> String {
    if score >= 90 {
        "critical".to_string()
    } else {
        rule_severity.to_string()
    }
}

/// Hisaab saaf bhasha mein.
pub fn breakdown(severity: &str, factors: &[Factor]) -> String {
    let raw = raw_total(severity, factors);
    let score = raw.clamp(0, 100);

    let mut text = format!(
        "Risk score {}/100: base {} ({} rule severity)",
        score,
        base_points(severity),
        severity
    );
    for factor in factors {
        text.push_str(&format!(", {:+} {}", factor.points, factor.reason));
    }
    if raw > 100 {
        text.push_str(", capped at 100");
    }
    if score >= 90 {
        text.push_str("; severity raised to critical because the score is 90 or more");
    }
    text.push('.');
    text
}

/// Koi bhi address private ya loopback range ke bahar ka ho.
pub fn external_source(ips: &[&str]) -> Option<Factor> {
    let external = ips.iter().any(|ip| {
        ip.parse::<IpAddr>()
            .map(|parsed| !is_allowed_target(parsed))
            .unwrap_or(false)
    });

    external.then(|| Factor {
        points: 10,
        reason: "the activity came from an address outside the private ranges".to_string(),
    })
}

/// Ghatnayein threshold ki kam se kam 3 guna.
pub fn intensity(count: usize, threshold: usize) -> Option<Factor> {
    if threshold > 0 && count >= threshold * 3 {
        Some(Factor {
            points: 10,
            reason: format!(
                "{} events is at least 3 times the threshold of {}",
                count, threshold
            ),
        })
    } else {
        None
    }
}

pub fn privileged_account(name: &str) -> Option<Factor> {
    let lower = name.to_ascii_lowercase();
    if ["root", "admin", "administrator"].contains(&lower.as_str()) {
        Some(Factor {
            points: 10,
            reason: format!("'{}' is a privileged account name", name),
        })
    } else {
        None
    }
}

/// Jis account ne login kiya, uspar pehle galat koshishein hui thi.
pub fn credential_match(success_user: &str, failed_users: &[&str]) -> Option<Factor> {
    let matched = failed_users
        .iter()
        .any(|failed| failed.eq_ignore_ascii_case(success_user));

    matched.then(|| Factor {
        points: 10,
        reason: format!(
            "the account '{}' that logged in had failed attempts just before",
            success_user
        ),
    })
}

pub fn asset_criticality(criticality: &str) -> Option<Factor> {
    let points = match criticality {
        "high" => 5,
        "critical" => 10,
        _ => return None,
    };

    Some(Factor {
        points,
        reason: format!("the asset has '{}' criticality", criticality),
    })
}

/// Asset par koi open high ya critical finding ho.
pub fn serious_open_finding(findings: &[Finding]) -> Option<Factor> {
    let serious = findings
        .iter()
        .any(|f| f.status == "open" && (f.severity == "high" || f.severity == "critical"));

    serious.then(|| Factor {
        points: 10,
        reason: "the asset has an open high or critical finding".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn finding(severity: &str, status: &str) -> Finding {
        Finding {
            id: Uuid::nil(),
            asset_id: Uuid::nil(),
            first_scan_id: None,
            last_scan_id: None,
            source: "exposure-rules".to_string(),
            rule_id: "RULE".to_string(),
            title: "t".to_string(),
            description: "d".to_string(),
            severity: severity.to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: "potential".to_string(),
            status: status.to_string(),
            port: 0,
            protocol: String::new(),
            evidence: "e".to_string(),
            remediation: "r".to_string(),
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
        }
    }

    fn factor(points: i32) -> Factor {
        Factor {
            points,
            reason: "because".to_string(),
        }
    }

    #[test]
    fn base_points_follow_the_severity() {
        assert_eq!(base_points("info"), 10);
        assert_eq!(base_points("low"), 25);
        assert_eq!(base_points("medium"), 45);
        assert_eq!(base_points("high"), 65);
        assert_eq!(base_points("critical"), 85);
    }

    #[test]
    fn total_is_capped_at_100_and_never_negative() {
        assert_eq!(total("high", &[factor(10), factor(10)]), 85);
        assert_eq!(total("critical", &[factor(10), factor(10)]), 100);
        assert_eq!(total("info", &[factor(-50)]), 0);
    }

    #[test]
    fn severity_becomes_critical_at_ninety() {
        assert_eq!(final_severity("high", 89), "high");
        assert_eq!(final_severity("high", 90), "critical");
        assert_eq!(final_severity("medium", 100), "critical");
    }

    #[test]
    fn external_source_ignores_private_addresses() {
        assert!(external_source(&["203.0.113.50"]).is_some());
        assert!(external_source(&["8.8.8.8"]).is_some());
        assert!(external_source(&["10.0.0.9", "192.168.0.5", "127.0.0.1"]).is_none());
        assert!(external_source(&["10.0.0.9", "8.8.8.8"]).is_some());
        assert!(external_source(&["not-an-ip"]).is_none());
        assert!(external_source(&[]).is_none());
    }

    #[test]
    fn intensity_needs_three_times_the_threshold() {
        assert!(intensity(14, 5).is_none());
        assert!(intensity(15, 5).is_some());
        assert!(intensity(100, 5).is_some());
        assert!(intensity(9, 3).is_some());
        assert!(intensity(8, 3).is_none());
    }

    #[test]
    fn privileged_account_names_and_credential_match() {
        assert!(privileged_account("root").is_some());
        assert!(privileged_account("Admin").is_some());
        assert!(privileged_account("administrator").is_some());
        assert!(privileged_account("kali").is_none());

        assert!(credential_match("root", &["admin", "ROOT"]).is_some());
        assert!(credential_match("kali", &["admin", "root"]).is_none());
        assert!(credential_match("kali", &[]).is_none());
    }

    #[test]
    fn criticality_points() {
        assert_eq!(asset_criticality("high").unwrap().points, 5);
        assert_eq!(asset_criticality("critical").unwrap().points, 10);
        assert!(asset_criticality("medium").is_none());
        assert!(asset_criticality("low").is_none());
    }

    #[test]
    fn only_open_high_or_critical_findings_count() {
        assert!(serious_open_finding(&[finding("high", "open")]).is_some());
        assert!(serious_open_finding(&[finding("critical", "open")]).is_some());
        assert!(serious_open_finding(&[finding("medium", "open")]).is_none());
        assert!(serious_open_finding(&[finding("high", "resolved")]).is_none());
        assert!(serious_open_finding(&[finding("high", "accepted")]).is_none());
        assert!(serious_open_finding(&[]).is_none());
    }

    #[test]
    fn breakdown_lists_every_step() {
        let factors = [
            Factor {
                points: 10,
                reason: "first reason".to_string(),
            },
            Factor {
                points: 10,
                reason: "second reason".to_string(),
            },
        ];

        let text = breakdown("high", &factors);

        assert!(text.starts_with("Risk score 85/100: base 65 (high rule severity)"));
        assert!(text.contains("+10 first reason"));
        assert!(text.contains("+10 second reason"));
        assert!(!text.contains("capped"));

        let capped = breakdown("critical", &factors);
        assert!(capped.contains("capped at 100"));
        assert!(capped.contains("raised to critical"));
    }
}