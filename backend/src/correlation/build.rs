use crate::correlation::detect::{AssetActivity, BruteforceAttempt, BruteforceSuccess};
use crate::correlation::score::{self, Factor};
use crate::models::asset::Asset;
use crate::models::event::Event;
use crate::models::finding::Finding;
use crate::models::incident::{NewEvidence, NewIncident};
use crate::models::rule::CorrelationRule;
use chrono::{DateTime, Utc};
use uuid::Uuid;

const MAX_FINDINGS_AS_EVIDENCE: usize = 10;
const MAX_SERIOUS_AS_EVIDENCE: usize = 5;
const MAX_SUMMARY_CHARS: usize = 400;

fn time_text(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn short(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_SUMMARY_CHARS)
        .collect()
}

fn event_evidence(event: &Event) -> NewEvidence {
    NewEvidence {
        kind: "event".to_string(),
        ref_id: event.id,
        occurred_at: event.event_time,
        summary: short(&format!("{}: {}", event.event_type, event.description)),
    }
}

fn finding_evidence(finding: &Finding) -> NewEvidence {
    NewEvidence {
        kind: "finding".to_string(),
        ref_id: finding.id,
        occurred_at: finding.last_seen_at,
        summary: short(&format!(
            "Open finding {} ({}, {}): {}",
            finding.rule_id, finding.severity, finding.certainty, finding.title
        )),
    }
}

fn asset_key(asset_id: Option<Uuid>) -> String {
    asset_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "none".to_string())
}

fn asset_line(asset: Option<&Asset>) -> String {
    match asset {
        Some(asset) => format!(
            "Asset: {} ({}), criticality {}.",
            asset.name, asset.ip_address, asset.criticality
        ),
        None => "Asset: not linked to a registered asset.".to_string(),
    }
}

fn rule_line(rule: &CorrelationRule) -> String {
    format!(
        "Rule: {} (threshold {}, window {} min).",
        rule.rule_key, rule.threshold, rule.window_minutes
    )
}

/// Sabse pehla aur sabse aakhri time.
fn bounds(events: &[&Event]) -> (DateTime<Utc>, DateTime<Utc>) {
    let first = events
        .iter()
        .map(|event| event.event_time)
        .min()
        .unwrap_or_else(Utc::now);
    let last = events
        .iter()
        .map(|event| event.event_time)
        .max()
        .unwrap_or(first);

    (first, last)
}

fn open_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings.iter().filter(|f| f.status == "open").collect()
}

/// Galat logins ke baad safal login: possible account compromise.
pub fn success_incident(
    rule: &CorrelationRule,
    detection: &BruteforceSuccess<'_>,
    asset: Option<&Asset>,
    open: &[Finding],
) -> NewIncident {
    let threshold = rule.threshold as usize;
    let success_user = detection.success.username.as_deref();
    let failed_users: Vec<&str> = detection
        .failures
        .iter()
        .filter_map(|failure| failure.username.as_deref())
        .collect();

    let mut factors: Vec<Factor> = Vec::new();
    factors.extend(score::external_source(&[detection.source_ip.as_str()]));
    factors.extend(score::intensity(detection.total, threshold));
    if let Some(user) = success_user {
        factors.extend(score::privileged_account(user));
        factors.extend(score::credential_match(user, &failed_users));
    }
    if let Some(asset) = asset {
        factors.extend(score::asset_criticality(&asset.criticality));
    }
    factors.extend(score::serious_open_finding(open));

    let risk = score::total(&rule.severity, &factors);
    let severity = score::final_severity(&rule.severity, risk);

    let who = match success_user {
        Some(user) => format!(" for '{}'", user),
        None => String::new(),
    };
    let explanation = format!(
        "Possible account compromise: {} failed login attempts from {} within {} minutes, followed by a successful login{} from the same address at {} UTC.\n{}\n{}\n{}",
        detection.total,
        detection.source_ip,
        rule.window_minutes,
        who,
        time_text(detection.success.event_time),
        rule_line(rule),
        asset_line(asset),
        score::breakdown(&rule.severity, &factors)
    );

    let mut all_events: Vec<&Event> = detection.failures.clone();
    all_events.push(detection.success);
    let (first_event_at, last_event_at) = bounds(&all_events);

    let mut evidence: Vec<NewEvidence> = all_events.iter().map(|e| event_evidence(e)).collect();
    evidence.extend(
        open.iter()
            .filter(|f| f.status == "open" && (f.severity == "high" || f.severity == "critical"))
            .take(MAX_SERIOUS_AS_EVIDENCE)
            .map(finding_evidence),
    );

    NewIncident {
        rule_key: rule.rule_key.clone(),
        asset_id: detection.asset_id,
        title: format!("Possible account compromise from {}", detection.source_ip),
        explanation,
        severity,
        risk_score: risk,
        source_ip: Some(detection.source_ip.clone()),
        username: success_user.map(str::to_string),
        dedup_key: format!(
            "{}|{}|{}|{}",
            rule.rule_key,
            asset_key(detection.asset_id),
            detection.source_ip,
            detection.success.id
        ),
        first_event_at,
        last_event_at,
        evidence,
    }
}

/// Galat logins ka jhund, bina safal login ke: possible password guessing.
pub fn attempt_incident(
    rule: &CorrelationRule,
    detection: &BruteforceAttempt<'_>,
    asset: Option<&Asset>,
    open: &[Finding],
) -> NewIncident {
    let threshold = rule.threshold as usize;

    let mut factors: Vec<Factor> = Vec::new();
    factors.extend(score::external_source(&[detection.source_ip.as_str()]));
    factors.extend(score::intensity(detection.total, threshold));
    if let Some(asset) = asset {
        factors.extend(score::asset_criticality(&asset.criticality));
    }
    factors.extend(score::serious_open_finding(open));

    let risk = score::total(&rule.severity, &factors);
    let severity = score::final_severity(&rule.severity, risk);
    let (first_event_at, last_event_at) = bounds(&detection.failures);

    let explanation = format!(
        "Possible password guessing: {} failed login attempts from {} between {} and {} UTC. No successful login from that address followed within the time window.\n{}\n{}\n{}",
        detection.total,
        detection.source_ip,
        time_text(first_event_at),
        time_text(last_event_at),
        rule_line(rule),
        asset_line(asset),
        score::breakdown(&rule.severity, &factors)
    );

    let mut evidence: Vec<NewEvidence> = detection
        .failures
        .iter()
        .map(|e| event_evidence(e))
        .collect();
    evidence.extend(
        open.iter()
            .filter(|f| f.status == "open" && (f.severity == "high" || f.severity == "critical"))
            .take(MAX_SERIOUS_AS_EVIDENCE)
            .map(finding_evidence),
    );

    let first_id = detection
        .failures
        .first()
        .map(|e| e.id.to_string())
        .unwrap_or_default();

    NewIncident {
        rule_key: rule.rule_key.clone(),
        asset_id: detection.asset_id,
        title: format!("Repeated failed logins from {}", detection.source_ip),
        explanation,
        severity,
        risk_score: risk,
        source_ip: Some(detection.source_ip.clone()),
        username: None,
        dedup_key: format!(
            "{}|{}|{}|{}",
            rule.rule_key,
            asset_key(detection.asset_id),
            detection.source_ip,
            first_id
        ),
        first_event_at,
        last_event_at,
        evidence,
    }
}

/// Kamzor (open finding wale) asset par shak wali activity.
pub fn asset_activity_incident(
    rule: &CorrelationRule,
    detection: &AssetActivity<'_>,
    asset: &Asset,
    open: &[Finding],
) -> NewIncident {
    let threshold = rule.threshold as usize;
    let ips: Vec<&str> = detection
        .events
        .iter()
        .filter_map(|event| event.source_ip.as_deref())
        .collect();
    let open_list = open_findings(open);

    let mut factors: Vec<Factor> = Vec::new();
    factors.extend(score::external_source(&ips));
    factors.extend(score::intensity(detection.total, threshold));
    factors.extend(score::asset_criticality(&asset.criticality));
    factors.extend(score::serious_open_finding(open));

    let risk = score::total(&rule.severity, &factors);
    let severity = score::final_severity(&rule.severity, risk);
    let (first_event_at, last_event_at) = bounds(&detection.events);

    let finding_names: Vec<&str> = open_list
        .iter()
        .take(5)
        .map(|f| f.rule_id.as_str())
        .collect();
    let explanation = format!(
        "Suspicious activity against {}: {} events (failed logins, unknown users, web requests or account changes) between {} and {} UTC. The asset already has {} open finding(s), including: {}. The existing weakness makes this activity more serious.\n{}\n{}\n{}",
        asset.name,
        detection.total,
        time_text(first_event_at),
        time_text(last_event_at),
        open_list.len(),
        finding_names.join(", "),
        rule_line(rule),
        asset_line(Some(asset)),
        score::breakdown(&rule.severity, &factors)
    );

    let mut evidence: Vec<NewEvidence> = detection
        .events
        .iter()
        .map(|e| event_evidence(e))
        .collect();
    evidence.extend(
        open_list
            .into_iter()
            .take(MAX_FINDINGS_AS_EVIDENCE)
            .map(finding_evidence),
    );

    let first_id = detection
        .events
        .first()
        .map(|e| e.id.to_string())
        .unwrap_or_default();

    NewIncident {
        rule_key: rule.rule_key.clone(),
        asset_id: Some(detection.asset_id),
        title: format!("Suspicious activity against {}", asset.name),
        explanation,
        severity,
        risk_score: risk,
        source_ip: detection.events.first().and_then(|e| e.source_ip.clone()),
        username: None,
        dedup_key: format!("{}|{}|{}", rule.rule_key, detection.asset_id, first_id),
        first_event_at,
        last_event_at,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 8, 0, 0, 0).unwrap() + Duration::seconds(seconds)
    }

    fn event(n: u128, seconds: i64, kind: &str, ip: Option<&str>, user: Option<&str>) -> Event {
        Event {
            id: Uuid::from_u128(n),
            fingerprint: format!("fp-{}", n),
            event_time: at(seconds),
            received_at: at(seconds),
            source: "linux-auth".to_string(),
            host: None,
            asset_id: None,
            source_ip: ip.map(str::to_string),
            destination_ip: None,
            username: user.map(str::to_string),
            event_type: kind.to_string(),
            severity: "low".to_string(),
            description: format!("description {}", n),
            raw_event: format!("raw {}", n),
        }
    }

    fn rule(key: &str, rule_type: &str, severity: &str, window: i32, threshold: i32) -> CorrelationRule {
        CorrelationRule {
            id: Uuid::nil(),
            rule_key: key.to_string(),
            name: "name".to_string(),
            description: "description".to_string(),
            rule_type: rule_type.to_string(),
            enabled: true,
            window_minutes: window,
            threshold,
            severity: severity.to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn asset(criticality: &str) -> Asset {
        Asset {
            id: Uuid::from_u128(900),
            name: "Kali VM".to_string(),
            ip_address: "192.168.0.238".to_string(),
            hostname: None,
            criticality: criticality.to_string(),
            description: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn finding(severity: &str) -> Finding {
        Finding {
            id: Uuid::from_u128(700),
            asset_id: Uuid::from_u128(900),
            first_scan_id: None,
            last_scan_id: None,
            source: "exposure-rules".to_string(),
            rule_id: "EXPOSED-TELNET".to_string(),
            title: "Telnet service reachable".to_string(),
            description: "d".to_string(),
            severity: severity.to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: "potential".to_string(),
            status: "open".to_string(),
            port: 23,
            protocol: "tcp".to_string(),
            evidence: "e".to_string(),
            remediation: "r".to_string(),
            first_seen_at: Utc::now(),
            last_seen_at: at(500),
        }
    }

    fn six_failures(ip: &str, user: &str) -> Vec<Event> {
        (0..6)
            .map(|i| event(1 + i, i as i64 * 10, "auth_failure", Some(ip), Some(user)))
            .collect()
    }

    #[test]
    fn success_incident_for_the_sample_shape() {
        let failures = six_failures("203.0.113.50", "admin");
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("kali"));
        let detection = BruteforceSuccess {
            asset_id: None,
            source_ip: "203.0.113.50".to_string(),
            total: 6,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let incident = success_incident(&rule, &detection, None, &[]);

        assert_eq!(incident.risk_score, 75);
        assert_eq!(incident.severity, "high");
        assert_eq!(incident.title, "Possible account compromise from 203.0.113.50");
        assert_eq!(incident.username.as_deref(), Some("kali"));
        assert_eq!(incident.source_ip.as_deref(), Some("203.0.113.50"));
        assert_eq!(incident.evidence.len(), 7);
        assert_eq!(incident.first_event_at, at(0));
        assert_eq!(incident.last_event_at, at(60));
        assert!(incident.dedup_key.contains(&Uuid::from_u128(50).to_string()));
        assert!(incident.explanation.contains("6 failed login attempts"));
        assert!(incident.explanation.contains("'kali'"));
        assert!(incident.explanation.contains("Risk score 75/100"));
        assert!(incident.explanation.contains("ssh-bruteforce-then-success"));
        assert!(incident.explanation.contains("not linked to a registered asset"));
        assert!(incident.validated().is_ok());
    }

    #[test]
    fn a_guessed_privileged_account_becomes_critical() {
        let failures = six_failures("203.0.113.50", "root");
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("root"));
        let detection = BruteforceSuccess {
            asset_id: None,
            source_ip: "203.0.113.50".to_string(),
            total: 6,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let incident = success_incident(&rule, &detection, None, &[]);

        // 65 + 10 (bahar ka address) + 10 (privileged) + 10 (wahi account) = 95.
        assert_eq!(incident.risk_score, 95);
        assert_eq!(incident.severity, "critical");
        assert!(incident.explanation.contains("raised to critical"));
    }

    #[test]
    fn intense_attacks_score_higher() {
        let failures = six_failures("203.0.113.50", "admin");
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("kali"));
        let detection = BruteforceSuccess {
            asset_id: None,
            source_ip: "203.0.113.50".to_string(),
            total: 15,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let incident = success_incident(&rule, &detection, None, &[]);

        // 65 + 10 (bahar ka address) + 10 (15 galat logins, 5 ke 3 guna).
        assert_eq!(incident.risk_score, 85);
        assert_eq!(incident.severity, "high");
    }

    #[test]
    fn asset_criticality_and_serious_findings_add_points_and_evidence() {
        let failures = six_failures("203.0.113.50", "admin");
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("kali"));
        let target = asset("critical");
        let detection = BruteforceSuccess {
            asset_id: Some(target.id),
            source_ip: "203.0.113.50".to_string(),
            total: 6,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let incident = success_incident(&rule, &detection, Some(&target), &[finding("high")]);

        // 65 + 10 (bahar ka address) + 10 (critical asset) + 10 (open high finding) = 95.
        assert_eq!(incident.risk_score, 95);
        assert_eq!(incident.severity, "critical");
        assert_eq!(incident.evidence.iter().filter(|e| e.kind == "finding").count(), 1);
        assert_eq!(incident.evidence.iter().filter(|e| e.kind == "event").count(), 7);
        assert!(incident.explanation.contains("Kali VM"));
        assert!(incident.validated().is_ok());
    }

    #[test]
    fn attempt_incident_has_a_medium_base_and_no_username() {
        let failures = six_failures("10.0.0.9", "root");
        let detection = BruteforceAttempt {
            asset_id: None,
            source_ip: "10.0.0.9".to_string(),
            total: 6,
            failures: failures.iter().collect(),
        };
        let rule = rule("ssh-bruteforce-attempt", "bruteforce_attempt", "medium", 10, 5);

        let incident = attempt_incident(&rule, &detection, None, &[]);

        assert_eq!(incident.risk_score, 45);
        assert_eq!(incident.severity, "medium");
        assert_eq!(incident.title, "Repeated failed logins from 10.0.0.9");
        assert_eq!(incident.username, None);
        assert_eq!(incident.evidence.len(), 6);
        assert!(incident.explanation.contains("Possible password guessing"));
        assert!(incident.dedup_key.contains(&Uuid::from_u128(1).to_string()));
        assert!(incident.validated().is_ok());
    }

    #[test]
    fn asset_activity_incident_lists_events_and_findings() {
        let events: Vec<Event> = (0..3)
            .map(|i| event(1 + i, i as i64 * 20, "web_request", None, None))
            .collect();
        let target = asset("low");
        let detection = AssetActivity {
            asset_id: target.id,
            total: 3,
            events: events.iter().collect(),
        };
        let rule = rule("attack-on-vulnerable-asset", "attack_on_vulnerable_asset", "high", 60, 3);

        let incident = asset_activity_incident(&rule, &detection, &target, &[finding("low"), finding("medium")]);

        // Shuruaat 65, koi aur factor nahi (private ya koi address nahi, low criticality, koi serious finding nahi).
        assert_eq!(incident.risk_score, 65);
        assert_eq!(incident.severity, "high");
        assert_eq!(incident.asset_id, Some(target.id));
        assert_eq!(incident.title, "Suspicious activity against Kali VM");
        assert_eq!(incident.evidence.iter().filter(|e| e.kind == "event").count(), 3);
        assert_eq!(incident.evidence.iter().filter(|e| e.kind == "finding").count(), 2);
        assert!(incident.explanation.contains("2 open finding(s)"));
        assert!(incident.explanation.contains("EXPOSED-TELNET"));
        assert!(incident.validated().is_ok());
    }

    #[test]
    fn dedup_keys_are_stable_and_depend_on_the_target() {
        let failures = six_failures("203.0.113.50", "admin");
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("kali"));
        let make = |asset_id: Option<Uuid>| BruteforceSuccess {
            asset_id,
            source_ip: "203.0.113.50".to_string(),
            total: 6,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let first = success_incident(&rule, &make(None), None, &[]);
        let again = success_incident(&rule, &make(None), None, &[]);
        let other_asset = success_incident(&rule, &make(Some(Uuid::from_u128(5))), None, &[]);

        assert_eq!(first.dedup_key, again.dedup_key);
        assert_ne!(first.dedup_key, other_asset.dedup_key);
    }

    #[test]
    fn long_descriptions_are_shortened_for_the_evidence() {
        let mut failures = six_failures("203.0.113.50", "admin");
        failures[0].description = "x".repeat(2000);
        let success = event(50, 60, "auth_success", Some("203.0.113.50"), Some("kali"));
        let detection = BruteforceSuccess {
            asset_id: None,
            source_ip: "203.0.113.50".to_string(),
            total: 6,
            failures: failures.iter().collect(),
            success: &success,
        };
        let rule = rule("ssh-bruteforce-then-success", "bruteforce_success", "high", 10, 5);

        let incident = success_incident(&rule, &detection, None, &[]);

        assert!(incident.evidence.iter().all(|e| e.summary.chars().count() <= MAX_SUMMARY_CHARS));
        assert!(incident.validated().is_ok());
    }
}