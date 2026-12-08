use crate::models::asset::Asset;
use crate::models::finding::Finding;
use serde::Serialize;
use uuid::Uuid;

/// Severity ke points.
pub fn severity_points(severity: &str) -> f64 {
    match severity {
        "critical" => 40.0,
        "high" => 25.0,
        "medium" => 10.0,
        "low" => 3.0,
        "info" => 1.0,
        _ => 0.0,
    }
}

/// `potential` finding sirf 60% ginti hai, `confirmed` poori.
pub fn certainty_factor(certainty: &str) -> f64 {
    match certainty {
        "confirmed" => 1.0,
        _ => 0.6,
    }
}

/// Asset jitna zaroori, utna zyada asar.
pub fn criticality_multiplier(criticality: &str) -> f64 {
    match criticality {
        "low" => 0.75,
        "high" => 1.25,
        "critical" => 1.5,
        _ => 1.0,
    }
}

/// 0 = none, 1 se 19 = low, 20 se 49 = medium, 50 se 79 = high, 80 se 100 = critical.
pub fn rating(score: u32) -> &'static str {
    match score {
        0 => "none",
        1..=19 => "low",
        20..=49 => "medium",
        50..=79 => "high",
        _ => "critical",
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Ek finding ne score mein kitne points jode.
#[derive(Debug, Clone, Serialize)]
pub struct Contribution {
    pub finding_id: Uuid,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub certainty: String,
    pub points: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RiskAssessment {
    pub asset_id: Uuid,
    pub asset_name: String,
    pub criticality: String,
    /// 0 se 100.
    pub score: u32,
    pub rating: String,
    /// Criticality lagne aur 100 par band hone se pehle ke points.
    pub exposure_points: f64,
    pub criticality_multiplier: f64,
    pub open_findings: usize,
    /// Jin findings ka risk maan liya gaya ("accepted"). Ye score mein nahi gintay.
    pub accepted_findings: usize,
    /// Sabse zyada points wali finding pehle.
    pub contributions: Vec<Contribution>,
    pub explanation: String,
}

/// Asset ke findings se risk nikalta hai. Sirf `open` findings gintay hain.
pub fn compute_risk(asset: &Asset, findings: &[Finding]) -> RiskAssessment {
    let mut contributions: Vec<Contribution> = findings
        .iter()
        .filter(|f| f.status == "open")
        .map(|f| Contribution {
            finding_id: f.id,
            rule_id: f.rule_id.clone(),
            title: f.title.clone(),
            severity: f.severity.clone(),
            certainty: f.certainty.clone(),
            points: round2(severity_points(&f.severity) * certainty_factor(&f.certainty)),
        })
        .collect();

    contributions.sort_by(|a, b| {
        b.points
            .partial_cmp(&a.points)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let accepted_findings = findings.iter().filter(|f| f.status == "accepted").count();
    let exposure_points = round2(contributions.iter().map(|c| c.points).sum());
    let multiplier = criticality_multiplier(&asset.criticality);
    let raw = exposure_points * multiplier;
    let score = raw.min(100.0).round() as u32;
    let rating_label = rating(score);

    let explanation = if contributions.is_empty() {
        "No open findings, so the risk score is 0.".to_string()
    } else {
        format!(
            "Risk {}/100 ({}). {} open finding(s) add {:.1} exposure points (potential findings count at 60%, confirmed at 100%); the asset's '{}' criticality multiplies this by {:.2}{}.",
            score,
            rating_label,
            contributions.len(),
            exposure_points,
            asset.criticality,
            multiplier,
            if raw > 100.0 { ", capped at 100" } else { "" }
        )
    };

    RiskAssessment {
        asset_id: asset.id,
        asset_name: asset.name.clone(),
        criticality: asset.criticality.clone(),
        score,
        rating: rating_label.to_string(),
        exposure_points,
        criticality_multiplier: multiplier,
        open_findings: contributions.len(),
        accepted_findings,
        contributions,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn asset(criticality: &str) -> Asset {
        Asset {
            id: Uuid::nil(),
            name: "Server".to_string(),
            ip_address: "10.0.0.5".to_string(),
            hostname: None,
            criticality: criticality.to_string(),
            description: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn finding(severity: &str, certainty: &str, status: &str) -> Finding {
        Finding {
            id: Uuid::nil(),
            asset_id: Uuid::nil(),
            first_scan_id: None,
            last_scan_id: None,
            source: "exposure-rules".to_string(),
            rule_id: format!("RULE-{}", severity),
            title: "Example".to_string(),
            description: "d".to_string(),
            severity: severity.to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: certainty.to_string(),
            status: status.to_string(),
            port: 0,
            protocol: String::new(),
            evidence: "e".to_string(),
            remediation: "r".to_string(),
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
        }
    }

    #[test]
    fn no_findings_means_zero_and_none() {
        let risk = compute_risk(&asset("medium"), &[]);

        assert_eq!(risk.score, 0);
        assert_eq!(risk.rating, "none");
        assert_eq!(risk.open_findings, 0);
        assert!(risk.contributions.is_empty());
        assert!(risk.explanation.contains("No open findings"));
    }

    #[test]
    fn a_potential_high_finding_counts_at_sixty_percent() {
        // 25 points x 0.6 = 15, medium asset x 1.0 = 15.
        let risk = compute_risk(&asset("medium"), &[finding("high", "potential", "open")]);

        assert_eq!(risk.exposure_points, 15.0);
        assert_eq!(risk.score, 15);
        assert_eq!(risk.rating, "low");
    }

    #[test]
    fn a_confirmed_finding_counts_in_full() {
        // 40 points x 1.0 = 40, medium asset x 1.0 = 40.
        let risk = compute_risk(&asset("medium"), &[finding("critical", "confirmed", "open")]);

        assert_eq!(risk.score, 40);
        assert_eq!(risk.rating, "medium");
    }

    #[test]
    fn asset_criticality_changes_the_score() {
        let findings = [finding("high", "potential", "open")];

        // 15 points: low asset x 0.75 = 11.25, critical asset x 1.5 = 22.5.
        assert_eq!(compute_risk(&asset("low"), &findings).score, 11);
        assert_eq!(compute_risk(&asset("medium"), &findings).score, 15);
        assert_eq!(compute_risk(&asset("high"), &findings).score, 19);
        assert_eq!(compute_risk(&asset("critical"), &findings).score, 23);
    }

    #[test]
    fn score_is_capped_at_one_hundred() {
        let findings: Vec<Finding> = (0..5)
            .map(|_| finding("critical", "confirmed", "open"))
            .collect();

        let risk = compute_risk(&asset("critical"), &findings);

        assert_eq!(risk.score, 100);
        assert_eq!(risk.rating, "critical");
        assert_eq!(risk.exposure_points, 200.0);
        assert!(risk.explanation.contains("capped at 100"));
    }

    #[test]
    fn resolved_and_accepted_findings_do_not_count() {
        let findings = [
            finding("critical", "confirmed", "resolved"),
            finding("high", "confirmed", "accepted"),
        ];

        let risk = compute_risk(&asset("critical"), &findings);

        assert_eq!(risk.score, 0);
        assert_eq!(risk.open_findings, 0);
        assert_eq!(risk.accepted_findings, 1);
    }

    #[test]
    fn rating_bands() {
        let cases = [
            (0, "none"),
            (1, "low"),
            (19, "low"),
            (20, "medium"),
            (49, "medium"),
            (50, "high"),
            (79, "high"),
            (80, "critical"),
            (100, "critical"),
        ];
        for (score, label) in cases {
            assert_eq!(rating(score), label, "score {}", score);
        }
    }

    #[test]
    fn contributions_are_sorted_by_points() {
        let findings = [
            finding("low", "potential", "open"),
            finding("critical", "potential", "open"),
            finding("high", "potential", "open"),
        ];

        let risk = compute_risk(&asset("medium"), &findings);
        let points: Vec<f64> = risk.contributions.iter().map(|c| c.points).collect();

        // critical 40x0.6 = 24, high 25x0.6 = 15, low 3x0.6 = 1.8
        assert_eq!(points, vec![24.0, 15.0, 1.8]);
        assert_eq!(risk.exposure_points, 40.8);
        assert_eq!(risk.score, 41);
    }

    #[test]
    fn explanation_names_the_score_and_the_criticality() {
        let risk = compute_risk(&asset("high"), &[finding("high", "potential", "open")]);

        assert!(risk.explanation.contains("19/100"));
        assert!(risk.explanation.contains("'high' criticality"));
        assert!(risk.explanation.contains("potential"));
    }
}