use crate::analysis::risk::RiskAssessment;
use crate::models::asset::Asset;
use crate::models::finding::Finding;
use crate::models::incident::{Evidence, Incident};
use crate::models::scan::{Scan, ScanPort};
use chrono::{DateTime, Utc};

pub struct IncidentWithEvidence {
    pub incident: Incident,
    pub evidence: Vec<Evidence>,
}

/// Report banane ke liye saara data.
pub struct ReportData {
    pub asset: Asset,
    pub scan: Option<Scan>,
    pub ports: Vec<ScanPort>,
    pub findings: Vec<Finding>,
    pub risk: RiskAssessment,
    pub incidents: Vec<IncidentWithEvidence>,
    pub generated_at: DateTime<Utc>,
}

const STYLE: &str = "\
body{font-family:Segoe UI,Arial,sans-serif;color:#1f2933;max-width:960px;margin:24px auto;padding:0 16px;line-height:1.45}\
h1{font-size:26px;margin-bottom:4px}h2{font-size:20px;margin-top:32px;border-bottom:2px solid #d9e2ec;padding-bottom:4px}\
h3{font-size:16px;margin:0 0 6px 0}\
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:14px}\
th,td{border:1px solid #d9e2ec;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f0f4f8}\
.meta{color:#52606d;font-size:13px}\
.box{border:1px solid #d9e2ec;border-radius:6px;padding:12px;margin:8px 0;background:#f8fafc}\
.incident{border:1px solid #d9e2ec;border-radius:6px;padding:12px;margin:12px 0}\
.explain{white-space:pre-wrap;background:#f8fafc;border-left:4px solid #9fb3c8;padding:8px 12px;margin:8px 0;font-size:14px}\
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}\
.sev-critical{background:#8b0000}.sev-high{background:#d64545}.sev-medium{background:#e08e0b}.sev-low{background:#3f8f5f}.sev-info{background:#627d98}\
.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:#e4e7eb}\
.score{font-size:34px;font-weight:700}\
@media print{body{margin:0}.incident{page-break-inside:avoid}}";

/// Text ko HTML mein safe banata hai: `<`, `>`, `&` aur quotes badal jaate hain.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn report_title(asset: &Asset) -> String {
    format!("Security assessment: {}", asset.name)
}

/// CSS class sirf ek fixed list se aati hai, kabhi data se nahi.
fn severity_class(severity: &str) -> &'static str {
    match severity {
        "critical" => "sev-critical",
        "high" => "sev-high",
        "medium" => "sev-medium",
        "low" => "sev-low",
        _ => "sev-info",
    }
}

fn badge(severity: &str) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        severity_class(severity),
        escape(severity)
    )
}

fn tag(text: &str) -> String {
    format!("<span class=\"tag\">{}</span>", escape(text))
}

fn when(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// `cells` pehle se safe (escape kiye hue) HTML hone chahiye.
fn row(cells: &[String]) -> String {
    let mut out = String::from("<tr>");
    for cell in cells {
        out.push_str("<td>");
        out.push_str(cell);
        out.push_str("</td>");
    }
    out.push_str("</tr>\n");
    out
}

fn table(headers: &[&str], rows: &str) -> String {
    let mut out = String::from("<table><tr>");
    for header in headers {
        out.push_str(&format!("<th>{}</th>", escape(header)));
    }
    out.push_str("</tr>\n");
    out.push_str(rows);
    out.push_str("</table>\n");
    out
}

fn detection(port: &ScanPort) -> String {
    match (port.detection_method.as_deref(), port.confidence) {
        (Some("table"), Some(c)) => format!("guess from the port number ({}/10)", c),
        (Some("probed"), Some(c)) => format!("detected by probing ({}/10)", c),
        (Some(other), _) => other.to_string(),
        _ => "not available".to_string(),
    }
}

fn open_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings.iter().filter(|f| f.status == "open").collect()
}

fn header_section(data: &ReportData) -> String {
    let asset = &data.asset;
    let hostname = asset.hostname.as_deref().unwrap_or("-");

    format!(
        "<h1>{}</h1>\n<p class=\"meta\">Generated {} &middot; Asset {} ({}) &middot; hostname {} &middot; criticality {}</p>\n",
        escape(&report_title(asset)),
        when(data.generated_at),
        escape(&asset.name),
        escape(&asset.ip_address),
        escape(hostname),
        escape(&asset.criticality)
    )
}

fn summary_section(data: &ReportData) -> String {
    let mut counts = String::new();
    for severity in ["critical", "high", "medium", "low", "info"] {
        let n = data
            .findings
            .iter()
            .filter(|f| f.status == "open" && f.severity == severity)
            .count();
        counts.push_str(&format!("{} {} &nbsp; ", badge(severity), n));
    }

    let active = data
        .incidents
        .iter()
        .filter(|i| i.incident.status == "open" || i.incident.status == "investigating")
        .count();

    format!(
        "<h2>Summary</h2>\n<div class=\"box\"><div class=\"score\">{}/100</div><div>Risk rating: {}</div>\
         <p>Open findings by severity: {}</p><p>Incidents: {} in total, {} active.</p></div>\n",
        data.risk.score,
        badge(&data.risk.rating),
        counts,
        data.incidents.len(),
        active
    )
}

fn method_section() -> String {
    "<h2>Scope and method</h2>\n<p>The asset was scanned with Nmap (connect scan, service detection, top 100 ports). \
     Findings come from rule-based checks on the open ports and are <b>potential exposures, not confirmed \
     vulnerabilities</b>, unless a finding is marked <i>confirmed</i>. Security logs were collected and correlated with \
     the findings by rule. No exploitation or password guessing was performed.</p>\n"
        .to_string()
}

fn scan_section(data: &ReportData) -> String {
    let mut out = String::from("<h2>Scan results</h2>\n");

    let Some(scan) = &data.scan else {
        out.push_str("<p>No completed scan for this asset yet.</p>\n");
        return out;
    };

    out.push_str(&format!(
        "<p class=\"meta\">Scan finished {} &middot; host state: {} &middot; Nmap {} &middot; {} seconds</p>\n",
        scan.finished_at.map(when).unwrap_or_else(|| "-".to_string()),
        escape(scan.host_state.as_deref().unwrap_or("unknown")),
        escape(scan.nmap_version.as_deref().unwrap_or("-")),
        scan.elapsed_seconds
            .map(|s| format!("{:.1}", s))
            .unwrap_or_else(|| "-".to_string())
    ));

    if data.ports.is_empty() {
        out.push_str("<p>No ports were reported by the scan.</p>\n");
    } else {
        let mut rows = String::new();
        for port in &data.ports {
            let product = match (&port.product, &port.version) {
                (Some(p), Some(v)) => format!("{} {}", p, v),
                (Some(p), None) => p.clone(),
                _ => "-".to_string(),
            };
            rows.push_str(&row(&[
                escape(&format!("{}/{}", port.port, port.protocol)),
                tag(&port.state),
                escape(port.service.as_deref().unwrap_or("-")),
                escape(&product),
                escape(&detection(port)),
            ]));
        }
        out.push_str(&table(
            &["Port", "State", "Service", "Product", "Detection"],
            &rows,
        ));
    }

    if scan.ports_not_shown > 0 {
        out.push_str(&format!(
            "<p class=\"meta\">{} further ports were {} and are not listed.</p>\n",
            scan.ports_not_shown,
            escape(scan.not_shown_state.as_deref().unwrap_or("not shown"))
        ));
    }

    out
}

fn findings_section(data: &ReportData) -> String {
    let mut out = String::from("<h2>Findings</h2>\n");
    if data.findings.is_empty() {
        out.push_str("<p>No findings for this asset.</p>\n");
        return out;
    }

    let mut rows = String::new();
    for finding in &data.findings {
        let location = if finding.port > 0 {
            format!("{}/{}", finding.port, finding.protocol)
        } else {
            "-".to_string()
        };
        rows.push_str(&row(&[
            badge(&finding.severity),
            tag(&finding.certainty),
            escape(&finding.title),
            escape(&location),
            tag(&finding.status),
            escape(&finding.evidence),
        ]));
    }
    out.push_str(&table(
        &["Severity", "Certainty", "Title", "Port", "Status", "Evidence"],
        &rows,
    ));
    out
}

fn risk_section(data: &ReportData) -> String {
    let risk = &data.risk;
    let mut out = String::from("<h2>Risk assessment</h2>\n");
    out.push_str(&format!("<p>{}</p>\n", escape(&risk.explanation)));

    if !risk.contributions.is_empty() {
        let mut rows = String::new();
        for c in &risk.contributions {
            rows.push_str(&row(&[
                escape(&c.rule_id),
                badge(&c.severity),
                tag(&c.certainty),
                escape(&format!("{:.1}", c.points)),
            ]));
        }
        out.push_str(&table(&["Finding", "Severity", "Certainty", "Points"], &rows));
    }

    out
}

fn incidents_section(data: &ReportData) -> String {
    let mut out = String::from("<h2>Incidents</h2>\n");
    if data.incidents.is_empty() {
        out.push_str("<p>No incidents were raised for this asset.</p>\n");
        return out;
    }

    for item in &data.incidents {
        let incident = &item.incident;
        out.push_str("<div class=\"incident\">\n");
        out.push_str(&format!(
            "<h3>{} {} {}</h3>\n",
            escape(&incident.title),
            badge(&incident.severity),
            tag(&incident.status)
        ));
        out.push_str(&format!(
            "<p class=\"meta\">Rule {} &middot; risk score {}/100 &middot; {} to {}</p>\n",
            escape(&incident.rule_key),
            incident.risk_score,
            when(incident.first_event_at),
            when(incident.last_event_at)
        ));
        out.push_str(&format!(
            "<div class=\"explain\">{}</div>\n",
            escape(&incident.explanation)
        ));

        let mut rows = String::new();
        for evidence in &item.evidence {
            rows.push_str(&row(&[
                escape(&when(evidence.occurred_at)),
                tag(&evidence.kind),
                escape(&evidence.summary),
            ]));
        }
        out.push_str(&table(&["Time", "Kind", "Evidence"], &rows));
        out.push_str("</div>\n");
    }

    out
}

/// Sirf open findings ki salah, ek rule ki ek hi baar.
fn remediation_section(data: &ReportData) -> String {
    let mut out = String::from("<h2>Recommended actions</h2>\n");
    let open = open_findings(&data.findings);
    if open.is_empty() {
        out.push_str("<p>No open findings, so no actions are needed.</p>\n");
        return out;
    }

    let mut seen: Vec<&str> = Vec::new();
    out.push_str("<ol>\n");
    for finding in open {
        if seen.contains(&finding.rule_id.as_str()) {
            continue;
        }
        seen.push(finding.rule_id.as_str());
        out.push_str(&format!(
            "<li><b>{}</b> {}: {}</li>\n",
            escape(&finding.title),
            badge(&finding.severity),
            escape(&finding.remediation)
        ));
    }
    out.push_str("</ol>\n");
    out
}

fn limits_section() -> String {
    "<h2>Limitations</h2>\n<ul>\n\
     <li>Only the 100 most common ports were scanned, so other open ports may exist.</li>\n\
     <li>Findings are based on open ports and service names; they do not prove that a vulnerability exists.</li>\n\
     <li>No CVE or CVSS data is included unless a finding says so.</li>\n\
     <li>Incident detection depends on the logs that were collected and on the configured rules.</li>\n\
     </ul>\n"
        .to_string()
}

/// Poora report, ek akeli HTML file ke roop mein (koi bahar ki file ya script nahi).
pub fn render(data: &ReportData) -> String {
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str(&format!(
        "<title>{}</title>\n",
        escape(&report_title(&data.asset))
    ));
    html.push_str("<style>");
    html.push_str(STYLE);
    html.push_str("</style>\n</head>\n<body>\n");

    html.push_str(&header_section(data));
    html.push_str(&summary_section(data));
    html.push_str(&method_section());
    html.push_str(&scan_section(data));
    html.push_str(&findings_section(data));
    html.push_str(&risk_section(data));
    html.push_str(&incidents_section(data));
    html.push_str(&remediation_section(data));
    html.push_str(&limits_section());

    html.push_str("</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::risk::compute_risk;
    use chrono::Duration;
    use uuid::Uuid;

    fn asset(name: &str) -> Asset {
        Asset {
            id: Uuid::from_u128(900),
            name: name.to_string(),
            ip_address: "192.168.0.238".to_string(),
            hostname: None,
            criticality: "low".to_string(),
            description: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn finding(rule: &str, port: i32, status: &str, remediation: &str, evidence: &str) -> Finding {
        Finding {
            id: Uuid::from_u128(700 + port as u128),
            asset_id: Uuid::from_u128(900),
            first_scan_id: None,
            last_scan_id: None,
            source: "exposure-rules".to_string(),
            rule_id: rule.to_string(),
            title: format!("Title of {}", rule),
            description: "d".to_string(),
            severity: "high".to_string(),
            cvss_score: None,
            cve_id: None,
            certainty: "potential".to_string(),
            status: status.to_string(),
            port,
            protocol: "tcp".to_string(),
            evidence: evidence.to_string(),
            remediation: remediation.to_string(),
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
        }
    }

    fn scan() -> Scan {
        Scan {
            id: Uuid::from_u128(800),
            asset_id: Uuid::from_u128(900),
            target_ip: "192.168.0.238".to_string(),
            status: "completed".to_string(),
            requested_by: None,
            error_message: None,
            nmap_version: Some("7.80".to_string()),
            elapsed_seconds: Some(37.4),
            host_state: Some("up".to_string()),
            ports_not_shown: 99,
            not_shown_state: Some("filtered".to_string()),
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: Some(Utc::now()),
        }
    }

    fn port(number: i32, method: &str, confidence: i16) -> ScanPort {
        ScanPort {
            id: Uuid::from_u128(600 + number as u128),
            scan_id: Uuid::from_u128(800),
            port: number,
            protocol: "tcp".to_string(),
            state: "open".to_string(),
            service: Some("http".to_string()),
            product: Some("SimpleHTTPServer".to_string()),
            version: Some("0.6".to_string()),
            extra_info: None,
            detection_method: Some(method.to_string()),
            confidence: Some(confidence),
        }
    }

    fn incident(title: &str, explanation: &str, evidence_summary: &str) -> IncidentWithEvidence {
        let now = Utc::now();
        IncidentWithEvidence {
            incident: Incident {
                id: Uuid::from_u128(500),
                rule_key: "ssh-bruteforce-then-success".to_string(),
                asset_id: Some(Uuid::from_u128(900)),
                title: title.to_string(),
                explanation: explanation.to_string(),
                severity: "high".to_string(),
                risk_score: 75,
                status: "open".to_string(),
                source_ip: Some("203.0.113.50".to_string()),
                username: Some("kali".to_string()),
                dedup_key: "key".to_string(),
                first_event_at: now - Duration::minutes(5),
                last_event_at: now,
                created_at: now,
                updated_at: now,
            },
            evidence: vec![Evidence {
                id: Uuid::from_u128(400),
                incident_id: Uuid::from_u128(500),
                kind: "event".to_string(),
                ref_id: Uuid::from_u128(300),
                occurred_at: now,
                summary: evidence_summary.to_string(),
            }],
        }
    }

    fn data(asset_name: &str, findings: Vec<Finding>, incidents: Vec<IncidentWithEvidence>) -> ReportData {
        let target = asset(asset_name);
        let risk = compute_risk(&target, &findings);
        ReportData {
            asset: target,
            scan: Some(scan()),
            ports: vec![port(8000, "probed", 10), port(445, "table", 3)],
            findings,
            risk,
            incidents,
            generated_at: Utc::now(),
        }
    }

    #[test]
    fn escape_handles_every_special_character() {
        assert_eq!(
            escape("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(escape("plain text"), "plain text");
    }

    #[test]
    fn report_contains_the_main_sections_and_data() {
        let findings = vec![finding("EXPOSED-TELNET", 23, "open", "Disable Telnet.", "23/tcp was open")];
        let html = render(&data(
            "Kali VM",
            findings,
            vec![incident("Possible account compromise", "Six failed logins.", "auth_failure: failed")],
        ));

        for text in [
            "Security assessment: Kali VM",
            "Summary",
            "Scope and method",
            "Scan results",
            "Findings",
            "Risk assessment",
            "Incidents",
            "Recommended actions",
            "Limitations",
            "SimpleHTTPServer 0.6",
            "guess from the port number (3/10)",
            "detected by probing (10/10)",
            "99 further ports were filtered",
            "Possible account compromise",
            "Disable Telnet.",
            "192.168.0.238",
        ] {
            assert!(html.contains(text), "report should contain {:?}", text);
        }
    }

    #[test]
    fn untrusted_text_is_escaped_everywhere() {
        let script = "<script>alert(1)</script>";
        let image = "\"><img src=x onerror=alert(1)>";
        let findings = vec![finding("EXPOSED-TELNET", 23, "open", script, image)];
        let html = render(&data(
            "<b>Evil</b>",
            findings,
            vec![incident(script, image, script)],
        ));

        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<b>Evil"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;b&gt;Evil&lt;/b&gt;"));
    }

    #[test]
    fn an_unknown_severity_cannot_inject_a_class() {
        let evil = "x\" onmouseover=\"alert(1)";

        let text = badge(evil);

        assert!(text.contains("class=\"badge sev-info\""));
        assert!(!text.contains("onmouseover=\"alert"));
        assert!(text.contains("&quot;"));
    }

    #[test]
    fn a_report_without_scan_or_incidents_says_so() {
        let mut report = data("Kali VM", Vec::new(), Vec::new());
        report.scan = None;
        report.ports = Vec::new();

        let html = render(&report);

        assert!(html.contains("No completed scan for this asset yet."));
        assert!(html.contains("No findings for this asset."));
        assert!(html.contains("No incidents were raised for this asset."));
        assert!(html.contains("No open findings, so no actions are needed."));
    }

    #[test]
    fn only_open_findings_are_recommended_and_once_per_rule() {
        let findings = vec![
            finding("EXPOSED-FTP", 21, "open", "OPEN_FIX_TEXT", "21/tcp open"),
            finding("EXPOSED-FTP", 2121, "open", "OPEN_FIX_TEXT", "2121/tcp open"),
            finding("EXPOSED-TELNET", 23, "resolved", "RESOLVED_FIX_TEXT", "23/tcp open"),
        ];

        let html = render(&data("Kali VM", findings, Vec::new()));

        assert_eq!(html.matches("OPEN_FIX_TEXT").count(), 1);
        assert_eq!(html.matches("RESOLVED_FIX_TEXT").count(), 0);
    }

    #[test]
    fn the_report_is_self_contained() {
        let html = render(&data(
            "Kali VM",
            vec![finding("EXPOSED-TELNET", 23, "open", "Disable Telnet.", "23/tcp was open")],
            vec![incident("Title", "Explanation", "Evidence")],
        ));

        assert!(!html.contains("<script"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("src="));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(html.starts_with("<!DOCTYPE html>"));
    }
}