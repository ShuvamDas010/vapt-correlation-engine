use crate::models::finding::{NewFinding, SOURCE_EXPOSURE_RULES};
use crate::models::scan::ScanPort;
use uuid::Uuid;

/// Ek exposure rule. Ye sirf port aur service ka naam dekhta hai, kisi
/// vulnerability ka dava nahi karta.
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    /// Ye port number open ho to rule lagta hai.
    pub ports: &'static [i32],
    /// Ya Nmap ne service ka ye naam bataya ho.
    pub services: &'static [&'static str],
    pub description: &'static str,
    pub remediation: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "EXPOSED-TELNET",
        title: "Telnet service reachable",
        severity: "high",
        ports: &[23],
        services: &["telnet"],
        description: "Telnet sends everything, including usernames and passwords, in clear text, so anyone who can observe the network traffic can read them.",
        remediation: "Disable the Telnet service and use SSH instead. If Telnet must stay, restrict it with a firewall to trusted hosts only.",
    },
    Rule {
        id: "EXPOSED-FTP",
        title: "FTP service reachable",
        severity: "medium",
        ports: &[21],
        services: &["ftp"],
        description: "Standard FTP sends credentials and files without encryption and is often left with weak or anonymous access.",
        remediation: "Use SFTP or FTPS instead, disable anonymous access, and restrict the port to trusted hosts.",
    },
    Rule {
        id: "EXPOSED-SMB",
        title: "SMB file sharing reachable",
        severity: "medium",
        ports: &[139, 445],
        services: &["microsoft-ds", "netbios-ssn"],
        description: "SMB exposes file shares and authentication to the network and has been a frequent target of attacks.",
        remediation: "Block SMB at the firewall for untrusted networks, keep the operating system patched, and disable SMBv1.",
    },
    Rule {
        id: "EXPOSED-RDP",
        title: "Remote Desktop reachable",
        severity: "medium",
        ports: &[3389],
        services: &["ms-wbt-server"],
        description: "Remote Desktop exposes a full remote login to the network and is a common target for password guessing.",
        remediation: "Restrict RDP to trusted hosts or a VPN, require Network Level Authentication, and use strong passwords with account lockout.",
    },
    Rule {
        id: "EXPOSED-VNC",
        title: "VNC remote desktop reachable",
        severity: "medium",
        ports: &[5900, 5901, 5902],
        services: &["vnc"],
        description: "VNC often uses weak authentication and may not encrypt the session.",
        remediation: "Tunnel VNC through SSH or a VPN, use strong passwords, and restrict the port to trusted hosts.",
    },
    Rule {
        id: "EXPOSED-DATABASE",
        title: "Database service reachable over the network",
        severity: "medium",
        ports: &[1433, 1521, 3306, 5432, 6379, 27017],
        services: &["mysql", "postgresql", "ms-sql-s", "oracle-tns", "redis", "mongodb"],
        description: "A database port that can be reached from the network increases the chance of password guessing, and of data exposure if access control is weak.",
        remediation: "Bind the database to localhost or a private interface, restrict the port with a firewall to the servers that need it, and require authentication.",
    },
    Rule {
        id: "EXPOSED-RPC",
        title: "Windows RPC endpoint mapper reachable",
        severity: "low",
        ports: &[135],
        services: &["msrpc"],
        description: "The RPC endpoint mapper reveals which Windows services are running and is not normally needed from other machines.",
        remediation: "Block port 135 at the firewall from untrusted networks.",
    },
    Rule {
        id: "UNENCRYPTED-HTTP",
        title: "Web service without encryption",
        severity: "low",
        ports: &[],
        services: &["http", "http-proxy", "http-alt"],
        description: "A web service answering over plain HTTP sends traffic, including logins and cookies, without encryption.",
        remediation: "Serve the site over HTTPS (TLS) and redirect plain HTTP to it, or restrict access to trusted hosts.",
    },
];

fn rule_matches(rule: &Rule, port: &ScanPort) -> bool {
    rule.ports.contains(&port.port)
        || port
            .service
            .as_deref()
            .map(|name| rule.services.contains(&name))
            .unwrap_or(false)
}

/// Scanner ne jo dekha, wo saaf bhasha mein. Andaza aur jaanch mein fark likha jaata hai.
fn describe(port: &ScanPort) -> String {
    let service = port.service.as_deref().unwrap_or("unknown");

    let product = match (&port.product, &port.version) {
        (Some(p), Some(v)) => format!(" ({} {})", p, v),
        (Some(p), None) => format!(" ({})", p),
        _ => String::new(),
    };

    let how = match (port.detection_method.as_deref(), port.confidence) {
        (Some("table"), Some(c)) => format!(
            "; the service name is a guess from the port number (confidence {}/10)",
            c
        ),
        (Some("probed"), Some(c)) => {
            format!("; detected by probing the service (confidence {}/10)", c)
        }
        _ => String::new(),
    };

    format!(
        "{}/{} was open; Nmap reported service '{}'{}{}",
        port.port, port.protocol, service, product, how
    )
}

/// Scan ke ports par rules lagata hai. Har (rule, port) ke liye ek draft finding.
/// Sirf khule ports, aur sirf tcp ya udp.
pub fn evaluate(asset_id: Uuid, scan_id: Uuid, ports: &[ScanPort]) -> Vec<NewFinding> {
    let mut findings = Vec::new();

    for port in ports.iter().filter(|p| p.state == "open") {
        let Ok(number) = u16::try_from(port.port) else {
            continue;
        };
        if number == 0 || !(port.protocol == "tcp" || port.protocol == "udp") {
            continue;
        }

        for rule in RULES.iter().filter(|rule| rule_matches(rule, port)) {
            findings.push(NewFinding {
                asset_id,
                scan_id: Some(scan_id),
                source: SOURCE_EXPOSURE_RULES.to_string(),
                rule_id: rule.id.to_string(),
                title: rule.title.to_string(),
                description: rule.description.to_string(),
                severity: rule.severity.to_string(),
                // Hamare rules ke paas na CVE hai na CVSS, aur wo kabhi "confirmed" nahi.
                cvss_score: None,
                cve_id: None,
                certainty: "potential".to_string(),
                port: Some(number),
                protocol: Some(port.protocol.clone()),
                evidence: describe(port),
                remediation: rule.remediation.to_string(),
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn port(
        number: i32,
        protocol: &str,
        state: &str,
        service: Option<&str>,
        method: Option<&str>,
        confidence: Option<i16>,
    ) -> ScanPort {
        ScanPort {
            id: Uuid::nil(),
            scan_id: Uuid::nil(),
            port: number,
            protocol: protocol.to_string(),
            state: state.to_string(),
            service: service.map(str::to_string),
            product: None,
            version: None,
            extra_info: None,
            detection_method: method.map(str::to_string),
            confidence,
        }
    }

    fn open_tcp(number: i32, service: Option<&str>) -> ScanPort {
        port(number, "tcp", "open", service, None, None)
    }

    fn run(ports: &[ScanPort]) -> Vec<NewFinding> {
        evaluate(Uuid::nil(), Uuid::nil(), ports)
    }

    #[test]
    fn telnet_port_creates_a_high_potential_finding() {
        let found = run(&[open_tcp(23, Some("telnet"))]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "EXPOSED-TELNET");
        assert_eq!(found[0].severity, "high");
        assert_eq!(found[0].certainty, "potential");
        assert_eq!(found[0].port, Some(23));
        assert_eq!(found[0].protocol.as_deref(), Some("tcp"));
    }

    #[test]
    fn closed_and_filtered_ports_create_no_findings() {
        let found = run(&[
            port(23, "tcp", "closed", Some("telnet"), None, None),
            port(21, "tcp", "filtered", Some("ftp"), None, None),
        ]);

        assert!(found.is_empty());
    }

    #[test]
    fn http_is_detected_by_service_name_on_any_port() {
        for number in [80, 8000, 9999] {
            let found = run(&[open_tcp(number, Some("http"))]);

            assert_eq!(found.len(), 1, "port {}", number);
            assert_eq!(found[0].rule_id, "UNENCRYPTED-HTTP");
            assert_eq!(found[0].severity, "low");
        }
    }

    #[test]
    fn guessed_service_is_called_a_guess_in_the_evidence() {
        let found = run(&[port(445, "tcp", "open", Some("microsoft-ds"), Some("table"), Some(3))]);

        assert!(found[0].evidence.contains("guess"));
        assert!(found[0].evidence.contains("3/10"));
    }

    #[test]
    fn probed_service_shows_product_and_version() {
        let mut web = port(8000, "tcp", "open", Some("http"), Some("probed"), Some(10));
        web.product = Some("SimpleHTTPServer".to_string());
        web.version = Some("0.6".to_string());

        let found = run(&[web]);

        assert!(found[0].evidence.contains("SimpleHTTPServer 0.6"));
        assert!(found[0].evidence.contains("probing"));
        assert!(!found[0].evidence.contains("guess"));
    }

    #[test]
    fn database_ports_match_by_port_number_alone() {
        let found = run(&[open_tcp(5432, None)]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "EXPOSED-DATABASE");
        assert!(found[0].evidence.contains("'unknown'"));
    }

    #[test]
    fn one_finding_per_rule_and_port() {
        // Port aur service naam dono match karte hain, phir bhi ek hi finding.
        let found = run(&[open_tcp(445, Some("microsoft-ds"))]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "EXPOSED-SMB");
    }

    #[test]
    fn unusual_protocols_and_port_zero_are_skipped() {
        let found = run(&[
            port(23, "sctp", "open", Some("telnet"), None, None),
            port(0, "tcp", "open", Some("telnet"), None, None),
            port(70000, "tcp", "open", Some("telnet"), None, None),
        ]);

        assert!(found.is_empty());
    }

    #[test]
    fn every_rule_produces_a_valid_finding_without_cve_or_cvss() {
        for rule in RULES {
            let sample = match (rule.ports.first(), rule.services.first()) {
                (Some(number), _) => open_tcp(*number, None),
                (None, Some(name)) => open_tcp(9000, Some(name)),
                (None, None) => panic!("rule {} can never match anything", rule.id),
            };

            let found = run(&[sample]);

            assert!(!found.is_empty(), "rule {} produced nothing", rule.id);
            for finding in found {
                assert!(finding.validate().is_ok(), "rule {} is invalid", rule.id);
                assert!(finding.cve_id.is_none());
                assert!(finding.cvss_score.is_none());
                assert_eq!(finding.certainty, "potential");
            }
        }
    }

    #[test]
    fn rule_ids_are_unique() {
        let ids: HashSet<&str> = RULES.iter().map(|rule| rule.id).collect();

        assert_eq!(ids.len(), RULES.len());
    }
}