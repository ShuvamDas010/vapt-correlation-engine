use crate::error::{AppError, AppResult};
use roxmltree::{Document, Node, ParsingOptions};
use serde::Serialize;

/// Scanner ke text ek had se lambe nahi ho sakte.
const MAX_TEXT_LEN: usize = 256;

/// Itne se zyada XML nodes hon to parsing ruk jaati hai.
const MAX_NODES: u32 = 200_000;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanReport {
    pub nmap_version: Option<String>,
    pub elapsed_seconds: Option<f64>,
    pub hosts: Vec<HostReport>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostReport {
    pub address: String,
    /// Nmap ke hisaab se "up" ya "down".
    pub state: String,
    /// Nmap ne ye halat kaise jaani. "user-set" ka matlab hai ki -Pn ki wajah se
    /// Nmap ne host ko bina jaanche zinda maan liya.
    pub state_reason: Option<String>,
    /// Wo ports jo list nahi kiye gaye, jaise "96 filtered".
    pub extra_ports: Vec<ExtraPorts>,
    pub ports: Vec<PortReport>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExtraPorts {
    pub state: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PortReport {
    pub port: u16,
    pub protocol: String,
    /// open, closed ya filtered.
    pub state: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra_info: Option<String>,
    /// "probed" (asli jaanch se) ya "table" (sirf port number se andaza).
    pub detection_method: Option<String>,
    /// Nmap ka bharosa, 0 se 10. Kam number ka matlab andaza hai, pakki pehchaan nahi.
    pub confidence: Option<u8>,
}

/// Scanner ka text saaf karta hai: control characters (naya line, escape codes)
/// hatata hai aur lambai ki hadd lagata hai.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_LEN)
        .collect()
}

fn attr(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.attribute(name)
        .map(clean)
        .filter(|value| !value.is_empty())
}

fn child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.has_tag_name(tag))
}

/// Nmap ke XML output ko padhta hai.
pub fn parse_nmap_xml(xml: &str) -> AppResult<ScanReport> {
    let options = ParsingOptions {
        // Nmap ka XML `<!DOCTYPE nmaprun>` se shuru hota hai.
        allow_dtd: true,
        nodes_limit: MAX_NODES,
        ..ParsingOptions::default()
    };

    let doc = Document::parse_with_options(xml, options).map_err(|err| {
        tracing::warn!("could not parse scanner XML: {}", err);
        AppError::Internal("could not read scanner output".to_string())
    })?;

    let root = doc.root_element();
    if !root.has_tag_name("nmaprun") {
        return Err(AppError::Internal(
            "scanner output is not an nmap report".to_string(),
        ));
    }

    let hosts = root
        .children()
        .filter(|n| n.is_element() && n.has_tag_name("host"))
        .filter_map(parse_host)
        .collect();

    let elapsed_seconds = child(root, "runstats")
        .and_then(|runstats| child(runstats, "finished"))
        .and_then(|finished| finished.attribute("elapsed"))
        .and_then(|value| value.parse::<f64>().ok());

    Ok(ScanReport {
        nmap_version: attr(root, "version"),
        elapsed_seconds,
        hosts,
    })
}

fn parse_host(node: Node<'_, '_>) -> Option<HostReport> {
    // Sirf IPv4 ya IPv6 address. MAC address ko host ka address nahi maante.
    let address = node
        .children()
        .filter(|n| n.is_element() && n.has_tag_name("address"))
        .find(|n| matches!(n.attribute("addrtype"), Some("ipv4") | Some("ipv6")))
        .and_then(|n| attr(n, "addr"))?;

    let state = child(node, "status")
        .and_then(|status| attr(status, "state"))
        .unwrap_or_else(|| "unknown".to_string());

    let state_reason = child(node, "status").and_then(|status| attr(status, "reason"));

    let (extra_ports, ports) = match child(node, "ports") {
        Some(ports_node) => (parse_extra_ports(ports_node), parse_ports(ports_node)),
        None => (Vec::new(), Vec::new()),
    };

    Some(HostReport {
        address,
        state,
        state_reason,
        extra_ports,
        ports,
    })
}

fn parse_extra_ports(ports_node: Node<'_, '_>) -> Vec<ExtraPorts> {
    ports_node
        .children()
        .filter(|n| n.is_element() && n.has_tag_name("extraports"))
        .filter_map(|n| {
            Some(ExtraPorts {
                state: attr(n, "state")?,
                count: n.attribute("count")?.parse().ok()?,
            })
        })
        .collect()
}

fn parse_ports(ports_node: Node<'_, '_>) -> Vec<PortReport> {
    ports_node
        .children()
        .filter(|n| n.is_element() && n.has_tag_name("port"))
        .filter_map(parse_port)
        .collect()
}

/// Ek port. Galat port number wala port chhod diya jaata hai.
fn parse_port(node: Node<'_, '_>) -> Option<PortReport> {
    let port = node.attribute("portid")?.parse::<u16>().ok()?;
    let protocol = attr(node, "protocol")?;
    let state = attr(child(node, "state")?, "state")?;
    let service = child(node, "service");

    Some(PortReport {
        port,
        protocol,
        state,
        service: service.and_then(|s| attr(s, "name")),
        product: service.and_then(|s| attr(s, "product")),
        version: service.and_then(|s| attr(s, "version")),
        extra_info: service.and_then(|s| attr(s, "extrainfo")),
        detection_method: service.and_then(|s| attr(s, "method")),
        confidence: service
            .and_then(|s| s.attribute("conf"))
            .and_then(|value| value.parse().ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -sV" start="1" version="7.80">
<host><status state="up" reason="syn-ack"/>
<address addr="192.168.56.101" addrtype="ipv4"/>
<ports>
<extraports state="filtered" count="96"><extrareasons reason="no-responses" count="96"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6" extrainfo="protocol 2.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" method="table" conf="3"/></port>
<port protocol="tcp" portid="23"><state state="closed" reason="conn-refused"/><service name="telnet" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished elapsed="12.5" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>"##;

    fn find_port(host: &HostReport, port: u16) -> &PortReport {
        host.ports
            .iter()
            .find(|p| p.port == port)
            .expect("port should be present")
    }

    #[test]
    fn parses_open_port_with_service_details() {
        let report = parse_nmap_xml(FIXTURE).unwrap();

        assert_eq!(report.nmap_version.as_deref(), Some("7.80"));
        assert_eq!(report.elapsed_seconds, Some(12.5));
        assert_eq!(report.hosts.len(), 1);

        let host = &report.hosts[0];
        assert_eq!(host.address, "192.168.56.101");
        assert_eq!(host.state, "up");
        assert_eq!(host.state_reason.as_deref(), Some("syn-ack"));

        let ssh = find_port(host, 22);
        assert_eq!(ssh.protocol, "tcp");
        assert_eq!(ssh.state, "open");
        assert_eq!(ssh.service.as_deref(), Some("ssh"));
        assert_eq!(ssh.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ssh.version.as_deref(), Some("9.6"));
        assert_eq!(ssh.extra_info.as_deref(), Some("protocol 2.0"));
        assert_eq!(ssh.detection_method.as_deref(), Some("probed"));
        assert_eq!(ssh.confidence, Some(10));
    }

    #[test]
    fn guessed_service_keeps_its_low_confidence() {
        let report = parse_nmap_xml(FIXTURE).unwrap();
        let smb = find_port(&report.hosts[0], 445);

        assert_eq!(smb.service.as_deref(), Some("microsoft-ds"));
        assert_eq!(smb.detection_method.as_deref(), Some("table"));
        assert_eq!(smb.confidence, Some(3));
    }

    #[test]
    fn extra_ports_are_summarised() {
        let report = parse_nmap_xml(FIXTURE).unwrap();

        assert_eq!(
            report.hosts[0].extra_ports,
            vec![ExtraPorts {
                state: "filtered".to_string(),
                count: 96
            }]
        );
    }

    #[test]
    fn closed_ports_are_kept_with_their_state() {
        let report = parse_nmap_xml(FIXTURE).unwrap();

        assert_eq!(find_port(&report.hosts[0], 23).state, "closed");
    }

    #[test]
    fn host_without_ports_is_fine() {
        let xml = r#"<nmaprun><host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host></nmaprun>"#;

        let report = parse_nmap_xml(xml).unwrap();

        assert_eq!(report.hosts.len(), 1);
        assert_eq!(report.hosts[0].state, "down");
        assert!(report.hosts[0].ports.is_empty());
        assert!(report.hosts[0].extra_ports.is_empty());
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(parse_nmap_xml("this is not xml").is_err());
        assert!(parse_nmap_xml("").is_err());
    }

    #[test]
    fn non_nmap_xml_is_rejected() {
        assert!(parse_nmap_xml("<html><body/></html>").is_err());
    }

    #[test]
    fn long_and_control_characters_are_cleaned() {
        let template = r#"<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="evil&#10;LONG"/></port>
</ports></host></nmaprun>"#;
        let xml = template.replace("LONG", &"a".repeat(1000));

        let report = parse_nmap_xml(&xml).unwrap();
        let product = report.hosts[0].ports[0].product.clone().unwrap();

        assert!(!product.contains('\n'));
        assert!(product.starts_with("evilaaa"));
        assert_eq!(product.chars().count(), MAX_TEXT_LEN);
    }

    #[test]
    fn invalid_port_numbers_are_skipped() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="99999"><state state="open"/></port>
<port protocol="tcp" portid="abc"><state state="open"/></port>
<port protocol="tcp" portid="80"><state state="open"/></port>
</ports></host></nmaprun>"#;

        let report = parse_nmap_xml(xml).unwrap();

        assert_eq!(report.hosts[0].ports.len(), 1);
        assert_eq!(report.hosts[0].ports[0].port, 80);
    }

    #[test]
    fn mac_address_is_never_used_as_host_address() {
        let with_ip = r#"<nmaprun><host><status state="up"/>
<address addr="08:00:27:AA:BB:CC" addrtype="mac"/>
<address addr="192.168.56.101" addrtype="ipv4"/></host></nmaprun>"#;
        let only_mac = r#"<nmaprun><host><status state="up"/>
<address addr="08:00:27:AA:BB:CC" addrtype="mac"/></host></nmaprun>"#;

        let report = parse_nmap_xml(with_ip).unwrap();
        assert_eq!(report.hosts[0].address, "192.168.56.101");

        let report = parse_nmap_xml(only_mac).unwrap();
        assert!(report.hosts.is_empty());
    }

    /// Tumhare asli scan ki file. Sirf dhili jaanch, kyunki asli ports badal sakte hain.
    #[test]
    fn parses_the_real_sample_file() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample-data/localhost-scan.xml");
        let xml = std::fs::read_to_string(path)
            .expect("sample-data/localhost-scan.xml is missing: run the nmap -oX command again");

        let report = parse_nmap_xml(&xml).unwrap();

        assert_eq!(report.hosts.len(), 1);
        assert_eq!(report.hosts[0].address, "127.0.0.1");
        assert_eq!(report.hosts[0].state, "up");
        assert!(report.hosts[0].ports.iter().any(|p| p.state == "open"));
    }
}