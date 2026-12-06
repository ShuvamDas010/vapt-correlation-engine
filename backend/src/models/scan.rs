use crate::scanner::parser::{ExtraPorts, HostReport};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_RUNNING: &str = "running";
pub const STATUS_COMPLETED: &str = "completed";
pub const STATUS_FAILED: &str = "failed";

/// Database mein saved scan.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Scan {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub target_ip: String,
    pub status: String,
    pub requested_by: Option<Uuid>,
    pub error_message: Option<String>,
    pub nmap_version: Option<String>,
    pub elapsed_seconds: Option<f64>,
    pub host_state: Option<String>,
    pub ports_not_shown: i32,
    pub not_shown_state: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Scan mein mila ek port.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ScanPort {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub port: i32,
    pub protocol: String,
    pub state: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra_info: Option<String>,
    pub detection_method: Option<String>,
    pub confidence: Option<i16>,
}

/// Nmap ke "extraports" ka saar: kul kitne ports list nahi hue, aur sabse
/// zyada ports kis halat mein the (jaise "filtered").
pub fn summarize_extra_ports(extra: &[ExtraPorts]) -> (i32, Option<String>) {
    let total = extra
        .iter()
        .fold(0u32, |sum, e| sum.saturating_add(e.count));
    let main_state = extra
        .iter()
        .max_by_key(|e| e.count)
        .map(|e| e.state.clone());

    (i32::try_from(total).unwrap_or(i32::MAX), main_state)
}

/// Host ki halat jo hum save karte hain.
/// Agar Nmap ne host ko khud dhoondha, to uski baat maante hain.
/// Agar `-Pn` ki wajah se usne host ko bina jaanche "up" maana ("user-set"),
/// to "up" tabhi likhte hain jab koi port open ya closed mila (yaani host ne
/// jawab diya). Warna "unknown": host ne koi jawab nahi diya, to zinda
/// hone ka koi sabut nahi hai.
pub fn effective_host_state(host: &HostReport) -> String {
    let assumed = host.state_reason.as_deref() == Some("user-set");
    if !assumed {
        return host.state.clone();
    }

    let responded = host
        .ports
        .iter()
        .any(|p| p.state == "open" || p.state == "closed")
        || host
            .extra_ports
            .iter()
            .any(|e| e.state == "closed" && e.count > 0);

    if responded {
        "up".to_string()
    } else {
        "unknown".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::parser::PortReport;

    fn extra(state: &str, count: u32) -> ExtraPorts {
        ExtraPorts {
            state: state.to_string(),
            count,
        }
    }

    fn port(state: &str) -> PortReport {
        PortReport {
            port: 80,
            protocol: "tcp".to_string(),
            state: state.to_string(),
            service: None,
            product: None,
            version: None,
            extra_info: None,
            detection_method: None,
            confidence: None,
        }
    }

    fn host(reason: Option<&str>, ports: Vec<PortReport>, extra_ports: Vec<ExtraPorts>) -> HostReport {
        HostReport {
            address: "10.0.0.5".to_string(),
            state: "up".to_string(),
            state_reason: reason.map(str::to_string),
            extra_ports,
            ports,
        }
    }

    #[test]
    fn no_extra_ports_means_zero() {
        assert_eq!(summarize_extra_ports(&[]), (0, None));
    }

    #[test]
    fn single_group_is_reported_as_is() {
        assert_eq!(
            summarize_extra_ports(&[extra("filtered", 96)]),
            (96, Some("filtered".to_string()))
        );
    }

    #[test]
    fn largest_group_names_the_state() {
        let groups = [extra("closed", 3), extra("filtered", 90)];

        assert_eq!(
            summarize_extra_ports(&groups),
            (93, Some("filtered".to_string()))
        );
    }

    #[test]
    fn huge_counts_do_not_overflow() {
        let (total, _) = summarize_extra_ports(&[extra("filtered", u32::MAX)]);

        assert_eq!(total, i32::MAX);
    }

    #[test]
    fn host_found_by_nmap_keeps_its_state() {
        let up = host(Some("syn-ack"), vec![], vec![]);
        assert_eq!(effective_host_state(&up), "up");

        let mut down = host(Some("no-response"), vec![], vec![]);
        down.state = "down".to_string();
        assert_eq!(effective_host_state(&down), "down");
    }

    #[test]
    fn assumed_up_host_with_an_open_port_is_up() {
        let h = host(Some("user-set"), vec![port("open")], vec![extra("filtered", 99)]);
        assert_eq!(effective_host_state(&h), "up");
    }

    #[test]
    fn assumed_up_host_with_closed_ports_is_up() {
        let h = host(Some("user-set"), vec![], vec![extra("closed", 100)]);
        assert_eq!(effective_host_state(&h), "up");
    }

    #[test]
    fn assumed_up_host_with_only_filtered_ports_is_unknown() {
        let h = host(Some("user-set"), vec![], vec![extra("filtered", 100)]);
        assert_eq!(effective_host_state(&h), "unknown");
    }

    #[test]
    fn assumed_up_host_with_no_ports_at_all_is_unknown() {
        let h = host(Some("user-set"), vec![], vec![]);
        assert_eq!(effective_host_state(&h), "unknown");
    }
}