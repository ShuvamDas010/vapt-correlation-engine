use crate::error::{AppError, AppResult};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn ipv4_allowed(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn ipv6_allowed(ip: Ipv6Addr) -> bool {
    // ::ffff:a.b.c.d asal mein ek IPv4 hai. Usko IPv4 ke niyam se hi jaancho,
    // warna koi public IP ko is shakl mein chhupa sakta hai.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_allowed(v4);
    }
    ip.is_loopback() || ip.is_unique_local()
}

/// Sirf loopback aur private addresses allowed hain.
pub fn is_allowed_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_allowed(v4),
        IpAddr::V6(v6) => ipv6_allowed(v6),
    }
}

/// Text ko ek IP address mein badalta hai. Hostname, range (CIDR) ya option
/// jaisi koi bhi cheez yahin reject ho jaati hai. Galat input error mein
/// wapas nahi dikhaya jaata.
pub fn parse_target(input: &str) -> AppResult<IpAddr> {
    input
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| AppError::Validation("target must be a single IP address".to_string()))
}

/// Scan ke liye target ki poori jaanch.
pub fn validate_scan_target(input: &str) -> AppResult<IpAddr> {
    let ip = parse_target(input)?;

    if !is_allowed_target(ip) {
        return Err(AppError::Forbidden(
            "only private and loopback addresses may be scanned".to_string(),
        ));
    }

    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_and_private_ipv4() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.56.101",
        ] {
            assert!(validate_scan_target(ip).is_ok(), "{} should be allowed", ip);
        }
    }

    #[test]
    fn rejects_public_ipv4() {
        // 172.32.x.x aur 192.169.x.x private ke bilkul bahar hain.
        for ip in ["8.8.8.8", "1.1.1.1", "11.0.0.1", "172.32.0.1", "192.169.0.1"] {
            assert!(validate_scan_target(ip).is_err(), "{} should be rejected", ip);
        }
    }

    #[test]
    fn rejects_special_ipv4() {
        for ip in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "169.254.1.1"] {
            assert!(validate_scan_target(ip).is_err(), "{} should be rejected", ip);
        }
    }

    #[test]
    fn accepts_ipv6_loopback_and_unique_local() {
        assert!(validate_scan_target("::1").is_ok());
        assert!(validate_scan_target("fd00::1").is_ok());
    }

    #[test]
    fn rejects_public_ipv6() {
        assert!(validate_scan_target("2001:4860:4860::8888").is_err());
    }

    #[test]
    fn rejects_ipv4_mapped_public_address() {
        assert!(validate_scan_target("::ffff:8.8.8.8").is_err());
    }

    #[test]
    fn accepts_ipv4_mapped_private_address() {
        assert!(validate_scan_target("::ffff:192.168.1.5").is_ok());
    }

    #[test]
    fn rejects_hostnames_ranges_and_option_injection() {
        for input in [
            "example.com",
            "localhost",
            "192.168.1.0/24",
            "-oN evil.txt",
            "127.0.0.1 -p-",
            "127.0.0.1; whoami",
            "",
            "   ",
        ] {
            assert!(
                matches!(validate_scan_target(input), Err(AppError::Validation(_))),
                "{:?} should be a validation error",
                input
            );
        }
    }

    #[test]
    fn trims_surrounding_whitespace() {
        let ip = validate_scan_target("  192.168.56.101  ").unwrap();
        assert_eq!(ip.to_string(), "192.168.56.101");
    }

    #[test]
    fn public_target_is_forbidden_but_garbage_is_a_validation_error() {
        assert!(matches!(
            validate_scan_target("8.8.8.8"),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_scan_target("not-an-ip"),
            Err(AppError::Validation(_))
        ));
    }
}