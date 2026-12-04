use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::net::IpAddr;
use uuid::Uuid;

/// Database mein jo asset save hai, wahi shape.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Asset {
    pub id: Uuid,
    pub name: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub criticality: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Naya asset banane ke liye jo data user bhejta hai.
#[derive(Debug, Deserialize)]
pub struct NewAsset {
    pub name: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub criticality: Option<String>,
    pub description: Option<String>,
}

pub const ALLOWED_CRITICALITY: [&str; 4] = ["low", "medium", "high", "critical"];

/// Data sahi hai ya nahi, ye check karta hai. Database ko haath nahi lagata,
/// isliye isko test karna aasaan hai.
pub fn validate_asset_fields(name: &str, ip_address: &str, criticality: &str) -> AppResult<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("name must not be empty".to_string()));
    }
    if name.chars().count() > 100 {
        return Err(AppError::Validation(
            "name must be at most 100 characters".to_string(),
        ));
    }

    if ip_address.trim().parse::<IpAddr>().is_err() {
        return Err(AppError::Validation(format!(
            "'{}' is not a valid IP address",
            ip_address
        )));
    }

    if !ALLOWED_CRITICALITY.contains(&criticality) {
        return Err(AppError::Validation(format!(
            "criticality must be one of: {}",
            ALLOWED_CRITICALITY.join(", ")
        )));
    }

    Ok(())
}

impl NewAsset {
    pub fn validate(&self) -> AppResult<()> {
        let criticality = self.criticality.as_deref().unwrap_or("medium");
        validate_asset_fields(&self.name, &self.ip_address, criticality)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_asset() {
        assert!(validate_asset_fields("Web Server 1", "192.168.56.101", "high").is_ok());
    }

    #[test]
    fn accepts_ipv6_address() {
        assert!(validate_asset_fields("Router", "::1", "low").is_ok());
    }

    #[test]
    fn rejects_empty_name() {
        assert!(validate_asset_fields("   ", "10.0.0.1", "low").is_err());
    }

    #[test]
    fn rejects_too_long_name() {
        let long_name = "a".repeat(101);
        assert!(validate_asset_fields(&long_name, "10.0.0.1", "low").is_err());
    }

    #[test]
    fn rejects_invalid_ip() {
        assert!(validate_asset_fields("Server", "999.1.1.1", "low").is_err());
        assert!(validate_asset_fields("Server", "not-an-ip", "low").is_err());
    }

    #[test]
    fn rejects_unknown_criticality() {
        assert!(validate_asset_fields("Server", "10.0.0.1", "urgent").is_err());
    }

    #[test]
    fn missing_criticality_defaults_to_medium() {
        let asset = NewAsset {
            name: "Server".to_string(),
            ip_address: "10.0.0.1".to_string(),
            hostname: None,
            criticality: None,
            description: None,
        };
        assert!(asset.validate().is_ok());
    }
}