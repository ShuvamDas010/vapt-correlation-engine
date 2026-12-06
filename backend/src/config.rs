use crate::error::{AppError, AppResult};
use std::env;
use std::fmt;

pub const MIN_JWT_SECRET_LEN: usize = 32;
pub const MIN_SCAN_TIMEOUT_SECS: u64 = 10;
pub const MAX_SCAN_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 300;

#[derive(Clone)]
pub struct Config {
    pub app_name: String,
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub jwt_secret: String,
    /// Nmap ka path. Na diya ho to "nmap" (PATH se).
    pub nmap_path: String,
    /// Ek scan kitni der tak chal sakta hai.
    pub scan_timeout_secs: u64,
}

/// Debug print mein database ka password aur JWT secret nahi dikhte,
/// taaki galti se kisi log mein na chale jayein.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("app_name", &self.app_name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database_url", &"<hidden>")
            .field("jwt_secret", &"<hidden>")
            .field("nmap_path", &self.nmap_path)
            .field("scan_timeout_secs", &self.scan_timeout_secs)
            .finish()
    }
}

/// Sirf text ko port number mein badalta hai. Environment nahi padhta,
/// isliye isko test karna aasaan hai.
pub fn parse_port(value: &str) -> AppResult<u16> {
    value.trim().parse::<u16>().map_err(|_| AppError::InvalidEnv {
        name: "APP_PORT".to_string(),
        value: value.to_string(),
    })
}

/// Chhota secret kamzor hota hai. Error mein secret khud kabhi nahi dikhta.
pub fn validate_jwt_secret(secret: &str) -> AppResult<()> {
    if secret.chars().count() < MIN_JWT_SECRET_LEN {
        return Err(AppError::InvalidEnv {
            name: "JWT_SECRET".to_string(),
            value: format!("too short (minimum {} characters)", MIN_JWT_SECRET_LEN),
        });
    }
    Ok(())
}

/// Scan timeout seconds mein, 10 se 3600 ke beech.
pub fn parse_scan_timeout(value: &str) -> AppResult<u64> {
    let invalid = || AppError::InvalidEnv {
        name: "SCAN_TIMEOUT_SECS".to_string(),
        value: value.to_string(),
    };

    let seconds = value.trim().parse::<u64>().map_err(|_| invalid())?;
    if !(MIN_SCAN_TIMEOUT_SECS..=MAX_SCAN_TIMEOUT_SECS).contains(&seconds) {
        return Err(invalid());
    }
    Ok(seconds)
}

impl Config {
    pub fn from_env() -> AppResult<Config> {
        let app_name = env::var("APP_NAME")
            .unwrap_or_else(|_| "vapt-correlation-engine".to_string());
        let host = env::var("APP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());

        let port = match env::var("APP_PORT") {
            Ok(value) => parse_port(&value)?,
            Err(_) => 8080,
        };

        let database_url = env::var("DATABASE_URL")
            .map_err(|_| AppError::MissingEnv("DATABASE_URL".to_string()))?;

        let jwt_secret = env::var("JWT_SECRET")
            .map_err(|_| AppError::MissingEnv("JWT_SECRET".to_string()))?;
        validate_jwt_secret(&jwt_secret)?;

        let nmap_path = env::var("NMAP_PATH").unwrap_or_else(|_| "nmap".to_string());

        let scan_timeout_secs = match env::var("SCAN_TIMEOUT_SECS") {
            Ok(value) => parse_scan_timeout(&value)?,
            Err(_) => DEFAULT_SCAN_TIMEOUT_SECS,
        };

        Ok(Config {
            app_name,
            host,
            port,
            database_url,
            jwt_secret,
            nmap_path,
            scan_timeout_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_valid_port() {
        assert_eq!(parse_port("8080").unwrap(), 8080);
    }

    #[test]
    fn rejects_text_as_port() {
        assert!(parse_port("abc").is_err());
    }

    #[test]
    fn rejects_port_out_of_range() {
        assert!(parse_port("99999").is_err());
    }

    #[test]
    fn accepts_long_jwt_secret() {
        assert!(validate_jwt_secret(&"a".repeat(32)).is_ok());
    }

    #[test]
    fn rejects_short_jwt_secret() {
        assert!(validate_jwt_secret("too-short").is_err());
    }

    #[test]
    fn accepts_valid_scan_timeout() {
        assert_eq!(parse_scan_timeout("300").unwrap(), 300);
        assert_eq!(parse_scan_timeout("10").unwrap(), 10);
        assert_eq!(parse_scan_timeout("3600").unwrap(), 3600);
    }

    #[test]
    fn rejects_scan_timeout_out_of_range() {
        assert!(parse_scan_timeout("5").is_err());
        assert!(parse_scan_timeout("99999").is_err());
    }

    #[test]
    fn rejects_text_as_scan_timeout() {
        assert!(parse_scan_timeout("soon").is_err());
        assert!(parse_scan_timeout("-5").is_err());
    }
}