use crate::error::{AppError, AppResult};
use std::env;
use std::fmt;

pub const MIN_JWT_SECRET_LEN: usize = 32;

#[derive(Clone)]
pub struct Config {
    pub app_name: String,
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub jwt_secret: String,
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

        Ok(Config {
            app_name,
            host,
            port,
            database_url,
            jwt_secret,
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
}