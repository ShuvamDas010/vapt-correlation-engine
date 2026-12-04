use crate::error::{AppError, AppResult};
use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub app_name: String,
    pub host: String,
    pub port: u16,
    pub database_url: String,
}

/// Sirf text ko port number mein badalta hai. Environment nahi padhta,
/// isliye isko test karna aasaan hai.
pub fn parse_port(value: &str) -> AppResult<u16> {
    value.trim().parse::<u16>().map_err(|_| AppError::InvalidEnv {
        name: "APP_PORT".to_string(),
        value: value.to_string(),
    })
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

        Ok(Config { app_name, host, port, database_url })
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
}