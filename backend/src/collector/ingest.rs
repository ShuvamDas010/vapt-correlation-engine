use super::linux_auth::{ParseContext, ParseSummary};
use super::{app_log, json_events, linux_auth};
use crate::database::{assets, events};
use crate::error::{AppError, AppResult};
use chrono::FixedOffset;
use serde::Serialize;
use sqlx::PgPool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    LinuxAuth,
    Json,
    AppLog,
}

impl LogFormat {
    pub fn parse(value: &str) -> AppResult<LogFormat> {
        match value.trim() {
            "linux-auth" => Ok(LogFormat::LinuxAuth),
            "json" => Ok(LogFormat::Json),
            "app-log" => Ok(LogFormat::AppLog),
            _ => Err(AppError::Validation(
                "format must be one of: linux-auth, json, app-log".to_string(),
            )),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            LogFormat::LinuxAuth => "linux-auth",
            LogFormat::Json => "json",
            LogFormat::AppLog => "app-log",
        }
    }
}

/// "+05:30", "+0530", "-08:00" ya "Z". Sirf asli timezone (14 ghante tak).
pub fn parse_utc_offset(value: &str) -> AppResult<FixedOffset> {
    let invalid =
        || AppError::Validation("utc_offset must look like +05:30, -08:00 or Z".to_string());
    let text = value.trim();

    if text.eq_ignore_ascii_case("z") {
        return FixedOffset::east_opt(0).ok_or_else(invalid);
    }

    let (sign, digits) = match text.chars().next() {
        Some('+') => (1, &text[1..]),
        Some('-') => (-1, &text[1..]),
        _ => return Err(invalid()),
    };
    if !digits.is_ascii() {
        return Err(invalid());
    }

    let (hours, minutes) = match digits.len() {
        5 if digits.as_bytes()[2] == b':' => (&digits[..2], &digits[3..]),
        4 => (&digits[..2], &digits[2..]),
        _ => return Err(invalid()),
    };
    if !hours.chars().all(|c| c.is_ascii_digit()) || !minutes.chars().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }

    let hours: i32 = hours.parse().map_err(|_| invalid())?;
    let minutes: i32 = minutes.parse().map_err(|_| invalid())?;
    let seconds = hours * 3600 + minutes * 60;
    if minutes > 59 || seconds > 14 * 3600 {
        return Err(invalid());
    }

    FixedOffset::east_opt(sign * seconds).ok_or_else(invalid)
}

/// Ek ingestion ka nateeja.
#[derive(Debug, Serialize)]
pub struct IngestReport {
    pub format: String,
    /// Naye events jo database mein gaye.
    pub stored: usize,
    /// Wahi events jo pehle se the, to dobara nahi bane.
    pub duplicates: usize,
    /// Theek lines jo humare kaam ki nahi thi.
    pub ignored_lines: usize,
    /// Kharab lines (dhaancha, IP ya time galat).
    pub malformed_lines: usize,
    /// Itni lines thi ki baaki padhi nahi gayi.
    pub truncated: bool,
}

/// Log padhkar events database mein daalta hai. Wahi log dobara bhejna safe hai.
pub async fn ingest(
    pool: &PgPool,
    format: LogFormat,
    text: &str,
    ctx: &ParseContext,
) -> AppResult<IngestReport> {
    // Asset na ho to kuch bhi padhne ya save karne se pehle hi 404.
    if let Some(asset_id) = ctx.asset_id {
        assets::get(pool, asset_id).await?;
    }

    let summary: ParseSummary = match format {
        LogFormat::LinuxAuth => linux_auth::parse_log(text, ctx),
        LogFormat::Json => json_events::parse_json_events(text, ctx),
        LogFormat::AppLog => app_log::parse_log(text, ctx),
    };

    let mut stored = 0;
    let mut duplicates = 0;
    for event in summary.events {
        match events::insert(pool, event).await? {
            Some(_) => stored += 1,
            None => duplicates += 1,
        }
    }

    Ok(IngestReport {
        format: format.name().to_string(),
        stored,
        duplicates,
        ignored_lines: summary.ignored,
        malformed_lines: summary.malformed,
        truncated: summary.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_formats_are_understood() {
        assert_eq!(LogFormat::parse("linux-auth").unwrap(), LogFormat::LinuxAuth);
        assert_eq!(LogFormat::parse("json").unwrap(), LogFormat::Json);
        assert_eq!(LogFormat::parse(" app-log ").unwrap(), LogFormat::AppLog);
        assert!(LogFormat::parse("syslog").is_err());
        assert!(LogFormat::parse("").is_err());
    }

    #[test]
    fn offsets_in_common_shapes() {
        let cases = [
            ("+05:30", 19_800),
            ("+0530", 19_800),
            ("-08:00", -28_800),
            ("Z", 0),
            ("z", 0),
            ("+00:00", 0),
            ("+14:00", 50_400),
        ];

        for (text, seconds) in cases {
            assert_eq!(
                parse_utc_offset(text).unwrap().local_minus_utc(),
                seconds,
                "{}",
                text
            );
        }
    }

    #[test]
    fn bad_offsets_are_rejected() {
        let bad = [
            "", "05:30", "+25:00", "+05:60", "abc", "+5:30", "+05-30", "+é12", "+0a30", "++:30",
            "+14:30",
        ];

        for text in bad {
            assert!(parse_utc_offset(text).is_err(), "{:?} should be rejected", text);
        }
    }
}