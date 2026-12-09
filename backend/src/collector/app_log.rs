use super::linux_auth::{LineResult, ParseContext, ParseSummary, MAX_LINES};
use super::util::{next_token, parse_iso, parse_local, trim_token};
use crate::models::event::NewEvent;
use chrono::{DateTime, Utc};
use std::net::IpAddr;

pub const SOURCE_NAME: &str = "app-log";

/// Isse lambi line kharab maani jaati hai.
const MAX_LINE_LEN: usize = 2000;

/// Description mein message ke itne akshar hi jaate hain.
const MAX_MESSAGE_IN_DESCRIPTION: usize = 300;

/// ISO time (ek shabd), ya "2026-12-08 10:00:01" (do shabd) jo `ctx` ke timezone mein hai.
fn parse_time<'a>(
    first: &str,
    rest: &'a str,
    ctx: &ParseContext,
) -> Option<(DateTime<Utc>, &'a str)> {
    if let Some(time) = parse_iso(first) {
        return Some((time, rest));
    }

    let (clock, rest) = next_token(rest)?;
    parse_local(first, clock, &ctx.utc_offset).map(|time| (time, rest))
}

/// Level ka ek bada naam (description ke liye) aur uski shreni.
fn parse_level(token: &str) -> Option<(&'static str, String)> {
    let name = token
        .trim_matches(|c| c == '[' || c == ']' || c == ':')
        .to_ascii_uppercase();

    let class = match name.as_str() {
        "TRACE" | "DEBUG" | "INFO" | "NOTICE" => "info",
        "WARN" | "WARNING" => "warn",
        "ERROR" | "ERR" => "error",
        "CRITICAL" | "FATAL" | "ALERT" | "EMERG" | "EMERGENCY" => "critical",
        _ => return None,
    };

    Some((class, name))
}

/// Message ke shabdon se event ki kism ka ANDAZA. Ye pakki pehchaan nahi hai.
/// `None` ka matlab: humare kaam ki line nahi, chhod do.
fn classify(message: &str, class: &str) -> Option<(&'static str, &'static str)> {
    let lower = message.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));

    if has(&[
        "login failed",
        "authentication failed",
        "failed login",
        "invalid password",
        "bad credentials",
        "failed to authenticate",
    ]) {
        return Some(("auth_failure", "low"));
    }
    if has(&[
        "login succeeded",
        "login successful",
        "successfully authenticated",
        "logged in",
    ]) {
        return Some(("auth_success", "info"));
    }
    if has(&["logged out", "logout"]) {
        return Some(("logout", "info"));
    }

    match class {
        "warn" => Some(("other", "low")),
        "error" => Some(("error", "medium")),
        "critical" => Some(("error", "high")),
        _ => None,
    }
}

#[derive(Default)]
struct Fields {
    source_ip: Option<String>,
    destination_ip: Option<String>,
    username: Option<String>,
}

fn valid_ip(value: &str) -> Option<String> {
    value.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Message mein se IP aur username dhoondhta hai. Galat IP chupchaap chhod diya jaata hai.
fn extract(message: &str) -> Fields {
    let tokens: Vec<&str> = message.split_whitespace().collect();
    let mut fields = Fields::default();

    for (index, raw) in tokens.iter().enumerate() {
        let token = trim_token(raw);

        if let Some((key, value)) = token.split_once('=') {
            let value = trim_token(value);
            match key.to_ascii_lowercase().as_str() {
                "user" | "username" | "login" | "account" => {
                    if fields.username.is_none() && !value.is_empty() {
                        fields.username = Some(value.to_string());
                    }
                }
                "ip" | "src" | "src_ip" | "source_ip" | "remote_addr" | "client_ip" => {
                    if fields.source_ip.is_none() {
                        fields.source_ip = valid_ip(value);
                    }
                }
                "dst" | "dst_ip" | "dest_ip" | "destination_ip" => {
                    if fields.destination_ip.is_none() {
                        fields.destination_ip = valid_ip(value);
                    }
                }
                _ => {}
            }
            continue;
        }

        if token.eq_ignore_ascii_case("user") && fields.username.is_none() {
            if let Some(next) = tokens.get(index + 1) {
                let name = trim_token(next);
                if !name.is_empty() && !name.eq_ignore_ascii_case("from") {
                    fields.username = Some(name.to_string());
                }
            }
        }

        if token.eq_ignore_ascii_case("from") && fields.source_ip.is_none() {
            if let Some(next) = tokens.get(index + 1) {
                fields.source_ip = valid_ip(trim_token(next));
            }
        }
    }

    fields
}

/// Ek line ko padhta hai: "<tarikh> <LEVEL> <message>".
pub fn parse_line(line: &str, ctx: &ParseContext) -> LineResult {
    let raw = line.trim_end_matches(['\r', '\n']);

    if raw.trim().is_empty() {
        return LineResult::Ignored;
    }
    if raw.chars().count() > MAX_LINE_LEN {
        return LineResult::Malformed;
    }

    let Some((first, rest)) = next_token(raw) else {
        return LineResult::Malformed;
    };
    let Some((time, rest)) = parse_time(first, rest, ctx) else {
        return LineResult::Malformed;
    };
    let Some((level_token, message)) = next_token(rest) else {
        return LineResult::Malformed;
    };
    let Some((class, level_name)) = parse_level(level_token) else {
        return LineResult::Malformed;
    };

    let message = message.trim();
    let Some((event_type, severity)) = classify(message, class) else {
        return LineResult::Ignored;
    };

    let fields = extract(message);
    let short: String = message.chars().take(MAX_MESSAGE_IN_DESCRIPTION).collect();

    let event = NewEvent {
        event_time: time,
        source: SOURCE_NAME.to_string(),
        host: None,
        asset_id: ctx.asset_id,
        source_ip: fields.source_ip,
        destination_ip: fields.destination_ip,
        username: fields.username,
        event_type: event_type.to_string(),
        severity: severity.to_string(),
        description: format!("Application log ({}): {}", level_name, short),
        raw_event: raw.to_string(),
    };

    // Part A ki jaanch: IP, lambai, control characters wagairah.
    match event.validated() {
        Ok(event) => LineResult::Event(event),
        Err(_) => LineResult::Malformed,
    }
}

/// Poori log ko padhta hai, aur ginti deta hai.
pub fn parse_log(text: &str, ctx: &ParseContext) -> ParseSummary {
    let mut summary = ParseSummary {
        events: Vec::new(),
        ignored: 0,
        malformed: 0,
        truncated: false,
    };

    for (index, line) in text.lines().enumerate() {
        if index >= MAX_LINES {
            summary.truncated = true;
            break;
        }

        match parse_line(line, ctx) {
            LineResult::Event(event) => summary.events.push(event),
            LineResult::Ignored => summary.ignored += 1,
            LineResult::Malformed => summary.malformed += 1,
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, TimeZone};
    use uuid::Uuid;

    fn ctx() -> ParseContext {
        ParseContext {
            now: Utc::now(),
            utc_offset: FixedOffset::east_opt(19_800).unwrap(),
            asset_id: None,
        }
    }

    fn event(line: &str) -> NewEvent {
        match parse_line(line, &ctx()) {
            LineResult::Event(event) => event,
            other => panic!("expected an event, got {:?} for {:?}", other, line),
        }
    }

    #[test]
    fn failed_login_with_user_and_ip_in_words() {
        let line = "2026-12-08T10:00:01+05:30 WARN Login failed for user alice from 10.0.0.5";

        let e = event(line);

        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.severity, "low");
        assert_eq!(e.source, "app-log");
        assert_eq!(e.username.as_deref(), Some("alice"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.host, None);
        assert_eq!(e.raw_event, line);
        assert!(e.description.starts_with("Application log (WARN):"));
        assert_eq!(e.event_time, Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap());
    }

    #[test]
    fn key_value_fields_and_local_time() {
        let e = event(
            "2026-12-08 10:00:01,123 ERROR authentication failed user=bob src_ip=10.0.0.7 dst=192.168.0.238",
        );

        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.username.as_deref(), Some("bob"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.7"));
        assert_eq!(e.destination_ip.as_deref(), Some("192.168.0.238"));
        // 10:00:01 local (+05:30) = 04:30:01 UTC.
        assert_eq!(
            e.event_time.timestamp(),
            Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap().timestamp()
        );
    }

    #[test]
    fn successful_login_with_quotes_and_a_trailing_dot() {
        let e = event("2026-12-08T04:30:01Z INFO User 'carol' logged in from 10.0.0.8.");

        assert_eq!(e.event_type, "auth_success");
        assert_eq!(e.severity, "info");
        assert_eq!(e.username.as_deref(), Some("carol"));
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.8"));
    }

    #[test]
    fn logout_line() {
        let e = event("2026-12-08T04:30:01Z INFO user=dave logged out");

        assert_eq!(e.event_type, "logout");
        assert_eq!(e.username.as_deref(), Some("dave"));
    }

    #[test]
    fn errors_and_warnings_without_keywords() {
        let error = event("2026-12-08T04:30:01Z ERROR Database connection lost");
        assert_eq!(error.event_type, "error");
        assert_eq!(error.severity, "medium");

        let warn = event("2026-12-08T04:30:01Z WARN Disk almost full");
        assert_eq!(warn.event_type, "other");
        assert_eq!(warn.severity, "low");

        let critical = event("2026-12-08T04:30:01Z CRITICAL Out of memory");
        assert_eq!(critical.event_type, "error");
        assert_eq!(critical.severity, "high");
    }

    #[test]
    fn info_and_debug_lines_are_ignored() {
        let lines = [
            "2026-12-08T04:30:01Z INFO Server started on port 8000",
            "2026-12-08T04:30:01Z DEBUG cache refreshed",
            "2026-12-08T04:30:01Z TRACE entering function",
            "",
            "   ",
        ];

        for line in lines {
            assert!(
                matches!(parse_line(line, &ctx()), LineResult::Ignored),
                "{:?} should be ignored",
                line
            );
        }
    }

    #[test]
    fn unknown_level_or_bad_time_is_malformed() {
        let lines = [
            "2026-12-08T04:30:01Z LOUD something happened",
            "yesterday ERROR something happened",
            "2026-13-45 10:00:00 ERROR something happened",
            "2026-12-08T04:30:01Z",
            "complete garbage",
        ];

        for line in lines {
            assert!(
                matches!(parse_line(line, &ctx()), LineResult::Malformed),
                "{:?} should be malformed",
                line
            );
        }
    }

    #[test]
    fn level_in_brackets_is_understood() {
        let e = event("2026-12-08T04:30:01Z [ERROR] Something broke");

        assert_eq!(e.event_type, "error");
    }

    #[test]
    fn invalid_ip_is_not_used() {
        let words = event("2026-12-08T04:30:01Z WARN Login failed for user eve from not-an-ip");
        assert_eq!(words.username.as_deref(), Some("eve"));
        assert_eq!(words.source_ip, None);

        let pairs = event("2026-12-08T04:30:01Z WARN Login failed ip=999.1.1.1 user=eve");
        assert_eq!(pairs.source_ip, None);
        assert_eq!(pairs.username.as_deref(), Some("eve"));
    }

    #[test]
    fn overlong_lines_are_malformed() {
        let line = format!("2026-12-08T04:30:01Z ERROR {}", "a".repeat(3000));

        assert!(matches!(parse_line(&line, &ctx()), LineResult::Malformed));
    }

    #[test]
    fn parse_log_counts_everything_and_sets_the_asset() {
        let asset = Uuid::from_u128(5);
        let mut context = ctx();
        context.asset_id = Some(asset);
        let text = "2026-12-08T04:30:01Z WARN Login failed for user alice from 10.0.0.5\r\n\
                    2026-12-08T04:30:02Z INFO Server started\r\n\
                    complete garbage\r\n";

        let summary = parse_log(text, &context);

        assert_eq!(summary.events.len(), 1);
        assert_eq!(summary.ignored, 1);
        assert_eq!(summary.malformed, 1);
        assert!(!summary.truncated);
        assert_eq!(summary.events[0].asset_id, Some(asset));
        assert_eq!(summary.events[0].raw_event, text.lines().next().unwrap());
    }

    #[test]
    fn too_many_lines_are_cut_off() {
        let text = "\n".repeat(MAX_LINES + 5);

        let summary = parse_log(&text, &ctx());

        assert!(summary.truncated);
        assert_eq!(summary.ignored, MAX_LINES);
    }

    #[test]
    fn parses_the_sample_app_log() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample-data/app.log");
        let text = std::fs::read_to_string(path)
            .expect("sample-data/app.log is missing: create it from Part C step 5");

        let summary = parse_log(&text, &ctx());
        let count = |kind: &str| summary.events.iter().filter(|e| e.event_type == kind).count();

        assert_eq!(summary.events.len(), 5);
        assert_eq!(summary.ignored, 2);
        assert_eq!(summary.malformed, 0);
        assert_eq!(count("auth_failure"), 3);
        assert_eq!(count("auth_success"), 1);
        assert_eq!(count("error"), 1);

        assert!(summary
            .events
            .iter()
            .filter(|e| e.event_type == "auth_failure")
            .all(|e| e.source_ip.as_deref() == Some("203.0.113.50")
                && e.username.as_deref() == Some("admin")));
    }
}