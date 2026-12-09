use super::linux_auth::{LineResult, ParseContext, ParseSummary};
use super::util::parse_iso;
use crate::models::event::NewEvent;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

/// Source ka naam hamesha ye rehta hai. Log khud apna source nahi chun sakta.
pub const SOURCE_NAME: &str = "json";

/// Ek baar mein itne events tak padhe jaate hain, baaki chhod diye jaate hain.
pub const MAX_EVENTS: usize = 50_000;

/// Field na ho ya null ho to `None`, text ho to `Some`, kuch aur ho to galti.
fn optional_string(object: &Map<String, Value>, key: &str) -> Result<Option<String>, ()> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

/// ISO text, ya epoch seconds ka poora number.
fn parse_timestamp(object: &Map<String, Value>) -> Option<DateTime<Utc>> {
    let value = ["timestamp", "@timestamp", "time"]
        .iter()
        .find_map(|key| object.get(*key))?;

    match value {
        Value::String(text) => parse_iso(text.trim()),
        Value::Number(number) => number
            .as_i64()
            .and_then(|seconds| DateTime::<Utc>::from_timestamp(seconds, 0)),
        _ => None,
    }
}

fn event_from_value(value: &Value, raw: &str, ctx: &ParseContext) -> LineResult {
    let Some(object) = value.as_object() else {
        return LineResult::Malformed;
    };
    let Some(event_time) = parse_timestamp(object) else {
        return LineResult::Malformed;
    };

    let build = || -> Result<NewEvent, ()> {
        let event_type = optional_string(object, "event_type")?.ok_or(())?;
        let severity =
            optional_string(object, "severity")?.unwrap_or_else(|| "info".to_string());
        let description = optional_string(object, "description")?
            .unwrap_or_else(|| format!("JSON event of type {}", event_type));

        Ok(NewEvent {
            event_time,
            source: SOURCE_NAME.to_string(),
            host: optional_string(object, "host")?,
            asset_id: ctx.asset_id,
            source_ip: optional_string(object, "source_ip")?,
            destination_ip: optional_string(object, "destination_ip")?,
            username: optional_string(object, "username")?,
            event_type,
            severity,
            description,
            raw_event: raw.to_string(),
        })
    };

    match build() {
        // Part A ki jaanch: event_type ki list, IP, lambai, control characters wagairah.
        Ok(event) => match event.validated() {
            Ok(event) => LineResult::Event(event),
            Err(_) => LineResult::Malformed,
        },
        Err(()) => LineResult::Malformed,
    }
}

fn record(summary: &mut ParseSummary, result: LineResult) {
    match result {
        LineResult::Event(event) => summary.events.push(event),
        LineResult::Ignored => summary.ignored += 1,
        LineResult::Malformed => summary.malformed += 1,
    }
}

/// JSON events padhta hai: ya to ek line mein ek object, ya ek `[...]` ki list.
pub fn parse_json_events(text: &str, ctx: &ParseContext) -> ParseSummary {
    let mut summary = ParseSummary {
        events: Vec::new(),
        ignored: 0,
        malformed: 0,
        truncated: false,
    };

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return summary;
    }

    if trimmed.starts_with('[') {
        match serde_json::from_str::<Vec<Value>>(trimmed) {
            Ok(items) => {
                for (index, item) in items.iter().enumerate() {
                    if index >= MAX_EVENTS {
                        summary.truncated = true;
                        break;
                    }
                    let result = event_from_value(item, &item.to_string(), ctx);
                    record(&mut summary, result);
                }
            }
            Err(_) => summary.malformed += 1,
        }
        return summary;
    }

    for (index, line) in trimmed.lines().enumerate() {
        if index >= MAX_EVENTS {
            summary.truncated = true;
            break;
        }

        let line = line.trim();
        if line.is_empty() {
            summary.ignored += 1;
            continue;
        }

        let result = match serde_json::from_str::<Value>(line) {
            // NDJSON mein asli line hi raw_event banti hai.
            Ok(value) => event_from_value(&value, line, ctx),
            Err(_) => LineResult::Malformed,
        };
        record(&mut summary, result);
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

    const FULL: &str = r#"{"timestamp":"2026-12-08T10:00:01+05:30","event_type":"auth_failure","severity":"medium","source_ip":"203.0.113.50","destination_ip":"192.168.0.238","username":"root","host":"kali","description":"Failed login"}"#;

    fn single(text: &str) -> NewEvent {
        let mut summary = parse_json_events(text, &ctx());
        assert_eq!(summary.events.len(), 1, "expected one event for {:?}", text);
        summary.events.remove(0)
    }

    #[test]
    fn valid_object_becomes_an_event() {
        let e = single(FULL);

        assert_eq!(e.source, "json");
        assert_eq!(e.event_type, "auth_failure");
        assert_eq!(e.severity, "medium");
        assert_eq!(e.source_ip.as_deref(), Some("203.0.113.50"));
        assert_eq!(e.destination_ip.as_deref(), Some("192.168.0.238"));
        assert_eq!(e.username.as_deref(), Some("root"));
        assert_eq!(e.host.as_deref(), Some("kali"));
        assert_eq!(e.description, "Failed login");
        assert_eq!(e.raw_event, FULL);
        assert_eq!(e.event_time, Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap());
    }

    #[test]
    fn optional_fields_get_defaults() {
        let e = single(r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout"}"#);

        assert_eq!(e.severity, "info");
        assert_eq!(e.description, "JSON event of type logout");
        assert_eq!(e.source_ip, None);
        assert_eq!(e.destination_ip, None);
        assert_eq!(e.username, None);
        assert_eq!(e.host, None);
    }

    #[test]
    fn epoch_seconds_are_accepted() {
        let seconds = Utc.with_ymd_and_hms(2026, 12, 8, 4, 30, 1).unwrap().timestamp();
        let text = format!(r#"{{"timestamp":{},"event_type":"logout"}}"#, seconds);

        let e = single(&text);

        assert_eq!(e.event_time.timestamp(), seconds);
    }

    #[test]
    fn newline_delimited_events_with_blank_and_bad_lines() {
        let text = format!(
            "{}\n\n{}\nthis is not json\n",
            FULL, r#"{"timestamp":"2026-12-08T04:31:00Z","event_type":"auth_success"}"#
        );

        let summary = parse_json_events(&text, &ctx());

        assert_eq!(summary.events.len(), 2);
        assert_eq!(summary.ignored, 1);
        assert_eq!(summary.malformed, 1);
        assert!(!summary.truncated);
    }

    #[test]
    fn json_array_of_events() {
        let text = format!(
            r#"[{}, {{"timestamp":"2026-12-08T04:31:00Z","event_type":"logout"}}, 42]"#,
            FULL
        );

        let summary = parse_json_events(&text, &ctx());

        assert_eq!(summary.events.len(), 2);
        assert_eq!(summary.malformed, 1);
        assert_eq!(summary.events[1].event_type, "logout");
    }

    #[test]
    fn wrong_field_types_are_malformed() {
        let bad = [
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","severity":5}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","username":123}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","source_ip":["10.0.0.5"]}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":7}"#,
        ];

        for text in bad {
            let summary = parse_json_events(text, &ctx());
            assert_eq!(summary.malformed, 1, "{:?} should be malformed", text);
            assert!(summary.events.is_empty());
        }
    }

    #[test]
    fn missing_bad_timestamp_or_unknown_type_is_malformed() {
        let bad = [
            r#"{"event_type":"logout"}"#,
            r#"{"timestamp":"yesterday","event_type":"logout"}"#,
            r#"{"timestamp":true,"event_type":"logout"}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z"}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"hacked"}"#,
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","source_ip":"999.1.1.1"}"#,
            r#"{"timestamp":"1999-01-01T00:00:00Z","event_type":"logout"}"#,
        ];

        for text in bad {
            let summary = parse_json_events(text, &ctx());
            assert_eq!(summary.malformed, 1, "{:?} should be malformed", text);
        }
    }

    #[test]
    fn not_json_and_non_objects_are_malformed() {
        assert_eq!(parse_json_events("not json", &ctx()).malformed, 1);
        assert_eq!(parse_json_events("\"just text\"", &ctx()).malformed, 1);
        assert_eq!(parse_json_events("[1, 2]", &ctx()).malformed, 2);
    }

    #[test]
    fn broken_array_counts_one_malformed() {
        let summary = parse_json_events(r#"[{"timestamp":"#, &ctx());

        assert_eq!(summary.malformed, 1);
        assert!(summary.events.is_empty());
    }

    #[test]
    fn empty_input_gives_an_empty_summary() {
        let summary = parse_json_events("  \n ", &ctx());

        assert!(summary.events.is_empty());
        assert_eq!(summary.malformed, 0);
        assert_eq!(summary.ignored, 0);
    }

    #[test]
    fn too_many_events_are_cut_off() {
        let text = "1\n".repeat(MAX_EVENTS + 5);

        let summary = parse_json_events(&text, &ctx());

        assert!(summary.truncated);
        assert_eq!(summary.malformed, MAX_EVENTS);
    }

    #[test]
    fn the_log_cannot_choose_its_own_source() {
        let e = single(
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","source":"linux-auth"}"#,
        );

        assert_eq!(e.source, "json");
    }

    #[test]
    fn control_characters_in_json_strings_are_removed() {
        let e = single(
            r#"{"timestamp":"2026-12-08T04:30:01Z","event_type":"logout","username":"ro\u001bot"}"#,
        );

        assert_eq!(e.username.as_deref(), Some("root"));
    }

    #[test]
    fn asset_comes_from_the_context() {
        let asset = Uuid::from_u128(9);
        let mut context = ctx();
        context.asset_id = Some(asset);

        let summary = parse_json_events(FULL, &context);

        assert_eq!(summary.events[0].asset_id, Some(asset));
    }

    #[test]
    fn parses_the_sample_events_file() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample-data/security-events.jsonl");
        let text = std::fs::read_to_string(path)
            .expect("sample-data/security-events.jsonl is missing: create it from Part C step 5");

        let summary = parse_json_events(&text, &ctx());
        let count = |kind: &str| summary.events.iter().filter(|e| e.event_type == kind).count();

        assert_eq!(summary.events.len(), 3);
        assert_eq!(summary.malformed, 1);
        assert_eq!(summary.ignored, 0);
        assert_eq!(count("network_connection"), 1);
        assert_eq!(count("web_request"), 1);
        assert_eq!(count("account_change"), 1);
    }
}