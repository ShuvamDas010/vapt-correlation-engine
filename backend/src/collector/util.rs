use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};

/// Pehla shabd aur uske baad ka baaki text.
pub fn next_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    match text.find(char::is_whitespace) {
        Some(end) => Some((&text[..end], &text[end..])),
        None => Some((text, "")),
    }
}

/// ISO 8601 time (timezone ke saath, ya `Z`).
pub fn parse_iso(token: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(token)
        .ok()
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%.f%z").ok())
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%z").ok())
        .or_else(|| DateTime::parse_from_str(token, "%Y-%m-%dT%H:%M:%S%.f%:z").ok())
        .map(|time| time.with_timezone(&Utc))
}

/// "2026-12-08" aur "10:00:01" (ya "10:00:01,123"), jo `offset` ke timezone mein likha hai.
pub fn parse_local(date: &str, clock: &str, offset: &FixedOffset) -> Option<DateTime<Utc>> {
    let text = format!("{} {}", date, clock.replace(',', "."));
    let naive = NaiveDateTime::parse_from_str(&text, "%Y-%m-%d %H:%M:%S%.f").ok()?;

    offset
        .from_local_datetime(&naive)
        .single()
        .map(|time| time.with_timezone(&Utc))
}

/// Shabd ke aas paas ke quotes, brackets aur vaakya ke ant ke chinh hatata hai,
/// jaise `'carol'` se `carol`, aur `10.0.0.8.` se `10.0.0.8`.
pub fn trim_token(token: &str) -> &str {
    token
        .trim_start_matches(['(', '[', '"', '\''])
        .trim_end_matches([',', ';', '.', ')', ']', '"', '\''])
}