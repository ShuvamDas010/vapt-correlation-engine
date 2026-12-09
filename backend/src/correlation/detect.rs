use crate::models::event::Event;
use chrono::{DateTime, Duration, Utc};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Ye kism ke events "galat login" maane jaate hain.
pub const FAILURE_TYPES: [&str; 2] = ["auth_failure", "invalid_user"];

/// Ye kism ke events asset par "shak wali activity" maane jaate hain.
pub const SUSPICIOUS_TYPES: [&str; 4] =
    ["auth_failure", "invalid_user", "web_request", "account_change"];

/// Ek incident mein itne se zyada events saboot ke taur par nahi jaate.
pub const MAX_EVIDENCE_EVENTS: usize = 200;

#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub window: Duration,
    pub threshold: usize,
}

/// Galat logins ke baad usi address se safal login.
#[derive(Debug)]
pub struct BruteforceSuccess<'a> {
    pub asset_id: Option<Uuid>,
    pub source_ip: String,
    /// Safal login ke pehle window mein kitne galat logins the.
    pub total: usize,
    /// Unmein se (zyada se zyada 200) sabse naye.
    pub failures: Vec<&'a Event>,
    pub success: &'a Event,
}

/// Ek address se galat logins ka jhund.
#[derive(Debug)]
pub struct BruteforceAttempt<'a> {
    pub asset_id: Option<Uuid>,
    pub source_ip: String,
    pub total: usize,
    /// Jhund ke pehle (zyada se zyada 200) galat logins.
    pub failures: Vec<&'a Event>,
}

/// Ek asset par shak wali activity ka jhund.
#[derive(Debug)]
pub struct AssetActivity<'a> {
    pub asset_id: Uuid,
    pub total: usize,
    pub events: Vec<&'a Event>,
}

pub fn is_failure(event: &Event) -> bool {
    FAILURE_TYPES.contains(&event.event_type.as_str())
}

type GroupKey = (Option<Uuid>, String);

/// Events ko (asset, source IP) ke hisaab se baantta hai, har group time ke kram mein.
/// Jis event mein source IP nahi, wo yahan nahi aata.
fn by_source(events: &[Event]) -> BTreeMap<GroupKey, Vec<&Event>> {
    let mut groups: BTreeMap<GroupKey, Vec<&Event>> = BTreeMap::new();

    for event in events {
        if let Some(ip) = &event.source_ip {
            groups
                .entry((event.asset_id, ip.clone()))
                .or_default()
                .push(event);
        }
    }
    for group in groups.values_mut() {
        group.sort_by_key(|event| (event.event_time, event.id));
    }

    groups
}

/// Sabse zyada kitne events koi bhi ek `window` ke andar aate hain.
fn max_in_window(times: &[DateTime<Utc>], window: Duration) -> usize {
    let mut best = 0;
    let mut start = 0;

    for end in 0..times.len() {
        while times[end] - times[start] > window {
            start += 1;
        }
        best = best.max(end - start + 1);
    }

    best
}

/// Time ke kram mein diye events ko jhundon mein todta hai: do events ke beech
/// `gap` se zyada ka fark ho to naya jhund.
fn clusters<'a>(items: &[&'a Event], gap: Duration) -> Vec<Vec<&'a Event>> {
    let mut out: Vec<Vec<&'a Event>> = Vec::new();

    for event in items.iter().copied() {
        let start_new = match out.last().and_then(|cluster| cluster.last()) {
            Some(last) => event.event_time - last.event_time > gap,
            None => true,
        };

        if start_new {
            out.push(vec![event]);
        } else if let Some(current) = out.last_mut() {
            current.push(event);
        }
    }

    out
}

fn cluster_qualifies(cluster: &[&Event], params: &Params) -> bool {
    let times: Vec<DateTime<Utc>> = cluster.iter().map(|event| event.event_time).collect();
    max_in_window(&times, params.window) >= params.threshold
}

fn cap_first(mut events: Vec<&Event>) -> Vec<&Event> {
    events.truncate(MAX_EVIDENCE_EVENTS);
    events
}

fn cap_latest(mut events: Vec<&Event>) -> Vec<&Event> {
    if events.len() > MAX_EVIDENCE_EVENTS {
        let excess = events.len() - MAX_EVIDENCE_EVENTS;
        events.drain(..excess);
    }
    events
}

/// Safal login jiske pehle `window` ke andar usi (asset, address) se kam se kam
/// `threshold` galat logins hue. Window ke andar ke baad ke safal logins dobara nahi ginte.
pub fn detect_successes<'a>(events: &'a [Event], params: &Params) -> Vec<BruteforceSuccess<'a>> {
    let mut found = Vec::new();

    for ((asset_id, source_ip), group) in by_source(events) {
        let mut failures: Vec<&Event> = Vec::new();
        let mut last_reported: Option<DateTime<Utc>> = None;

        for event in group {
            if is_failure(event) {
                failures.push(event);
                continue;
            }
            if event.event_type != "auth_success" {
                continue;
            }
            if let Some(previous) = last_reported {
                if event.event_time - previous <= params.window {
                    continue;
                }
            }

            let recent: Vec<&Event> = failures
                .iter()
                .copied()
                .filter(|failure| event.event_time - failure.event_time <= params.window)
                .collect();

            if recent.len() >= params.threshold {
                last_reported = Some(event.event_time);
                found.push(BruteforceSuccess {
                    asset_id,
                    source_ip: source_ip.clone(),
                    total: recent.len(),
                    failures: cap_latest(recent),
                    success: event,
                });
            }
        }
    }

    found
}

/// Ek address se galat logins ka jhund, jisme kisi bhi `window` mein `threshold` ya
/// zyada galat logins hon.
pub fn detect_attempts<'a>(events: &'a [Event], params: &Params) -> Vec<BruteforceAttempt<'a>> {
    let mut found = Vec::new();

    for ((asset_id, source_ip), group) in by_source(events) {
        let failures: Vec<&Event> = group.into_iter().filter(|event| is_failure(event)).collect();

        for cluster in clusters(&failures, params.window) {
            if cluster_qualifies(&cluster, params) {
                found.push(BruteforceAttempt {
                    asset_id,
                    source_ip: source_ip.clone(),
                    total: cluster.len(),
                    failures: cap_first(cluster),
                });
            }
        }
    }

    found
}

/// Ek asset (jo registered hai) par shak wali activity ka jhund.
pub fn detect_asset_activity<'a>(events: &'a [Event], params: &Params) -> Vec<AssetActivity<'a>> {
    let mut per_asset: BTreeMap<Uuid, Vec<&Event>> = BTreeMap::new();

    for event in events {
        if let Some(asset_id) = event.asset_id {
            if SUSPICIOUS_TYPES.contains(&event.event_type.as_str()) {
                per_asset.entry(asset_id).or_default().push(event);
            }
        }
    }

    let mut found = Vec::new();
    for (asset_id, mut group) in per_asset {
        group.sort_by_key(|event| (event.event_time, event.id));

        for cluster in clusters(&group, params.window) {
            if cluster_qualifies(&cluster, params) {
                found.push(AssetActivity {
                    asset_id,
                    total: cluster.len(),
                    events: cap_first(cluster),
                });
            }
        }
    }

    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 8, 0, 0, 0).unwrap() + Duration::seconds(seconds)
    }

    fn event(
        n: u128,
        seconds: i64,
        kind: &str,
        ip: Option<&str>,
        asset: Option<Uuid>,
        user: Option<&str>,
    ) -> Event {
        Event {
            id: Uuid::from_u128(n),
            fingerprint: format!("fp-{}", n),
            event_time: at(seconds),
            received_at: at(seconds),
            source: "linux-auth".to_string(),
            host: None,
            asset_id: asset,
            source_ip: ip.map(str::to_string),
            destination_ip: None,
            username: user.map(str::to_string),
            event_type: kind.to_string(),
            severity: "low".to_string(),
            description: format!("event {}", n),
            raw_event: format!("raw {}", n),
        }
    }

    /// `count` galat logins, `step` second ke fark se, `start_n` se shuru hoti IDs ke saath.
    fn failures(count: u128, start_n: u128, step: i64, ip: &str, asset: Option<Uuid>) -> Vec<Event> {
        (0..count)
            .map(|i| {
                event(
                    start_n + i,
                    i as i64 * step,
                    "auth_failure",
                    Some(ip),
                    asset,
                    Some("root"),
                )
            })
            .collect()
    }

    fn params(minutes: i64, threshold: usize) -> Params {
        Params {
            window: Duration::minutes(minutes),
            threshold,
        }
    }

    #[test]
    fn five_quick_failures_are_an_attempt() {
        let events = failures(5, 1, 10, "10.0.0.9", None);

        let found = detect_attempts(&events, &params(10, 5));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].total, 5);
        assert_eq!(found[0].source_ip, "10.0.0.9");
        assert_eq!(found[0].failures[0].id, Uuid::from_u128(1));
    }

    #[test]
    fn four_failures_are_not_enough() {
        let events = failures(4, 1, 10, "10.0.0.9", None);

        assert!(detect_attempts(&events, &params(10, 5)).is_empty());
    }

    #[test]
    fn failures_spread_beyond_the_window_do_not_count() {
        // Har galat login ke beech 11 minute: kabhi bhi 10 minute mein 2 se zyada nahi.
        let events = failures(6, 1, 11 * 60, "10.0.0.9", None);

        assert!(detect_attempts(&events, &params(10, 5)).is_empty());
    }

    #[test]
    fn two_separate_bursts_are_two_attempts() {
        let mut events = failures(5, 1, 10, "10.0.0.9", None);
        let second: Vec<Event> = (0..5)
            .map(|i| event(100 + i, 3600 + i as i64 * 10, "auth_failure", Some("10.0.0.9"), None, None))
            .collect();
        events.extend(second);

        let found = detect_attempts(&events, &params(10, 5));

        assert_eq!(found.len(), 2);
        assert_eq!(found[0].failures[0].id, Uuid::from_u128(1));
        assert_eq!(found[1].failures[0].id, Uuid::from_u128(100));
    }

    #[test]
    fn addresses_and_assets_are_counted_separately() {
        let asset_a = Uuid::from_u128(901);
        let asset_b = Uuid::from_u128(902);
        let mut events = failures(3, 1, 10, "10.0.0.9", None);
        events.extend(failures(3, 10, 10, "10.0.0.8", None));
        events.extend(failures(3, 20, 10, "10.0.0.7", Some(asset_a)));
        events.extend(failures(3, 30, 10, "10.0.0.7", Some(asset_b)));
        events.sort_by_key(|e| e.event_time);

        assert!(detect_attempts(&events, &params(10, 5)).is_empty());
    }

    #[test]
    fn invalid_user_counts_as_a_failure() {
        let events: Vec<Event> = (0..5)
            .map(|i| event(1 + i, i as i64 * 5, "invalid_user", Some("10.0.0.9"), None, Some("admin")))
            .collect();

        assert_eq!(detect_attempts(&events, &params(10, 5)).len(), 1);
    }

    #[test]
    fn events_without_a_source_ip_are_ignored() {
        let events: Vec<Event> = (0..6)
            .map(|i| event(1 + i, i as i64, "auth_failure", None, None, None))
            .collect();

        assert!(detect_attempts(&events, &params(10, 5)).is_empty());
        assert!(detect_successes(&events, &params(10, 5)).is_empty());
    }

    #[test]
    fn a_success_after_enough_failures_is_detected() {
        let mut events = failures(6, 1, 10, "203.0.113.50", None);
        events.push(event(50, 70, "auth_success", Some("203.0.113.50"), None, Some("kali")));

        let found = detect_successes(&events, &params(10, 5));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].total, 6);
        assert_eq!(found[0].failures.len(), 6);
        assert_eq!(found[0].success.id, Uuid::from_u128(50));
        assert_eq!(found[0].source_ip, "203.0.113.50");
    }

    #[test]
    fn a_success_without_enough_failures_or_from_another_address_is_not_detected() {
        let mut few = failures(4, 1, 10, "203.0.113.50", None);
        few.push(event(50, 60, "auth_success", Some("203.0.113.50"), None, Some("kali")));
        assert!(detect_successes(&few, &params(10, 5)).is_empty());

        let mut elsewhere = failures(6, 1, 10, "203.0.113.50", None);
        elsewhere.push(event(50, 70, "auth_success", Some("198.51.100.7"), None, Some("kali")));
        assert!(detect_successes(&elsewhere, &params(10, 5)).is_empty());
    }

    #[test]
    fn a_success_long_after_the_failures_is_not_detected() {
        let mut events = failures(6, 1, 10, "203.0.113.50", None);
        events.push(event(50, 50 + 11 * 60, "auth_success", Some("203.0.113.50"), None, Some("kali")));

        assert!(detect_successes(&events, &params(10, 5)).is_empty());
    }

    #[test]
    fn repeated_successes_inside_the_window_are_reported_once() {
        let mut events = failures(6, 1, 10, "203.0.113.50", None);
        events.push(event(50, 70, "auth_success", Some("203.0.113.50"), None, Some("kali")));
        events.push(event(51, 190, "auth_success", Some("203.0.113.50"), None, Some("kali")));

        let found = detect_successes(&events, &params(10, 5));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].success.id, Uuid::from_u128(50));
    }

    #[test]
    fn suspicious_events_against_an_asset_form_a_burst() {
        let asset = Uuid::from_u128(900);
        let events = vec![
            event(1, 0, "web_request", Some("10.0.0.9"), Some(asset), None),
            event(2, 20, "web_request", None, Some(asset), None),
            event(3, 40, "account_change", None, Some(asset), None),
            event(4, 45, "logout", None, Some(asset), None),
            event(5, 50, "auth_failure", Some("10.0.0.9"), None, None),
        ];

        let found = detect_asset_activity(&events, &params(60, 3));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].asset_id, asset);
        assert_eq!(found[0].total, 3);
        assert_eq!(found[0].events[0].id, Uuid::from_u128(1));

        // Threshold se kam, ya logout jaise normal events: kuch nahi.
        assert!(detect_asset_activity(&events, &params(60, 4)).is_empty());
    }

    #[test]
    fn evidence_is_capped_but_the_total_is_kept() {
        let events = failures(300, 1, 1, "10.0.0.9", None);

        let found = detect_attempts(&events, &params(10, 5));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].total, 300);
        assert_eq!(found[0].failures.len(), MAX_EVIDENCE_EVENTS);
        assert_eq!(found[0].failures[0].id, Uuid::from_u128(1));
    }
}