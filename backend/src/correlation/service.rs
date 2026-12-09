use crate::correlation::detect::{self, BruteforceAttempt, BruteforceSuccess, Params};
use crate::correlation::build;
use crate::database::{assets, events, findings, incidents, rules};
use crate::error::AppResult;
use crate::models::asset::Asset;
use crate::models::event::Event;
use crate::models::finding::Finding;
use crate::models::incident::NewIncident;
use crate::models::rule::CorrelationRule;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::PgPool;
use std::collections::HashMap;
use uuid::Uuid;

/// Ek baar mein itne events tak padhe jaate hain.
pub const MAX_EVENTS: i64 = 50_000;

/// Engine sirf in kism ke events dekhta hai.
const EVENT_KINDS: [&str; 5] = [
    "auth_failure",
    "invalid_user",
    "auth_success",
    "web_request",
    "account_change",
];

#[derive(Debug, Serialize)]
pub struct RuleOutcome {
    pub rule_key: String,
    pub created: usize,
    pub updated: usize,
}

#[derive(Debug, Serialize)]
pub struct CorrelationReport {
    pub events_examined: usize,
    pub rules_run: usize,
    pub incidents_created: usize,
    pub incidents_updated: usize,
    pub rules: Vec<RuleOutcome>,
}

fn params_of(rule: &CorrelationRule) -> Params {
    Params {
        window: Duration::minutes(i64::from(rule.window_minutes)),
        threshold: rule.threshold as usize,
    }
}

/// Galat logins ka jhund, jiske baad safal login (usi asset aur address se) ho chuka hai.
/// Us case ko "safal login wala" rule pakadta hai, to ye rule use dobara report nahi karta.
fn followed_by_success(
    attempt: &BruteforceAttempt<'_>,
    successes: &[BruteforceSuccess<'_>],
    window: Duration,
) -> bool {
    let (Some(first), Some(last)) = (attempt.failures.first(), attempt.failures.last()) else {
        return false;
    };

    successes.iter().any(|success| {
        success.asset_id == attempt.asset_id
            && success.source_ip == attempt.source_ip
            && success.success.event_time >= first.event_time
            && success.success.event_time <= last.event_time + window
    })
}

/// Saare enabled rules chalata hai. `now` se `lookback` peeche tak ke events dekhta hai.
/// Wahi cheez dobara mile to naya incident nahi banta, purana update hota hai.
pub async fn run(
    pool: &PgPool,
    now: DateTime<Utc>,
    lookback: Duration,
) -> AppResult<CorrelationReport> {
    let enabled: Vec<CorrelationRule> = rules::list(pool)
        .await?
        .into_iter()
        .filter(|rule| rule.enabled)
        .collect();

    let mut events: Vec<Event> =
        events::for_correlation(pool, now - lookback, &EVENT_KINDS, MAX_EVENTS).await?;
    // `now` se aage ke events (galat timezone wagairah) abhi nahi gine jaate.
    events.retain(|event| event.event_time <= now);

    let assets_by_id: HashMap<Uuid, Asset> = assets::list(pool)
        .await?
        .into_iter()
        .map(|asset| (asset.id, asset))
        .collect();

    let mut open_by_asset: HashMap<Uuid, Vec<Finding>> = HashMap::new();
    for finding in findings::list(pool, None, Some("open")).await? {
        open_by_asset.entry(finding.asset_id).or_default().push(finding);
    }
    let no_findings: Vec<Finding> = Vec::new();

    // "Safal login wala" rule ke nateeje, jo "koshish" wala rule bhi dekhta hai.
    let guard_successes: Vec<BruteforceSuccess<'_>> = enabled
        .iter()
        .filter(|rule| rule.rule_type == "bruteforce_success")
        .flat_map(|rule| detect::detect_successes(&events, &params_of(rule)))
        .collect();

    let mut outcomes = Vec::new();
    let mut created_total = 0;
    let mut updated_total = 0;

    for rule in &enabled {
        let params = params_of(rule);
        let mut drafts: Vec<NewIncident> = Vec::new();

        match rule.rule_type.as_str() {
            "bruteforce_success" => {
                for found in detect::detect_successes(&events, &params) {
                    let asset = found.asset_id.and_then(|id| assets_by_id.get(&id));
                    let open = found
                        .asset_id
                        .and_then(|id| open_by_asset.get(&id))
                        .unwrap_or(&no_findings);
                    drafts.push(build::success_incident(rule, &found, asset, open));
                }
            }
            "bruteforce_attempt" => {
                for found in detect::detect_attempts(&events, &params) {
                    if followed_by_success(&found, &guard_successes, params.window) {
                        continue;
                    }
                    let asset = found.asset_id.and_then(|id| assets_by_id.get(&id));
                    let open = found
                        .asset_id
                        .and_then(|id| open_by_asset.get(&id))
                        .unwrap_or(&no_findings);
                    drafts.push(build::attempt_incident(rule, &found, asset, open));
                }
            }
            "attack_on_vulnerable_asset" => {
                for found in detect::detect_asset_activity(&events, &params) {
                    let Some(asset) = assets_by_id.get(&found.asset_id) else {
                        continue;
                    };
                    let open = open_by_asset.get(&found.asset_id).unwrap_or(&no_findings);
                    // Ye rule tabhi lagta hai jab asset par pehle se open finding ho.
                    if open.is_empty() {
                        continue;
                    }
                    drafts.push(build::asset_activity_incident(rule, &found, asset, open));
                }
            }
            _ => {}
        }

        let mut created = 0;
        let mut updated = 0;
        for draft in drafts {
            let (_, is_new) = incidents::upsert(pool, draft).await?;
            if is_new {
                created += 1;
            } else {
                updated += 1;
            }
        }

        created_total += created;
        updated_total += updated;
        outcomes.push(RuleOutcome {
            rule_key: rule.rule_key.clone(),
            created,
            updated,
        });
    }

    Ok(CorrelationReport {
        events_examined: events.len(),
        rules_run: enabled.len(),
        incidents_created: created_total,
        incidents_updated: updated_total,
        rules: outcomes,
    })
}