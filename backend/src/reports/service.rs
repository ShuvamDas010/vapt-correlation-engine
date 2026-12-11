use crate::analysis::risk::compute_risk;
use crate::database::incidents::IncidentFilter;
use crate::database::{assets, findings, incidents, reports, scans};
use crate::error::AppResult;
use crate::models::report::{NewReport, ReportMeta};
use crate::reports::html::{self, IncidentWithEvidence, ReportData};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Report mein itne incidents tak aate hain.
const MAX_INCIDENTS: i64 = 50;

/// Asset ka poora report banata hai aur database mein save karta hai.
pub async fn generate(
    pool: &PgPool,
    asset_id: Uuid,
    generated_by: Option<Uuid>,
    now: DateTime<Utc>,
) -> AppResult<ReportMeta> {
    let asset = assets::get(pool, asset_id).await?;
    let scan = scans::latest_completed(pool, asset_id).await?;
    let ports = match &scan {
        Some(scan) => scans::ports(pool, scan.id).await?,
        None => Vec::new(),
    };
    let found = findings::list(pool, Some(asset_id), None).await?;
    let risk = compute_risk(&asset, &found);

    let rows = incidents::list(
        pool,
        &IncidentFilter {
            status: None,
            asset_id: Some(asset_id),
            limit: MAX_INCIDENTS,
        },
    )
    .await?;
    let mut with_evidence = Vec::with_capacity(rows.len());
    for incident in rows {
        let evidence = incidents::evidence(pool, incident.id).await?;
        with_evidence.push(IncidentWithEvidence { incident, evidence });
    }

    let open_findings = found.iter().filter(|f| f.status == "open").count();
    let incident_count = with_evidence.len();
    let risk_score = risk.score;
    let title = html::report_title(&asset);

    let data = ReportData {
        asset,
        scan,
        ports,
        findings: found,
        risk,
        incidents: with_evidence,
        generated_at: now,
    };

    reports::insert(
        pool,
        &NewReport {
            asset_id,
            title,
            html: html::render(&data),
            risk_score: risk_score as i32,
            open_findings: open_findings as i32,
            incident_count: incident_count as i32,
            generated_by,
        },
    )
    .await
}