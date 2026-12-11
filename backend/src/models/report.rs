use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

/// Report ki jaankari (HTML ke bina, kyunki wo bada ho sakta hai).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ReportMeta {
    pub id: Uuid,
    pub kind: String,
    pub asset_id: Option<Uuid>,
    pub title: String,
    pub risk_score: i32,
    pub open_findings: i32,
    pub incident_count: i32,
    pub generated_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Naya report save karne ke liye.
#[derive(Debug, Clone)]
pub struct NewReport {
    pub asset_id: Uuid,
    pub title: String,
    pub html: String,
    pub risk_score: i32,
    pub open_findings: i32,
    pub incident_count: i32,
    pub generated_by: Option<Uuid>,
}