use crate::analysis::service::analyze_scan;
use crate::auth::extractor::AuthUser;
use crate::database::scans;
use crate::error::AppError;
use crate::models::finding::Finding;
use crate::models::scan::{Scan, ScanPort};
use crate::scanner::parser::parse_nmap_xml;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct StartScan {
    pub asset_id: Uuid,
}

#[derive(Deserialize)]
pub struct ListParams {
    pub limit: Option<i64>,
}

/// Ek scan aur uske saare ports.
#[derive(Serialize)]
pub struct ScanDetail {
    #[serde(flatten)]
    pub scan: Scan,
    pub ports: Vec<ScanPort>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_scans).post(start_scan))
        .route("/{id}", get(get_scan))
        .route("/{id}/analyze", post(analyze))
}

/// Scan banata hai aur background mein chalata hai. Turant 202 deta hai.
async fn start_scan(
    user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<StartScan>,
) -> Result<(StatusCode, Json<Scan>), AppError> {
    // Yahin asset aur uske IP ki jaanch hoti hai (private ya loopback).
    let scan = scans::create_for_asset(&state.db, input.asset_id, Some(user.user_id)).await?;

    let target: IpAddr = scan
        .target_ip
        .parse()
        .map_err(|_| AppError::Internal("saved scan target is invalid".to_string()))?;

    tokio::spawn(run_scan(state.clone(), scan.id, target));

    Ok((StatusCode::ACCEPTED, Json(scan)))
}

async fn list_scans(
    _user: AuthUser,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Scan>>, AppError> {
    let all = scans::list(&state.db, params.limit.unwrap_or(50)).await?;
    Ok(Json(all))
}

async fn get_scan(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanDetail>, AppError> {
    let scan = scans::get(&state.db, id).await?;
    let ports = scans::ports(&state.db, id).await?;
    Ok(Json(ScanDetail { scan, ports }))
}

/// Khatam hue scan par haath se analysis. Wahi finding dobara nahi banti.
async fn analyze(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<Finding>>, AppError> {
    let saved = analyze_scan(&state.db, id).await?;
    Ok(Json(saved))
}

/// Background mein: jagah milne ka intezaar, Nmap chalana, nateeja save karna,
/// aur phir findings banana.
async fn run_scan(state: AppState, scan_id: Uuid, target: IpAddr) {
    let _slot = match state.scan_slots.acquire().await {
        Ok(slot) => slot,
        Err(_) => {
            record_failure(&state, scan_id, "scan queue is closed").await;
            return;
        }
    };

    if let Err(err) = scans::mark_running(&state.db, scan_id).await {
        tracing::error!("could not start scan {}: {}", scan_id, err);
        return;
    }

    let outcome = match state.scanner.run(target).await {
        Ok(xml) => parse_nmap_xml(&xml),
        Err(err) => Err(err),
    };

    match outcome {
        Ok(report) => match scans::complete(&state.db, scan_id, &report).await {
            Ok(_) => {
                // Analysis fail ho to bhi scan `completed` hi rehta hai.
                if let Err(err) = analyze_scan(&state.db, scan_id).await {
                    tracing::error!("could not analyze scan {}: {}", scan_id, err);
                }
            }
            Err(err) => {
                tracing::error!("could not save results of scan {}: {}", scan_id, err);
                record_failure(&state, scan_id, "could not save scan results").await;
            }
        },
        Err(err) => {
            record_failure(&state, scan_id, &public_message(&err)).await;
        }
    }
}

/// Database mein sirf saaf message jaata hai, andar ki details nahi.
fn public_message(err: &AppError) -> String {
    match err {
        AppError::Internal(message) => message.clone(),
        AppError::Forbidden(_) => "target is not allowed".to_string(),
        _ => "scan failed".to_string(),
    }
}

async fn record_failure(state: &AppState, scan_id: Uuid, message: &str) {
    if let Err(err) = scans::fail(&state.db, scan_id, message).await {
        tracing::error!("could not record failure of scan {}: {}", scan_id, err);
    }
}