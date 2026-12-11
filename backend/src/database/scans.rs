use crate::database::assets;
use crate::error::{AppError, AppResult};
use crate::models::scan::{effective_host_state, summarize_extra_ports, Scan, ScanPort};
use crate::scanner::parser::ScanReport;
use crate::scanner::target::validate_scan_target;
use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

const MAX_ERROR_LEN: usize = 500;

/// Asset ke IP par naya scan banata hai (abhi `pending`). Asset hona chahiye
/// aur uska IP private ya loopback hona chahiye, warna scan banta hi nahi.
pub async fn create_for_asset(
    pool: &PgPool,
    asset_id: Uuid,
    requested_by: Option<Uuid>,
) -> AppResult<Scan> {
    let asset = assets::get(pool, asset_id).await?;
    let ip = validate_scan_target(&asset.ip_address)?;

    let scan = sqlx::query_as::<_, Scan>(
        "INSERT INTO scans (asset_id, target_ip, requested_by) \
         VALUES ($1, $2, $3) \
         RETURNING *",
    )
    .bind(asset.id)
    .bind(ip.to_string())
    .bind(requested_by)
    .fetch_one(pool)
    .await?;

    Ok(scan)
}

pub async fn get(pool: &PgPool, scan_id: Uuid) -> AppResult<Scan> {
    sqlx::query_as::<_, Scan>("SELECT * FROM scans WHERE id = $1")
        .bind(scan_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("scan {}", scan_id)))
}

/// Sabse naye scans pehle. `limit` 1 se 200 ke beech rakha jaata hai.
pub async fn list(pool: &PgPool, limit: i64) -> AppResult<Vec<Scan>> {
    let limit = limit.clamp(1, 200);

    let scans = sqlx::query_as::<_, Scan>("SELECT * FROM scans ORDER BY created_at DESC LIMIT $1")
        .bind(limit)
        .fetch_all(pool)
        .await?;

    Ok(scans)
}

pub async fn ports(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<ScanPort>> {
    let ports = sqlx::query_as::<_, ScanPort>(
        "SELECT * FROM scan_ports WHERE scan_id = $1 ORDER BY port, protocol",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;

    Ok(ports)
}

/// Jab update nahi hua, to batata hai kyun: scan hai hi nahi (NotFound),
/// ya wo pehle hi khatam ho chuka hai.
async fn not_updatable(pool: &PgPool, scan_id: Uuid) -> AppError {
    match get(pool, scan_id).await {
        Err(err) => err,
        Ok(_) => AppError::Validation(
            "scan is not in a state that allows this change".to_string(),
        ),
    }
}

/// `pending` se `running`.
pub async fn mark_running(pool: &PgPool, scan_id: Uuid) -> AppResult<Scan> {
    let updated = sqlx::query_as::<_, Scan>(
        "UPDATE scans SET status = 'running', started_at = now() \
         WHERE id = $1 AND status = 'pending' \
         RETURNING *",
    )
    .bind(scan_id)
    .fetch_optional(pool)
    .await?;

    match updated {
        Some(scan) => Ok(scan),
        None => Err(not_updatable(pool, scan_id).await),
    }
}

/// Scan ke nateeje save karta hai. Ports aur scan ki halat ek saath badalti hain:
/// ya to sab save hota hai ya kuch nahi.
pub async fn complete(pool: &PgPool, scan_id: Uuid, report: &ScanReport) -> AppResult<Scan> {
    let current = get(pool, scan_id).await?;

    // Report mein se wahi host jo humne scan kiya tha.
    let target: Option<IpAddr> = current.target_ip.parse().ok();
    let host = report
        .hosts
        .iter()
        .find(|h| target.is_some() && h.address.parse::<IpAddr>().ok() == target);

    // Nmap down host ko XML se hata deta hai, to host na mile to "down".
    let host_state = host
        .map(effective_host_state)
        .unwrap_or_else(|| "down".to_string());
    let (not_shown, not_shown_state) = match host {
        Some(h) => summarize_extra_ports(&h.extra_ports),
        None => (0, None),
    };

    let mut tx = pool.begin().await?;

    let updated = sqlx::query_as::<_, Scan>(
        "UPDATE scans \
         SET status = 'completed', finished_at = now(), nmap_version = $2, \
             elapsed_seconds = $3, host_state = $4, ports_not_shown = $5, \
             not_shown_state = $6 \
         WHERE id = $1 AND status IN ('pending', 'running') \
         RETURNING *",
    )
    .bind(scan_id)
    .bind(&report.nmap_version)
    .bind(report.elapsed_seconds)
    .bind(&host_state)
    .bind(not_shown)
    .bind(&not_shown_state)
    .fetch_optional(&mut *tx)
    .await?;

    let scan = match updated {
        Some(scan) => scan,
        None => {
            drop(tx);
            return Err(not_updatable(pool, scan_id).await);
        }
    };

    if let Some(host) = host {
        for port in host.ports.iter().filter(|p| p.port != 0) {
            sqlx::query(
                "INSERT INTO scan_ports \
                 (scan_id, port, protocol, state, service, product, version, \
                  extra_info, detection_method, confidence) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(scan_id)
            .bind(i32::from(port.port))
            .bind(&port.protocol)
            .bind(&port.state)
            .bind(&port.service)
            .bind(&port.product)
            .bind(&port.version)
            .bind(&port.extra_info)
            .bind(&port.detection_method)
            .bind(port.confidence.map(i16::from))
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;
    Ok(scan)
}

/// Scan ko `failed` banata hai. `message` chhota aur saaf hona chahiye
/// (scanner ke andar ki details nahi), aur yahan 500 akshar tak kaat diya jaata hai.
pub async fn fail(pool: &PgPool, scan_id: Uuid, message: &str) -> AppResult<Scan> {
    let short: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_LEN)
        .collect();

    let updated = sqlx::query_as::<_, Scan>(
        "UPDATE scans \
         SET status = 'failed', finished_at = now(), error_message = $2 \
         WHERE id = $1 AND status IN ('pending', 'running') \
         RETURNING *",
    )
    .bind(scan_id)
    .bind(short)
    .fetch_optional(pool)
    .await?;

    match updated {
        Some(scan) => Ok(scan),
        None => Err(not_updatable(pool, scan_id).await),
    }
}

/// Server chalu hote waqt: jo scans adhure reh gaye the (server band hone par),
/// unhe `failed` kar deta hai. Kitne scans badle, wo wapas deta hai.
pub async fn fail_stale(pool: &PgPool) -> AppResult<u64> {
    let result = sqlx::query(
        "UPDATE scans \
         SET status = 'failed', finished_at = now(), \
             error_message = 'server restarted before the scan finished' \
         WHERE status IN ('pending', 'running')",
    )
    .execute(pool)
    .await?;

    Ok(result.rows_affected())
}

/// Asset ka sabse haal ka khatam hua scan, agar koi ho.
pub async fn latest_completed(pool: &PgPool, asset_id: Uuid) -> AppResult<Option<Scan>> {
    let scan = sqlx::query_as::<_, Scan>(
        "SELECT * FROM scans \
         WHERE asset_id = $1 AND status = 'completed' \
         ORDER BY finished_at DESC NULLS LAST, created_at DESC \
         LIMIT 1",
    )
    .bind(asset_id)
    .fetch_optional(pool)
    .await?;

    Ok(scan)
}