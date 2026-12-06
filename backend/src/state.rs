use crate::config::Config;
use crate::scanner::nmap::NmapRunner;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Ek saath kitne scans chal sakte hain. Baaki `pending` mein line mein rehte hain.
pub const MAX_PARALLEL_SCANS: usize = 2;

/// Wo cheezein jo server ke saare handlers share karte hain.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub scanner: NmapRunner,
    pub scan_slots: Arc<Semaphore>,
}

impl AppState {
    pub fn new(config: Config, db: PgPool) -> Self {
        let scanner = NmapRunner::new(
            config.nmap_path.clone(),
            Duration::from_secs(config.scan_timeout_secs),
        );

        AppState {
            config: Arc::new(config),
            db,
            scanner,
            scan_slots: Arc::new(Semaphore::new(MAX_PARALLEL_SCANS)),
        }
    }

    /// Dusra scanner lagata hai. Tests mein nakli Nmap ke liye kaam aata hai.
    pub fn with_scanner(mut self, scanner: NmapRunner) -> Self {
        self.scanner = scanner;
        self
    }
}