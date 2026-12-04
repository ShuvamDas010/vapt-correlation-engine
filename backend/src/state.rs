use crate::config::Config;
use sqlx::PgPool;
use std::sync::Arc;

/// Wo cheezein jo server ke saare handlers share karte hain.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
}

impl AppState {
    pub fn new(config: Config, db: PgPool) -> Self {
        AppState {
            config: Arc::new(config),
            db,
        }
    }
}