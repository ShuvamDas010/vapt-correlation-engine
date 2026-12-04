use tracing_subscriber::EnvFilter;

/// Logging chalu karta hai. Level `RUST_LOG` se aata hai, nahi mila to "info".
pub fn init() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt().with_env_filter(filter).init();
}