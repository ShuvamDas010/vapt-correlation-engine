use backend::{
    config::Config,
    database::{rules, scans},
    logging, routes,
    state::AppState,
};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // .env file se settings load karo (file na ho to koi dikkat nahi).
    dotenvy::dotenv().ok();

    logging::init();

    let config = Config::from_env()?;

    let pool = PgPoolOptions::new().connect_lazy(&config.database_url)?;

    // Jo migrations abhi tak nahi chali, wo chalao.
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("database migrations are up to date");

    // Pichli baar server band hone par jo scans adhure reh gaye, unhe failed karo.
    let stale = scans::fail_stale(&pool).await?;
    if stale > 0 {
        tracing::warn!("{} unfinished scan(s) from the last run were marked failed", stale);
    }

    // Default correlation rules daalo (jo pehle se hain unhe nahi badalta).
    let new_rules = rules::ensure_defaults(&pool).await?;
    if new_rules > 0 {
        tracing::info!("{} default correlation rule(s) added", new_rules);
    }

    let address = format!("{}:{}", config.host, config.port);
    let state = AppState::new(config, pool);
    let app = routes::build_router(state);

    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!("server listening on http://{}", address);

    axum::serve(listener, app).await?;
    Ok(())
}