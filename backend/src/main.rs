use backend::{config::Config, logging, routes, state::AppState};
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

    let address = format!("{}:{}", config.host, config.port);
    let state = AppState::new(config, pool);
    let app = routes::build_router(state);

    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!("server listening on http://{}", address);

    axum::serve(listener, app).await?;
    Ok(())
}