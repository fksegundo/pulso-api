//! Binário do pulso-api.

use anyhow::{Context, Result};
use pulso_api::auth::routes::bootstrap_admin;
use pulso_api::{build_router, config::Config, db::Db, AppState};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if std::env::args().any(|a| a == "--dump-openapi") {
        println!("{}", pulso_api::openapi::doc_string());
        return Ok(());
    }

    let config = Config::from_env()?;
    let db_path = config.data_dir.join("auth.db");
    let db = Db::open(&db_path).with_context(|| format!("abrir {db_path:?}"))?;

    // primeiro cliente admin quando a base está vazia
    if let Some((id, secret)) = bootstrap_admin(
        &db,
        config.bootstrap_client_id.as_deref(),
        config.bootstrap_client_secret.as_deref(),
    )? {
        println!("pulso-api: cliente admin inicial criado");
        println!("  client_id:     {id}");
        if secret.is_empty() {
            // segredo veio de env — o operador já o conhece, não duplicar em logs
            println!("  client_secret: (fornecido via PULSO_ADMIN_CLIENT_SECRET)");
        } else {
            // segredo aleatório impresso uma única vez — não vai para o banco
            println!("  client_secret: {secret}");
            println!("  (guarde-o; ele não será exibido novamente)");
        }
    }

    let state = AppState::new(config.clone(), db);
    state.manager.boot(&state.db).await;

    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(&config.bind)
        .await
        .with_context(|| format!("bind {}", config.bind))?;
    tracing::info!("pulso-api ouvindo em {}", config.bind);
    if config.admin_ui {
        tracing::info!("painel admin em /ui, docs em /docs");
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(state))
        .await?;
    Ok(())
}

async fn shutdown_signal(state: AppState) {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("signal handler: {e}");
            let _ = tokio::signal::ctrl_c().await;
            state.manager.shutdown().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT: desconectando instâncias"),
        _ = term.recv() => tracing::info!("SIGTERM: desconectando instâncias"),
    }
    state.manager.shutdown().await;
}
