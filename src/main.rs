//! `sydia-server` binary: configuration loading, fail-closed token resolution,
//! tracing setup and the axum HTTP server with graceful shutdown.

use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use sydia_server::config::Config;
use sydia_server::server::build_router;
use sydia_server::state::AppState;
use sydia_server::token::{resolve_admin_token, TokenSource, TOKEN_ENV_VAR};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

/// Secure, dependency-light APT repository server for modern jailbreak/Cydia-style repositories.
#[derive(Debug, Parser)]
#[command(name = "sydia-server", version, about, long_about = None)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, value_name = "PATH", default_value = "sydia-server.toml")]
    config: PathBuf,

    /// Override the listen address from the config file (e.g. 127.0.0.1:8787).
    #[arg(long, value_name = "ADDR")]
    listen: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Startup errors go to stderr as plain text (never HTML); they
            // never include token material.
            eprintln!("sydia-server: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::load(&cli.config)?;

    if let Some(listen) = cli.listen {
        let trimmed = listen.trim();
        trimmed
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid --listen address '{listen}': expected IP:PORT"))?;
        config.listen = trimmed.to_string();
    }
    config.validate()?;

    // Token resolution is fail-closed: environment first, then token file.
    let env_token = std::env::var(TOKEN_ENV_VAR).ok();
    let resolved = resolve_admin_token(env_token.as_deref(), config.admin_token_file.as_deref())?;
    let token_source = match resolved.source {
        TokenSource::Env => "environment",
        TokenSource::File => "token_file",
    };

    let state = AppState::new(config.clone(), resolved.expose())?;
    // The plaintext token is no longer needed; AppState only holds its digest.
    drop(resolved);
    drop(env_token);

    // A fresh data directory has no indexes yet. Generate empty ones so the
    // repository is immediately usable; failures are logged, not fatal, and
    // every later mutation still fails closed if e.g. signing is broken.
    for repo in state.store().repos() {
        match repo.ensure_initial_indexes() {
            Ok(true) => tracing::info!(repo = %repo.config().name, "generated initial indexes"),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                repo = %repo.config().name,
                error = %e,
                "initial index generation failed; fix the cause and POST /api/v1/repos/{}/rebuild",
                repo.config().name
            ),
        }
    }

    let addr: SocketAddr = config.listen.parse()?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind {addr}: {e}"))?;
    let local = listener.local_addr()?;
    let repo_names: Vec<&str> = config.repos.iter().map(|r| r.name.as_str()).collect();
    tracing::info!(
        address = %local,
        data_dir = %config.data_dir.display(),
        repos = %repo_names.join(","),
        signing = config.signing.is_some(),
        token_source,
        max_upload_bytes = config.max_upload_bytes,
        "sydia-server {} listening",
        env!("CARGO_PKG_VERSION")
    );

    let app = build_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("sydia-server stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
