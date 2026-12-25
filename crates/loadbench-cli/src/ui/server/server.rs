use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

#[cfg(feature = "cluster")]
use super::super::attach;
use super::super::oidc;
use super::super::routes::build_router;
use super::state::{DashboardState, config_from_args};
use super::types::{DashboardConfig, UiArgs};

/// Bind `bind` and serve the dashboard for `state` until `shutdown` flips to `true`
/// (or its sender is dropped). Returns the actual bound address.
pub async fn spawn_dashboard_server(
    state: DashboardState,
    bind: SocketAddr,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr().unwrap_or(bind);
    let mut state = state;
    if bind.port() == 0 && addr.port() != 0 {
        // Ephemeral port: the default Host/Origin allowlists were built for port 0.
        let actual = SocketAddr::new(bind.ip(), addr.port());
        let mut cfg = (*state.config).clone();
        for h in DashboardConfig::default_hosts(actual) {
            if !cfg.allowed_hosts.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                cfg.allowed_hosts.push(h);
            }
        }
        for o in DashboardConfig::default_origins(actual, cfg.tls.is_some()) {
            if !cfg
                .allowed_origins
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&o))
            {
                cfg.allowed_origins.push(o);
            }
        }
        state.config = Arc::new(cfg);
    }
    let tls = state.config.tls.clone();
    let app = build_router(state);
    if let Some(tls) = tls {
        let handle =
            tokio::spawn(async move { oidc::serve_tls(listener, app, &tls, shutdown).await });
        return Ok((addr, handle));
    }
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*shutdown.borrow_and_update() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    });
    Ok((addr, handle))
}

/// Exit-3 feature gate checks for `ui --attach` / `ui --tui`.
fn check_ui_mode_flags(args: &UiArgs) -> Result<(), String> {
    if args.tui && args.attach.is_none() {
        return Err(
            "--tui requires --attach <endpoint> (use `loadbench run --tui` for a local run)"
                .to_string(),
        );
    }
    if args.tui && !cfg!(feature = "tui") {
        return Err(
            "--tui requires a loadbench build with the 'tui' feature (rebuild with --features tui)"
                .to_string(),
        );
    }
    if args.attach.is_some() && !cfg!(feature = "cluster") {
        return Err("--attach requires a loadbench build with the 'cluster' feature (rebuild with --features cluster,dashboard)".to_string());
    }
    Ok(())
}

/// Execute `loadbench ui`.
pub fn execute_ui(args: &UiArgs) -> ExitCode {
    if let Err(msg) = check_ui_mode_flags(args) {
        eprintln!("error: {msg}");
        return ExitCode::from(3);
    }
    #[cfg(feature = "cluster")]
    if let Some(endpoint) = &args.attach {
        return attach::execute_ui_attach(args, endpoint);
    }

    let config = match config_from_args(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let bind_addr = config.bind;
    let scheme = config.scheme();
    let runs_dir = config.runs_dir.clone();
    let state = match DashboardState::try_new(config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "error: failed to open run history store in '{}': {err}",
                runs_dir.display()
            );
            return ExitCode::from(3);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(4);
        }
    };

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (actual_addr, handle) =
            match spawn_dashboard_server(state, bind_addr, shutdown_rx).await {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: failed to bind {bind_addr}: {err}");
                    return ExitCode::from(4);
                }
            };
        eprintln!("loadbench dashboard listening on {scheme}://{actual_addr}");

        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
        match handle.await {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(err)) => {
                eprintln!("error: dashboard server exited with error: {err}");
                ExitCode::from(4)
            }
            Err(err) => {
                eprintln!("error: dashboard server task failed: {err}");
                ExitCode::from(4)
            }
        }
    })
}
