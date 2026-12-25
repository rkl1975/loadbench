use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use loadbench_cluster::{EndpointSecurityConfig, validate_endpoint_security};
use tokio::sync::watch;

use super::super::{ControlBackend, DashboardConfig, DashboardMode, DashboardState, UiArgs};
use super::events::{LIVE_INTERVAL, live_dashboard_event, live_event_to_dashboard};
use super::remote_client::{ClusterControl, connect_remote};
#[cfg(feature = "tui")]
use super::tui_bridge::attach_tui_controller;

/// Feed dashboard SSE subscribers from `control` until `shutdown` flips.
pub fn spawn_dashboard_pump(
    control: ClusterControl,
    state: DashboardState,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        match control {
            ClusterControl::Coordinator(cs) => {
                let mut ticker = tokio::time::interval(LIVE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            let ev = cs.live_event().await;
                            state.publish_metrics(live_event_to_dashboard(&ev)).await;
                        }
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() { return; }
                        }
                    }
                }
            }
            ClusterControl::Attach(remote) => {
                let mut rx = remote.subscribe();
                let mut err_rx = remote.observe_error();
                loop {
                    let ev = rx.borrow_and_update().clone();
                    let err = err_rx.borrow_and_update().clone();
                    state
                        .publish_metrics(live_dashboard_event(&ev, err.as_deref()))
                        .await;
                    tokio::select! {
                        res = rx.changed() => if res.is_err() { return; },
                        res = err_rx.changed() => if res.is_err() { return; },
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() { return; }
                        }
                    }
                }
            }
        }
    })
}

/// Start a cluster-backed dashboard: bind, serve, and pump live frames.
/// Returns the bound address and a handle that completes after shutdown.
pub async fn spawn_cluster_dashboard(
    config: DashboardConfig,
    control: ClusterControl,
    mode: DashboardMode,
    shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let bind = config.bind;
    let runs_dir = config.runs_dir.clone();
    let state = DashboardState::try_new(config)
        .map_err(|e| {
            format!(
                "failed to open run history store in '{}': {e}",
                runs_dir.display()
            )
        })?
        .with_backend(mode, ControlBackend::Cluster(control.clone()));
    let initial_err = match &control {
        ClusterControl::Attach(remote) => remote.observe_error().borrow().clone(),
        ClusterControl::Coordinator(_) => None,
    };
    state
        .publish_metrics(live_dashboard_event(
            &control.live_event().await,
            initial_err.as_deref(),
        ))
        .await;
    let (addr, server) =
        super::super::spawn_dashboard_server(state.clone(), bind, shutdown.clone())
            .await
            .map_err(|e| format!("failed to bind dashboard {bind}: {e}"))?;
    let pump = spawn_dashboard_pump(control, state, shutdown);
    let handle = tokio::spawn(async move {
        let _ = server.await;
        pump.abort();
    });
    Ok((addr, handle))
}

fn read_pem(flag: &str, path: Option<&std::path::PathBuf>) -> Result<Vec<u8>, String> {
    let path = path.ok_or_else(|| {
        format!("ui --attach requires --ca, --cert, --key, and --ca-pin (mTLS is mandatory; missing {flag})")
    })?;
    std::fs::read(path).map_err(|e| format!("failed to read {flag} '{}': {e}", path.display()))
}

fn build_attach_security(args: &UiArgs, endpoint: &str) -> Result<EndpointSecurityConfig, String> {
    if !endpoint.trim().starts_with("https://") {
        return Err(format!(
            "ui --attach requires an https:// endpoint (mTLS is mandatory), got '{endpoint}'"
        ));
    }
    let ca_cert_pem = read_pem("--ca", args.ca.as_ref())?;
    let client_cert_pem = read_pem("--cert", args.cert.as_ref())?;
    let client_key_pem = read_pem("--key", args.key.as_ref())?;
    let ca_pin = args
        .ca_pin
        .clone()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            "ui --attach requires --ca, --cert, --key, and --ca-pin (mTLS is mandatory; missing --ca-pin)"
                .to_string()
        })?;
    let security = EndpointSecurityConfig {
        endpoint: endpoint.trim().to_string(),
        token: None,
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_cert_pem),
        client_cert_pem: Some(client_cert_pem),
        client_key_pem: Some(client_key_pem),
        ca_pin_sha256: Some(ca_pin),
    };
    validate_endpoint_security(&security).map_err(|e| e.to_string())?;
    Ok(security)
}

/// Execute `loadbench ui --attach <endpoint>`.
pub fn execute_ui_attach(args: &UiArgs, endpoint: &str) -> ExitCode {
    let security = match build_attach_security(args, endpoint) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let config = match super::super::config_from_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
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
    let run_id = args.run_id.clone().unwrap_or_default();
    let endpoint_label = security.endpoint.clone();
    #[cfg(feature = "tui")]
    let want_tui = args.tui;

    rt.block_on(async move {
        let remote = match connect_remote(&security, run_id).await {
            Ok(r) => r,
            Err(err) => {
                eprintln!("error: {err}");
                return err.exit_code();
            }
        };
        let control = ClusterControl::Attach(remote);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (addr, handle) = match spawn_cluster_dashboard(
            config,
            control.clone(),
            DashboardMode::Attach,
            shutdown_rx,
        )
        .await
        {
            Ok(v) => v,
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(4);
            }
        };
        eprintln!("loadbench dashboard listening on http://{addr} (attached to {endpoint_label})");

        #[cfg(feature = "tui")]
        let ran_tui = if want_tui && crate::tui::is_interactive_tty() {
            let (controller, controller_handle) = attach_tui_controller(&control, &endpoint_label);
            let (_finished_tx, finished_rx) = watch::channel(false);
            let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), controller_handle).await;
            true
        } else {
            if want_tui {
                eprintln!("warning: --tui ignored: stdout/stderr is not an interactive terminal");
            }
            false
        };
        #[cfg(not(feature = "tui"))]
        let ran_tui = false;

        if !ran_tui {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        ExitCode::SUCCESS
    })
}
