//! Active coordinator dashboard wiring (compiled with `--features dashboard`).

use std::process::ExitCode;
use std::sync::Arc;

use loadbench_cluster::grpc::CoordinatorState;
use loadbench_core::safety::OperatorPolicy;
use tokio::sync::watch;

use super::{CoordinatorUiArgs, coordinator_oidc_config};

pub(super) type UiConfig = Option<crate::ui::DashboardConfig>;

pub(super) fn prepare(
    ui: &CoordinatorUiArgs,
    idp_policy: &OperatorPolicy,
) -> Result<UiConfig, ExitCode> {
    match ui.ui_bind {
        None => Ok(None),
        Some(bind) => crate::ui::build_dashboard_config(
            bind,
            ui.ui_runs_dir.clone(),
            ui.ui_bearer_token.clone(),
            &ui.ui_allow_hosts,
            &ui.ui_allow_origins,
            idp_policy.clone(),
            crate::ui::DashboardSecurityOptions {
                tls: crate::ui::UiTlsConfig::from_flags(
                    ui.ui_tls_cert.as_deref(),
                    ui.ui_tls_key.as_deref(),
                )
                .map_err(|msg| {
                    eprintln!("error: {msg}");
                    ExitCode::from(3)
                })?,
                allow_insecure_http: ui.ui_allow_insecure_http,
                oidc: coordinator_oidc_config(ui).map_err(|msg| {
                    eprintln!("error: {msg}");
                    ExitCode::from(3)
                })?,
            },
        )
        .map(Some)
        .map_err(|msg| {
            eprintln!("error: {msg}");
            ExitCode::from(3)
        }),
    }
}

pub(super) async fn start(
    ui_config: UiConfig,
    state: &Arc<CoordinatorState>,
    shutdown: &watch::Receiver<bool>,
) -> Result<(), String> {
    if let Some(mut cfg) = ui_config {
        // Clamp and report against the coordinator's own operator policy.
        cfg.policy = state.operator_policy().clone();
        let (addr, _handle) = crate::ui::attach::spawn_cluster_dashboard(
            cfg,
            crate::ui::attach::ClusterControl::Coordinator(Arc::clone(state)),
            crate::ui::DashboardMode::Coordinator,
            shutdown.clone(),
        )
        .await?;
        println!("coordinator dashboard listening on http://{addr}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    Ok(())
}
