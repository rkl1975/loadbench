//! Coordinator live-console flags, OIDC verification setup, and TUI/dashboard console wiring.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::Args;
use loadbench_cluster::grpc::CoordinatorState;
use loadbench_core::safety::OperatorPolicy;
use tokio::sync::watch;

/// Coordinator live-console flags. `--ui-*` HTTP flags are distinct from the SSRF
/// `--allow-hosts` target allowlist.
#[derive(Debug, Clone, Default, Args)]
pub struct CoordinatorUiArgs {
    /// Serve the embedded web dashboard on this address with live cluster control
    /// (requires the `dashboard` feature; non-loopback binds require a bearer token)
    #[arg(long, value_name = "ADDR")]
    pub ui_bind: Option<SocketAddr>,
    /// Dashboard bearer token (also reads LOADBENCH_UI_TOKEN)
    #[arg(long, value_name = "TOKEN", requires = "ui_bind")]
    pub ui_bearer_token: Option<String>,
    /// Additional allowed dashboard `Host` header values (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "HOST", requires = "ui_bind")]
    pub ui_allow_hosts: Vec<String>,
    /// Additional allowed dashboard `Origin` header values (comma-separated)
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "ORIGIN",
        requires = "ui_bind"
    )]
    pub ui_allow_origins: Vec<String>,
    /// Run history directory shown by the dashboard (default: ~/.loadbench/runs)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_runs_dir: Option<PathBuf>,
    /// PEM certificate chain to serve the dashboard over HTTPS (with --ui-tls-key)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_cert: Option<PathBuf>,
    /// PEM private key for --ui-tls-cert
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_key: Option<PathBuf>,
    /// Explicitly allow a plain-HTTP dashboard on a non-loopback --ui-bind (unsafe)
    #[arg(long, requires = "ui_bind")]
    pub ui_allow_insecure_http: bool,
    /// OIDC issuer (`iss`) accepted for control-RPC and dashboard bearer tokens (requires
    /// --jwks-url and --oidc-audience; the dashboard then requires TLS unless loopback)
    #[arg(long, value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// JWKS URL used to verify OIDC tokens (mandatory with OIDC; no discovery)
    #[arg(long, value_name = "URL")]
    pub jwks_url: Option<String>,
    /// Required OIDC audience (`aud`)
    #[arg(long, value_name = "AUD")]
    pub oidc_audience: Option<String>,
    /// Dotted claim path holding the viewer/operator/admin role(s)
    #[arg(long, value_name = "PATH", default_value = loadbench_core::safety::DEFAULT_ROLE_CLAIM)]
    pub oidc_role_claim: String,
    /// Interactive terminal console with live cluster controls (requires the `tui` feature)
    #[arg(long)]
    pub tui: bool,
}

#[cfg(feature = "dashboard")]
mod dashboard_wiring {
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
}

#[cfg(not(feature = "dashboard"))]
mod dashboard_wiring {
    use std::process::ExitCode;
    use std::sync::Arc;

    use loadbench_cluster::grpc::CoordinatorState;
    use loadbench_core::safety::OperatorPolicy;
    use tokio::sync::watch;

    use super::CoordinatorUiArgs;

    pub(super) type UiConfig = Option<std::convert::Infallible>;

    pub(super) fn prepare(
        ui: &CoordinatorUiArgs,
        _idp_policy: &OperatorPolicy,
    ) -> Result<UiConfig, ExitCode> {
        if ui.ui_bind.is_some() {
            eprintln!(
                "error: --ui-bind requires a loadbench build with the 'dashboard' feature (rebuild with --features cluster,dashboard)"
            );
            return Err(ExitCode::from(3));
        }
        Ok(None)
    }

    #[cfg_attr(not(feature = "dashboard"), allow(clippy::unused_async))]
    pub(super) async fn start(
        _ui_config: UiConfig,
        _state: &Arc<CoordinatorState>,
        _shutdown: &watch::Receiver<bool>,
    ) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(feature = "tui")]
mod tui_wiring {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use loadbench_cluster::grpc::CoordinatorState;
    use tokio::sync::watch;

    #[derive(Default)]
    pub(super) struct TuiHandle(
        Option<(
            watch::Sender<bool>,
            tokio::task::JoinHandle<()>,
            tokio::task::JoinHandle<()>,
        )>,
    );

    impl TuiHandle {
        pub(super) fn start(
            enabled: bool,
            state: &Arc<CoordinatorState>,
            label: String,
            interrupted: &Arc<AtomicBool>,
        ) -> Self {
            if !enabled {
                return Self::default();
            }
            if crate::tui::is_interactive_tty() {
                let (controller, feeder) = crate::tui::spawn_coordinator_tui_controller(
                    Arc::clone(state),
                    label,
                    Arc::clone(interrupted),
                );
                let (finished_tx, finished_rx) = watch::channel(false);
                let handle = tokio::spawn(async move {
                    let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
                });
                Self(Some((finished_tx, handle, feeder)))
            } else {
                eprintln!("warning: --tui ignored: stdout/stderr is not an interactive terminal");
                Self::default()
            }
        }

        pub(super) async fn exited(&mut self) {
            if let Some((_, handle, _)) = self.0.as_mut() {
                let _ = handle.await;
                if let Some((_, _, feeder)) = self.0.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
                }
                return;
            }
            std::future::pending::<()>().await;
        }

        pub(super) async fn finish(self) {
            if let Some((finished_tx, handle, feeder)) = self.0 {
                let _ = finished_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
            }
        }
    }
}

#[cfg(not(feature = "tui"))]
mod tui_wiring {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use loadbench_cluster::grpc::CoordinatorState;

    #[derive(Default)]
    pub(super) struct TuiHandle;

    impl TuiHandle {
        pub(super) fn start(
            _enabled: bool,
            _state: &Arc<CoordinatorState>,
            _label: String,
            _interrupted: &Arc<AtomicBool>,
        ) -> Self {
            Self
        }

        pub(super) async fn exited(&mut self) {
            std::future::pending::<()>().await;
        }

        #[cfg_attr(not(feature = "tui"), allow(clippy::unused_async))]
        pub(super) async fn finish(self) {}
    }
}

pub(super) type CoordinatorUiConfig = dashboard_wiring::UiConfig;

/// Validate `--ui-bind` / `--tui` before any listener starts (exit `3` when the needed
/// feature is compiled out or the dashboard bind/auth config is unsafe).
pub(super) fn prepare_coordinator_ui(
    ui: &CoordinatorUiArgs,
    idp_policy: &OperatorPolicy,
) -> Result<CoordinatorUiConfig, ExitCode> {
    if ui.tui && !cfg!(feature = "tui") {
        eprintln!(
            "error: --tui requires a loadbench build with the 'tui' feature (rebuild with --features tui)"
        );
        return Err(ExitCode::from(3));
    }
    dashboard_wiring::prepare(ui, idp_policy)
}

/// Build the OIDC config from the coordinator `--oidc-*` / `--jwks-url` flags (all three of
/// issuer, JWKS URL and audience are required together; no discovery).
pub(super) fn coordinator_oidc_config(
    ui: &CoordinatorUiArgs,
) -> Result<Option<loadbench_core::safety::OidcConfig>, String> {
    fn given(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    let issuer = given(ui.oidc_issuer.as_deref());
    let jwks = given(ui.jwks_url.as_deref());
    let aud = given(ui.oidc_audience.as_deref());
    match (issuer, jwks, aud) {
        (None, None, None) => Ok(None),
        (Some(i), Some(j), Some(a)) => {
            let claim = ui.oidc_role_claim.trim();
            let claim = if claim.is_empty() {
                loadbench_core::safety::DEFAULT_ROLE_CLAIM
            } else {
                claim
            };
            let cfg = loadbench_core::safety::OidcConfig::new(i, j, a).with_role_claim(claim);
            loadbench_cluster::validate_oidc_config(&cfg)?;
            Ok(Some(cfg))
        }
        _ => Err(
            "OIDC requires --oidc-issuer, --jwks-url, and --oidc-audience together (no discovery)"
                .to_string(),
        ),
    }
}

/// Load the OIDC verifier for the coordinator control RPCs and dashboard from `policy`.
pub(super) fn coordinator_oidc_verifier(
    ui: &CoordinatorUiArgs,
    policy: &OperatorPolicy,
) -> Result<Option<Arc<loadbench_cluster::OidcVerifier>>, String> {
    match coordinator_oidc_config(ui)? {
        None => Ok(None),
        Some(cfg) => {
            loadbench_cluster::OidcVerifier::for_idp(cfg, policy).map(|v| Some(Arc::new(v)))
        }
    }
}

/// Running coordinator consoles (embedded dashboard and/or interactive TUI).
#[derive(Default)]
pub(super) struct CoordinatorConsole {
    /// Set when the TUI's Ctrl+C key was pressed: treated as `SIGINT` (exit `130`).
    interrupted: Arc<AtomicBool>,
    tui: tui_wiring::TuiHandle,
}

impl CoordinatorConsole {
    /// Start the dashboard (`--ui-bind`, stopped by `shutdown`) and the TUI (`--tui`).
    pub(super) async fn start(
        ui: &CoordinatorUiArgs,
        ui_config: CoordinatorUiConfig,
        state: &Arc<CoordinatorState>,
        shutdown: &watch::Receiver<bool>,
        label: String,
    ) -> Result<Self, String> {
        dashboard_wiring::start(ui_config, state, shutdown).await?;
        let interrupted = Arc::new(AtomicBool::new(false));
        let tui = tui_wiring::TuiHandle::start(ui.tui, state, label, &interrupted);
        Ok(Self { interrupted, tui })
    }

    /// Whether the TUI's Ctrl+C key was pressed (a `SIGINT` for the exit code).
    pub(super) fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::SeqCst)
    }

    /// Resolves when the user leaves the TUI; never resolves without a TUI.
    pub(super) async fn tui_exited(&mut self) {
        self.tui.exited().await;
    }

    /// Tell the TUI the run finished and wait for it to restore the terminal.
    pub(super) async fn finish(self) {
        self.tui.finish().await;
    }
}
