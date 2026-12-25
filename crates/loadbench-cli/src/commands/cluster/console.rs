//! Coordinator live-console flags, OIDC verification setup, and TUI/dashboard console wiring.

mod args;

#[cfg(feature = "dashboard")]
#[path = "console/dashboard_active.rs"]
mod dashboard_wiring;
#[cfg(not(feature = "dashboard"))]
#[path = "console/dashboard_stub.rs"]
mod dashboard_wiring;
#[cfg(feature = "tui")]
#[path = "console/tui_active.rs"]
mod tui_wiring;
#[cfg(not(feature = "tui"))]
#[path = "console/tui_stub.rs"]
mod tui_wiring;

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use loadbench_cluster::grpc::CoordinatorState;
use loadbench_core::safety::OperatorPolicy;
use tokio::sync::watch;

pub use args::CoordinatorUiArgs;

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
