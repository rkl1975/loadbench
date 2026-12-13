//! Embedded `axum` + `rust-embed` Web Dashboard (`loadbench ui`) with SSE live
//! metrics streaming, historical `RunReport` trends, `Host`/`Origin`/Bearer auth,
//! and ephemeral CSRF token protection on mutating endpoints.
//!
//! M9 #148: optional HTTPS (`--tls-cert`/`--tls-key`), OIDC/JWKS bearer verification
//! (`--oidc-issuer`, `--jwks-url`, `--oidc-audience`, `--oidc-role-claim`), and
//! `viewer`/`operator`/`admin` RBAC. A request carrying more than one `Host` or `Origin`
//! header is rejected with `400 Bad Request` (`duplicate_header`) before any other check.

#[cfg(feature = "cluster")]
pub mod attach;
mod auth;
pub mod oidc;
mod routes;
mod server;

#[cfg(test)]
mod tests;

#[cfg(feature = "cluster")]
pub use oidc::UiTlsConfig;
#[cfg(feature = "cluster")]
pub use routes::ControlError;
#[cfg(feature = "cluster")]
pub use server::{
    ControlBackend, DashboardConfig, DashboardMode, DashboardSecurityOptions, DashboardState,
    LiveMetricsEvent, WorkerHealthSnapshot, build_dashboard_config, config_from_args,
    spawn_dashboard_server,
};
pub use server::{UiArgs, execute_ui};
