//! Consolidated integration test harness for `loadbench-cli`.

mod cli_auth_wasm_regressions;
#[cfg(feature = "cluster")]
mod cluster_multiprocess;
mod compare_e2e;
mod find_limit_e2e;
mod llm_e2e;
mod m10_contract;
mod mixed_protocols_e2e;
mod replay_e2e;
mod ui_assets;
#[cfg(all(feature = "cluster", feature = "dashboard"))]
mod ui_attach_multiprocess;
#[cfg(feature = "dashboard")]
mod ui_oidc_rbac;
mod v04_e2e;
mod workspace_layers;
