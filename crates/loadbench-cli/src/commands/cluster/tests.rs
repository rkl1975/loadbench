use std::net::SocketAddr;
use std::path::PathBuf;

use loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES;

use super::CoordinatorArgs;
use super::console::CoordinatorUiArgs;

mod args_and_preflight;
mod exit_codes;
#[cfg(feature = "http3")]
mod http3;
mod workload;

fn base_coordinator_args(listen: SocketAddr, spec: Option<PathBuf>) -> CoordinatorArgs {
    CoordinatorArgs {
        listen,
        ca: None,
        cert: None,
        key: None,
        token: None,
        heartbeat_interval: "1s".to_string(),
        allow_insecure_http: true,
        run_id: Some("cli-test-run".to_string()),
        on_worker_drop: "abort".to_string(),
        max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        operator_strict_assets: false,
        operator_asset_root: None,
        operator_asset_refs: Vec::new(),
        spec,
        policy: None,
        allow_hosts: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_non_loopback_metrics: false,
        min_workers: 1,
        connections: None,
        tls_ca: None,
        max_cost_nano_usd: None,
        ui: CoordinatorUiArgs::default(),
    }
}
