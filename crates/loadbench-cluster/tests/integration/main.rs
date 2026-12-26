//! Consolidated integration test harness for `loadbench-cluster`.

mod common;

mod authz_tests;
mod ceiling_presence_tests;
mod control_plane_tests;
mod cost_cap_tests;
mod data_sync_tests;
mod feature_parity;
#[cfg(feature = "object-store")]
mod feeder_shard_tests;
mod metrics_ack_and_sharding_tests;
mod mtls_lease;
mod oidc_rbac_tests;
mod operator_assets_tests;
mod protocols_e2e;
mod rpc_authz_matrix;
mod secret_rotation;
mod sharding_rebalance;
mod telemetry_e2e;
mod wasm_bundle_tests;
mod worker_reset_tests;
