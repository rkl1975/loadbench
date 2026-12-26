//! CLI argument definition and workload derivation for `loadbench coordinator`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES;
use loadbench_cluster::operator_assets::{
    MAX_WORKER_SPEC_BYTES, OperatorAssetPolicy, parse_operator_asset_ref,
};
use loadbench_core::config::{
    ExecutorKind, Spec, parse_duration, spec_requires_grpc, spec_requires_ws,
};

use super::super::console::CoordinatorUiArgs;

/// Arguments for `loadbench coordinator`.
#[derive(Clone, Args)]
pub struct CoordinatorArgs {
    /// Socket address to listen on
    #[arg(long, default_value = "127.0.0.1:50051")]
    pub listen: SocketAddr,
    /// CA certificate PEM path for verifying worker client certificates
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// Coordinator server certificate PEM path
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Coordinator server private key PEM path
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Optional join token required from registering workers (falls back to env
    /// LOADBENCH_JOIN_TOKEN; prefer the env var over passing --token on argv)
    #[arg(long)]
    pub token: Option<String>,
    /// Heartbeat interval (dead-man lease is 3x this interval)
    #[arg(long, default_value = "5s")]
    pub heartbeat_interval: String,
    /// Allow plaintext HTTP/2 without mTLS (unsafe; for local dev only)
    #[arg(long, alias = "insecure-plaintext")]
    pub allow_insecure_http: bool,
    /// Optional run identifier
    #[arg(long)]
    pub run_id: Option<String>,
    /// Policy when an active worker drops (abort, continue, or rebalance)
    #[arg(long, default_value = "abort")]
    pub on_worker_drop: String,
    /// Maximum local feeder bundle size in bytes before requiring shared/object storage (default 50 MB)
    #[arg(long, default_value_t = DEFAULT_MAX_BUNDLE_BYTES)]
    pub max_bundle_bytes: u64,
    /// Enforce ADR-0022 strict operator asset boundary for all spec-controlled file inputs
    #[arg(long)]
    pub operator_strict_assets: bool,
    /// Operator-managed directory root mounted read-only on the coordinator (e.g. /etc/loadbench/assets)
    #[arg(long, value_name = "DIR")]
    pub operator_asset_root: Option<PathBuf>,
    /// Declared logical asset reference mapping (`<name>=configmap|secret`, repeatable)
    #[arg(long = "operator-asset-ref", value_name = "NAME=configmap|secret")]
    pub operator_asset_refs: Vec<String>,
    /// Optional loadbench.yaml specification to orchestrate across workers
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,
    /// Optional read-only operator safety policy YAML path
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Override allowed target/telemetry hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Allow loopback targets/collectors (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Minimum number of workers required before starting `--spec` pre-flight and dispatch
    #[arg(long, default_value_t = 1)]
    pub min_workers: usize,
    /// Total gRPC/WS connections to shard across workers
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub connections: Option<u64>,
    /// Optional PEM-encoded CA certificate bundle to trust for target/collector/reflection TLS
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Cluster-wide LLM spend cap in USD, enforced as exact nano-USD. Each of the `W` workers
    /// gets `floor(cap / W)`; the coordinator stops the run (exit 2) on a global breach. Can only
    /// lower `--policy` / spec `max_estimated_cost_usd` caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Live operator consoles (`--ui-bind`, `--tui`; M8 #136 / #143)
    #[command(flatten)]
    pub ui: CoordinatorUiArgs,
}

impl std::fmt::Debug for CoordinatorArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatorArgs")
            .field("listen", &self.listen)
            .field("ca", &self.ca)
            .field("cert", &self.cert)
            .field("key", &self.key)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("run_id", &self.run_id)
            .field("on_worker_drop", &self.on_worker_drop)
            .field("max_bundle_bytes", &self.max_bundle_bytes)
            .field("operator_strict_assets", &self.operator_strict_assets)
            .field("operator_asset_root", &self.operator_asset_root)
            .field("operator_asset_refs", &self.operator_asset_refs)
            .field("spec", &self.spec)
            .field("policy", &self.policy)
            .field("allow_hosts", &self.allow_hosts)
            .field("allow_loopback", &self.allow_loopback)
            .field("allow_private_cidrs", &self.allow_private_cidrs)
            .field(
                "allow_non_loopback_metrics",
                &self.allow_non_loopback_metrics,
            )
            .field("min_workers", &self.min_workers)
            .field("connections", &self.connections)
            .field("tls_ca", &self.tls_ca)
            .field("max_cost_nano_usd", &self.max_cost_nano_usd)
            .field("ui", &self.ui)
            .finish()
    }
}

/// Build the validated [`OperatorAssetPolicy`] when any strict operator flag is set.
pub(super) fn build_operator_asset_policy(
    args: &CoordinatorArgs,
) -> Result<Option<OperatorAssetPolicy>, String> {
    if !args.operator_strict_assets
        && args.operator_asset_root.is_none()
        && args.operator_asset_refs.is_empty()
    {
        return Ok(None);
    }
    if !args.operator_asset_refs.is_empty() && args.operator_asset_root.is_none() {
        return Err("--operator-asset-ref requires --operator-asset-root".to_string());
    }
    let mut asset_refs = BTreeMap::new();
    for raw in &args.operator_asset_refs {
        let (name, kind) = parse_operator_asset_ref(raw).map_err(|e| e.to_string())?;
        if asset_refs.insert(name.clone(), kind).is_some() {
            return Err(format!("duplicate --operator-asset-ref name '{name}'"));
        }
    }
    Ok(Some(OperatorAssetPolicy {
        asset_root: args.operator_asset_root.clone(),
        asset_refs,
        max_bundle_bytes: args.max_bundle_bytes,
        max_worker_spec_bytes: MAX_WORKER_SPEC_BYTES,
    }))
}

pub(in crate::commands::cluster) fn derive_cluster_workload(
    spec: &Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
    connections_override: Option<u64>,
) -> (u64, u64, Option<u64>, Option<u64>, Option<u64>, u64) {
    let mut peak_rate = 0u64;
    let mut peak_vus = 0u64;
    let mut peak_demand_in_flight = 0u64;
    let mut has_phase_in_flight = false;
    let mut total_duration_ms = 0u64;

    for phase in &spec.phases {
        if let Ok(d) = parse_duration(&phase.duration, "/phases/duration") {
            let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
            total_duration_ms = total_duration_ms.saturating_add(ms);
        }
        match phase.executor {
            ExecutorKind::ConstantArrivalRate => {
                let r = phase.rate.unwrap_or(1);
                let mif = phase.max_in_flight.unwrap_or(r.max(64));
                peak_rate = peak_rate.max(r);
                peak_demand_in_flight = peak_demand_in_flight.max(mif);
                has_phase_in_flight = true;
            }
            ExecutorKind::RampingArrivalRate => {
                let r = phase
                    .start_rate
                    .unwrap_or(0)
                    .max(phase.end_rate.unwrap_or(1));
                let mif = phase.max_in_flight.unwrap_or(r.max(64));
                peak_rate = peak_rate.max(r);
                peak_demand_in_flight = peak_demand_in_flight.max(mif);
                has_phase_in_flight = true;
            }
            ExecutorKind::ConstantVus => {
                let v = phase.vus.unwrap_or(1);
                peak_vus = peak_vus.max(v);
                peak_demand_in_flight = peak_demand_in_flight.max(phase.max_in_flight.unwrap_or(v));
                if phase.max_in_flight.is_some() {
                    has_phase_in_flight = true;
                }
            }
            ExecutorKind::RampingVus => {
                let v = phase.start_vus.unwrap_or(0).max(phase.end_vus.unwrap_or(1));
                peak_vus = peak_vus.max(v);
                peak_demand_in_flight = peak_demand_in_flight.max(phase.max_in_flight.unwrap_or(v));
                if phase.max_in_flight.is_some() {
                    has_phase_in_flight = true;
                }
            }
        }
    }

    let base_in_flight = has_phase_in_flight.then_some(peak_demand_in_flight);
    let max_in_flight = match (base_in_flight, effective.max_in_flight) {
        (Some(base), Some(cap)) => Some(base.min(cap)),
        (Some(base), None) => Some(base),
        (None, Some(cap)) => Some(if spec.phases.is_empty() {
            cap
        } else {
            peak_demand_in_flight.min(cap)
        }),
        (None, None) => None,
    };
    let max_rps = effective.max_rps;
    let effective_demand = effective
        .max_in_flight
        .map_or(peak_demand_in_flight, |cap| peak_demand_in_flight.min(cap));
    let connections = if spec_requires_grpc(spec) || spec_requires_ws(spec) {
        Some(connections_override.unwrap_or_else(|| peak_vus.max(effective_demand)))
    } else {
        None
    };

    (
        peak_rate,
        peak_vus,
        max_in_flight,
        max_rps,
        connections,
        total_duration_ms,
    )
}
