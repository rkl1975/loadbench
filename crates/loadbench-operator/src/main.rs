//! `loadbench-operator` binary entry point.

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use loadbench_core::transport::install_rustls_ring_provider;
use loadbench_operator::image_policy::validate_exact_image_digest;
use loadbench_operator::leader::{LeaderConfig, spawn_leader_election};
use loadbench_operator::{
    Context, OperatorConfig, crd_manifest_json, policy, reconcile_loadtest, status, warm_pool,
};

fn parse_allowed_image_digest(raw: &str) -> std::result::Result<String, String> {
    validate_exact_image_digest(raw)?;
    Ok(raw.to_string())
}

/// Kubernetes operator for distributed loadbench runs (`LoadTest`, `LoadTestCluster`).
#[derive(Debug, Parser)]
#[command(name = "loadbench-operator", version)]
struct Args {
    /// Print both CRDs as a JSON `v1/List` and exit.
    #[arg(long)]
    print_crd: bool,

    /// Namespace to watch and reconcile.
    #[arg(long, env = "POD_NAMESPACE", default_value = "default")]
    namespace: String,

    /// Immutable operator policy ConfigMap (key `policy.yaml`).
    #[arg(long, default_value = "loadbench-operator-policy")]
    operator_policy_configmap: String,

    /// Default loadbench image for coordinator / worker pods.
    #[arg(long, default_value = concat!("ghcr.io/rkl1975/loadbench:v", env!("CARGO_PKG_VERSION")))]
    image: String,

    /// Exact immutable image digest approved for spec.image overrides (repeatable or comma-separated).
    #[arg(long = "allowed-image-digest", value_delimiter = ',', value_parser = parse_allowed_image_digest)]
    allowed_image_digests: Vec<String>,

    /// Leader election Lease name.
    #[arg(long, default_value = "loadbench-operator-leader")]
    lease_name: String,

    /// Leader election identity.
    #[arg(long, env = "POD_NAME", default_value = "loadbench-operator")]
    identity: String,

    /// Maximum bundle size in bytes propagated to coordinator and worker pods.
    #[arg(
        long,
        default_value_t = loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    max_bundle_bytes: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    install_rustls_ring_provider();

    if args.print_crd {
        println!("{}", crd_manifest_json());
        return ExitCode::SUCCESS;
    }

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("loadbench-operator: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> loadbench_operator::Result<()> {
    let client = kube::Client::try_default().await?;
    let operator_policy =
        policy::load_operator_policy(&client, &args.namespace, &args.operator_policy_configmap)
            .await?;
    let (is_leader, _leader_task) = spawn_leader_election(
        client.clone(),
        args.namespace.clone(),
        args.lease_name.clone(),
        args.identity.clone(),
        LeaderConfig::default(),
    );
    let ctx = Arc::new(Context {
        client,
        namespace: args.namespace,
        operator_policy: Arc::new(operator_policy),
        config: OperatorConfig {
            default_image: args.image,
            allowed_image_digests: args.allowed_image_digests.into_iter().collect(),
            policy_configmap: args.operator_policy_configmap,
            lease_name: args.lease_name,
            identity: args.identity,
            requeue_interval: Duration::from_secs(30),
            job_ttl_seconds: 3600,
            observe_interval: Duration::from_millis(500),
            max_bundle_bytes: args.max_bundle_bytes,
        },
        is_leader,
        status_tasks: tokio::sync::Mutex::new(HashMap::new()),
    });
    let _demotion_task = status::spawn_leader_demotion_cleanup(Arc::clone(&ctx));
    tokio::join!(
        reconcile_loadtest::run_controller(Arc::clone(&ctx)),
        warm_pool::run_controller(Arc::clone(&ctx)),
    );
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
