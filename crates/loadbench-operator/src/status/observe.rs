//! Single-session `ObserveCluster` gRPC stream observation and status patching.

use futures_util::StreamExt;
use kube::{Api, ResourceExt};
use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::connect_coordinator_client;
use loadbench_cluster::observe::observe_cluster;
use tokio::time::Instant;

use super::transitions::{is_terminal, status_from_event};
use crate::context::{Context, patch_loadtest_status_with_rv};
use crate::crd::LoadTest;
use crate::error::{OperatorError, Result};
use crate::naming::{
    COORDINATOR_PORT, coordinator_dns, loadtest_coordinator_service, loadtest_mtls_secret,
};
use crate::secrets::load_operator_creds;
use crate::warm_pool::{pool_coordinator_service, pool_secret_name};

/// Resolve `(mtls_secret_name, coordinator_dns_host)` for `lt` in `ns`.
#[must_use]
pub fn observe_target(lt: &LoadTest, ns: &str) -> (String, String) {
    let (secret_name, svc_name) = match lt.spec.cluster_ref.as_deref() {
        Some(cluster) => (pool_secret_name(cluster), pool_coordinator_service(cluster)),
        None => {
            let name = lt.name_any();
            (
                loadtest_mtls_secret(&name),
                loadtest_coordinator_service(&name),
            )
        }
    };
    (secret_name, coordinator_dns(&svc_name, ns))
}

/// Load operator mTLS credentials and build [`EndpointSecurityConfig`] for `lt`.
pub async fn build_observe_security(
    ctx: &Context,
    lt: &LoadTest,
    ns: &str,
) -> Result<EndpointSecurityConfig> {
    let (secret_name, host) = observe_target(lt, ns);
    let creds = load_operator_creds(&ctx.client, ns, &secret_name).await?;
    Ok(EndpointSecurityConfig {
        endpoint: format!("https://{host}:{COORDINATOR_PORT}"),
        token: Some(creds.join_token.clone()),
        allow_insecure_http: false,
        ca_cert_pem: Some(creds.ca_pem.clone().into_bytes()),
        client_cert_pem: Some(creds.cert_pem.clone().into_bytes()),
        client_key_pem: Some(creds.key_pem.clone().into_bytes()),
        ca_pin_sha256: Some(creds.ca_pin.clone()),
    })
}

/// One connect + stream session. `Ok(true)` when a terminal phase was observed.
pub async fn observe_once(
    ctx: &Context,
    api: &Api<LoadTest>,
    ns: &str,
    name: &str,
) -> Result<bool> {
    observe_once_with_endpoint(ctx, api, ns, name, None).await
}

/// Same as [`observe_once`], optionally overriding the coordinator endpoint URL (for tests).
pub async fn observe_once_with_endpoint(
    ctx: &Context,
    api: &Api<LoadTest>,
    ns: &str,
    name: &str,
    endpoint_override: Option<&str>,
) -> Result<bool> {
    let lt = api.get(name).await?;
    let mut status = lt.status.clone().unwrap_or_default();
    if is_terminal(status.phase) {
        return Ok(true);
    }
    let mut current_rv = lt.metadata.resource_version.clone();
    let mut current_phase = Some(status.phase);
    status.observed_generation = lt.metadata.generation.or(status.observed_generation);
    let run_id = status
        .run_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or(OperatorError::MissingField("status.runId"))?;

    let mut security = build_observe_security(ctx, &lt, ns).await?;
    if let Some(ep) = endpoint_override {
        security.endpoint = ep.to_string();
    }
    let (mut client, _) = connect_coordinator_client(&security)
        .await
        .map_err(|e| OperatorError::Rpc(e.to_string()))?;
    let mut stream = observe_cluster(&mut client, &run_id, ctx.config.observe_interval)
        .await
        .map_err(|e| OperatorError::Rpc(e.to_string()))?;

    let mut last_patch: Option<Instant> = None;
    while let Some(item) = stream.next().await {
        let ev = item.map_err(|e| OperatorError::Rpc(e.to_string()))?;
        status = status_from_event(&ev, &status);
        let terminal = is_terminal(status.phase);
        if terminal || last_patch.is_none_or(|t| t.elapsed() >= ctx.config.observe_interval) {
            match patch_loadtest_status_with_rv(
                api,
                name,
                &status,
                current_rv.as_deref(),
                current_phase,
            )
            .await?
            {
                Some(updated) => {
                    current_rv = updated.metadata.resource_version;
                    current_phase = updated.status.as_ref().map(|s| s.phase);
                }
                None => return Ok(true),
            }
            last_patch = Some(Instant::now());
        }
        if terminal {
            return Ok(true);
        }
    }
    Ok(false)
}
