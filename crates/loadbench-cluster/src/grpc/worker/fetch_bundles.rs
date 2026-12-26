//! Chunked bundle fetching (proto, WASM, feeder) and coordinator-side proto bundle resolution.

#[cfg(feature = "protocols")]
use std::sync::Arc;

#[cfg(feature = "protocols")]
use loadbench_core::config::{Spec, spec_requires_grpc};
#[cfg(feature = "protocols")]
use loadbench_core::safety::SsrfPolicy;
#[cfg(feature = "protocols")]
use loadbench_core::transport::TransportTimeouts;
use tonic::Request;

use super::session::with_session_token;
use crate::ClusterError;
#[cfg(feature = "protocols")]
use crate::data_sync::ProtoBundleData;
use crate::data_sync::{
    DEFAULT_MAX_BUNDLE_BYTES, DataSyncError, FeederBundleAssembler, MAX_WASM_BUNDLE_MODULE_BYTES,
    ProtoBundleAssembler, WasmBundle,
};
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::{FeederBundleRequest, ProtoBundleRequest, WasmBundleRequest};

/// Resolve `spec.grpc` once on the coordinator into a bounded [`ProtoBundleData`]
/// (supporting `descriptor_set`, `proto_files`+`include_paths`, and `reflection: true`).
#[cfg(feature = "protocols")]
pub async fn resolve_spec_proto_bundle(
    spec: &Spec,
    ssrf_policy: SsrfPolicy,
    timeouts: TransportTimeouts,
    dns: loadbench_core::transport::SharedDnsResolver,
    tls: &loadbench_core::transport::TlsOptions,
    max_bundle_bytes: u64,
) -> Result<Option<ProtoBundleData>, ClusterError> {
    if !spec_requires_grpc(spec) {
        return Ok(None);
    }
    let Some(grpc_cfg) = &spec.grpc else {
        return Err(ClusterError::Config(
            loadbench_core::config::ConfigError::SemanticValidation {
                instance_path: "/grpc".to_string(),
                message: "gRPC steps require top-level 'grpc' configuration".to_string(),
            },
        ));
    };
    let connector = Arc::new(
        loadbench_core::protocols::ProtocolConnector::with_ssrf_policy(
            dns,
            ssrf_policy,
            timeouts,
            tls,
        )
        .map_err(|e| ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(e)))?,
    );
    let protocol_err = |e| ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(e));
    // Local descriptors cover every target; only reflection has to ask each one.
    let uses_reflection = grpc_cfg.descriptor_set.is_none() && grpc_cfg.proto_files.is_empty();
    let mut targets = loadbench_core::config::grpc_step_targets(spec);
    if targets.is_empty() {
        targets.push(spec.target.clone());
    }
    if !uses_reflection {
        targets.truncate(1);
    }
    let mut sets = Vec::with_capacity(targets.len());
    for target in &targets {
        let target_uri: tonic::transport::Uri = target.parse().map_err(|e| {
            ClusterError::Config(loadbench_core::config::ConfigError::SemanticValidation {
                instance_path: "/target".to_string(),
                message: format!("invalid gRPC target URI '{target}': {e}"),
            })
        })?;
        sets.push(
            loadbench_core::protocols::resolve_grpc_descriptor_bytes(
                grpc_cfg,
                Arc::clone(&connector),
                &target_uri,
            )
            .await
            .map_err(protocol_err)?,
        );
    }
    let bytes = match sets.as_slice() {
        [single] => single.clone(),
        many => loadbench_core::protocols::merge_descriptor_sets(many).map_err(protocol_err)?,
    };
    let bundle = ProtoBundleData::from_bytes("grpc-descriptors", &bytes, max_bundle_bytes)?;
    Ok(Some(bundle))
}

/// Download and reassemble a `<= 1 MB`-chunked gRPC `ProtoBundle` from the coordinator.
pub async fn fetch_proto_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    bundle_id: &str,
) -> Result<Vec<u8>, ClusterError> {
    fetch_proto_bundle_with_session(client, worker_id, run_id, bundle_id, None).await
}

/// Like [`fetch_proto_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_proto_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    bundle_id: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let mut stream = client
        .stream_proto_bundle(with_session_token(
            Request::new(ProtoBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                bundle_id: bundle_id.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    let mut assembler = ProtoBundleAssembler::new();
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(DataSyncError::InvalidConfig(
        format!("proto bundle stream '{bundle_id}' ended before final chunk"),
    )))
}

/// Download and reassemble a `<= 1 MB`-chunked gRPC `ProtoBundle` from the coordinator,
/// cross-checking expected `total_bytes`, non-empty `bundle_sha256`, and bounded size
/// against `StartRunCommand.proto_bundle`.
pub async fn fetch_verified_proto_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    expected: &crate::pb::ProtoBundle,
) -> Result<Vec<u8>, ClusterError> {
    fetch_verified_proto_bundle_with_session(client, worker_id, run_id, expected, None).await
}

/// Like [`fetch_verified_proto_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_verified_proto_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    expected: &crate::pb::ProtoBundle,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    fetch_verified_proto_bundle_with_limit(
        client,
        worker_id,
        run_id,
        expected,
        DEFAULT_MAX_BUNDLE_BYTES,
        session_token,
    )
    .await
}

/// Like [`fetch_verified_proto_bundle_with_session`], enforcing an explicit `max_bundle_bytes` ceiling.
pub async fn fetch_verified_proto_bundle_with_limit(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    expected: &crate::pb::ProtoBundle,
    max_bundle_bytes: u64,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    if expected.bundle_sha256.trim().is_empty() {
        return Err(ClusterError::DataSync(DataSyncError::InvalidConfig(
            "ProtoBundle must include a non-empty bundle_sha256".to_string(),
        )));
    }
    let mut assembler = ProtoBundleAssembler::with_expected(
        max_bundle_bytes,
        expected.total_bytes,
        &expected.bundle_sha256,
    )?;

    let mut stream = client
        .stream_proto_bundle(with_session_token(
            Request::new(ProtoBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                bundle_id: expected.bundle_id.clone(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(DataSyncError::IncompleteBundle {
        received: assembler.received_bytes(),
        expected: expected.total_bytes,
    }))
}

/// Download one `StreamWasmBundle` module by sha256 and verify its size (<= 4 MiB), chunk
/// sequence, and content hash. Mismatched hashes are refused.
///
/// # Errors
/// [`ClusterError`] on transport failure, oversize, malformed chunking, or hash mismatch.
pub async fn fetch_wasm_module_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    sha256: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let invalid = |msg: String| ClusterError::DataSync(DataSyncError::InvalidConfig(msg));
    let mut stream = client
        .stream_wasm_bundle(with_session_token(
            Request::new(WasmBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                sha256: sha256.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();
    let mut buf: Vec<u8> = Vec::new();
    let mut next_index = 0u64;
    while let Some(chunk) = stream.message().await? {
        if chunk.sha256 != sha256 || chunk.chunk_index != next_index {
            return Err(invalid(
                "wasm bundle chunk out of sequence or for another module".to_string(),
            ));
        }
        let total = usize::try_from(chunk.total_bytes).unwrap_or(usize::MAX);
        if total > MAX_WASM_BUNDLE_MODULE_BYTES
            || buf.len().saturating_add(chunk.data.len()) > MAX_WASM_BUNDLE_MODULE_BYTES
        {
            return Err(invalid(format!(
                "wasm bundle module exceeds the {MAX_WASM_BUNDLE_MODULE_BYTES} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk.data);
        next_index += 1;
        if chunk.is_last {
            if buf.len() != total || next_index != chunk.total_chunks {
                return Err(invalid("incomplete wasm bundle module".to_string()));
            }
            WasmBundle::default()
                .insert_verified(sha256, &buf)
                .map_err(ClusterError::DataSync)?;
            return Ok(buf);
        }
    }
    Err(invalid("wasm bundle stream ended early".to_string()))
}

/// Download and reassemble a `<= 1 MB`-chunked feeder bundle from the coordinator.
pub async fn fetch_feeder_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    feeder_name: &str,
) -> Result<Vec<u8>, ClusterError> {
    fetch_feeder_bundle_with_session(client, worker_id, run_id, feeder_name, None).await
}

/// Like [`fetch_feeder_bundle`], presenting a pooled-worker `session_token` (M8 #135).
pub async fn fetch_feeder_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    feeder_name: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let mut stream = client
        .stream_feeder_bundle(with_session_token(
            Request::new(FeederBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                feeder_name: feeder_name.to_string(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    let mut assembler = FeederBundleAssembler::new();
    let mut completed = None;
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            completed = Some(bytes);
        }
    }

    completed.ok_or_else(|| {
        ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
            "feeder bundle stream '{feeder_name}' ended before final chunk"
        )))
    })
}

/// Download and verify a local feeder bundle bound to authoritative `StartRunCommand.feeder_bundles`
/// metadata, draining past `is_last` so any trailing chunk fails closed (ADR-0022).
pub async fn fetch_verified_feeder_bundle_with_session(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    meta: &crate::pb::FeederBundleMeta,
    max_bundle_bytes: u64,
    session_token: Option<&str>,
) -> Result<Vec<u8>, ClusterError> {
    let mut assembler = FeederBundleAssembler::with_expected(
        max_bundle_bytes,
        run_id,
        &meta.feeder_name,
        meta.total_bytes,
        &meta.bundle_sha256,
    )?;
    let mut stream = client
        .stream_feeder_bundle(with_session_token(
            Request::new(FeederBundleRequest {
                worker_id: worker_id.to_string(),
                run_id: run_id.to_string(),
                feeder_name: meta.feeder_name.clone(),
            }),
            session_token,
        ))
        .await?
        .into_inner();

    let mut completed = None;
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            completed = Some(bytes);
        }
    }

    completed.ok_or_else(|| {
        ClusterError::DataSync(DataSyncError::IncompleteBundle {
            received: assembler.received_bytes(),
            expected: meta.total_bytes,
        })
    })
}
