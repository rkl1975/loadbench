//! Bundle streaming and unique-feeder lease gRPC RPC handlers.

use std::time::Instant;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::server::CoordinatorService;
use crate::pb::{
    AckUniqueBatchRequest, AckUniqueBatchResponse, FeederBundleChunk, FeederBundleRequest,
    LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, ProtoBundleChunk, ProtoBundleRequest,
    WasmBundleChunk, WasmBundleRequest,
};

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    pub(super) async fn handle_stream_feeder_bundle(
        &self,
        request: Request<FeederBundleRequest>,
    ) -> Result<Response<ReceiverStream<Result<FeederBundleChunk, Status>>>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        if !req.run_id.is_empty() && req.run_id != self.state.run_id {
            return Err(Status::not_found(format!("unknown run '{}'", req.run_id)));
        }
        let run_id = self.state.run_id.clone();
        let bundle = {
            let bundles = self.state.feeder_bundles.read().await;
            let Some(bundle) = bundles.get(&req.feeder_name) else {
                return Err(Status::not_found(format!(
                    "unknown feeder bundle '{}'",
                    req.feeder_name
                )));
            };
            bundle.clone()
        };

        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let total_chunks = bundle.chunk_count();
            for idx in 0..total_chunks {
                let Some(chunk) = bundle.chunk_at(&run_id, idx) else {
                    break;
                };
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    pub(super) async fn handle_stream_proto_bundle(
        &self,
        request: Request<ProtoBundleRequest>,
    ) -> Result<Response<ReceiverStream<Result<ProtoBundleChunk, Status>>>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = {
            let bundles = self.state.proto_bundles.read().await;
            let Some(bundle) = bundles.get(&req.bundle_id) else {
                return Err(Status::not_found(format!(
                    "unknown proto bundle '{}'",
                    req.bundle_id
                )));
            };
            bundle.to_proto_chunks(&run_id)
        };

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    pub(super) async fn handle_stream_wasm_bundle(
        &self,
        request: Request<WasmBundleRequest>,
    ) -> Result<Response<ReceiverStream<Result<WasmBundleChunk, Status>>>, Status> {
        // Same worker mTLS (`OU=loadbench-worker`) + session-token authz as the other bundles.
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = self
            .state
            .wasm_bundle
            .read()
            .await
            .to_chunks(&run_id, &req.sha256)
            .ok_or_else(|| Status::not_found("unknown wasm module hash"))?;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    pub(super) async fn handle_lease_unique_batch(
        &self,
        request: Request<LeaseUniqueBatchRequest>,
    ) -> Result<Response<LeaseUniqueBatchResponse>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let now = Instant::now();
        leaser.expire_stale_leases(now);
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        let requested = (req.requested_rows > 0).then_some(req.requested_rows);

        match leaser.lease_batch(&req.worker_id, requested, now) {
            Some(lease) => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: true,
                lease_id: lease.lease_id,
                start_row: lease.start_row,
                end_row: lease.end_row,
                lease_ttl_ms: ttl_ms,
                exhausted: false,
            })),
            None => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: false,
                lease_id: 0,
                start_row: 0,
                end_row: 0,
                lease_ttl_ms: ttl_ms,
                exhausted: leaser.is_exhausted(),
            })),
        }
    }

    pub(super) async fn handle_ack_unique_batch(
        &self,
        request: Request<AckUniqueBatchRequest>,
    ) -> Result<Response<AckUniqueBatchResponse>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        if let Some(owner) = leaser.lease_owner(req.lease_id)
            && owner != req.worker_id
        {
            return Err(Status::permission_denied(format!(
                "lease {} is not held by worker '{}'",
                req.lease_id, req.worker_id
            )));
        }
        let ok = leaser.ack_progress(
            &req.worker_id,
            req.lease_id,
            req.consumed_rows,
            req.completed,
            Instant::now(),
        );
        Ok(Response::new(AckUniqueBatchResponse {
            ok,
            lease_ttl_ms: ttl_ms,
        }))
    }
}
