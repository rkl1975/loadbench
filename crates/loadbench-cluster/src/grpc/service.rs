//! Coordinator `tonic` gRPC service index and `ClusterService` trait delegation.

mod bundle_rpcs;
mod control_rpcs;
mod server;
mod worker_rpcs;

use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

pub use server::{CoordinatorService, spawn_coordinator_server};

use crate::pb::cluster_service_server::ClusterService;
use crate::pb::{
    AckUniqueBatchRequest, AckUniqueBatchResponse, ClusterLiveEvent, ControlAck, ControlCommand,
    ControlSubscribeRequest, FeederBundleChunk, FeederBundleRequest, HeartbeatRequest,
    HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
    MetricsDeltaMsg, ObserveClusterRequest, PauseRequest, ProtoBundleChunk, ProtoBundleRequest,
    RegisterWorkerRequest, RegisterWorkerResponse, ResumeRequest, ScaleRateRequest, StopRequest,
    WasmBundleChunk, WasmBundleRequest,
};

#[allow(clippy::result_large_err)]
#[tonic::async_trait]
impl ClusterService for CoordinatorService {
    async fn register_worker(
        &self,
        request: Request<RegisterWorkerRequest>,
    ) -> Result<Response<RegisterWorkerResponse>, Status> {
        self.handle_register_worker(request).await
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        self.handle_heartbeat(request).await
    }

    type ControlStreamStream = ReceiverStream<Result<ControlCommand, Status>>;

    async fn control_stream(
        &self,
        request: Request<ControlSubscribeRequest>,
    ) -> Result<Response<Self::ControlStreamStream>, Status> {
        self.handle_control_stream(request).await
    }

    async fn stream_metrics(
        &self,
        request: Request<Streaming<MetricsDeltaMsg>>,
    ) -> Result<Response<MetricsAck>, Status> {
        self.handle_stream_metrics(request).await
    }

    async fn scale_rate(
        &self,
        request: Request<ScaleRateRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.handle_scale_rate(request).await
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<ControlAck>, Status> {
        self.handle_stop(request).await
    }

    async fn force_stop(
        &self,
        request: Request<StopRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.handle_force_stop(request).await
    }

    async fn pause(&self, request: Request<PauseRequest>) -> Result<Response<ControlAck>, Status> {
        self.handle_pause(request).await
    }

    async fn resume(
        &self,
        request: Request<ResumeRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.handle_resume(request).await
    }

    type ObserveClusterStream = ReceiverStream<Result<ClusterLiveEvent, Status>>;

    async fn observe_cluster(
        &self,
        request: Request<ObserveClusterRequest>,
    ) -> Result<Response<Self::ObserveClusterStream>, Status> {
        self.handle_observe_cluster(request).await
    }

    type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, Status>>;

    async fn stream_feeder_bundle(
        &self,
        request: Request<FeederBundleRequest>,
    ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
        self.handle_stream_feeder_bundle(request).await
    }

    type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, Status>>;

    async fn stream_proto_bundle(
        &self,
        request: Request<ProtoBundleRequest>,
    ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
        self.handle_stream_proto_bundle(request).await
    }

    type StreamWasmBundleStream = ReceiverStream<Result<WasmBundleChunk, Status>>;

    async fn stream_wasm_bundle(
        &self,
        request: Request<WasmBundleRequest>,
    ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
        self.handle_stream_wasm_bundle(request).await
    }

    async fn lease_unique_batch(
        &self,
        request: Request<LeaseUniqueBatchRequest>,
    ) -> Result<Response<LeaseUniqueBatchResponse>, Status> {
        self.handle_lease_unique_batch(request).await
    }

    async fn ack_unique_batch(
        &self,
        request: Request<AckUniqueBatchRequest>,
    ) -> Result<Response<AckUniqueBatchResponse>, Status> {
        self.handle_ack_unique_batch(request).await
    }
}
