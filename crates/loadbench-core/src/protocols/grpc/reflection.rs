use std::collections::HashSet;

use futures_util::StreamExt;
use prost::Message as ProstMessage;
use prost_reflect::DescriptorPool;
use prost_reflect::prost_types::{FileDescriptorProto, FileDescriptorSet};
use tonic::Code;
use tonic::transport::Channel;
use tonic_reflection::pb::v1::ServerReflectionRequest as V1ReflectionRequest;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient as V1ReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest as V1MessageRequest;
use tonic_reflection::pb::v1::server_reflection_response::MessageResponse as V1MessageResponse;
use tonic_reflection::pb::v1alpha::ServerReflectionRequest as V1AlphaReflectionRequest;
use tonic_reflection::pb::v1alpha::server_reflection_client::ServerReflectionClient as V1AlphaReflectionClient;
use tonic_reflection::pb::v1alpha::server_reflection_request::MessageRequest as V1AlphaMessageRequest;
use tonic_reflection::pb::v1alpha::server_reflection_response::MessageResponse as V1AlphaMessageResponse;

use super::client::status_to_protocol_error;
use super::descriptors::topo_sort_descriptors;
use crate::protocols::ProtocolError;

/// Maximum reflection request/response rounds when resolving transitive dependencies.
pub const MAX_REFLECTION_ROUNDS: usize = 64;

/// Maximum distinct descriptor files collected during gRPC server reflection.
pub const MAX_REFLECTION_FILES: usize = 256;

/// Maximum cumulative raw `FileDescriptorProto` bytes buffered during gRPC server reflection (16 MiB).
pub const MAX_REFLECTION_BYTES: usize = 16 * 1024 * 1024;

pub(super) async fn fetch_descriptor_pool_via_reflection(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    match fetch_reflection_v1(channel.clone(), services).await {
        Ok(pool) => Ok(pool),
        Err(ProtocolError::GrpcStatus { code, .. }) if code == Code::Unimplemented as i32 => {
            fetch_reflection_v1alpha(channel, services).await
        }
        Err(err) => Err(err),
    }
}

pub(super) struct ReflectionCollector {
    rounds: usize,
    total_bytes: usize,
    seen_names: HashSet<String>,
    requested_files: HashSet<String>,
    files: Vec<FileDescriptorProto>,
}

impl ReflectionCollector {
    fn new() -> Self {
        Self {
            rounds: 0,
            total_bytes: 0,
            seen_names: HashSet::new(),
            requested_files: HashSet::new(),
            files: Vec::new(),
        }
    }

    fn begin_round(&mut self) -> Result<(), ProtocolError> {
        self.rounds += 1;
        if self.rounds > MAX_REFLECTION_ROUNDS {
            return Err(ProtocolError::Proto(format!(
                "gRPC reflection exceeded maximum of {MAX_REFLECTION_ROUNDS} dependency rounds"
            )));
        }
        Ok(())
    }

    fn ingest_descriptor_bytes(&mut self, raw: &[u8]) -> Result<Vec<String>, ProtocolError> {
        // Count cumulative raw descriptor bytes BEFORE decoding and regardless of duplicate names
        // so a reflection server cannot bypass the cap via duplicate-name replay or decode CPU bombs.
        self.total_bytes = self.total_bytes.checked_add(raw.len()).ok_or_else(|| {
            ProtocolError::Proto(format!(
                "gRPC reflection descriptor payload exceeds maximum of {MAX_REFLECTION_BYTES} bytes"
            ))
        })?;
        if self.total_bytes > MAX_REFLECTION_BYTES {
            return Err(ProtocolError::Proto(format!(
                "gRPC reflection descriptor payload exceeds maximum of {MAX_REFLECTION_BYTES} bytes"
            )));
        }

        let fdp = FileDescriptorProto::decode(raw).map_err(|e| {
            ProtocolError::Proto(format!("invalid reflection FileDescriptorProto: {e}"))
        })?;
        let name = fdp.name.clone().unwrap_or_default();
        if self.seen_names.insert(name) {
            if self.files.len() >= MAX_REFLECTION_FILES {
                return Err(ProtocolError::Proto(format!(
                    "gRPC reflection exceeded maximum of {MAX_REFLECTION_FILES} descriptor files"
                )));
            }
            let mut new_deps = Vec::new();
            for dep in &fdp.dependency {
                if !self.seen_names.contains(dep) && self.requested_files.insert(dep.clone()) {
                    if self.requested_files.len() > MAX_REFLECTION_FILES {
                        return Err(ProtocolError::Proto(format!(
                            "gRPC reflection exceeded maximum of {MAX_REFLECTION_FILES} descriptor files"
                        )));
                    }
                    new_deps.push(dep.clone());
                }
            }
            self.files.push(fdp);
            return Ok(new_deps);
        }
        Ok(Vec::new())
    }

    fn finish(self) -> Result<DescriptorPool, ProtocolError> {
        let sorted = topo_sort_descriptors(self.files);
        DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: sorted })
            .map_err(|e| ProtocolError::Proto(format!("invalid reflection descriptor set: {e}")))
    }
}

fn validate_reflection_service_list(services: &[&str]) -> Result<Vec<String>, ProtocolError> {
    if services.len() > MAX_REFLECTION_FILES {
        return Err(ProtocolError::Proto(format!(
            "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
        )));
    }
    Ok(services.iter().map(|s| (*s).to_owned()).collect())
}

async fn fetch_reflection_v1(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    let mut client = V1ReflectionClient::new(channel);

    let target_services: Vec<String> = if services.is_empty() {
        let req = futures_util::stream::iter([V1ReflectionRequest {
            host: String::new(),
            message_request: Some(V1MessageRequest::ListServices(String::new())),
        }]);
        let mut resp = client
            .server_reflection_info(req)
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();
        let mut seen_services = HashSet::new();
        let mut names = Vec::new();
        let mut total_listed = 0usize;
        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1MessageResponse::ListServicesResponse(list)) => {
                    for svc in list.service {
                        if !svc.name.starts_with("grpc.reflection.") {
                            total_listed += 1;
                            if total_listed > MAX_REFLECTION_FILES * 4 {
                                return Err(ProtocolError::Proto(format!(
                                    "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                )));
                            }
                            if seen_services.insert(svc.name.clone()) {
                                if names.len() >= MAX_REFLECTION_FILES {
                                    return Err(ProtocolError::Proto(format!(
                                        "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                    )));
                                }
                                names.push(svc.name);
                            }
                        }
                    }
                }
                Some(V1MessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
        names
    } else {
        validate_reflection_service_list(services)?
    };

    let mut collector = ReflectionCollector::new();
    let mut pending_reqs: Vec<V1ReflectionRequest> = target_services
        .into_iter()
        .map(|sym| V1ReflectionRequest {
            host: String::new(),
            message_request: Some(V1MessageRequest::FileContainingSymbol(sym)),
        })
        .collect();

    while !pending_reqs.is_empty() {
        collector.begin_round()?;
        let mut resp = client
            .server_reflection_info(futures_util::stream::iter(std::mem::take(
                &mut pending_reqs,
            )))
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();

        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1MessageResponse::FileDescriptorResponse(fd_resp)) => {
                    for raw in fd_resp.file_descriptor_proto {
                        for dep in collector.ingest_descriptor_bytes(raw.as_slice())? {
                            pending_reqs.push(V1ReflectionRequest {
                                host: String::new(),
                                message_request: Some(V1MessageRequest::FileByFilename(dep)),
                            });
                        }
                    }
                }
                Some(V1MessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
    }

    collector.finish()
}

async fn fetch_reflection_v1alpha(
    channel: Channel,
    services: &[&str],
) -> Result<DescriptorPool, ProtocolError> {
    let mut client = V1AlphaReflectionClient::new(channel);

    let target_services: Vec<String> = if services.is_empty() {
        let req = futures_util::stream::iter([V1AlphaReflectionRequest {
            host: String::new(),
            message_request: Some(V1AlphaMessageRequest::ListServices(String::new())),
        }]);
        let mut resp = client
            .server_reflection_info(req)
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();
        let mut seen_services = HashSet::new();
        let mut names = Vec::new();
        let mut total_listed = 0usize;
        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1AlphaMessageResponse::ListServicesResponse(list)) => {
                    for svc in list.service {
                        if !svc.name.starts_with("grpc.reflection.") {
                            total_listed += 1;
                            if total_listed > MAX_REFLECTION_FILES * 4 {
                                return Err(ProtocolError::Proto(format!(
                                    "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                )));
                            }
                            if seen_services.insert(svc.name.clone()) {
                                if names.len() >= MAX_REFLECTION_FILES {
                                    return Err(ProtocolError::Proto(format!(
                                        "gRPC reflection service list exceeds maximum of {MAX_REFLECTION_FILES} services"
                                    )));
                                }
                                names.push(svc.name);
                            }
                        }
                    }
                }
                Some(V1AlphaMessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
        names
    } else {
        validate_reflection_service_list(services)?
    };

    let mut collector = ReflectionCollector::new();
    let mut pending_reqs: Vec<V1AlphaReflectionRequest> = target_services
        .into_iter()
        .map(|sym| V1AlphaReflectionRequest {
            host: String::new(),
            message_request: Some(V1AlphaMessageRequest::FileContainingSymbol(sym)),
        })
        .collect();

    while !pending_reqs.is_empty() {
        collector.begin_round()?;
        let mut resp = client
            .server_reflection_info(futures_util::stream::iter(std::mem::take(
                &mut pending_reqs,
            )))
            .await
            .map_err(status_to_protocol_error)?
            .into_inner();

        while let Some(msg) = resp.next().await {
            let msg = msg.map_err(status_to_protocol_error)?;
            match msg.message_response {
                Some(V1AlphaMessageResponse::FileDescriptorResponse(fd_resp)) => {
                    for raw in fd_resp.file_descriptor_proto {
                        for dep in collector.ingest_descriptor_bytes(raw.as_slice())? {
                            pending_reqs.push(V1AlphaReflectionRequest {
                                host: String::new(),
                                message_request: Some(V1AlphaMessageRequest::FileByFilename(dep)),
                            });
                        }
                    }
                }
                Some(V1AlphaMessageResponse::ErrorResponse(err)) => {
                    return Err(ProtocolError::GrpcStatus {
                        code: err.error_code,
                        message: err.error_message,
                    });
                }
                _ => {}
            }
        }
    }

    collector.finish()
}
