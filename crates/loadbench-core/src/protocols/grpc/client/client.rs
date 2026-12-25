use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::Stream;
use http::uri::PathAndQuery;
use http::{HeaderMap, Uri};
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use tokio::sync::OwnedSemaphorePermit;
use tonic::client::Grpc;
use tonic::metadata::{MetadataKey, MetadataValue};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request};

use super::super::codec::{DynamicCodec, dynamic_message_to_json, json_to_dynamic_message};
use super::super::connector::{PinnedGrpcConnector, normalize_grpc_uri};
use super::super::descriptors::resolve_method_in_pool;
use super::super::reflection::fetch_descriptor_pool_via_reflection;
use super::stream::{
    DynamicGrpcStream, GrpcJsonCallOutcome, GrpcStreamOptions, GrpcStreamOutcome,
    GrpcUnaryResponse, MAX_INTERVAL_SAMPLES, StreamCallError, metadata_to_headers, paced_stream,
    status_to_protocol_error,
};
use crate::protocols::{ProtocolConnector, ProtocolError};

/// Dynamic gRPC client backed by a [`DescriptorPool`] and an SSRF-pinned [`ProtocolConnector`].
#[derive(Clone)]
pub struct DynamicGrpcClient {
    channel: Channel,
    connector: Arc<ProtocolConnector>,
    pool: Arc<DescriptorPool>,
}

impl DynamicGrpcClient {
    /// Connect to `uri` through `connector` (enforcing `EffectivePolicy` SSRF/DNS/TLS rules)
    /// using a pre-loaded [`DescriptorPool`].
    pub async fn connect(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        pool: DescriptorPool,
        vu_id: u64,
    ) -> Result<Self, ProtocolError> {
        let channel = Self::connect_channel(Arc::clone(&connector), uri, vu_id).await?;
        Ok(Self {
            channel,
            connector,
            pool: Arc::new(pool),
        })
    }

    /// Connect to `uri` through `connector` and discover service descriptors via
    /// gRPC Server Reflection (`grpc.reflection.v1`, with fallback to `v1alpha`).
    ///
    /// If `services` is empty, all non-reflection services reported by `ListServices` are loaded.
    pub async fn connect_with_reflection(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        services: &[&str],
        vu_id: u64,
    ) -> Result<Self, ProtocolError> {
        let channel = Self::connect_channel(Arc::clone(&connector), uri, vu_id).await?;
        let pool = fetch_descriptor_pool_via_reflection(channel.clone(), services).await?;
        Ok(Self {
            channel,
            connector,
            pool: Arc::new(pool),
        })
    }

    async fn connect_channel(
        connector: Arc<ProtocolConnector>,
        uri: &Uri,
        vu_id: u64,
    ) -> Result<Channel, ProtocolError> {
        let target_uri = normalize_grpc_uri(uri)?;
        let timeouts = connector.timeouts();
        let last_error = Arc::new(Mutex::new(None));
        let grpc_connector = PinnedGrpcConnector {
            connector,
            target_uri: target_uri.clone(),
            vu_id,
            last_error: Arc::clone(&last_error),
        };

        // Pass an `http://` URI to `Endpoint` because `PinnedGrpcConnector` already handles
        // TLS via `ProtocolConnector::dial_pinned`; preserve `target_uri` as `origin` so
        // HTTP/2 `:scheme` and `:authority` reflect the actual target scheme (`http` or `https`).
        let endpoint_uri = Uri::builder()
            .scheme("http")
            .authority(
                target_uri
                    .authority()
                    .ok_or_else(|| ProtocolError::InvalidUri(target_uri.to_string()))?
                    .as_str(),
            )
            .path_and_query(
                target_uri
                    .path_and_query()
                    .map(PathAndQuery::as_str)
                    .unwrap_or("/"),
            )
            .build()
            .map_err(|_| ProtocolError::InvalidUri(target_uri.to_string()))?;

        let endpoint = Endpoint::from_shared(endpoint_uri.to_string())
            .map_err(|e| ProtocolError::InvalidUri(format!("{target_uri}: {e}")))?
            .origin(target_uri)
            .connect_timeout(timeouts.connect)
            .timeout(timeouts.request);

        endpoint
            .connect_with_connector(grpc_connector)
            .await
            .map_err(|err| {
                if let Ok(mut guard) = last_error.lock()
                    && let Some(protocol_err) = guard.take()
                {
                    return protocol_err;
                }
                ProtocolError::Grpc(format!("gRPC connection failed: {err}"))
            })
    }

    /// Access the underlying [`DescriptorPool`].
    #[must_use]
    pub fn descriptor_pool(&self) -> &DescriptorPool {
        &self.pool
    }

    /// Access the [`ProtocolConnector`] used by this client.
    #[must_use]
    pub fn connector(&self) -> &ProtocolConnector {
        &self.connector
    }

    /// Resolve a gRPC method by either `"package.Service/Method"`, `"/package.Service/Method"`,
    /// or `"package.Service.Method"`.
    pub fn resolve_method(&self, method: &str) -> Result<MethodDescriptor, ProtocolError> {
        resolve_method_in_pool(&self.pool, method)
    }

    /// Invoke a unary gRPC call using a [`DynamicMessage`] request.
    pub async fn unary(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcUnaryResponse, ProtocolError> {
        self.connector.limiter().check()?;
        let _permit = self.connector.acquire_in_flight_permit()?;

        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let codec = DynamicCodec::from_method(&desc);
        let req = build_tonic_request(payload, metadata)?;

        let started = Instant::now();
        let mut client = Grpc::new(self.channel.clone());
        client
            .ready()
            .await
            .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))?;

        let response = client
            .unary(req, path, codec)
            .await
            .map_err(status_to_protocol_error)?;

        let latency = started.elapsed();
        let resp_headers = metadata_to_headers(response.metadata());
        Ok(GrpcUnaryResponse {
            message: response.into_inner(),
            metadata: resp_headers,
            latency,
        })
    }

    /// Invoke a unary gRPC call using a [`serde_json::Value`] request and returning JSON.
    pub async fn unary_json(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
    ) -> Result<(serde_json::Value, HeaderMap, Duration), ProtocolError> {
        let desc = self.resolve_method(method)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        let resp = self.unary(method, payload, metadata).await?;
        let json = dynamic_message_to_json(&resp.message)?;
        Ok((json, resp.metadata, resp.latency))
    }

    /// Invoke a unary gRPC call using a [`serde_json::Value`] request, returning a
    /// [`GrpcJsonCallOutcome`] that preserves latency and metadata on non-OK `tonic::Status`.
    pub async fn unary_json_outcome(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcJsonCallOutcome, ProtocolError> {
        self.connector.limiter().check()?;
        let _permit = self.connector.acquire_in_flight_permit()?;

        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        let codec = DynamicCodec::from_method(&desc);
        let req = build_tonic_request(payload, metadata)?;

        let started = Instant::now();
        let mut client = Grpc::new(self.channel.clone());
        client
            .ready()
            .await
            .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))?;

        match client.unary(req, path, codec).await {
            Ok(response) => {
                let latency = started.elapsed();
                let resp_headers = metadata_to_headers(response.metadata());
                let json = dynamic_message_to_json(&response.into_inner())?;
                Ok(GrpcJsonCallOutcome {
                    status_code: Code::Ok as i32,
                    status_message: String::new(),
                    response_json: Some(json),
                    metadata: resp_headers,
                    latency,
                })
            }
            Err(status) => {
                let latency = started.elapsed();
                let resp_headers = metadata_to_headers(status.metadata());
                Ok(GrpcJsonCallOutcome {
                    status_code: status.code() as i32,
                    status_message: status.message().to_owned(),
                    response_json: None,
                    metadata: resp_headers,
                    latency,
                })
            }
        }
    }

    /// Invoke a server-streaming gRPC call.
    pub async fn server_streaming(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, ProtocolError> {
        Ok(self.open_server_stream(method, payload, metadata).await?)
    }

    async fn open_server_stream(
        &self,
        method: &str,
        payload: DynamicMessage,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, StreamCallError> {
        let (mut client, path, codec, permit) = self.prepare_call(method)?;
        let req = build_tonic_request(payload, metadata)?;
        let started_at = Instant::now();
        ready(&mut client).await?;
        let response = client
            .server_streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))?;
        Ok(DynamicGrpcStream::new(response, started_at, permit))
    }

    /// Invoke a client-streaming gRPC call.
    pub async fn client_streaming<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<GrpcUnaryResponse, ProtocolError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let started = Instant::now();
        let response = self.call_client_stream(method, requests, metadata).await?;
        let latency = started.elapsed();
        let metadata = metadata_to_headers(response.metadata());
        Ok(GrpcUnaryResponse {
            message: response.into_inner(),
            metadata,
            latency,
        })
    }

    async fn call_client_stream<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<tonic::Response<DynamicMessage>, StreamCallError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let (mut client, path, codec, _permit) = self.prepare_call(method)?;
        let req = build_tonic_request(requests, metadata)?;
        ready(&mut client).await?;
        client
            .client_streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))
    }

    /// Invoke a bidirectional-streaming gRPC call.
    pub async fn bidi_streaming<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, ProtocolError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        Ok(self.open_bidi_stream(method, requests, metadata).await?)
    }

    async fn open_bidi_stream<S>(
        &self,
        method: &str,
        requests: S,
        metadata: Option<&HeaderMap>,
    ) -> Result<DynamicGrpcStream, StreamCallError>
    where
        S: Stream<Item = DynamicMessage> + Send + 'static,
    {
        let (mut client, path, codec, permit) = self.prepare_call(method)?;
        let req = build_tonic_request(requests, metadata)?;
        let started_at = Instant::now();
        ready(&mut client).await?;
        let response = client
            .streaming(req, path, codec)
            .await
            .map_err(|status| StreamCallError::Status(Box::new(status)))?;
        Ok(DynamicGrpcStream::new(response, started_at, permit))
    }

    /// Apply policy gates and resolve everything needed to start a streaming call.
    #[allow(clippy::type_complexity)]
    fn prepare_call(
        &self,
        method: &str,
    ) -> Result<
        (
            Grpc<Channel>,
            PathAndQuery,
            DynamicCodec,
            Option<OwnedSemaphorePermit>,
        ),
        ProtocolError,
    > {
        self.connector.limiter().check()?;
        let permit = self.connector.acquire_in_flight_permit()?;
        let desc = self.resolve_method(method)?;
        let path = method_path(&desc)?;
        let codec = DynamicCodec::from_method(&desc);
        Ok((Grpc::new(self.channel.clone()), path, codec, permit))
    }

    /// Invoke a server-streaming call with a JSON request, draining it within `timeouts.request`.
    pub async fn server_streaming_json_outcome(
        &self,
        method: &str,
        request_json: &serde_json::Value,
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let desc = self.resolve_method(method)?;
        let payload = json_to_dynamic_message(&desc.input(), request_json)?;
        self.drain_outcome(self.open_server_stream(method, payload, metadata), options)
            .await
    }

    /// Invoke a bidirectional-streaming call with JSON requests, draining it within
    /// `timeouts.request`.
    pub async fn bidi_streaming_json_outcome(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let messages = self.encode_requests(method, requests_json)?;
        let requests = paced_stream(messages, options.send_interval);
        self.drain_outcome(self.open_bidi_stream(method, requests, metadata), options)
            .await
    }

    /// Invoke a client-streaming call with JSON requests, completing within `timeouts.request`.
    pub async fn client_streaming_json_outcome(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
        metadata: Option<&HeaderMap>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let messages = self.encode_requests(method, requests_json)?;
        let requests = paced_stream(messages, options.send_interval);
        let mut outcome = GrpcStreamOutcome::new()?;
        let limit = self.connector.timeouts().request;
        let started = Instant::now();
        let call = self.call_client_stream(method, requests, metadata);
        match tokio::time::timeout(limit, call).await {
            Err(_) => outcome.set_deadline_exceeded(limit),
            Ok(Err(StreamCallError::Protocol(err))) => return Err(err),
            Ok(Err(StreamCallError::Status(status))) => {
                outcome.set_status(&status, started, limit);
            }
            Ok(Ok(response)) => {
                outcome.metadata = metadata_to_headers(response.metadata());
                outcome.ttfm = Some(started.elapsed());
                outcome.message_count = 1;
                outcome.push(response.get_ref(), options.collect_messages)?;
            }
        }
        outcome.latency = started.elapsed();
        Ok(outcome)
    }

    fn encode_requests(
        &self,
        method: &str,
        requests_json: &[serde_json::Value],
    ) -> Result<Vec<DynamicMessage>, ProtocolError> {
        let input = self.resolve_method(method)?.input();
        requests_json
            .iter()
            .map(|value| json_to_dynamic_message(&input, value))
            .collect()
    }

    async fn drain_outcome(
        &self,
        open: impl Future<Output = Result<DynamicGrpcStream, StreamCallError>>,
        options: GrpcStreamOptions,
    ) -> Result<GrpcStreamOutcome, ProtocolError> {
        let mut outcome = GrpcStreamOutcome::new()?;
        let limit = self.connector.timeouts().request;
        let started = Instant::now();
        // `outcome` lives outside the timed future so a deadline keeps partial results.
        let drained = tokio::time::timeout(limit, async {
            let mut stream = match open.await {
                Ok(stream) => stream,
                Err(StreamCallError::Protocol(err)) => return Err(err),
                Err(StreamCallError::Status(status)) => {
                    outcome.set_status(&status, started, limit);
                    return Ok(());
                }
            };
            outcome.metadata = stream.metadata().clone();
            loop {
                match stream.next_raw().await {
                    Ok(Some(msg)) => {
                        outcome.message_count = stream.message_count();
                        if outcome.ttfm.is_none() {
                            outcome.ttfm = stream.time_to_first_message();
                        }
                        if let Some(interval) = stream.last_message_interval()
                            && outcome.inter_msg.len() < MAX_INTERVAL_SAMPLES
                        {
                            outcome.inter_msg.push(interval);
                        }
                        outcome.push(&msg, options.collect_messages)?;
                        if options
                            .max_messages
                            .is_some_and(|max| outcome.message_count >= max as u64)
                        {
                            return Ok(());
                        }
                    }
                    Ok(None) => {
                        if let Ok(Some(trailers)) = stream.inner.trailers().await {
                            outcome.metadata.extend(metadata_to_headers(&trailers));
                        }
                        return Ok(());
                    }
                    Err(status) => {
                        outcome.set_status(&status, started, limit);
                        return Ok(());
                    }
                }
            }
        })
        .await;
        match drained {
            Ok(result) => result?,
            Err(_) => outcome.set_deadline_exceeded(limit),
        }
        outcome.latency = started.elapsed();
        Ok(outcome)
    }
}

async fn ready(client: &mut Grpc<Channel>) -> Result<(), ProtocolError> {
    client
        .ready()
        .await
        .map_err(|e| ProtocolError::Grpc(format!("gRPC channel not ready: {e}")))
}

fn method_path(desc: &MethodDescriptor) -> Result<PathAndQuery, ProtocolError> {
    let raw = format!("/{}/{}", desc.parent_service().full_name(), desc.name());
    raw.parse::<PathAndQuery>()
        .map_err(|e| ProtocolError::Proto(format!("invalid gRPC method path '{raw}': {e}")))
}

fn build_tonic_request<T>(
    inner: T,
    metadata: Option<&HeaderMap>,
) -> Result<Request<T>, ProtocolError> {
    let mut req = Request::new(inner);
    if let Some(headers) = metadata {
        let meta = req.metadata_mut();
        for (name, val) in headers {
            if let Ok(key) = MetadataKey::from_bytes(name.as_str().as_bytes())
                && let Ok(v) = MetadataValue::try_from(val.as_bytes())
            {
                meta.insert(key, v);
            }
        }
    }
    Ok(req)
}
