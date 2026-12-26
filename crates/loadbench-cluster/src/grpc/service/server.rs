//! Coordinator gRPC service struct, authorization gates, and server spawner.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use loadbench_core::safety::Role;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_stream::Stream;
use tonic::transport::server::{Connected, TcpConnectInfo};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Status};

const MAX_GRPC_CONNECTIONS: usize = 256;
const GRPC_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const GRPC_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 256;
const GRPC_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const GRPC_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const GRPC_TCP_KEEPALIVE: Duration = Duration::from_secs(60);

struct PermitTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    handshake_done: AtomicBool,
    handshake_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl PermitTcpStream {
    fn check_handshake_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.handshake_done.load(Ordering::Relaxed)
            && let Some(deadline) = self.handshake_deadline.as_mut()
            && deadline.as_mut().poll(cx).is_ready()
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ));
        }
        Ok(())
    }
}

impl AsyncRead for PermitTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_handshake_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PermitTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.check_handshake_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_handshake_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connected for PermitTcpStream {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.handshake_done.store(true, Ordering::Relaxed);
        self.inner.connect_info()
    }
}

struct BoundedTcpIncoming {
    listener: TcpListener,
    conn_limit: Arc<Semaphore>,
    tls_handshake_timeout: Option<Duration>,
}

impl Stream for BoundedTcpIncoming {
    type Item = io::Result<PermitTcpStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.listener.poll_accept(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok((stream, _peer))) => {
                let Ok(permit) = Arc::clone(&self.conn_limit).try_acquire_owned() else {
                    drop(stream);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };
                let handshake_deadline = self
                    .tls_handshake_timeout
                    .map(|dur| Box::pin(tokio::time::sleep(dur)));
                Poll::Ready(Some(Ok(PermitTcpStream {
                    inner: stream,
                    _permit: permit,
                    handshake_done: AtomicBool::new(self.tls_handshake_timeout.is_none()),
                    handshake_deadline,
                })))
            }
        }
    }
}

use crate::ClusterError;
use crate::authz::{
    PeerAuth, WorkerCredential, bearer_token_from_metadata, control_role_from_peer,
    oidc_error_status, peer_auth_from_request, require_operator, require_role, require_worker,
    session_token_from_metadata, verify_session_token,
};
use crate::grpc::coordinator::{CoordinatorState, CoordinatorTlsConfig};
use crate::pb::cluster_service_server::ClusterServiceServer;

/// `tonic` gRPC service implementation for the cluster coordinator.
#[derive(Debug, Clone)]
pub struct CoordinatorService {
    pub(super) state: Arc<CoordinatorState>,
    /// `true` when served over mTLS; plaintext (`--allow-insecure-http`) peers are
    /// treated as `PeerAuth::Insecure` (M8 #135).
    mtls_required: bool,
}

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    /// Plaintext-compatible service (`mtls_required = false`).
    #[must_use]
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self::with_mtls(state, false)
    }

    /// Service with explicit mTLS enforcement.
    #[must_use]
    pub fn with_mtls(state: Arc<CoordinatorState>, mtls_required: bool) -> Self {
        Self {
            state,
            mtls_required,
        }
    }

    #[must_use]
    pub fn state(&self) -> &Arc<CoordinatorState> {
        &self.state
    }

    pub(super) fn peer_auth<T>(&self, request: &Request<T>) -> Result<PeerAuth, Status> {
        peer_auth_from_request(request, self.mtls_required)
    }

    /// Control RPC gate (`ObserveCluster` needs `viewer+`; `ScaleRate`, `Pause`, `Resume`,
    /// `Stop` need `operator+`). Returns the caller's role.
    ///
    /// * Without OIDC: unchanged M8 behaviour (operator mTLS or plaintext peers, as `admin`).
    /// * With OIDC: an operator certificate is `admin`; a worker certificate is always denied;
    ///   otherwise an `authorization: Bearer <jwt>` is required (`UNAUTHENTICATED` when
    ///   missing/invalid/expired, `PERMISSION_DENIED` for an insufficient role).
    pub(super) async fn authorize_control<T>(
        &self,
        request: &Request<T>,
        required: Role,
        rpc: &str,
    ) -> Result<Role, Status> {
        let Some(verifier) = self.state.oidc.as_ref() else {
            require_operator(&self.peer_auth(request)?)?;
            return Ok(Role::Admin);
        };
        let has_cert = request.peer_certs().is_some_and(|c| !c.is_empty());
        if self.mtls_required
            && has_cert
            && let PeerAuth::Mtls(id) = self.peer_auth(request)?
            && let Some(decision) = control_role_from_peer(&id)
        {
            let role = decision?;
            require_role(role, required, rpc)?;
            return Ok(role);
        }
        let Some(token) = bearer_token_from_metadata(request.metadata())? else {
            return Err(Status::unauthenticated(
                "control RPCs require an operator certificate (OU=loadbench-operator) or an OIDC bearer token",
            ));
        };
        let identity = verifier
            .verify(token)
            .await
            .map_err(|e| oidc_error_status(&e))?;
        require_role(identity.role, required, rpc)?;
        Ok(identity.role)
    }

    /// Worker RPC gate. Pool credentials must also present the session token minted at
    /// registration (`registering = true` skips that check; the token is minted afterwards).
    pub(super) fn authorize_worker_parts(
        &self,
        auth: &PeerAuth,
        token: Option<&str>,
        worker_id: &str,
        registering: bool,
    ) -> Result<WorkerCredential, Status> {
        let cred = require_worker(auth, worker_id)?;
        if cred == WorkerCredential::Pool && !registering {
            let PeerAuth::Mtls(peer) = auth else {
                return Err(Status::permission_denied("pool credential requires mTLS"));
            };
            let binding = self
                .state
                .session_bindings
                .lock()
                .ok()
                .and_then(|g| g.get(worker_id).cloned());
            let (Some(binding), Some(presented)) = (binding, token) else {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            };
            if !verify_session_token(&binding, worker_id, peer, presented) {
                return Err(Status::unauthenticated("invalid worker session token"));
            }
        }
        Ok(cred)
    }

    pub(super) fn authorize_worker<T>(
        &self,
        request: &Request<T>,
        worker_id: &str,
    ) -> Result<WorkerCredential, Status> {
        let auth = self.peer_auth(request)?;
        self.authorize_worker_parts(
            &auth,
            session_token_from_metadata(request.metadata()),
            worker_id,
            false,
        )
    }
}

/// Start the coordinator gRPC server on `listen_addr` (supporting `127.0.0.1:0`).
///
/// Returns the bound `SocketAddr` and a `JoinHandle` for the server task.
pub async fn spawn_coordinator_server(
    listen_addr: SocketAddr,
    state: Arc<CoordinatorState>,
    tls: Option<CoordinatorTlsConfig>,
    shutdown: watch::Receiver<bool>,
) -> Result<
    (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ClusterError>>,
    ),
    ClusterError,
> {
    spawn_coordinator_server_with_limits(
        listen_addr,
        state,
        tls,
        shutdown,
        MAX_GRPC_CONNECTIONS,
        GRPC_TLS_HANDSHAKE_TIMEOUT,
    )
    .await
}

pub(crate) async fn spawn_coordinator_server_with_limits(
    listen_addr: SocketAddr,
    state: Arc<CoordinatorState>,
    tls: Option<CoordinatorTlsConfig>,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
    tls_handshake_timeout: Duration,
) -> Result<
    (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ClusterError>>,
    ),
    ClusterError,
> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;

    let mtls_required = tls.is_some();
    let incoming = BoundedTcpIncoming {
        listener,
        conn_limit: Arc::new(Semaphore::new(max_connections.max(1))),
        tls_handshake_timeout: mtls_required.then_some(tls_handshake_timeout),
    };
    // With OIDC, control-plane clients may authenticate by bearer token alone, so the TLS
    // layer makes client certificates optional; worker RPCs still demand a verified
    // `OU=loadbench-worker` certificate in `peer_auth_from_request` (M9 #148).
    let client_cert_optional = state.oidc_verifier().is_some();
    let mut builder = Server::builder()
        .concurrency_limit_per_connection(GRPC_CONCURRENCY_LIMIT_PER_CONNECTION)
        .http2_keepalive_interval(Some(GRPC_HTTP2_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(GRPC_HTTP2_KEEPALIVE_TIMEOUT))
        .tcp_keepalive(Some(GRPC_TCP_KEEPALIVE));
    if let Some(tls_cfg) = tls {
        // Copies are handed to tonic; `tls_cfg` zeroizes its own buffers on drop.
        let identity = Identity::from_pem(&tls_cfg.server_cert_pem, &tls_cfg.server_key_pem);
        let ca = Certificate::from_pem(&tls_cfg.ca_cert_pem);
        let server_tls = ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(ca)
            .client_auth_optional(client_cert_optional);
        builder = builder.tls_config(server_tls)?;
    }

    let svc = ClusterServiceServer::new(CoordinatorService::with_mtls(state, mtls_required));
    let handle = tokio::spawn(async move {
        builder
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(ClusterError::Transport)
    });

    Ok((local_addr, handle))
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
