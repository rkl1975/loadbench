//! Coordinator gRPC service struct, authorization gates, and server spawner.

use std::net::SocketAddr;
use std::sync::Arc;

use loadbench_core::safety::Role;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Status};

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
    mut shutdown: watch::Receiver<bool>,
) -> Result<
    (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ClusterError>>,
    ),
    ClusterError,
> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let incoming = TcpListenerStream::new(listener);

    let mtls_required = tls.is_some();
    // With OIDC, control-plane clients may authenticate by bearer token alone, so the TLS
    // layer makes client certificates optional; worker RPCs still demand a verified
    // `OU=loadbench-worker` certificate in `peer_auth_from_request` (M9 #148).
    let client_cert_optional = state.oidc_verifier().is_some();
    let mut builder = Server::builder();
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
