#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::certs::{WrittenClusterCerts, write_cluster_certs_with_operators};
use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, connect_coordinator_client, spawn_coordinator_server,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

pub fn temp_certs_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "loadbench_cluster_test_{label}_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp cert dir");
    dir
}

pub fn plaintext_sec(addr: SocketAddr) -> EndpointSecurityConfig {
    EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    }
}

pub fn mtls_sec(
    addr: SocketAddr,
    ca_cert_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    token: Option<String>,
) -> EndpointSecurityConfig {
    EndpointSecurityConfig {
        endpoint: format!("https://127.0.0.1:{}", addr.port()),
        token,
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_cert_pem),
        client_cert_pem: Some(client_cert_pem),
        client_key_pem: Some(client_key_pem),
        ca_pin_sha256: None,
    }
}

pub async fn connect_plaintext_client(addr: SocketAddr) -> ClusterServiceClient<Channel> {
    connect_coordinator_client(&plaintext_sec(addr))
        .await
        .unwrap()
        .0
}

pub async fn connect_mtls_client(
    addr: SocketAddr,
    ca_cert_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> ClusterServiceClient<Channel> {
    connect_coordinator_client(&mtls_sec(
        addr,
        ca_cert_pem.to_vec(),
        client_cert_pem.to_vec(),
        client_key_pem.to_vec(),
        None,
    ))
    .await
    .unwrap()
    .0
}

/// TLS client that verifies the coordinator CA but presents no client certificate.
pub async fn connect_tls_without_cert(
    addr: SocketAddr,
    ca_cert_pem: &[u8],
) -> ClusterServiceClient<Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_cert_pem))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{}", addr.port()))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    ClusterServiceClient::new(channel)
}

pub async fn spawn_counting_http_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

pub struct PlaintextCoordinator {
    pub state: Arc<CoordinatorState>,
    pub addr: SocketAddr,
    pub shutdown: watch::Sender<bool>,
}

impl Drop for PlaintextCoordinator {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

impl PlaintextCoordinator {
    pub async fn start(state: CoordinatorState) -> Self {
        loadbench_core::transport::install_rustls_ring_provider();
        let state = Arc::new(state);
        let (shutdown, rx) = watch::channel(false);
        let (addr, _handle) =
            spawn_coordinator_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&state), None, rx)
                .await
                .unwrap();
        Self {
            state,
            addr,
            shutdown,
        }
    }

    pub async fn client(&self) -> ClusterServiceClient<Channel> {
        connect_plaintext_client(self.addr).await
    }
}

pub struct MtlsCoordinator {
    pub state: Arc<CoordinatorState>,
    pub addr: SocketAddr,
    pub shutdown: watch::Sender<bool>,
    pub ca: Vec<u8>,
    pub worker_certs: Vec<(String, Vec<u8>, Vec<u8>)>,
    pub operator_certs: Vec<(String, Vec<u8>, Vec<u8>)>,
    pub written: WrittenClusterCerts,
    pub dir: PathBuf,
}

impl Drop for MtlsCoordinator {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl MtlsCoordinator {
    pub async fn start(
        label: &str,
        worker_names: &[&str],
        operator_names: &[&str],
        state: CoordinatorState,
    ) -> Self {
        let dir = temp_certs_dir(label);
        let workers: Vec<String> = worker_names.iter().map(|s| (*s).to_string()).collect();
        let operators: Vec<String> = operator_names.iter().map(|s| (*s).to_string()).collect();
        let written = write_cluster_certs_with_operators(
            &dir,
            &["127.0.0.1".to_string(), "localhost".to_string()],
            &workers,
            &operators,
        )
        .unwrap();
        let read = |p: &std::path::Path| std::fs::read(p).unwrap();
        let ca = read(&written.ca_cert);
        let worker_certs = written
            .worker_certs
            .iter()
            .map(|(name, cert, key)| (name.clone(), read(cert), read(key)))
            .collect();
        let operator_certs = written
            .operator_certs
            .iter()
            .map(|(name, cert, key)| (name.clone(), read(cert), read(key)))
            .collect();
        loadbench_core::transport::install_rustls_ring_provider();
        let state = Arc::new(state);
        let (shutdown, rx) = watch::channel(false);
        let (addr, _handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&state),
            Some(CoordinatorTlsConfig {
                ca_cert_pem: ca.clone(),
                server_cert_pem: read(&written.coordinator_cert),
                server_key_pem: read(&written.coordinator_key),
            }),
            rx,
        )
        .await
        .unwrap();
        Self {
            state,
            addr,
            shutdown,
            ca,
            worker_certs,
            operator_certs,
            written,
            dir,
        }
    }

    pub fn worker_cert(&self, idx: usize) -> (&[u8], &[u8]) {
        let (_, cert, key) = &self.worker_certs[idx];
        (cert, key)
    }

    pub fn operator_cert(&self, idx: usize) -> (&[u8], &[u8]) {
        let (_, cert, key) = &self.operator_certs[idx];
        (cert, key)
    }

    pub async fn connect(&self, cert: &[u8], key: &[u8]) -> ClusterServiceClient<Channel> {
        connect_mtls_client(self.addr, &self.ca, cert, key).await
    }

    pub async fn connect_without_cert(&self) -> ClusterServiceClient<Channel> {
        connect_tls_without_cert(self.addr, &self.ca).await
    }
}
