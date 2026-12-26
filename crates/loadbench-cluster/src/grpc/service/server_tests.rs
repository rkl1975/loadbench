use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use super::*;
use crate::certs::generate_cluster_pki_in_memory;
use crate::grpc::coordinator::CoordinatorState;

#[tokio::test]
async fn coordinator_server_times_out_stalled_tls_handshake_and_caps_connections() {
    loadbench_core::transport::install_rustls_ring_provider();
    let pki = generate_cluster_pki_in_memory(&["127.0.0.1".to_string()]).unwrap();
    let tls = CoordinatorTlsConfig {
        ca_cert_pem: pki.ca.cert_pem.as_bytes().to_vec(),
        server_cert_pem: pki.coordinator.cert_pem.as_bytes().to_vec(),
        server_key_pem: pki.coordinator.key_pem.as_bytes().to_vec(),
    };
    let state = Arc::new(CoordinatorState::new(
        "sec008-test",
        Duration::from_millis(100),
        None,
    ));
    let (tx, rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        state,
        Some(tls),
        rx,
        1,
        Duration::from_millis(150),
    )
    .await
    .unwrap();

    // 1. Stalled raw TCP socket occupies the single permit.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    // 2. Excess socket is dropped immediately without holding a permit.
    let mut excess = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_millis(250), excess.read(&mut buf))
        .await
        .expect("excess gRPC socket must close immediately")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // 3. Stalled TLS handshake times out and closes promptly, releasing its permit.
    let n = tokio::time::timeout(Duration::from_millis(600), stalled.read(&mut buf))
        .await
        .expect("stalled TLS handshake must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let _ = tx.send(true);
    let _ = handle.await;
}
