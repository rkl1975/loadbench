//! Cold DNS/TCP/TLS/hyper connection dialing for [`TransportPool`].

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use hyper::client::conn::{http1, http2};
use rustls::pki_types::ServerName;
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

use super::super::types::{HandshakeTimings, TimeoutPhase, TransportError};
use super::client::{ConnSender, TransportPool};
use super::hyper_io::{TokioExecutor, TokioIo};
use crate::safety::SsrfPolicy;

impl TransportPool {
    pub(super) async fn dial_cold(
        &self,
        host: &str,
        port: u16,
        use_tls: bool,
        vu_id: u64,
        ssrf_policy: Option<&SsrfPolicy>,
    ) -> Result<(ConnSender, HandshakeTimings), TransportError> {
        let dial_host = host.trim_start_matches('[').trim_end_matches(']');
        let resolved = self.dns.resolve(dial_host, vu_id).await?;
        let remote_addr = match ssrf_policy {
            Some(policy) => policy.validate_target(dial_host, port, resolved.ip)?,
            None => SocketAddr::new(resolved.ip, port),
        };

        let tcp_start = Instant::now();
        let tcp_stream = self.connect_tcp(remote_addr).await?;
        let tcp_duration = tcp_start.elapsed();

        if !use_tls {
            let (sender, conn) = http1::handshake(TokioIo::new(tcp_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return Ok((
                ConnSender::Http1(sender),
                HandshakeTimings {
                    dns: Some(resolved.duration),
                    tcp: Some(tcp_duration),
                    tls: None,
                },
            ));
        }

        let tls_start = Instant::now();
        let server_name = ServerName::try_from(dial_host.to_owned()).map_err(|e| {
            TransportError::TlsHandshake {
                host: host.to_owned(),
                reason: e.to_string(),
            }
        })?;
        let connector = TlsConnector::from(self.tls_config_for_origin(dial_host, port)?);
        let tls_timeout = self.config.timeouts.tls;
        let tls_stream =
            tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| TransportError::Timeout {
                    phase: TimeoutPhase::Tls,
                    elapsed: tls_start.elapsed().min(tls_timeout),
                })?
                .map_err(|e| TransportError::TlsHandshake {
                    host: host.to_owned(),
                    reason: e.to_string(),
                })?;
        let tls_duration = tls_start.elapsed();

        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        let sender = if negotiated_h2 {
            let (sender, conn) = http2::Builder::new(TokioExecutor)
                .handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            ConnSender::Http2(sender)
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            ConnSender::Http1(sender)
        };

        Ok((
            sender,
            HandshakeTimings {
                dns: Some(resolved.duration),
                tcp: Some(tcp_duration),
                tls: Some(tls_duration),
            },
        ))
    }

    async fn connect_tcp(&self, remote_addr: SocketAddr) -> Result<TcpStream, TransportError> {
        let connect_timeout = self.config.timeouts.connect;
        let start = Instant::now();

        let local_ip = self.pick_local_ip(remote_addr)?;
        let connect_fut = async {
            let socket = match remote_addr {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            }
            .map_err(|source| TransportError::Connect {
                addr: remote_addr,
                source,
            })?;

            if let Some(ip) = local_ip {
                socket
                    .bind(SocketAddr::new(ip, 0))
                    .map_err(|source| TransportError::Connect {
                        addr: remote_addr,
                        source,
                    })?;
            }

            socket
                .connect(remote_addr)
                .await
                .map_err(|source| TransportError::Connect {
                    addr: remote_addr,
                    source,
                })
        };

        tokio::time::timeout(connect_timeout, connect_fut)
            .await
            .map_err(|_| TransportError::Timeout {
                phase: TimeoutPhase::Connect,
                elapsed: start.elapsed().min(connect_timeout),
            })?
    }

    fn pick_local_ip(&self, remote_addr: SocketAddr) -> Result<Option<IpAddr>, TransportError> {
        if self.config.local_ips.is_empty() {
            return Ok(None);
        }
        let matching: Vec<IpAddr> = self
            .config
            .local_ips
            .iter()
            .copied()
            .filter(|ip| {
                matches!(
                    (ip, remote_addr),
                    (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_))
                )
            })
            .collect();
        if matching.is_empty() {
            return Err(TransportError::NoMatchingLocalIp(remote_addr));
        }
        let idx = self.local_ip_rr.fetch_add(1, Ordering::Relaxed);
        Ok(Some(matching[idx % matching.len()]))
    }
}
