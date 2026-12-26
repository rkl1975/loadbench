use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http::HeaderMap;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio_rustls::client::TlsStream;

use crate::metrics::histogram::HistogramError;
use crate::safety::{PolicyThrottled, SsrfError};
use crate::transport::{DnsError, HandshakeTimings, TimeoutPhase, TransportError};

/// Errors produced by `protocols` WebSocket and SSE clients.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid URI '{0}': missing scheme or authority")]
    InvalidUri(String),
    #[error("unsupported URI scheme '{0}'")]
    UnsupportedScheme(String),
    #[error("SSRF policy violation: {0}")]
    Ssrf(#[from] SsrfError),
    #[error("loopback required for '{host}' but resolved to non-loopback IP {ip}")]
    LoopbackRequired { host: String, ip: std::net::IpAddr },
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("operator policy throttled: {0}")]
    PolicyThrottled(#[from] PolicyThrottled),
    #[error("operator policy max_in_flight ceiling ({max}) reached")]
    MaxInFlightExceeded { max: u64 },
    #[error("error=timeout phase={phase} elapsed_ms={}", elapsed.as_millis())]
    Timeout {
        phase: TimeoutPhase,
        elapsed: Duration,
    },
    #[error("WebSocket error: {0}")]
    WebSocket(String),
    #[error("WebSocket upgrade rejected with HTTP {status}: {message}")]
    WsUpgradeHttp {
        status: u16,
        headers: Box<HeaderMap>,
        body_snippet: Option<String>,
        message: String,
    },
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("HTTP/3 error: {0}")]
    Http3(String),
    #[error("SSE framing error: {0}")]
    Sse(String),
    #[error("gRPC error: {0}")]
    Grpc(String),
    #[error("gRPC status {code}: {message}")]
    GrpcStatus { code: i32, message: String },
    #[error("protobuf descriptor error: {0}")]
    Proto(String),
    #[error("histogram error: {0}")]
    Histogram(#[from] HistogramError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Either a plain TCP stream or a `tokio-rustls` TLS stream over a pinned IP.
pub enum PinnedStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for PinnedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PinnedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Result of a successful SSRF-validated, IP-pinned dial.
pub struct PinnedDial {
    pub stream: PinnedStream,
    pub pinned_addr: SocketAddr,
    pub negotiated_h2: bool,
    pub handshake: HandshakeTimings,
    pub _in_flight_permit: Option<OwnedSemaphorePermit>,
}

/// Response of [`ProtocolConnector::request_capped`](super::ProtocolConnector::request_capped).
#[cfg(feature = "protocols")]
#[derive(Debug, Clone)]
pub struct CappedResponse {
    pub status: http::StatusCode,
    pub headers: HeaderMap,
    /// At most `max_bytes` of the body.
    pub body: bytes::Bytes,
    /// `true` when the body was longer than `max_bytes` and was cut off.
    pub truncated: bool,
}

/// Response head plus streaming body of [`ProtocolConnector::request_streaming`](super::ProtocolConnector::request_streaming).
#[cfg(feature = "protocols")]
#[derive(Debug)]
pub struct StreamingResponse {
    pub status: http::StatusCode,
    pub headers: HeaderMap,
    /// The response body, still streaming from the pinned connection.
    pub body: hyper::body::Incoming,
    /// `max_in_flight` permit held for as long as the body is being read.
    pub _in_flight_permit: Option<OwnedSemaphorePermit>,
}
