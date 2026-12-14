use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::Uri;
use http::uri::PathAndQuery;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower_service::Service;

use crate::protocols::{PinnedDial, PinnedStream, ProtocolConnector, ProtocolError};
use crate::transport::pool::TokioIo;

/// Wrapper around [`PinnedStream`] implementing `tokio::io::{AsyncRead, AsyncWrite}`
/// for `tonic::transport::Endpoint::connect_with_connector`.
pub(super) struct PinnedGrpcStream {
    inner: PinnedStream,
}

impl AsyncRead for PinnedGrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PinnedGrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub(super) struct ConnectFailure {
    message: String,
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for ConnectFailure {}

/// Tower [`Service`] that routes `tonic` dials through [`ProtocolConnector::dial_pinned`].
#[derive(Clone)]
pub(super) struct PinnedGrpcConnector {
    pub(super) connector: Arc<ProtocolConnector>,
    pub(super) target_uri: Uri,
    pub(super) vu_id: u64,
    pub(super) last_error: Arc<Mutex<Option<ProtocolError>>>,
}

impl Service<Uri> for PinnedGrpcConnector {
    type Response = TokioIo<PinnedGrpcStream>;
    type Error = ConnectFailure;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let connector = Arc::clone(&self.connector);
        let target_uri = self.target_uri.clone();
        let vu_id = self.vu_id;
        let last_error = Arc::clone(&self.last_error);

        Box::pin(async move {
            match connector
                .dial_pinned(&target_uri, ("http", "https"), vu_id, false)
                .await
            {
                Ok(PinnedDial { stream, .. }) => {
                    Ok(TokioIo::new(PinnedGrpcStream { inner: stream }))
                }
                Err(err) => {
                    let message = err.to_string();
                    if let Ok(mut guard) = last_error.lock() {
                        *guard = Some(err);
                    }
                    Err(ConnectFailure { message })
                }
            }
        })
    }
}

pub(super) fn normalize_grpc_uri(uri: &Uri) -> Result<Uri, ProtocolError> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
    let normalized_scheme =
        if scheme.eq_ignore_ascii_case("grpc") || scheme.eq_ignore_ascii_case("http") {
            "http"
        } else if scheme.eq_ignore_ascii_case("grpcs") || scheme.eq_ignore_ascii_case("https") {
            "https"
        } else {
            return Err(ProtocolError::UnsupportedScheme(scheme.to_owned()));
        };

    let authority = uri
        .authority()
        .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
    let path_and_query = uri
        .path_and_query()
        .map(PathAndQuery::as_str)
        .unwrap_or("/");

    Uri::builder()
        .scheme(normalized_scheme)
        .authority(authority.as_str())
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| ProtocolError::InvalidUri(uri.to_string()))
}
