//! Shared test helpers for `loadbench-cli` unit tests.

use std::path::{Path, PathBuf};
#[cfg(any(feature = "protocols", feature = "http3"))]
use std::sync::Arc;

pub(crate) struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    pub(crate) fn new(label: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_cli_{label}_{}_{}_{id}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create TestTempDir");
        Self { path: dir }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }

    pub(crate) fn write_file(&self, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path.join(rel);
        std::fs::write(&p, contents).expect("write test file");
        p
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "protocols")]
pub(crate) async fn spawn_h2c_grpc_echo_server() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    fn build_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_conn = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut preface = [0u8; 24];
                if stream.read_exact(&mut preface).await.is_err() {
                    return;
                }
                // Send empty server SETTINGS frame
                let _ = stream.write_all(&build_h2_frame(0x04, 0x00, 0, &[])).await;
                let _ = stream.flush().await;

                let mut hdr_buf = [0u8; 9];
                while stream.read_exact(&mut hdr_buf).await.is_ok() {
                    let len = ((hdr_buf[0] as usize) << 16)
                        | ((hdr_buf[1] as usize) << 8)
                        | (hdr_buf[2] as usize);
                    let ftype = hdr_buf[3];
                    let flags = hdr_buf[4];
                    let stream_id =
                        u32::from_be_bytes([hdr_buf[5] & 0x7f, hdr_buf[6], hdr_buf[7], hdr_buf[8]]);
                    let mut payload = vec![0u8; len];
                    if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if ftype == 0x04 && (flags & 0x01) == 0 {
                        // SETTINGS -> send SETTINGS ACK
                        let _ = stream.write_all(&build_h2_frame(0x04, 0x01, 0, &[])).await;
                        let _ = stream.flush().await;
                    } else if ftype == 0x06 && (flags & 0x01) == 0 {
                        // PING -> send PING ACK
                        let _ = stream
                            .write_all(&build_h2_frame(0x06, 0x01, 0, &payload))
                            .await;
                        let _ = stream.flush().await;
                    } else if (ftype == 0x00 || ftype == 0x01)
                        && (flags & 0x01) != 0
                        && stream_id > 0
                    {
                        hits_conn.fetch_add(1, Ordering::SeqCst);
                        // Response HEADERS: :status 200 (0x88), content-type: application/grpc
                        let mut resp_hpack = vec![0x88, 0x0f, 0x10, 16];
                        resp_hpack.extend_from_slice(b"application/grpc");
                        // DATA: 5-byte gRPC prefix (4 bytes proto: EchoReply { message: "ok" })
                        let grpc_body = [0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'o', b'k'];
                        // Trailers HEADERS: grpc-status: 0
                        let mut trailers = vec![0x00, 11];
                        trailers.extend_from_slice(b"grpc-status");
                        trailers.push(1);
                        trailers.push(b'0');

                        let mut out = Vec::new();
                        out.extend_from_slice(&build_h2_frame(0x01, 0x04, stream_id, &resp_hpack));
                        out.extend_from_slice(&build_h2_frame(0x00, 0x00, stream_id, &grpc_body));
                        out.extend_from_slice(&build_h2_frame(0x01, 0x05, stream_id, &trailers));
                        if stream.write_all(&out).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            });
        }
    });

    (addr, hits, handle)
}

#[cfg(feature = "protocols")]
fn ws_accept_key(client_key: &str) -> String {
    fn sha1(data: &[u8]) -> [u8; 20] {
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        let mut h = [
            0x6745_2301u32,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for (i, word) in w[..16].iter_mut().enumerate() {
                let j = i * 4;
                *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                    _ => (b ^ c ^ d, 0xCA62_C1D6u32),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, val) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
        }
        out
    }

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let combined = format!("{client_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1(combined.as_bytes());
    let mut out = String::new();
    for chunk in digest.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) & 63] as char);
        out.push(B64[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(feature = "protocols")]
pub(crate) async fn spawn_ws_echo_server() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_conn = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let ws_key = req_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let accept = ws_accept_key(&ws_key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Ws-Server: ok\r\n\r\n"
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }

                loop {
                    let mut hdr = [0u8; 2];
                    if stream.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let opcode = hdr[0] & 0x0f;
                    let masked = (hdr[1] & 0x80) != 0;
                    let len7 = hdr[1] & 0x7f;
                    let len = match len7 {
                        126 => {
                            let mut b = [0u8; 2];
                            if stream.read_exact(&mut b).await.is_err() {
                                break;
                            }
                            u16::from_be_bytes(b) as usize
                        }
                        127 => {
                            let mut b = [0u8; 8];
                            if stream.read_exact(&mut b).await.is_err() {
                                break;
                            }
                            u64::from_be_bytes(b) as usize
                        }
                        n => n as usize,
                    };
                    let mut mask = [0u8; 4];
                    if masked && stream.read_exact(&mut mask).await.is_err() {
                        break;
                    }
                    let mut payload = vec![0u8; len];
                    if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if masked {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i % 4];
                        }
                    }

                    let reply_opcode = match opcode {
                        0x8 => 0x8,
                        0x9 => 0xA,
                        0x1 | 0x2 => {
                            hits_conn.fetch_add(1, Ordering::SeqCst);
                            opcode
                        }
                        _ => continue,
                    };
                    let mut frame = Vec::new();
                    frame.push(0x80 | reply_opcode);
                    if payload.len() < 126 {
                        frame.push(payload.len() as u8);
                    } else {
                        frame.push(126);
                        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                    }
                    frame.extend_from_slice(&payload);
                    if stream.write_all(&frame).await.is_err() {
                        break;
                    }
                    if opcode == 0x8 {
                        break;
                    }
                }
            });
        }
    });

    (addr, hits, handle)
}

#[cfg(feature = "protocols")]
pub(crate) async fn spawn_sse_server() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_conn = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                hits_conn.fetch_add(1, Ordering::SeqCst);
                let body = "data: {\"seq\":1,\"status\":\"ok\"}\n\ndata: {\"seq\":2,\"status\":\"done\"}\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Sse-Server: ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, hits, handle)
}

#[cfg(feature = "http3")]
pub(crate) fn spawn_h3_echo_server() -> (
    std::net::SocketAddr,
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Response, StatusCode};
    use loadbench_core::transport::install_rustls_ring_provider;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    install_rustls_ring_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

    let mut server_tls = rustls::ServerConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
            let hits_conn = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let method = req.method().as_str().to_owned();
                    let path = req.uri().path().to_owned();
                    let alt_svc_val =
                        format!(r#"h3=":{port}"; ma=86400"#, port = server_addr.port());
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .header("alt-svc", alt_svc_val)
                        .body(())
                        .expect("response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    let payload = serde_json::json!({
                        "method": method,
                        "path": path,
                        "secret_token": "h3_cli_secret_tok_999",
                    })
                    .to_string();
                    if stream.send_data(Bytes::from(payload)).await.is_err() {
                        break;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    });

    (server_addr, cert_pem, hits, handle)
}
