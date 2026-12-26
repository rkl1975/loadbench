use super::sidecar::SIDE_CAR_MAGIC;
use super::*;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use http::{Method, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::feeders::{
    Feeder, FeederError, FeederFormat, FeederOptions, FeederOutcome, ObjectStoreAuthOptions,
};
use crate::safety::{Redactor, SsrfPolicy};

struct TokioIo(TcpStream);

impl hyper::rt::Read for TokioIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for TokioIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

enum MockRoute {
    Data(Vec<u8>),
    Fixed {
        content_ranges: Vec<String>,
        content_type: Option<String>,
        body: Bytes,
    },
}

struct MockRangeServer {
    addr: SocketAddr,
    range_requests: Arc<AtomicU64>,
    bytes_served: Arc<AtomicU64>,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for MockRangeServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

async fn spawn_mock_range_server(routes: HashMap<String, MockRoute>) -> MockRangeServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let routes = Arc::new(routes);
    let range_requests = Arc::new(AtomicU64::new(0));
    let bytes_served = Arc::new(AtomicU64::new(0));
    let rr = Arc::clone(&range_requests);
    let bs = Arc::clone(&bytes_served);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            let rr = Arc::clone(&rr);
            let bs = Arc::clone(&bs);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let routes = Arc::clone(&routes);
                    let rr = Arc::clone(&rr);
                    let bs = Arc::clone(&bs);
                    async move {
                        let path = req.uri().path().to_string();
                        let Some(route) = routes.get(&path) else {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        };

                        if let MockRoute::Fixed {
                            content_ranges,
                            content_type,
                            body,
                        } = route
                        {
                            if req.method() == Method::HEAD {
                                return Ok(Response::builder()
                                    .status(StatusCode::METHOD_NOT_ALLOWED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            if req.headers().contains_key(RANGE) {
                                rr.fetch_add(1, Ordering::Relaxed);
                            }
                            bs.fetch_add(body.len() as u64, Ordering::Relaxed);
                            let mut builder = Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(CONTENT_LENGTH, body.len().to_string());
                            for content_range in content_ranges {
                                builder = builder.header(CONTENT_RANGE, content_range.as_str());
                            }
                            if let Some(content_type) = content_type {
                                builder = builder.header(CONTENT_TYPE, content_type.as_str());
                            }
                            return Ok(builder.body(Full::new(body.clone())).unwrap());
                        }

                        let MockRoute::Data(data) = route else {
                            unreachable!("non-fixed routes are data routes");
                        };
                        if req.method() == Method::HEAD {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, data.len().to_string())
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }

                        if let Some(range_val) = req.headers().get(RANGE)
                            && let Ok(range_str) = range_val.to_str()
                            && let Some(spec) = range_str.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                            && let (Ok(start), Ok(end_inc)) =
                                (s.parse::<usize>(), e.parse::<usize>())
                        {
                            rr.fetch_add(1, Ordering::Relaxed);
                            if start >= data.len() {
                                return Ok(Response::builder()
                                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            let end_exc = (end_inc + 1).min(data.len());
                            let slice = Bytes::copy_from_slice(&data[start..end_exc]);
                            bs.fetch_add(slice.len() as u64, Ordering::Relaxed);
                            let cr = format!("bytes {start}-{}/{}", end_exc - 1, data.len());
                            return Ok(Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(CONTENT_RANGE, cr)
                                .header(CONTENT_LENGTH, slice.len().to_string())
                                .body(Full::new(slice))
                                .unwrap());
                        }

                        bs.fetch_add(data.len() as u64, Ordering::Relaxed);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_LENGTH, data.len().to_string())
                            .body(Full::new(Bytes::copy_from_slice(data)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });

    MockRangeServer {
        addr,
        range_requests,
        bytes_served,
        _task: task,
    }
}

fn loopback_policy(port: u16) -> SsrfPolicy {
    SsrfPolicy {
        allow_loopback: Some(vec![port]),
        ..SsrfPolicy::default()
    }
}

async fn spawn_fixed_range_response_server(
    content_range: Option<String>,
    body: Vec<u8>,
) -> MockRangeServer {
    let mut routes = HashMap::new();
    routes.insert(
        "/data.bin".to_string(),
        MockRoute::Fixed {
            content_ranges: content_range.into_iter().collect(),
            content_type: None,
            body: Bytes::from(body),
        },
    );
    spawn_mock_range_server(routes).await
}

fn fixed_range_store(addr: SocketAddr) -> HttpRangeStore {
    HttpRangeStore::new(
        format!("http://127.0.0.1:{}/data.bin", addr.port()),
        loopback_policy(addr.port()),
    )
    .expect("fixed range store")
}

fn assert_invalid_206<T>(result: Result<T, FeederError>, detail: &str) {
    let err = result.err().expect("response must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("invalid 206 response"),
        "expected invalid-206 error containing '{detail}', got: {msg}"
    );
    assert!(
        msg.contains(detail),
        "expected invalid-206 detail '{detail}', got: {msg}"
    );
}

#[tokio::test]
async fn head_len_range_fallback_validates_content_range() {
    let valid =
        spawn_fixed_range_response_server(Some("bytes 0-0/36".to_string()), b"0".to_vec()).await;
    let store = fixed_range_store(valid.addr);
    assert_eq!(store.head_len().await.expect("valid range probe"), 36);

    let missing = spawn_fixed_range_response_server(None, b"0".to_vec()).await;
    let store = fixed_range_store(missing.addr);
    assert_invalid_206(store.head_len().await, "missing Content-Range");

    let unknown_len =
        spawn_fixed_range_response_server(Some("bytes 0-0/*".to_string()), b"0".to_vec()).await;
    let store = fixed_range_store(unknown_len.addr);
    assert_invalid_206(store.head_len().await, "complete length is unknown");
}

#[tokio::test]
async fn range_get_rejects_content_range_start_mismatch() {
    let srv = spawn_fixed_range_response_server(
        Some("bytes 0-9/100".to_string()),
        b"0123456789".to_vec(),
    )
    .await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(10, 20).await, "starts at byte 0");
}

#[tokio::test]
async fn range_get_rejects_206_without_content_range() {
    let srv = spawn_fixed_range_response_server(None, b"0123456789".to_vec()).await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(10, 20).await, "missing Content-Range");
}

#[tokio::test]
async fn range_get_accepts_exact_and_eof_206() {
    let exact =
        spawn_fixed_range_response_server(Some("bytes 5-11/36".to_string()), b"56789ab".to_vec())
            .await;
    let store = fixed_range_store(exact.addr);
    let got = store.get_range(5, 12).await.expect("exact range");
    assert_eq!(got.as_ref(), b"56789ab");

    let eof =
        spawn_fixed_range_response_server(Some("bytes 30-35/36".to_string()), b"uvwxyz".to_vec())
            .await;
    let store = fixed_range_store(eof.addr);
    let got = store.get_range(30, 40).await.expect("EOF-short range");
    assert_eq!(got.as_ref(), b"uvwxyz");

    let unknown_len =
        spawn_fixed_range_response_server(Some("bytes 5-11/*".to_string()), b"56789ab".to_vec())
            .await;
    let store = fixed_range_store(unknown_len.addr);
    let got = store
        .get_range(5, 12)
        .await
        .expect("exact range with unknown complete length");
    assert_eq!(got.as_ref(), b"56789ab");
}

#[tokio::test]
async fn range_get_rejects_non_eof_short_range() {
    let srv =
        spawn_fixed_range_response_server(Some("bytes 10-14/100".to_string()), b"01234".to_vec())
            .await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(10, 20).await, "non-EOF subset");
}

#[tokio::test]
async fn range_get_rejects_overlong_content_range() {
    let srv = spawn_fixed_range_response_server(
        Some("bytes 10-29/100".to_string()),
        b"01234567890123456789".to_vec(),
    )
    .await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(10, 20).await, "past requested byte");
}

#[tokio::test]
async fn range_get_rejects_overflowing_content_range_without_panicking() {
    let srv = spawn_fixed_range_response_server(
        Some("bytes 0-18446744073709551615/*".to_string()),
        Vec::new(),
    )
    .await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(0, 1).await, "malformed Content-Range");
}

#[tokio::test]
async fn range_get_rejects_content_range_body_length_mismatch() {
    let srv =
        spawn_fixed_range_response_server(Some("bytes 10-19/100".to_string()), b"01234".to_vec())
            .await;
    let store = fixed_range_store(srv.addr);

    assert_invalid_206(store.get_range(10, 20).await, "does not match body length");
}

#[tokio::test]
async fn range_get_rejects_malformed_multipart_or_duplicate_content_range() {
    for (_name, content_ranges, content_type, detail) in [
        (
            "wrong unit",
            vec!["items 10-19/100"],
            None,
            "malformed Content-Range",
        ),
        (
            "missing end",
            vec!["bytes 10-19"],
            None,
            "malformed Content-Range",
        ),
        (
            "duplicate headers",
            vec!["bytes 10-19/100", "bytes 10-19/100"],
            None,
            "multiple Content-Range headers",
        ),
        (
            "multipart body",
            vec!["bytes 10-19/100"],
            Some("multipart/byteranges; boundary=test"),
            "multipart/byteranges",
        ),
    ] {
        let mut routes = HashMap::new();
        routes.insert(
            "/data.bin".to_string(),
            MockRoute::Fixed {
                content_ranges: content_ranges
                    .iter()
                    .map(|value| value.to_string())
                    .collect(),
                content_type: content_type.map(str::to_string),
                body: Bytes::from_static(b"0123456789"),
            },
        );
        let srv = spawn_mock_range_server(routes).await;
        let store = fixed_range_store(srv.addr);
        assert_invalid_206(store.get_range(10, 20).await, detail);
    }
}

#[tokio::test]
async fn anonymous_invalid_range_response_uses_shared_redactor() {
    let secret = "anon-global-secret-not-real";
    let redactor = Redactor::new();
    assert!(redactor.add_global_secret(secret));
    let srv = spawn_fixed_range_response_server(
        Some(format!("bytes 0-9/100 {secret}")),
        b"0123456789".to_vec(),
    )
    .await;
    let options = ObjectStoreAuthOptions {
        redactor: Some(redactor),
        ..ObjectStoreAuthOptions::default()
    };
    let store = HttpRangeStore::with_object_store(
        format!("http://127.0.0.1:{}/data.bin", srv.addr.port()),
        loopback_policy(srv.addr.port()),
        None,
        &options,
    )
    .expect("anonymous store");

    let err = store.get_range(10, 20).await.expect_err("invalid 206");
    assert!(matches!(err, FeederError::Io { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("invalid 206 response"), "{msg}");
    assert!(!msg.contains(secret), "secret leaked in error: {msg}");
}

#[tokio::test]
async fn compressed_gz_and_zst_remote_objects_fail_with_exit_3() {
    for uri in [
        "https://bucket.example.com/data.csv.gz",
        "s3://my-bucket/events.jsonl.zst",
        "https://bucket.example.com/archive.NDJSON.GZ?token=abc",
        "gs://bucket/rows.csv.zstd",
    ] {
        let err = Feeder::open(
            "compressed",
            FeederConfig {
                path: uri.to_string(),
                mode: FeederMode::Shared,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .err()
        .expect("compressed remote feeder must fail");

        assert!(
            matches!(err, FeederError::UnsupportedCompressedRange { .. }),
            "expected UnsupportedCompressedRange for {uri}, got {err:?}"
        );
        assert_eq!(err.exit_code(), 3);
    }
}

#[tokio::test]
async fn ssrf_cidr_denial_blocks_loopback_and_metadata() {
    let mut routes = HashMap::new();
    routes.insert(
        "/data.csv".to_string(),
        MockRoute::Data(b"id,name\n1,alice\n".to_vec()),
    );
    let srv = spawn_mock_range_server(routes).await;

    // Default SsrfPolicy denies loopback 127.0.0.1
    let err = Feeder::open_with_options(
        "blocked_loopback",
        FeederConfig {
            path: format!("http://127.0.0.1:{}/data.csv", srv.addr.port()),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions::default(),
    )
    .await
    .err()
    .expect("default SSRF policy must block loopback");
    assert_eq!(err.exit_code(), 3);

    // Metadata CIDR 169.254.169.254 is blocked
    let meta_err = Feeder::open_with_options(
        "blocked_metadata",
        FeederConfig {
            path: "http://169.254.169.254/latest.csv".to_string(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions::default(),
    )
    .await
    .err()
    .expect("default SSRF policy must block metadata CIDR");
    assert_eq!(meta_err.exit_code(), 3);
}

#[tokio::test]
async fn indexless_newline_aligned_range_gets_preserve_utf8_lines_in_unique_and_shared() {
    let csv_data = "id,label\n1,café-☕\n2,日本語-🚀\n3,naïve-αβγ\n";
    let mut routes = HashMap::new();
    routes.insert(
        "/utf8.csv".to_string(),
        MockRoute::Data(csv_data.as_bytes().to_vec()),
    );
    let srv = spawn_mock_range_server(routes).await;

    let url = format!("http://127.0.0.1:{}/utf8.csv", srv.addr.port());
    let opts = FeederOptions {
        ssrf_policy: Some(loopback_policy(srv.addr.port())),
        // Intentionally tiny chunk size (11 bytes) to force splits mid-UTF-8 and mid-line
        range_chunk_size: 11,
        ..FeederOptions::default()
    };

    let unique = Feeder::open_with_options(
        "utf8_unique",
        FeederConfig {
            path: url.clone(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        opts.clone(),
    )
    .await
    .expect("open unique remote feeder");

    let mut labels = Vec::new();
    while let FeederOutcome::Row(row) = unique.next_row(0).await.unwrap() {
        labels.push(row.get("label").unwrap().to_string());
    }
    assert_eq!(labels, vec!["café-☕", "日本語-🚀", "naïve-αβγ"]);
    assert_eq!(
        unique.next_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );
    assert!(srv.range_requests.load(Ordering::Relaxed) >= 3);

    // Shared mode wraps around cleanly
    let shared = Feeder::open_with_options(
        "utf8_shared",
        FeederConfig {
            path: url.clone(),
            mode: FeederMode::Shared,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        opts,
    )
    .await
    .expect("open shared remote feeder");

    let mut shared_labels = Vec::new();
    for _ in 0..5 {
        match shared.next_row(0).await.unwrap() {
            FeederOutcome::Row(r) => shared_labels.push(r.get("label").unwrap().to_string()),
            other => panic!("unexpected outcome in shared mode: {other:?}"),
        }
    }
    assert_eq!(
        shared_labels,
        vec!["café-☕", "日本語-🚀", "naïve-αβγ", "café-☕", "日本語-🚀"]
    );

    // Also test align_slice_to_newlines partitions without splitting lines
    let store = HttpRangeStore::new(url, loopback_policy(srv.addr.port())).unwrap();
    let total = csv_data.len() as u64;
    let data_start = "id,label\n".len() as u64;
    let mid = data_start + (total - data_start) / 2;
    let (s1, e1) = align_slice_to_newlines(&store, total, data_start, data_start, mid, 16)
        .await
        .unwrap();
    let (s2, e2) = align_slice_to_newlines(&store, total, data_start, mid, total, 16)
        .await
        .unwrap();
    assert_eq!(s1, data_start);
    assert_eq!(e1, s2);
    assert_eq!(e2, total);
}

#[tokio::test]
async fn idx_sidecar_and_bounded_hot_row_cache_serve_zipf_random_per_vu() {
    let mut jsonl = String::new();
    for i in 0..20 {
        jsonl.push_str(&format!("{{\"id\":\"{i}\",\"token\":\"tok_{i:02}\"}}\n"));
    }
    let raw_bytes = jsonl.as_bytes().to_vec();
    let total_len = raw_bytes.len() as u64;

    let mut routes = HashMap::new();
    routes.insert(
        "/rows.jsonl".to_string(),
        MockRoute::Data(raw_bytes.clone()),
    );
    let srv = spawn_mock_range_server(routes).await;
    let url = format!("http://127.0.0.1:{}/rows.jsonl", srv.addr.port());
    let policy = loopback_policy(srv.addr.port());

    // Build remote .idx sidecar and verify binary encode/decode round-trip
    let sidecar = build_remote_sidecar_index(&url, None, policy.clone(), 64)
        .await
        .expect("build remote sidecar");
    assert_eq!(sidecar.offsets.len(), 20);
    let encoded = sidecar.encode().expect("encode idx");
    let idx_path = std::env::temp_dir().join(format!(
        "loadbench_obj_store_test_{}.idx",
        std::process::id()
    ));
    std::fs::write(&idx_path, &encoded).expect("write idx");
    let decoded = SidecarIndex::decode(&encoded, &idx_path).expect("decode idx");
    assert_eq!(decoded, sidecar);

    // Reset server byte counter to verify hot-row cache avoids full dataset download
    srv.bytes_served.store(0, Ordering::Relaxed);
    srv.range_requests.store(0, Ordering::Relaxed);

    // 1. Zipf mode with bounded hot-row cache (capacity = 4)
    let zipf_feeder = Feeder::open_with_options(
        "zipf_remote",
        FeederConfig {
            path: url.clone(),
            mode: FeederMode::Zipf,
            on_exhausted: OnExhausted::Wrap,
            sensitive_columns: vec!["token".to_string()],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy.clone()),
            idx_path: Some(idx_path.clone()),
            hot_row_cache_capacity: 4,
            zipf_exponent: 1.5,
            ..FeederOptions::default()
        },
    )
    .await
    .expect("open zipf remote feeder");

    for _ in 0..40 {
        let FeederOutcome::Row(r) = zipf_feeder.next_row(0).await.unwrap() else {
            panic!("expected row");
        };
        let id: usize = r.get("id").unwrap().parse().unwrap();
        assert_eq!(r.get("token"), Some(format!("tok_{id:02}").as_str()));
        assert_eq!(r.sensitive_values(), &[format!("tok_{id:02}")]);
    }

    let stats = zipf_feeder.hot_row_cache_stats().unwrap();
    assert!(stats.len <= 4, "cache exceeded bound: {}", stats.len);
    assert!(stats.hits > 0, "expected cache hits in zipf mode");
    assert!(
        srv.range_requests.load(Ordering::Relaxed) <= stats.misses,
        "cache hits should avoid Range GETs"
    );

    // 2. PerVu mode with bounded cache
    let per_vu = Feeder::open_with_options(
        "per_vu_remote",
        FeederConfig {
            path: url.clone(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy.clone()),
            idx_path: Some(idx_path.clone()),
            hot_row_cache_capacity: 4,
            ..FeederOptions::default()
        },
    )
    .await
    .expect("open per_vu remote feeder");

    let FeederOutcome::Row(r3) = per_vu.next_row(3).await.unwrap() else {
        panic!("expected row 3");
    };
    assert_eq!(r3.get("id"), Some("3"));
    assert_eq!(
        per_vu.next_row(20).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    // 3. Random mode
    let random_feeder = Feeder::open_with_options(
        "random_remote",
        FeederConfig {
            path: url,
            mode: FeederMode::Random,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy),
            idx_path: Some(idx_path.clone()),
            hot_row_cache_capacity: 4,
            ..FeederOptions::default()
        },
    )
    .await
    .expect("open random remote feeder");
    let FeederOutcome::Row(rr) = random_feeder.next_row(0).await.unwrap() else {
        panic!("expected random row");
    };
    assert!(rr.get("id").is_some());
    assert!(total_len > 0);

    let _ = std::fs::remove_file(&idx_path);
}

#[test]
fn default_remote_sidecar_uri_inserts_idx_before_query_and_fragment() {
    assert_eq!(
        default_remote_sidecar_uri("https://host/a.csv?sig=1#frag"),
        "https://host/a.csv.idx?sig=1#frag"
    );
    assert_eq!(
        default_remote_sidecar_uri("https://host/a.csv#frag"),
        "https://host/a.csv.idx#frag"
    );
    assert_eq!(
        default_remote_sidecar_uri("s3://bucket/dir/data.jsonl?versionId=42"),
        "s3://bucket/dir/data.jsonl.idx?versionId=42"
    );
    assert_eq!(
        default_remote_sidecar_uri("  gs://bucket/data.csv  "),
        "gs://bucket/data.csv.idx"
    );
}

#[tokio::test]
async fn sidecar_probe_surfaces_non_404_and_corrupt_errors_while_404_falls_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let seen_uris: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_uris);
    let csv_body = b"id,name\n1,alice\n2,bob\n".to_vec();
    let csv_for_srv = csv_body.clone();

    let _srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen_clone = Arc::clone(&seen_clone);
            let csv_for_srv = csv_for_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen_clone = Arc::clone(&seen_clone);
                    let csv_for_srv = csv_for_srv.clone();
                    async move {
                        let uri_str = req.uri().to_string();
                        seen_clone.lock().unwrap().push(uri_str.clone());
                        let path = req.uri().path();
                        if path == "/forbidden.csv.idx" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if path == "/corrupt.csv.idx" {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"NOT_LBIDX")))
                                .unwrap());
                        }
                        if path.ends_with(".idx") {
                            return Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        if req.method() == Method::HEAD {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, csv_for_srv.len().to_string())
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        if let Some(range_val) = req.headers().get(RANGE)
                            && let Ok(range_str) = range_val.to_str()
                            && let Some(spec) = range_str.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                            && let (Ok(start), Ok(end_inc)) =
                                (s.parse::<usize>(), e.parse::<usize>())
                        {
                            let end_exc = (end_inc + 1).min(csv_for_srv.len());
                            let slice = Bytes::copy_from_slice(&csv_for_srv[start..end_exc]);
                            let cr = format!("bytes {start}-{}/{}", end_exc - 1, csv_for_srv.len());
                            return Ok(Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(CONTENT_RANGE, cr)
                                .header(CONTENT_LENGTH, slice.len().to_string())
                                .body(Full::new(slice))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(csv_for_srv)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });

    let policy = loopback_policy(addr.port());

    // 1. get_all_if_found returns Ok(None) on 404, Err on 403.
    let store_404 = HttpRangeStore::new(
        format!("http://127.0.0.1:{}/missing.csv.idx", addr.port()),
        policy.clone(),
    )
    .unwrap();
    assert!(store_404.get_all_if_found().await.unwrap().is_none());

    let store_403 = HttpRangeStore::new(
        format!("http://127.0.0.1:{}/forbidden.csv.idx", addr.port()),
        policy.clone(),
    )
    .unwrap();
    let err_403 = store_403.get_all_if_found().await.unwrap_err();
    assert!(err_403.to_string().contains("403"), "{err_403}");

    // 2. 404 probe on signed query URL inserts .idx before ?query and falls back to Range GETs.
    let fallback = Feeder::open_with_options(
        "fallback",
        FeederConfig {
            path: format!("http://127.0.0.1:{}/fallback.csv?sig=1#frag", addr.port()),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy.clone()),
            ..FeederOptions::default()
        },
    )
    .await
    .expect("404 sidecar probe should fall back to Range GET indexing");
    assert_eq!(fallback.row_count(), Some(2));
    let recorded = seen_uris.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|u| u == "/fallback.csv.idx?sig=1"),
        "sidecar probe must insert .idx before query: {recorded:?}"
    );

    // 3. 403 probe error must surface immediately (never swallowed by Range GET fallback).
    let err_forbidden = Feeder::open_with_options(
        "forbidden",
        FeederConfig {
            path: format!("http://127.0.0.1:{}/forbidden.csv", addr.port()),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy.clone()),
            ..FeederOptions::default()
        },
    )
    .await
    .err()
    .expect("403 sidecar probe must fail");
    assert!(err_forbidden.to_string().contains("403"), "{err_forbidden}");

    // 4. Corrupt .idx bytes must surface InvalidIndex (never swallowed).
    let err_corrupt = Feeder::open_with_options(
        "corrupt",
        FeederConfig {
            path: format!("http://127.0.0.1:{}/corrupt.csv", addr.port()),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(policy),
            ..FeederOptions::default()
        },
    )
    .await
    .err()
    .expect("corrupt sidecar must fail");
    assert!(
        matches!(err_corrupt, FeederError::InvalidIndex { .. }),
        "expected InvalidIndex, got {err_corrupt:?}"
    );
}

#[test]
fn sidecar_decode_rejects_index_size_overflow_without_panicking() {
    let mut bytes = Vec::with_capacity(31);
    bytes.extend_from_slice(SIDE_CAR_MAGIC);
    bytes.push(0); // FeederFormat::Csv
    bytes.extend_from_slice(&0u64.to_le_bytes()); // file_len
    bytes.extend_from_slice(&0x1fff_ffff_ffff_fffd_u64.to_le_bytes()); // row_count
    bytes.extend_from_slice(&2u32.to_le_bytes()); // header_len
    bytes.extend_from_slice(b"[]");
    assert_eq!(bytes.len(), 31);

    let err = SidecarIndex::decode(&bytes, Path::new("crafted.idx"))
        .expect_err("overflowing sidecar total byte size must return Err(InvalidIndex)");
    assert!(
        matches!(err, FeederError::InvalidIndex { .. }),
        "expected InvalidIndex, got {err:?}"
    );
}

#[tokio::test]
async fn deny_all_hosts_blocks_object_store_and_redirects() {
    let mut routes = HashMap::new();
    routes.insert(
        "/data.csv".to_string(),
        MockRoute::Data(b"id\n1\n".to_vec()),
    );
    let srv = spawn_mock_range_server(routes).await;

    let deny_policy = SsrfPolicy {
        deny_all_hosts: true,
        allow_loopback: Some(vec![srv.addr.port()]),
        ..SsrfPolicy::default()
    };
    assert!(deny_policy.has_host_restrictions());

    let err = Feeder::open_with_options(
        "deny_all_remote",
        FeederConfig {
            path: format!("http://127.0.0.1:{}/data.csv", srv.addr.port()),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
        FeederOptions {
            ssrf_policy: Some(deny_policy.clone()),
            ..FeederOptions::default()
        },
    )
    .await
    .err()
    .expect("deny_all_hosts must block object_store fetch");
    assert_eq!(err.exit_code(), 3);
    assert_eq!(srv.range_requests.load(Ordering::Relaxed), 0);

    let cur = url::Url::parse(&format!("http://127.0.0.1:{}/data.csv", srv.addr.port())).unwrap();
    let redir_err = deny_policy
        .validate_redirect_url(
            &cur,
            &format!("http://localhost:{}/other.csv", srv.addr.port()),
            1,
        )
        .unwrap_err();
    assert!(matches!(
        redir_err,
        crate::safety::SsrfError::HostNotAllowed { .. }
    ));
}

#[test]
fn sec007_anonymous_range_store_validates_ssrf_pre_dns_at_construction() {
    let err = HttpRangeStore::new("http://169.254.169.254/data.csv", SsrfPolicy::default())
        .expect_err("anonymous store must reject IMDS URL before any request");
    assert_eq!(err.exit_code(), 3);
    assert!(matches!(err, FeederError::Ssrf(_)), "{err:?}");
}

#[test]
fn sec016_sidecar_decode_rejects_invalid_interior_offsets() {
    for bad_offsets in [
        vec![0, 50, 20, 80],
        vec![0, 50, 80, 20],
        vec![0, 10, 10],
        vec![0, 100],
    ] {
        let idx = SidecarIndex {
            format: FeederFormat::Csv,
            file_len: 100,
            headers: vec!["id".to_string()],
            offsets: bad_offsets.clone(),
        };
        let encoded = idx.encode().unwrap();
        let err = SidecarIndex::decode(&encoded, Path::new("bad.idx"))
            .expect_err(&format!("expected rejection for {bad_offsets:?}"));
        assert!(
            matches!(err, FeederError::InvalidIndex { .. }),
            "expected InvalidIndex for {bad_offsets:?}, got {err:?}"
        );
    }

    let ok = SidecarIndex {
        format: FeederFormat::Csv,
        file_len: 100,
        headers: vec!["id".to_string()],
        offsets: vec![0, 20, 50, 80],
    };
    let encoded = ok.encode().unwrap();
    let decoded = SidecarIndex::decode(&encoded, Path::new("ok.idx")).unwrap();
    assert_eq!(decoded.offsets, vec![0, 20, 50, 80]);
}

#[tokio::test]
async fn sec027_remote_sidecar_caps_newline_free_line_carry() {
    let cap = super::sidecar::MAX_REMOTE_SIDECAR_LINE_BYTES;
    let mut routes = HashMap::new();
    routes.insert(
        "/huge_line.csv".to_string(),
        MockRoute::Data(vec![b'a'; cap + 128]),
    );
    routes.insert(
        "/normal.csv".to_string(),
        MockRoute::Data(b"id,name\n1,alice\n2,bob\n3,carol\n".to_vec()),
    );
    let srv = spawn_mock_range_server(routes).await;
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![srv.addr.port()]),
        ..SsrfPolicy::default()
    };

    let bad_store = HttpRangeStore::new(
        &format!("http://127.0.0.1:{}/huge_line.csv", srv.addr.port()),
        policy.clone(),
    )
    .unwrap();
    let err = build_remote_sidecar_index_with_store(&bad_store, Some(FeederFormat::Csv), 1024)
        .await
        .expect_err("newline-free oversized line must fail with InvalidIndex");
    assert!(
        matches!(err, FeederError::InvalidIndex { .. }),
        "expected InvalidIndex, got {err:?}"
    );

    let ok_store = HttpRangeStore::new(
        &format!("http://127.0.0.1:{}/normal.csv", srv.addr.port()),
        policy,
    )
    .unwrap();
    let idx = build_remote_sidecar_index_with_store(&ok_store, Some(FeederFormat::Csv), 8)
        .await
        .expect("normal multi-chunk remote CSV must succeed");
    assert_eq!(idx.headers, vec!["id", "name"]);
    assert_eq!(idx.offsets.len(), 3);
}
