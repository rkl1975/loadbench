use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use loadbench_core::config::{self, EnvOptions, ProcessEnv, Spec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

mod baselines_and_thresholds;
mod feature_gates;
#[cfg(any(feature = "protocols", feature = "http3"))]
mod protocols;
mod scripting;
#[cfg(feature = "telemetry")]
mod telemetry;
mod webhooks;

async fn spawn_mock_http_server(
    status_line: &'static str,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs_clone = Arc::clone(&requests);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let reqs_conn = Arc::clone(&reqs_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n > 0 {
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    reqs_conn.lock().await.push(text);
                }
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, requests, handle)
}

fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::UNIX_EPOCH;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "{prefix}_{}_{}_{seq}.{ext}",
        std::process::id(),
        nanos
    ))
}

fn build_spec(target: &str, threshold: &str) -> Spec {
    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"{threshold}\"\n"
    );
    config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("materialized spec")
}
