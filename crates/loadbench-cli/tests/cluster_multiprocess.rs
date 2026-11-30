#![cfg(feature = "cluster")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[test]
fn multiprocess_coordinator_and_workers_in_disjoint_cwds_exit_zero() {
    let stop_srv = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind http target");
    listener
        .set_nonblocking(true)
        .expect("set_nonblocking target listener");
    let target_addr = listener.local_addr().unwrap();

    let srv_stop = Arc::clone(&stop_srv);
    let srv_hits = Arc::clone(&hits);
    let srv_thread = std::thread::spawn(move || {
        while !srv_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let hits_c = Arc::clone(&srv_hits);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let base_dir = std::env::temp_dir().join(format!(
        "lb_cluster_mp_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let coord_dir = base_dir.join("coord_cwd");
    let w1_dir = base_dir.join("worker1_cwd");
    let w2_dir = base_dir.join("worker2_cwd");
    std::fs::create_dir_all(&coord_dir).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    let spec_path = coord_dir.join("mp_spec.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_loadbench");
    let mut coord_child = Command::new(bin)
        .current_dir(&coord_dir)
        .args([
            "coordinator",
            "--allow-insecure-http",
            "--allow-loopback",
            "--listen",
            "127.0.0.1:0",
            "--min-workers",
            "2",
            "--heartbeat-interval",
            "200ms",
            "--spec",
        ])
        .arg(&spec_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench coordinator");

    let coord_stdout = coord_child.stdout.take().expect("coordinator stdout");
    let mut reader = BufReader::new(coord_stdout);
    let mut listen_addr = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if let Some(rest) = line.trim().strip_prefix("coordinator listening on ") {
                    listen_addr = Some(rest.trim().to_string());
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let Some(coord_addr) = listen_addr else {
        let _ = coord_child.kill();
        let out = coord_child.wait_with_output().unwrap();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv_thread.join();
        let _ = std::fs::remove_dir_all(&base_dir);
        panic!(
            "coordinator failed to print listening address; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let connect_url = format!("http://{coord_addr}");
    let mut w1_child = Command::new(bin)
        .current_dir(&w1_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "mp-w1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench worker w1");

    let mut w2_child = Command::new(bin)
        .current_dir(&w2_dir)
        .args([
            "worker",
            "--allow-insecure-http",
            "--allow-loopback",
            "--connect",
            &connect_url,
            "--worker-id",
            "mp-w2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loadbench worker w2");

    let wait_deadline = Instant::now() + Duration::from_secs(20);
    let mut coord_status = None;
    let mut w1_status = None;
    let mut w2_status = None;

    while Instant::now() < wait_deadline {
        if coord_status.is_none() {
            coord_status = coord_child.try_wait().unwrap();
        }
        if w1_status.is_none() {
            w1_status = w1_child.try_wait().unwrap();
        }
        if w2_status.is_none() {
            w2_status = w2_child.try_wait().unwrap();
        }
        if coord_status.is_some() && w1_status.is_some() && w2_status.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    if coord_status.is_none() {
        let _ = coord_child.kill();
    }
    if w1_status.is_none() {
        let _ = w1_child.kill();
    }
    if w2_status.is_none() {
        let _ = w2_child.kill();
    }

    let coord_out = coord_child.wait_with_output().unwrap();
    let w1_out = w1_child.wait_with_output().unwrap();
    let w2_out = w2_child.wait_with_output().unwrap();

    stop_srv.store(true, Ordering::SeqCst);
    let _ = srv_thread.join();
    let _ = std::fs::remove_dir_all(&base_dir);

    assert_eq!(
        coord_status.map(|s| s.code()),
        Some(Some(0)),
        "coordinator exited abnormally: status={coord_status:?}, stderr={}",
        String::from_utf8_lossy(&coord_out.stderr)
    );
    assert_eq!(
        w1_status.map(|s| s.code()),
        Some(Some(0)),
        "worker 1 exited abnormally: status={w1_status:?}, stderr={}",
        String::from_utf8_lossy(&w1_out.stderr)
    );
    assert_eq!(
        w2_status.map(|s| s.code()),
        Some(Some(0)),
        "worker 2 exited abnormally: status={w2_status:?}, stderr={}",
        String::from_utf8_lossy(&w2_out.stderr)
    );
    assert!(
        hits.load(Ordering::SeqCst) >= 2,
        "expected >= 2 HTTP requests from multi-process workers, got {}",
        hits.load(Ordering::SeqCst)
    );
}
