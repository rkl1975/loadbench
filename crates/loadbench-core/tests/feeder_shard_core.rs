//! Offline integration test for cluster feeder sharding (#151 phase 1): a coordinator-side
//! [`FeederShardPlan`] over a `.idx` sidecar, and three workers each opening their
//! [`FeederShard`] against a loopback HTTP Range mock. Proves the shards' rows are disjoint,
//! their union is the whole file, and each worker only reads inside its byte range.
#![cfg(feature = "object-store")]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use loadbench_core::config::{FeederConfig, FeederMode, OnExhausted};
use loadbench_core::feeders::object_store::SidecarIndex;
use loadbench_core::feeders::{
    Feeder, FeederFormat, FeederOptions, FeederOutcome, FeederShard, FeederShardPlan,
};
use loadbench_core::safety::SsrfPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ROWS: usize = 20;

fn data() -> Vec<u8> {
    let mut out = b"id,name\n".to_vec();
    for i in 0..ROWS {
        out.extend_from_slice(format!("{i},user-{i:03}-{}\n", "x".repeat(i % 5)).as_bytes());
    }
    out
}

fn index_for(data: &[u8]) -> SidecarIndex {
    let mut offsets = Vec::new();
    let mut pos = 0usize;
    for (n, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
        if n > 0 {
            offsets.push(pos as u64);
        }
        pos += line.len();
    }
    SidecarIndex {
        format: FeederFormat::Csv,
        file_len: data.len() as u64,
        headers: vec!["id".into(), "name".into()],
        offsets,
    }
}

/// `(path, range header)` for every request the mock served.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

async fn spawn_mock(data: Vec<u8>, idx: Vec<u8>) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    let data = Arc::new(data);
    let idx = Arc::new(idx);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            let data = Arc::clone(&data);
            let idx = Arc::clone(&idx);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let mut lines = head.split("\r\n");
                let mut req = lines.next().unwrap_or_default().split(' ');
                let method = req.next().unwrap_or_default().to_owned();
                let path = req.next().unwrap_or_default().to_owned();
                let range = lines
                    .filter_map(|l| l.split_once(':'))
                    .find(|(n, _)| n.trim().eq_ignore_ascii_case("range"))
                    .map(|(_, v)| v.trim().to_owned());
                seen.lock().unwrap().push((path.clone(), range.clone()));

                let body: &[u8] = match path.as_str() {
                    "/data.csv" => &data,
                    "/data.csv.idx" => &idx,
                    _ => b"",
                };
                let (status, extra, payload) = if body.is_empty() {
                    (404, String::new(), Vec::new())
                } else if let Some(r) = range.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
                    let (a, b) = r.split_once('-').unwrap();
                    let a: usize = a.parse().unwrap();
                    let b: usize = b.parse::<usize>().unwrap().min(body.len() - 1);
                    (
                        206,
                        format!("Content-Range: bytes {a}-{b}/{}\r\n", body.len()),
                        body[a..=b].to_vec(),
                    )
                } else {
                    (200, String::new(), body.to_vec())
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
                    payload.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                if method != "HEAD" {
                    let _ = stream.write_all(&payload).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen)
}

fn feeder_config(port: u16, mode: FeederMode) -> FeederConfig {
    FeederConfig {
        path: format!("http://127.0.0.1:{port}/data.csv"),
        mode,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: Vec::new(),
        object_store: None,
    }
}

fn options(port: u16) -> FeederOptions {
    FeederOptions {
        ssrf_policy: Some(SsrfPolicy {
            allow_loopback: Some(vec![port]),
            ..SsrfPolicy::default()
        }),
        // Small read-ahead so each shard needs several Range GETs.
        range_chunk_size: 40,
        ..FeederOptions::default()
    }
}

fn parse_range(r: &str) -> (u64, u64) {
    let (a, b) = r.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
    (a.parse().unwrap(), b.parse::<u64>().unwrap() + 1)
}

async fn drain(feeder: &Feeder) -> Vec<(u64, String, String)> {
    let mut rows = Vec::new();
    loop {
        match feeder.next_row(0).await.unwrap() {
            FeederOutcome::Row(row) => rows.push((
                row.row_index,
                row.get("id").unwrap().to_owned(),
                row.get("name").unwrap().to_owned(),
            )),
            FeederOutcome::ExhaustedStop => return rows,
            other => panic!("unexpected outcome {other:?}"),
        }
    }
}

#[tokio::test]
async fn three_unique_shards_are_disjoint_cover_the_file_and_stay_in_range() {
    let data = data();
    let index = index_for(&data);
    let (port, seen) = spawn_mock(data.clone(), index.encode().unwrap()).await;

    let plan = FeederShardPlan::plan(&index, FeederMode::Unique, 3, 0, &[], 42).unwrap();
    // Round-trip the plan as the coordinator would ship it.
    let plan: FeederShardPlan =
        serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
    assert_eq!(
        plan.shards
            .iter()
            .map(FeederShard::row_count)
            .collect::<Vec<_>>(),
        vec![7, 7, 6]
    );

    let mut all_rows = BTreeSet::new();
    let mut union_bytes = Vec::new();
    for shard in &plan.shards {
        seen.lock().unwrap().clear();
        let feeder = Feeder::open_shard(
            "users",
            feeder_config(port, FeederMode::Unique),
            *shard,
            options(port),
        )
        .await
        .unwrap();
        assert_eq!(feeder.shard(), Some(shard));
        assert_eq!(feeder.row_count(), Some(shard.row_count() as usize));
        let rows = drain(&feeder).await;
        assert_eq!(rows.len() as u64, shard.row_count());

        for (row_index, id, name) in &rows {
            assert!((shard.row_start..shard.row_end).contains(row_index));
            assert_eq!(id, &row_index.to_string(), "global row index preserved");
            assert!(all_rows.insert(*row_index), "row {row_index} served twice");
            union_bytes.extend_from_slice(format!("{id},{name}\n").as_bytes());
        }

        // Every data request stays inside the shard's byte range.
        let reqs = seen.lock().unwrap().clone();
        let data_reqs: Vec<_> = reqs.iter().filter(|(p, _)| p == "/data.csv").collect();
        assert!(
            data_reqs.len() > 1,
            "read-ahead should be chunked: {reqs:?}"
        );
        for (_, range) in data_reqs {
            let (a, b) = parse_range(range.as_deref().expect("data reads are Range GETs"));
            assert!(
                a >= shard.byte_start && b <= shard.byte_end,
                "worker {} read [{a}, {b}) outside [{}, {})",
                shard.worker_index,
                shard.byte_start,
                shard.byte_end
            );
        }
        // Exhausted shards stay exhausted.
        assert!(matches!(
            feeder.next_row(0).await.unwrap(),
            FeederOutcome::ExhaustedStop
        ));
    }

    assert_eq!(all_rows, (0..ROWS as u64).collect::<BTreeSet<_>>());
    assert_eq!(&data[b"id,name\n".len()..], &union_bytes[..]);
}

#[tokio::test]
async fn per_vu_and_zipf_shards_read_only_their_rows() {
    let data = data();
    let index = index_for(&data);
    let (port, seen) = spawn_mock(data, index.encode().unwrap()).await;

    // per_vu: 20 VUs split 8/7/5 across three workers.
    let split = [(0, 8), (8, 15), (15, 20)];
    let plan = FeederShardPlan::plan(&index, FeederMode::PerVu, 3, 20, &split, 0).unwrap();
    for (shard, &(a, b)) in plan.shards.iter().zip(&split) {
        let feeder = Feeder::open_shard(
            "users",
            feeder_config(port, FeederMode::PerVu),
            *shard,
            options(port),
        )
        .await
        .unwrap();
        for local_vu in 0..(b - a) {
            let FeederOutcome::Row(row) = feeder.next_row(local_vu as usize).await.unwrap() else {
                panic!("per_vu row missing");
            };
            assert_eq!(row.row_index, a + local_vu);
        }
        // A worker-local VU beyond the slice maps past the last row -> Stop.
        if b == 20 {
            assert!(matches!(
                feeder.next_row((b - a) as usize).await.unwrap(),
                FeederOutcome::ExhaustedStop
            ));
        }
    }

    // zipf: full range per worker, deterministic per-worker seeds.
    let plan = FeederShardPlan::plan(&index, FeederMode::Zipf, 3, 0, &[], 9).unwrap();
    let sample = |shard: FeederShard| async move {
        let feeder = Feeder::open_shard(
            "users",
            feeder_config(port, FeederMode::Zipf),
            shard,
            options(port),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        for _ in 0..30 {
            let FeederOutcome::Row(row) = feeder.next_row(0).await.unwrap() else {
                panic!("zipf row missing");
            };
            assert!(row.row_index < ROWS as u64);
            out.push(row.row_index);
        }
        out
    };
    assert_eq!(sample(plan.shards[1]).await, sample(plan.shards[1]).await);

    // No request ever went past the end of the object.
    for (path, range) in seen.lock().unwrap().iter() {
        if let (true, Some(r)) = (path == "/data.csv", range) {
            assert!(parse_range(r).1 <= index.file_len);
        }
    }
}

#[tokio::test]
async fn shard_open_rejects_mismatched_mode_index_and_missing_sidecar() {
    let data = data();
    let index = index_for(&data);
    let (port, _seen) = spawn_mock(data.clone(), index.encode().unwrap()).await;
    let plan = FeederShardPlan::plan(&index, FeederMode::Unique, 2, 0, &[], 0).unwrap();

    // Config mode differs from the shard mode.
    let err = Feeder::open_shard(
        "users",
        feeder_config(port, FeederMode::Zipf),
        plan.shards[0],
        options(port),
    )
    .await
    .err()
    .expect("mode mismatch must fail");
    assert!(err.to_string().contains("cannot be opened"), "{err}");

    // Shard planned against a different index than the worker sees.
    let mut stale = plan.shards[0];
    stale.total_rows += 1;
    let err = Feeder::open_shard(
        "users",
        feeder_config(port, FeederMode::Unique),
        stale,
        options(port),
    )
    .await
    .err()
    .expect("stale plan must fail");
    assert!(err.to_string().contains("planned for"), "{err}");

    // No sidecar available (mock 404s for other paths) -> refuse rather than scan everything.
    let (port2, seen2) = spawn_mock(data, Vec::new()).await;
    let err = Feeder::open_shard(
        "users",
        feeder_config(port2, FeederMode::Unique),
        plan.shards[0],
        options(port2),
    )
    .await
    .err()
    .expect("missing sidecar must fail");
    assert!(err.to_string().contains(".idx sidecar"), "{err}");
    assert!(
        seen2.lock().unwrap().iter().all(|(p, _)| p != "/data.csv"),
        "data object must not be scanned"
    );
}

/// S3-4: previewing a sharded `unique` feeder (dry-run / smoke) must not burn the shard's first
/// row, and a `per_vu` shard owned by a worker with zero VUs reports exhaustion, not an error.
#[tokio::test]
async fn peek_keeps_unique_shard_rows_and_empty_per_vu_shard_is_exhausted() {
    let data = data();
    let index = index_for(&data);
    let (port, _seen) = spawn_mock(data, index.encode().unwrap()).await;

    let plan = FeederShardPlan::plan(&index, FeederMode::Unique, 3, 0, &[], 0).unwrap();
    let shard = plan.shards[1];
    let feeder = Feeder::open_shard(
        "users",
        feeder_config(port, FeederMode::Unique),
        shard,
        options(port),
    )
    .await
    .unwrap();
    for _ in 0..3 {
        let FeederOutcome::Row(row) = feeder.peek_row(0).await.unwrap() else {
            panic!("peek of a non-empty shard must return a row");
        };
        assert_eq!(row.row_index, shard.row_start);
    }
    let rows = drain(&feeder).await;
    assert_eq!(rows.len() as u64, shard.row_count(), "peek consumed rows");
    assert_eq!(rows[0].0, shard.row_start);

    // per_vu: worker 1 owns no VUs -> empty shard.
    let split = [(0, 10), (10, 10), (10, 20)];
    let plan = FeederShardPlan::plan(&index, FeederMode::PerVu, 3, 20, &split, 0).unwrap();
    assert_eq!(plan.shards[1].row_count(), 0);
    let feeder = Feeder::open_shard(
        "users",
        feeder_config(port, FeederMode::PerVu),
        plan.shards[1],
        options(port),
    )
    .await
    .unwrap();
    assert_eq!(
        feeder.peek_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );
    assert_eq!(
        feeder.next_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );
}

/// S3-4 (runner): `dry_run` previews feeder rows without consuming the shard's first row.
#[tokio::test]
async fn runner_dry_run_does_not_consume_sharded_unique_row() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::safety::{OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};

    let data = data();
    let index = index_for(&data);
    let (port, _seen) = spawn_mock(data, index.encode().unwrap()).await;
    let plan = FeederShardPlan::plan(&index, FeederMode::Unique, 2, 0, &[], 0).unwrap();
    let shard = plan.shards[1];
    let feeder = Arc::new(
        Feeder::open_shard(
            "users",
            feeder_config(port, FeederMode::Unique),
            shard,
            options(port),
        )
        .await
        .unwrap(),
    );

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{port}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
feeders:
  users:
    path: "http://127.0.0.1:{port}/data.csv"
    mode: "unique"
    on_exhausted: "stop"
scenarios:
  - name: "s"
    steps:
      - name: "hit"
        get: "/hit?id={{{{users.id}}}}"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new_with_feeders(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        dns,
        16,
        vec![("users".to_string(), Arc::clone(&feeder))],
    )
    .await
    .unwrap();
    let dry = runner.dry_run().await.unwrap();
    let want = format!("/hit?id={}", shard.row_start);
    assert!(
        dry.rendered_preview_urls.iter().any(|u| u.ends_with(&want)),
        "preview should render the shard's first row: {:?}",
        dry.rendered_preview_urls
    );
    let FeederOutcome::Row(row) = feeder.next_row(0).await.unwrap() else {
        panic!("shard row missing after dry_run");
    };
    assert_eq!(row.row_index, shard.row_start, "dry_run consumed a row");
}
