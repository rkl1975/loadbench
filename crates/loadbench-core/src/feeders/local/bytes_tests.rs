use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::engine::runner::{RunnerOptions, ScenarioRunner};
use crate::feeders::idx::{index_feeder_bytes, validate_and_index_feeder_bytes};
use crate::feeders::local::{
    Feeder, FeederFormat, FeederOptions, FeederOutcome, PreloadedFeederBytes,
};
use crate::feeders::shard::FeederShardPlan;
use crate::safety::{OperatorCliOverrides, OperatorPolicy};
use crate::transport::{DnsMode, DnsResolver, TransportConfig};

fn cfg(
    path: &str,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive: &[&str],
) -> FeederConfig {
    FeederConfig {
        path: path.to_string(),
        mode,
        on_exhausted,
        sensitive_columns: sensitive.iter().map(|s| (*s).to_string()).collect(),
        object_store: None,
    }
}

fn temp_file(label: &str, ext: &str, content: &[u8]) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "lb-bytes-feeder-{label}-{}-{nanos}.{ext}",
        std::process::id()
    ));
    std::fs::write(&p, content).unwrap();
    p
}

#[tokio::test]
async fn csv_and_jsonl_shared_unique_per_vu_random_zipf_match_file_backed_parity() {
    let csv_bytes = b"id,note,token\n1,\"hello\nworld\",tok_one\n2,second,tok_two\n";
    let csv_path = temp_file("csv", "csv", csv_bytes);
    let preloaded_csv = PreloadedFeederBytes {
        format: FeederFormat::Csv,
        bytes: Arc::from(csv_bytes.as_slice()),
        diagnostic_label: "data/users.csv".to_string(),
    };

    // Shared: always wraps regardless of on_exhausted, monotonic delivery row_index, consuming peek_row.
    let file_shared = Feeder::open_with_options(
        "u",
        cfg(
            csv_path.to_str().unwrap(),
            FeederMode::Shared,
            OnExhausted::Stop,
            &["token"],
        ),
        FeederOptions::default(),
    )
    .await
    .unwrap();
    let mem_shared = Feeder::open_bytes_with_options(
        "u",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Shared,
            OnExhausted::Stop,
            &["token"],
        ),
        preloaded_csv.clone(),
        FeederOptions::default(),
    )
    .await
    .unwrap();
    for _ in 0..3 {
        let a = file_shared.next_row(0).await.unwrap();
        let b = mem_shared.next_row(0).await.unwrap();
        assert_eq!(a, b);
    }
    assert_eq!(
        file_shared.peek_row(0).await.unwrap(),
        mem_shared.peek_row(0).await.unwrap()
    );
    assert_eq!(
        file_shared.next_row(0).await.unwrap(),
        mem_shared.next_row(0).await.unwrap()
    );
    assert!(mem_shared.row_offsets().is_none());

    // Unique unsharded with Stop exhausts after all rows.
    let mem_unique = Feeder::open_bytes_with_options(
        "u",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Unique,
            OnExhausted::Stop,
            &["token"],
        ),
        preloaded_csv.clone(),
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(mem_unique.next_row(0).await.unwrap(), FeederOutcome::Row(r) if r.row_index == 0)
    );
    assert!(
        matches!(mem_unique.next_row(0).await.unwrap(), FeederOutcome::Row(r) if r.row_index == 1)
    );
    assert_eq!(
        mem_unique.next_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    // Unique sharded: non-consuming peek_row and physical row indices.
    let (headers, offsets) =
        index_feeder_bytes(Path::new("data/users.csv"), FeederFormat::Csv, csv_bytes).unwrap();
    assert_eq!(headers, vec!["id", "note", "token"]);
    let plan = FeederShardPlan::plan_offsets(
        &offsets,
        csv_bytes.len() as u64,
        FeederMode::Unique,
        2,
        2,
        &[(0, 1), (1, 1)],
        42,
    )
    .unwrap();
    let shard = plan.shards[1];
    let file_shard = Feeder::open_shard(
        "u",
        cfg(
            csv_path.to_str().unwrap(),
            FeederMode::Unique,
            OnExhausted::Error,
            &["token"],
        ),
        shard,
        FeederOptions::default(),
    )
    .await
    .unwrap();
    let mem_shard = Feeder::open_shard_bytes(
        "u",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Unique,
            OnExhausted::Error,
            &["token"],
        ),
        preloaded_csv.clone(),
        shard,
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        file_shard.peek_row(0).await.unwrap(),
        mem_shard.peek_row(0).await.unwrap()
    );
    assert_eq!(
        file_shard.next_row(0).await.unwrap(),
        mem_shard.next_row(0).await.unwrap()
    );
    assert_eq!(
        file_shard.next_row(0).await.unwrap(),
        mem_shard.next_row(0).await.unwrap()
    );

    // PerVu, Random, Zipf on JSONL.
    let jsonl_bytes = b"{\"k\":\"a\",\"secret\":\"s1\"}\n\n{\"k\":\"b\",\"secret\":\"s2\"}\n";
    let preloaded_jsonl = PreloadedFeederBytes {
        format: FeederFormat::Jsonl,
        bytes: Arc::from(jsonl_bytes.as_slice()),
        diagnostic_label: "data/items.jsonl".to_string(),
    };
    let per_vu = Feeder::open_bytes_with_options(
        "j",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::PerVu,
            OnExhausted::Stop,
            &["secret"],
        ),
        preloaded_jsonl.clone(),
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(per_vu.next_row(1).await.unwrap(), FeederOutcome::Row(r) if r.row_index == 1 && r.sensitive_values == vec!["s2"])
    );
    assert_eq!(
        per_vu.next_row(2).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    let rnd = Feeder::open_bytes_with_options(
        "j",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Random,
            OnExhausted::Wrap,
            &[],
        ),
        preloaded_jsonl.clone(),
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rnd.next_row(0).await.unwrap(),
        FeederOutcome::Row(_)
    ));

    let zipf = Feeder::open_bytes_with_options(
        "j",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Zipf,
            OnExhausted::Wrap,
            &[],
        ),
        preloaded_jsonl,
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        zipf.next_row(0).await.unwrap(),
        FeederOutcome::Row(_)
    ));

    let dbg = format!("{preloaded_csv:?}");
    assert!(dbg.contains("data/users.csv"), "{dbg}");
    assert!(!dbg.contains("tok_one"), "{dbg}");

    let _ = std::fs::remove_file(&csv_path);
}

#[tokio::test]
async fn validate_and_index_rejects_malformed_jsonl_and_bytes_drop_on_feeder_drop() {
    assert!(
        validate_and_index_feeder_bytes(
            Path::new("bad.jsonl"),
            FeederFormat::Jsonl,
            b"{\"ok\":1}\n{not-json}\n"
        )
        .is_err()
    );
    assert!(
        validate_and_index_feeder_bytes(Path::new("bad.csv"), FeederFormat::Csv, b"a,b\n1,2\n3\n")
            .is_err()
    );

    let buf: Arc<[u8]> = Arc::from(b"id\n1\n2\n".as_slice());
    let weak = Arc::downgrade(&buf);
    let feeder = Feeder::open_bytes_with_options(
        "d",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Shared,
            OnExhausted::Wrap,
            &[],
        ),
        PreloadedFeederBytes {
            format: FeederFormat::Csv,
            bytes: Arc::clone(&buf),
            diagnostic_label: "data/drop.csv".to_string(),
        },
        FeederOptions::default(),
    )
    .await
    .unwrap();
    drop(buf);
    assert!(weak.upgrade().is_some());
    drop(feeder);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn runner_options_preloaded_feeder_bytes_fails_closed_when_missing_or_unknown() {
    let yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:1"
feeders:
  users:
    path: "<preloaded:feeder_bytes>"
    mode: "shared"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let doc = crate::config::validate_str(yaml).unwrap();
    let spec: crate::config::Spec = serde_json::from_value(doc.value).unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // Empty map -> missing local feeder fails closed without reading disk.
    let missing_opts = RunnerOptions::default().with_preloaded_feeder_bytes(BTreeMap::new());
    let err = ScenarioRunner::new_with_options(
        spec.clone(),
        eff.clone(),
        None,
        crate::safety::Redactor::new(),
        TransportConfig::default(),
        Arc::clone(&dns),
        16,
        missing_opts,
    )
    .await;
    assert!(err.is_err());

    // Unknown extra key fails closed.
    let unknown_opts = RunnerOptions::default().with_preloaded_feeder_bytes(BTreeMap::from([(
        "other".to_string(),
        PreloadedFeederBytes {
            format: FeederFormat::Csv,
            bytes: Arc::from(b"a\n1\n".as_slice()),
            diagnostic_label: "data/other.csv".to_string(),
        },
    )]));
    let err = ScenarioRunner::new_with_options(
        spec.clone(),
        eff.clone(),
        None,
        crate::safety::Redactor::new(),
        TransportConfig::default(),
        Arc::clone(&dns),
        16,
        unknown_opts,
    )
    .await;
    assert!(err.is_err());

    // Present entry constructs runner cleanly from sentinel path.
    let ok_opts = RunnerOptions::default().with_preloaded_feeder_bytes(BTreeMap::from([(
        "users".to_string(),
        PreloadedFeederBytes {
            format: FeederFormat::Csv,
            bytes: Arc::from(b"a\n1\n".as_slice()),
            diagnostic_label: "data/users.csv".to_string(),
        },
    )]));
    assert!(
        ScenarioRunner::new_with_options(
            spec,
            eff,
            None,
            crate::safety::Redactor::new(),
            TransportConfig::default(),
            dns,
            16,
            ok_opts
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn edge_cases_empty_no_trailing_newline_crlf_and_invalid_utf8() {
    assert!(
        validate_and_index_feeder_bytes(Path::new("empty.csv"), FeederFormat::Csv, b"").is_err()
    );
    let empty_jsonl = Feeder::open_bytes_with_options(
        "ej",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Shared,
            OnExhausted::Stop,
            &[],
        ),
        PreloadedFeederBytes {
            format: FeederFormat::Jsonl,
            bytes: Arc::from(b"".as_slice()),
            diagnostic_label: "data/empty.jsonl".to_string(),
        },
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        empty_jsonl.next_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    let crlf_no_eof_nl = Feeder::open_bytes_with_options(
        "crlf",
        cfg(
            "<preloaded:feeder_bytes>",
            FeederMode::Unique,
            OnExhausted::Stop,
            &[],
        ),
        PreloadedFeederBytes {
            format: FeederFormat::Csv,
            bytes: Arc::from(b"k,v\r\nonly,1".as_slice()),
            diagnostic_label: "data/crlf.csv".to_string(),
        },
        FeederOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        crlf_no_eof_nl.next_row(0).await.unwrap(),
        FeederOutcome::Row(r) if r.get("k") == Some("only") && r.get("v") == Some("1")
    ));
    assert_eq!(
        crlf_no_eof_nl.next_row(0).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    assert!(
        validate_and_index_feeder_bytes(
            Path::new("utf8.csv"),
            FeederFormat::Csv,
            &[b'k', b'\n', 0xff, 0xfe]
        )
        .is_err()
    );
}
