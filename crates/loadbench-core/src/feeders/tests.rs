use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(not(feature = "object-store"))]
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::config::{FeederConfig, FeederMode, OnExhausted};

use super::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFeederFile {
    path: PathBuf,
}

impl TempFeederFile {
    fn new(ext: &str, contents: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "loadbench_feeder_test_{}_{}.{}",
            std::process::id(),
            seq,
            ext
        ));
        std::fs::write(&path, contents).expect("write temp feeder file");
        Self { path }
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempFeederFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn ten_row_csv() -> String {
    let mut s = String::from("id,email,ssn,api_key\n");
    for i in 0..10 {
        s.push_str(&format!(
            "{i},user{i}@example.com,000-00-{i:04},key_secret_{i:04}\n"
        ));
    }
    s
}

#[tokio::test]
async fn unique_mode_delivers_each_row_once_and_honors_stop_vs_error() {
    let csv_file = TempFeederFile::new("csv", &ten_row_csv());

    // 1. on_exhausted: stop -> 12 iterations across 4 VUs delivers 10 unique rows, then ExhaustedStop (exit 0)
    let feeder_stop = Arc::new(
        Feeder::open(
            "users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open unique stop feeder"),
    );

    let mut handles = Vec::new();
    for vu in 0..4 {
        let feeder = Arc::clone(&feeder_stop);
        handles.push(tokio::spawn(async move {
            let mut outcomes = Vec::new();
            for _ in 0..3 {
                outcomes.push(feeder.next_row(vu).await.expect("next_row"));
            }
            outcomes
        }));
    }

    let mut seen_ids = BTreeSet::new();
    let mut stop_count = 0usize;
    for h in handles {
        for outcome in h.await.expect("join") {
            match outcome {
                FeederOutcome::Row(row) => {
                    let id = row.get("id").expect("id").to_string();
                    assert!(
                        seen_ids.insert(id),
                        "duplicate row delivered in unique mode"
                    );
                }
                FeederOutcome::ExhaustedStop => {
                    assert_eq!(outcome.exit_code(), Some(0));
                    stop_count += 1;
                }
                FeederOutcome::ExhaustedError => panic!("unexpected ExhaustedError"),
            }
        }
    }
    assert_eq!(seen_ids.len(), 10);
    assert_eq!(stop_count, 2);

    // 2. on_exhausted: error -> 12 iterations across 4 VUs delivers 10 unique rows, then ExhaustedError (exit 1)
    let feeder_err = Arc::new(
        Feeder::open(
            "users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Error,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open unique error feeder"),
    );

    let mut handles = Vec::new();
    for vu in 0..4 {
        let feeder = Arc::clone(&feeder_err);
        handles.push(tokio::spawn(async move {
            let mut outcomes = Vec::new();
            for _ in 0..3 {
                outcomes.push(feeder.next_row(vu).await.expect("next_row"));
            }
            outcomes
        }));
    }

    let mut seen_ids = BTreeSet::new();
    let mut err_count = 0usize;
    for h in handles {
        for outcome in h.await.expect("join") {
            match outcome {
                FeederOutcome::Row(row) => {
                    let id = row.get("id").expect("id").to_string();
                    assert!(
                        seen_ids.insert(id),
                        "duplicate row delivered in unique mode"
                    );
                }
                FeederOutcome::ExhaustedError => {
                    assert_eq!(outcome.exit_code(), Some(1));
                    err_count += 1;
                }
                FeederOutcome::ExhaustedStop => panic!("unexpected ExhaustedStop"),
            }
        }
    }
    assert_eq!(seen_ids.len(), 10);
    assert_eq!(err_count, 2);
}

#[tokio::test]
async fn shared_mode_cycles_round_robin_and_unique_wrap_wraps() {
    let csv_file = TempFeederFile::new("csv", "id,name\n0,a\n1,b\n2,c\n");

    let shared = Feeder::open(
        "items",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::Shared,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open shared");

    let mut ids = Vec::new();
    for i in 0..7 {
        match shared.next_row(i % 2).await.expect("next") {
            FeederOutcome::Row(r) => ids.push(r.get("id").unwrap().to_string()),
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(ids, vec!["0", "1", "2", "0", "1", "2", "0"]);

    let unique_wrap = Feeder::open(
        "items_wrap",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Wrap,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open unique wrap");

    let mut wrap_ids = Vec::new();
    for i in 0..5 {
        match unique_wrap.next_row(i).await.expect("next") {
            FeederOutcome::Row(r) => wrap_ids.push(r.get("id").unwrap().to_string()),
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(wrap_ids, vec!["0", "1", "2", "0", "1"]);
}

#[tokio::test]
async fn per_vu_maps_vu_to_row_and_handles_exhaustion() {
    let csv_file = TempFeederFile::new("csv", "id,name\n0,alice\n1,bob\n");

    let per_vu_stop = Feeder::open(
        "users",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open per_vu");

    assert_eq!(per_vu_stop.row_count(), Some(2));
    match per_vu_stop.next_row(0).await.unwrap() {
        FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("alice")),
        other => panic!("unexpected {other:?}"),
    }
    match per_vu_stop.next_row(1).await.unwrap() {
        FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("bob")),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        per_vu_stop.next_row(2).await.unwrap(),
        FeederOutcome::ExhaustedStop
    );

    let per_vu_wrap = Feeder::open(
        "users_wrap",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Wrap,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open per_vu wrap");
    match per_vu_wrap.next_row(3).await.unwrap() {
        FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("bob")),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn random_and_zipf_build_offset_index_and_serve_valid_rows() {
    let csv_file = TempFeederFile::new("csv", &ten_row_csv());

    let random_feeder = Feeder::open(
        "rand_users",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::Random,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open random");

    assert_eq!(random_feeder.row_offsets().map(<[u64]>::len), Some(10));
    for _ in 0..20 {
        match random_feeder.next_row(0).await.unwrap() {
            FeederOutcome::Row(r) => {
                let id: usize = r.get("id").unwrap().parse().unwrap();
                assert!(id < 10);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    let zipf_feeder = Feeder::open(
        "zipf_users",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::Zipf,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open zipf");

    assert_eq!(zipf_feeder.row_offsets().map(<[u64]>::len), Some(10));
    let mut counts: HashMap<String, usize> = HashMap::new();
    for _ in 0..200 {
        match zipf_feeder.next_row(0).await.unwrap() {
            FeederOutcome::Row(r) => {
                *counts.entry(r.get("id").unwrap().to_string()).or_default() += 1;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // Rank 0 ("0") should be sampled significantly more often than rank 9 ("9").
    assert!(
        counts.get("0").copied().unwrap_or(0) > counts.get("9").copied().unwrap_or(0),
        "expected Zipf head '0' to outnumber tail '9': {counts:?}"
    );
}

#[tokio::test]
async fn jsonl_feeder_supports_indexed_and_streaming_modes() {
    let jsonl = concat!(
        "{\"id\":1,\"user\":\"alice\",\"role\":\"admin\"}\n",
        "\n",
        "{\"id\":2,\"user\":\"bob\",\"role\":\"member\"}\n",
        "{\"id\":3,\"user\":\"carol\",\"role\":\"guest\"}\n"
    );
    let jsonl_file = TempFeederFile::new("jsonl", jsonl);

    let indexed = Feeder::open(
        "events",
        FeederConfig {
            path: jsonl_file.path_str(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open jsonl indexed");

    assert_eq!(indexed.row_count(), Some(3));
    match indexed.next_row(1).await.unwrap() {
        FeederOutcome::Row(r) => {
            assert_eq!(r.get("id"), Some("2"));
            assert_eq!(r.get("user"), Some("bob"));
        }
        other => panic!("unexpected {other:?}"),
    }

    let stream = Feeder::open(
        "events_stream",
        FeederConfig {
            path: jsonl_file.path_str(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        },
    )
    .await
    .expect("open jsonl unique");

    let mut users = Vec::new();
    while let FeederOutcome::Row(r) = stream.next_row(0).await.unwrap() {
        users.push(r.get("user").unwrap().to_string());
    }
    assert_eq!(users, vec!["alice", "bob", "carol"]);
}

#[tokio::test]
async fn sensitive_columns_extracts_taint_values_for_redaction() {
    let csv_file = TempFeederFile::new("csv", &ten_row_csv());
    let feeder = Feeder::open(
        "users",
        FeederConfig {
            path: csv_file.path_str(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec!["ssn".to_string(), "api_key".to_string()],
            object_store: None,
        },
    )
    .await
    .expect("open feeder");

    let FeederOutcome::Row(row) = feeder.next_row(0).await.unwrap() else {
        panic!("expected row");
    };

    assert_eq!(
        row.sensitive_values(),
        &["000-00-0000".to_string(), "key_secret_0000".to_string()]
    );

    // Simulate ephemeral taint scrubbing on an error report using extracted values.
    let mut report = format!(
        "request failed for email={} ssn={} key={}",
        row.get("email").unwrap(),
        row.get("ssn").unwrap(),
        row.get("api_key").unwrap()
    );
    for taint in row.sensitive_values() {
        report = report.replace(taint, "[REDACTED]");
    }
    assert!(report.contains("user0@example.com"));
    assert!(!report.contains("000-00-0000"));
    assert!(!report.contains("key_secret_0000"));
    assert_eq!(
        report,
        "request failed for email=user0@example.com ssn=[REDACTED] key=[REDACTED]"
    );
}

#[test]
fn template_compiler_and_generators_render_correctly() {
    let tpl = CompiledTemplate::compile(
        "email={{users.email}}&id={{uuid()}}&gen={{email()}}&n={{int(10, 20)}}&ts={{timestamp()}}&role={{choice([\"admin\", \"user\"])}}",
    )
    .expect("compile template");

    assert!(!tpl.is_static());
    assert_eq!(tpl.referenced_variables(), vec!["users.email"]);

    let mut ctx = TemplateContext::new();
    let mut row = BTreeMap::new();
    row.insert("email".to_string(), "alice@example.com".to_string());
    ctx.insert_feeder_row("users", &row);

    let mut rng = StdRng::seed_from_u64(42);
    let rendered = tpl
        .render_with_rng(|k| ctx.get(k), &mut rng)
        .expect("render template");

    assert!(rendered.starts_with("email=alice@example.com&id="));
    let parts: HashMap<&str, &str> = rendered
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();
    assert!(uuid::Uuid::parse_str(parts["id"]).is_ok());
    assert!(parts["gen"].contains('@'));
    let n: i64 = parts["n"].parse().expect("int");
    assert!((10..=20).contains(&n));
    let ts: u64 = parts["ts"].parse().expect("timestamp");
    assert!(ts > 1_700_000_000);
    assert!(parts["role"] == "admin" || parts["role"] == "user");
}

#[test]
fn email_generator_is_rfc2606_safe_and_deterministic_with_rng() {
    let tpl = CompiledTemplate::compile("{{email()}}").expect("compile email template");
    let mut rng_a = StdRng::seed_from_u64(42);
    let mut rng_b = StdRng::seed_from_u64(42);

    let first = tpl
        .render_with_rng(|_| None, &mut rng_a)
        .expect("render first");
    let replay = tpl
        .render_with_rng(|_| None, &mut rng_b)
        .expect("render replay");
    let second = tpl
        .render_with_rng(|_| None, &mut rng_a)
        .expect("render second");

    assert_eq!(first, replay);
    assert_ne!(first, second);
    for addr in [&first, &second] {
        let (local, domain) = addr.split_once('@').expect("contains @");
        let hex = local.strip_prefix("user-").expect("user- prefix");
        assert_eq!(hex.len(), 16);
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(matches!(
            domain,
            "example.com" | "example.org" | "example.net"
        ));
    }
}

#[test]
fn template_compiler_rejects_invalid_syntax_and_args() {
    assert!(matches!(
        CompiledTemplate::compile("hello {{unclosed"),
        Err(TemplateError::UnclosedPlaceholder { .. })
    ));
    assert!(matches!(
        CompiledTemplate::compile("hello {{}}"),
        Err(TemplateError::EmptyPlaceholder { .. })
    ));
    assert!(matches!(
        CompiledTemplate::compile("{{unknown()}}"),
        Err(TemplateError::UnknownGenerator { .. })
    ));
    assert!(matches!(
        CompiledTemplate::compile("{{int(20, 10)}}"),
        Err(TemplateError::InvalidGeneratorArgs { .. })
    ));
    assert!(matches!(
        CompiledTemplate::compile("{{choice([])}}"),
        Err(TemplateError::InvalidGeneratorArgs { .. })
    ));
}

#[tokio::test]
async fn local_unique_shards_are_disjoint_and_cover_all_rows() {
    let csv_file = TempFeederFile::new("csv", &ten_row_csv());
    let config = |mode| FeederConfig {
        path: csv_file.path_str(),
        mode,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: vec!["api_key".to_string()],
        object_store: None,
    };
    // The coordinator plans from the same offset index the workers build.
    let full = Feeder::open("users", config(FeederMode::PerVu))
        .await
        .expect("open full feeder");
    let offsets = full.row_offsets().expect("indexed").to_vec();
    let file_len = std::fs::metadata(&csv_file.path).unwrap().len();
    let plan = FeederShardPlan::plan_offsets(&offsets, file_len, FeederMode::Unique, 3, 0, &[], 1)
        .expect("plan");

    let mut seen = BTreeSet::new();
    for shard in &plan.shards {
        let feeder = Feeder::open_shard(
            "users",
            config(FeederMode::Unique),
            *shard,
            FeederOptions::default(),
        )
        .await
        .expect("open shard");
        assert_eq!(feeder.shard(), Some(shard));
        loop {
            match feeder.next_row(0).await.expect("next_row") {
                FeederOutcome::Row(row) => {
                    assert!((shard.row_start..shard.row_end).contains(&row.row_index));
                    assert_eq!(row.get("id"), Some(row.row_index.to_string().as_str()));
                    assert_eq!(row.sensitive_values().len(), 1);
                    assert!(seen.insert(row.row_index), "duplicate row");
                }
                FeederOutcome::ExhaustedStop => break,
                FeederOutcome::ExhaustedError => panic!("unexpected error outcome"),
            }
        }
    }
    assert_eq!(seen, (0..10).collect::<BTreeSet<u64>>());

    // A shard whose plan does not match the worker's index is refused.
    let mut stale = plan.shards[0];
    stale.file_len += 1;
    let err = Feeder::open_shard(
        "users",
        config(FeederMode::Unique),
        stale,
        FeederOptions::default(),
    )
    .await
    .err()
    .expect("stale shard rejected");
    assert!(err.to_string().contains("planned for"), "{err}");
}

#[test]
fn is_remote_uri_classifies_schemes_consistently() {
    for uri in [
        "http://example.com/a.csv",
        "https://example.com/a.csv?sig=1#frag",
        "  S3://bucket/key.csv  ",
        "gs://bucket/key.jsonl",
        "AZ://account/container/blob.ndjson",
    ] {
        assert!(is_remote_uri(uri), "expected remote URI: {uri}");
    }
    for local in [
        "data/users.csv",
        "/tmp/users.csv",
        "file:///tmp/users.csv",
        "ftp://example.com/a.csv",
        "abfs://container@account/blob.csv",
        "",
    ] {
        assert!(!is_remote_uri(local), "expected non-remote path: {local}");
    }
}

#[cfg(not(feature = "object-store"))]
#[tokio::test]
async fn slim_build_rejects_remote_feeder_and_object_store_fast() {
    use crate::config::types::FeederObjectStoreConfig;

    let dummy_file = TempFeederFile::new("csv", "id\n1\n");
    let remote_cfg = FeederConfig {
        path: "s3://bucket/users.csv".to_string(),
        mode: FeederMode::Unique,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: vec![],
        object_store: None,
    };
    let https_cfg = FeederConfig {
        path: "https://example.com/users.csv".to_string(),
        mode: FeederMode::Shared,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: vec![],
        object_store: None,
    };
    let local_with_store_cfg = FeederConfig {
        path: dummy_file.path_str(),
        mode: FeederMode::Shared,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: vec![],
        object_store: Some(FeederObjectStoreConfig::default()),
    };

    for cfg in [
        remote_cfg.clone(),
        https_cfg.clone(),
        local_with_store_cfg.clone(),
    ] {
        let err = Feeder::open_with_options("u", cfg, FeederOptions::default())
            .await
            .err()
            .expect("slim build must fail fast");
        let msg = err.to_string();
        assert!(
            matches!(err, FeederError::InvalidConfig(_)),
            "expected InvalidConfig, got {err:?}"
        );
        assert!(
            msg.contains("object-store") && msg.contains("object_store"),
            "{msg}"
        );

        let std_file = File::open(&dummy_file.path).unwrap();
        let err_std = Feeder::open_std_file_with_options(
            "u",
            remote_cfg.clone(),
            std_file,
            FeederOptions::default(),
        )
        .await
        .err()
        .expect("open_std_file_with_options must fail fast");
        assert!(matches!(err_std, FeederError::InvalidConfig(_)));
        assert!(err_std.to_string().contains("object-store"));
    }

    let dummy_shard = FeederShard {
        worker_index: 0,
        worker_count: 1,
        mode: FeederMode::Unique,
        row_start: 0,
        row_end: 1,
        byte_start: 0,
        byte_end: 5,
        total_rows: 1,
        file_len: 5,
        vu_start: 0,
        seed: 0,
    };
    let err_shard = Feeder::open_shard("u", remote_cfg, dummy_shard, FeederOptions::default())
        .await
        .err()
        .expect("open_shard must fail fast");
    assert!(matches!(err_shard, FeederError::InvalidConfig(_)));
    assert!(err_shard.to_string().contains("object-store"));
}
