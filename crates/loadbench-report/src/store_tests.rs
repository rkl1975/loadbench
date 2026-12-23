use super::*;
use crate::{EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary};
use std::collections::BTreeMap;

fn temp_store_dir(label: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "lb_store_test_{label}_{}_{seq}",
        std::process::id()
    ))
}

fn sample_report(run_id: &str, ts: &str, target: &str, rps: f64, p95: f64) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: run_id.to_string(),
        timestamp: ts.to_string(),
        target: target.to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 1000,
            http_req_failed: 2,
            error_rate: 0.002,
            rps,
            iterations_total: 1000,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples: 1000,
                min: 1.5,
                mean: 14.0,
                p50: 10.0,
                p90: 32.0,
                p95,
                p99: p95 * 1.4,
                max: 90.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: Vec::new(),
        errors: Vec::new(),
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

#[test]
fn upsert_tag_pin_and_reload_persistence() {
    let dir = temp_store_dir("persist");
    let redactor = Redactor::new();

    {
        let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
        assert!(store.list_runs().is_empty());

        let r1 = sample_report(
            "run-1",
            "2026-11-27T10:00:00Z",
            "https://api.example.com/v1",
            300.0,
            25.0,
        );
        let r2 = sample_report(
            "run-2",
            "2026-11-27T11:00:00Z",
            "https://api.example.com/v2",
            450.0,
            19.0,
        );
        store.upsert_run(&r1, &redactor).unwrap();
        store.upsert_run(&r2, &redactor).unwrap();

        let tagged = store
            .tag_run(
                "run-1",
                vec![
                    " baseline ".to_string(),
                    "smoke".to_string(),
                    "baseline".to_string(),
                    "".to_string(),
                ],
            )
            .unwrap();
        assert_eq!(tagged.tags, vec!["baseline", "smoke"]);

        let pinned = store.pin_baseline("run-1").unwrap();
        assert_eq!(pinned.run_id, "run-1");
        assert!(dir.join(HISTORY_INDEX_FILE).is_file());
        assert!(dir.join("run-1.json").is_file());
        assert!(dir.join("run-2.json").is_file());
    }

    // Reload from disk in a fresh store instance
    let reloaded = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(reloaded.list_runs().len(), 2);
    assert_eq!(
        reloaded.get_pinned_baseline().map(|b| b.run_id.as_str()),
        Some("run-1")
    );
    assert_eq!(reloaded.list_runs()[0].tags, vec!["baseline", "smoke"]);

    let loaded_report = reloaded.load_report("run-2", &redactor).unwrap();
    assert_eq!(loaded_report.run_id, "run-2");
    assert_eq!(loaded_report.summary.rps, 450.0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn query_trends_filters_by_target_and_tag() {
    let dir = temp_store_dir("trends");
    let redactor = Redactor::new();

    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
    store
        .upsert_run(
            &sample_report(
                "run-a",
                "2026-11-27T09:00:00Z",
                "https://svc-a.example.com",
                100.0,
                30.0,
            ),
            &redactor,
        )
        .unwrap();
    store
        .upsert_run(
            &sample_report(
                "run-b",
                "2026-11-27T10:00:00Z",
                "https://svc-b.example.com",
                200.0,
                22.0,
            ),
            &redactor,
        )
        .unwrap();
    store
        .upsert_run(
            &sample_report(
                "run-c",
                "2026-11-27T11:00:00Z",
                "https://svc-a.example.com",
                250.0,
                18.0,
            ),
            &redactor,
        )
        .unwrap();

    store.tag_run("run-a", vec!["nightly".to_string()]).unwrap();
    store
        .tag_run("run-b", vec!["nightly".to_string(), "canary".to_string()])
        .unwrap();
    store.tag_run("run-c", vec!["release".to_string()]).unwrap();
    store.pin_baseline("run-a").unwrap();

    let all = store.query_trends(&TrendQuery::default());
    assert_eq!(all.len(), 3);
    assert!(all[0].is_baseline);
    assert!(!all[1].is_baseline);

    let svc_a = store.query_trends(&TrendQuery {
        target: Some("https://svc-a.example.com".to_string()),
        tag: None,
    });
    assert_eq!(svc_a.len(), 2);
    assert_eq!(svc_a[0].run_id, "run-a");
    assert_eq!(svc_a[1].run_id, "run-c");

    let nightly = store.query_trends(&TrendQuery {
        target: None,
        tag: Some("nightly".to_string()),
    });
    assert_eq!(nightly.len(), 2);
    assert_eq!(nightly[0].run_id, "run-a");
    assert_eq!(nightly[1].run_id, "run-b");

    let both = store.query_trends(&TrendQuery {
        target: Some("https://svc-a.example.com".to_string()),
        tag: Some("release".to_string()),
    });
    assert_eq!(both.len(), 1);
    assert_eq!(both[0].run_id, "run-c");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_run_and_invalid_run_id_errors() {
    let dir = temp_store_dir("errors");
    let redactor = Redactor::new();
    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();

    assert!(matches!(
        store.tag_run("missing", vec!["x".to_string()]),
        Err(ReportError::RunNotFound(_))
    ));
    assert!(matches!(
        store.pin_baseline("missing"),
        Err(ReportError::RunNotFound(_))
    ));

    let bad_report = sample_report(
        "../escape",
        "2026-11-27T10:00:00Z",
        "https://api.example.com",
        100.0,
        20.0,
    );
    assert!(matches!(
        store.upsert_run(&bad_report, &redactor),
        Err(ReportError::InvalidRunId(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discovers_preexisting_run_report_files_in_dir() {
    let dir = temp_store_dir("discover");
    std::fs::create_dir_all(&dir).unwrap();
    let redactor = Redactor::new();

    let r1 = sample_report(
        "legacy-1",
        "2026-11-27T08:00:00Z",
        "https://legacy.example.com",
        180.0,
        30.0,
    );
    std::fs::write(
        dir.join("legacy1.json"),
        r1.to_json_string(&redactor).unwrap(),
    )
    .unwrap();

    let store = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(store.list_runs().len(), 1);
    assert_eq!(store.list_runs()[0].run_id, "legacy-1");
    assert!(dir.join(HISTORY_INDEX_FILE).is_file());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_run_id_rejects_reserved_hidden_whitespace_and_control_chars() {
    let dir = temp_store_dir("validate_id");
    let redactor = Redactor::new();
    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();

    for invalid in [
        "",
        "   ",
        " lead",
        "trail ",
        ".",
        "..",
        ".hidden",
        "history-index",
        "HISTORY-INDEX",
        "History-Index",
        "a/b",
        "a\\b",
        "foo..bar",
        "bad\0id",
        "bad\nid",
        "bad\rid",
        "bad\x1bid",
    ] {
        assert!(
            validate_run_id(invalid).is_err(),
            "expected validate_run_id to reject {invalid:?}"
        );
        let r = sample_report(
            invalid,
            "2026-11-27T10:00:00Z",
            "https://api.example.com",
            100.0,
            20.0,
        );
        assert!(
            matches!(
                store.upsert_run(&r, &redactor),
                Err(ReportError::InvalidRunId(_))
            ),
            "expected upsert_run to reject {invalid:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_rejects_non_directory_runs_dir_and_non_file_index() {
    let dir = temp_store_dir("bad_paths");
    std::fs::create_dir_all(&dir).unwrap();
    let file_as_dir = dir.join("not-a-dir");
    std::fs::write(&file_as_dir, "plain file").unwrap();
    let redactor = Redactor::new();

    assert!(matches!(
        RunHistoryStore::open(&file_as_dir, &redactor),
        Err(ReportError::Io(_))
    ));

    let dir_with_bad_index = dir.join("runs_dir");
    std::fs::create_dir_all(dir_with_bad_index.join(HISTORY_INDEX_FILE)).unwrap();
    assert!(matches!(
        RunHistoryStore::open(&dir_with_bad_index, &redactor),
        Err(ReportError::Io(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_dir_skips_invalid_run_ids_and_is_idempotent_on_duplicate_run_ids() {
    let dir = temp_store_dir("sync_idempotent");
    std::fs::create_dir_all(&dir).unwrap();
    let redactor = Redactor::new();

    // Write invalid run_ids on disk; sync_dir must skip them.
    for (fname, rid) in [
        ("bad_index.json", "history-index"),
        ("bad_dot.json", ".hidden-run"),
        ("bad_ctrl.json", "bad\nid"),
        ("bad_empty.json", ""),
    ] {
        let r = sample_report(
            rid,
            "2026-11-27T07:00:00Z",
            "https://api.example.com",
            100.0,
            15.0,
        );
        std::fs::write(dir.join(fname), r.to_json_string(&redactor).unwrap()).unwrap();
    }

    // Write two non-canonical files sharing the same valid run_id.
    let dup_a = sample_report(
        "dup-1",
        "2026-11-27T08:00:00Z",
        "https://api.example.com",
        110.0,
        20.0,
    );
    let dup_b = sample_report(
        "dup-1",
        "2026-11-27T08:00:00Z",
        "https://api.example.com",
        220.0,
        25.0,
    );
    std::fs::write(dir.join("a.json"), dup_a.to_json_string(&redactor).unwrap()).unwrap();
    std::fs::write(dir.join("b.json"), dup_b.to_json_string(&redactor).unwrap()).unwrap();

    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(store.list_runs().len(), 1);
    assert_eq!(store.list_runs()[0].run_id, "dup-1");
    assert_eq!(store.list_runs()[0].file, "a.json");

    // Second sync_dir must be completely idempotent (returns Ok(false)).
    assert!(!store.sync_dir(&redactor).unwrap());
    assert_eq!(store.list_runs().len(), 1);
    assert_eq!(store.list_runs()[0].file, "a.json");

    // Adding canonical `{run_id}.json` should upgrade the entry while preserving tags,
    // and a subsequent sync_dir must again return Ok(false).
    store.tag_run("dup-1", vec!["canary".to_string()]).unwrap();
    let canonical = sample_report(
        "dup-1",
        "2026-11-27T08:00:00Z",
        "https://api.example.com",
        330.0,
        12.0,
    );
    std::fs::write(
        dir.join("dup-1.json"),
        canonical.to_json_string(&redactor).unwrap(),
    )
    .unwrap();

    assert!(store.sync_dir(&redactor).unwrap());
    assert_eq!(store.list_runs().len(), 1);
    assert_eq!(store.list_runs()[0].file, "dup-1.json");
    assert_eq!(store.list_runs()[0].tags, vec!["canary"]);
    assert!(!store.sync_dir(&redactor).unwrap());

    // Pre-existing unsafe / duplicate entries in history-index.json are cleaned & deduped.
    let mut raw_index = HistoryIndex {
        schema_version: SCHEMA_VERSION.to_string(),
        pinned_baseline: Some("history-index".to_string()),
        runs: vec![
            RunIndexEntry::from_report(&dup_a, "../escape.json".to_string(), vec![]),
            RunIndexEntry::from_report(&dup_a, "a.json".to_string(), vec!["keep".to_string()]),
            RunIndexEntry::from_report(&canonical, "dup-1.json".to_string(), vec![]),
        ],
    };
    raw_index.runs[0].run_id = "history-index".to_string();
    std::fs::write(
        dir.join(HISTORY_INDEX_FILE),
        serde_json::to_string_pretty(&raw_index).unwrap(),
    )
    .unwrap();

    let mut cleaned = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(cleaned.list_runs().len(), 1);
    assert_eq!(cleaned.list_runs()[0].file, "dup-1.json");
    assert_eq!(cleaned.list_runs()[0].tags, vec!["keep"]);
    assert!(cleaned.pinned_baseline_id().is_none());
    assert!(!cleaned.sync_dir(&redactor).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_window_is_deterministic_tagged_last_n_with_run_id_tiebreak() {
    let dir = temp_store_dir("window");
    let redactor = Redactor::new();
    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
    let t = "https://api.example.com";
    // Insert out of order; two runs share a timestamp so run_id breaks the tie.
    for (id, ts, tag) in [
        ("run-e", "2026-11-27T12:00:00Z", "main"),
        ("run-b", "2026-11-27T10:00:00Z", "main"),
        ("run-d", "2026-11-27T11:00:00Z", "main"),
        ("run-c", "2026-11-27T11:00:00Z", "main"),
        ("run-a", "2026-11-27T09:00:00Z", "main"),
        ("run-x", "2026-11-27T13:00:00Z", "other"),
    ] {
        store
            .upsert_run(&sample_report(id, ts, t, 100.0, 10.0), &redactor)
            .unwrap();
        store.tag_run(id, vec![tag.to_string()]).unwrap();
    }

    let ids = |w: Vec<RunIndexEntry>| w.into_iter().map(|e| e.run_id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.baseline_window("main", 3, &[])),
        vec!["run-c", "run-d", "run-e"]
    );
    assert_eq!(
        ids(store.baseline_window("main", 3, &["run-e".to_string()])),
        vec!["run-b", "run-c", "run-d"]
    );
    assert_eq!(store.baseline_window("main", 99, &[]).len(), 5);
    assert!(store.baseline_window("missing", 3, &[]).is_empty());
    assert!(store.baseline_window("main", 0, &[]).is_empty());

    // Reopening from disk yields the identical window.
    let reopened = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(
        ids(reopened.baseline_window("main", 3, &[])),
        vec!["run-c", "run-d", "run-e"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_stores_preserve_tags_and_pinned_baseline() {
    let dir = temp_store_dir("concurrent_ab");
    let redactor = Redactor::new();

    let mut store_a = RunHistoryStore::open(&dir, &redactor).unwrap();
    let r1 = sample_report(
        "run-1",
        "2026-11-27T10:00:00Z",
        "https://api.example.com/v1",
        100.0,
        10.0,
    );
    let r2 = sample_report(
        "run-2",
        "2026-11-27T11:00:00Z",
        "https://api.example.com/v1",
        110.0,
        11.0,
    );
    store_a.upsert_run(&r1, &redactor).unwrap();
    store_a.upsert_run(&r2, &redactor).unwrap();

    let mut store_b = RunHistoryStore::open(&dir, &redactor).unwrap();
    store_b.tag_run("run-1", vec!["prod".to_string()]).unwrap();
    store_b.pin_baseline("run-1").unwrap();

    // Store A writes a new run_2 tag and syncs; Store B's run-1 tag and pinned_baseline
    // must be preserved on disk and in Store A's in-memory index.
    store_a
        .tag_run("run-2", vec!["canary".to_string()])
        .unwrap();
    assert_eq!(store_a.pinned_baseline_id(), Some("run-1"));
    assert_eq!(
        store_a
            .list_runs()
            .iter()
            .find(|r| r.run_id == "run-1")
            .unwrap()
            .tags,
        vec!["prod"]
    );
    assert_eq!(
        store_a
            .list_runs()
            .iter()
            .find(|r| r.run_id == "run-2")
            .unwrap()
            .tags,
        vec!["canary"]
    );

    // Add an unindexed report file and call sync_dir on Store A; B's pin/tags remain intact.
    let r3 = sample_report(
        "run-3",
        "2026-11-27T12:00:00Z",
        "https://api.example.com/v1",
        120.0,
        12.0,
    );
    std::fs::write(
        dir.join("run-3.json"),
        r3.to_json_string(&redactor).unwrap(),
    )
    .unwrap();
    assert!(store_a.sync_dir(&redactor).unwrap());
    assert_eq!(store_a.pinned_baseline_id(), Some("run-1"));
    assert_eq!(
        store_a
            .list_runs()
            .iter()
            .find(|r| r.run_id == "run-1")
            .unwrap()
            .tags,
        vec!["prod"]
    );

    let reopened = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(reopened.pinned_baseline_id(), Some("run-1"));
    assert_eq!(reopened.list_runs().len(), 3);
    assert_eq!(
        reopened
            .list_runs()
            .iter()
            .find(|r| r.run_id == "run-1")
            .unwrap()
            .tags,
        vec!["prod"]
    );
    assert_eq!(
        reopened
            .list_runs()
            .iter()
            .find(|r| r.run_id == "run-2")
            .unwrap()
            .tags,
        vec!["canary"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multithreaded_store_mutations_preserve_all_runs_and_tags() {
    let dir = temp_store_dir("mt_stress");
    let redactor = Redactor::new();
    std::fs::create_dir_all(&dir).unwrap();

    let threads = 4;
    let runs_per_thread = 10;
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let dir_clone = dir.clone();
        handles.push(std::thread::spawn(move || {
            let r = Redactor::new();
            let mut store = RunHistoryStore::open(&dir_clone, &r).unwrap();
            for idx in 0..runs_per_thread {
                let run_id = format!("t{tid}-r{idx:02}");
                let ts = format!("2026-11-27T10:{tid:02}:{idx:02}Z");
                let report = sample_report(&run_id, &ts, "https://api.example.com", 100.0, 10.0);
                store.upsert_run(&report, &r).unwrap();
                store.tag_run(&run_id, vec![format!("t{tid}")]).unwrap();
                if idx == 0 {
                    store.pin_baseline(&run_id).unwrap();
                }
                let _ = store.sync_dir(&r).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let final_store = RunHistoryStore::open(&dir, &redactor).unwrap();
    assert_eq!(final_store.list_runs().len(), threads * runs_per_thread);
    assert!(final_store.pinned_baseline_id().is_some());
    for tid in 0..threads {
        for idx in 0..runs_per_thread {
            let run_id = format!("t{tid}-r{idx:02}");
            let entry = final_store
                .list_runs()
                .iter()
                .find(|e| e.run_id == run_id)
                .unwrap_or_else(|| panic!("missing {run_id}"));
            assert_eq!(entry.tags, vec![format!("t{tid}")]);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_dir_1000_entries_is_linear_and_idempotent() {
    let dir = temp_store_dir("scale_1000");
    let redactor = Redactor::new();
    std::fs::create_dir_all(&dir).unwrap();

    let count = 1_050;
    for i in 0..count {
        let run_id = format!("run-{i:04}");
        let mins = i / 60;
        let secs = i % 60;
        let ts = format!("2026-11-27T{:02}:{:02}:{:02}Z", mins / 60, mins % 60, secs);
        let report = sample_report(&run_id, &ts, "https://api.example.com", 100.0, 10.0);
        let json = serde_json::to_string(&report).unwrap();
        std::fs::write(dir.join(format!("{run_id}.json")), json).unwrap();
    }

    let start = std::time::Instant::now();
    let mut store = RunHistoryStore::open(&dir, &redactor).unwrap();
    let first_elapsed = start.elapsed();
    assert_eq!(store.list_runs().len(), count);
    assert!(
        first_elapsed < std::time::Duration::from_secs(10),
        "initial sync_dir of {count} entries took too long: {first_elapsed:?}"
    );

    let second_start = std::time::Instant::now();
    let changed = store.sync_dir(&redactor).unwrap();
    let second_elapsed = second_start.elapsed();
    assert!(!changed, "second sync_dir must be idempotent");
    assert!(
        second_elapsed < std::time::Duration::from_secs(2),
        "idempotent sync_dir of {count} entries took too long: {second_elapsed:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
