use super::*;

#[test]
fn ndjson_writer_emits_one_scrubbed_json_line_per_bucket() {
    let redactor = Redactor::new();
    redactor.add_global_secret("secret_bearer_token_42");

    let buckets = vec![
        TimeSeriesBucket {
            timestamp_ms: 1000,
            timestamp: "2026-11-27T23:00:01Z".to_string(),
            http_reqs: 50,
            http_req_failed: 0,
            rps: 50.0,
            p50_ms: 10.0,
            p95_ms: 22.0,
            p99_ms: 35.0,
            active_vus: 10,
            dropped_iterations: 0,
            worker_cpu_pct: Some(32.5),
            error_snippet: None,
        },
        TimeSeriesBucket {
            timestamp_ms: 2000,
            timestamp: "2026-11-27T23:00:02Z".to_string(),
            http_reqs: 48,
            http_req_failed: 2,
            rps: 48.0,
            p50_ms: 12.0,
            p95_ms: 28.0,
            p99_ms: 41.0,
            active_vus: 10,
            dropped_iterations: 1,
            worker_cpu_pct: Some(88.0),
            error_snippet: Some("auth failed: secret_bearer_token_42".to_string()),
        },
    ];

    let mut buf = Vec::new();
    write_ndjson_buckets(&mut buf, &buckets, &redactor).unwrap();
    let text = String::from_utf8(buf).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(!text.contains("secret_bearer_token_42"));
    assert!(lines[1].contains("[REDACTED]"));

    let b0: TimeSeriesBucket = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(b0.timestamp_ms, 1000);
    let b1: TimeSeriesBucket = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(b1.dropped_iterations, 1);
}
