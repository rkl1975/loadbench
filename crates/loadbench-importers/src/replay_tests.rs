use std::ops::ControlFlow;
use std::time::Duration;

use loadbench_core::util::datetime::{days_from_civil, parse_iso8601_nanos};

use super::parsers::{parse_nginx_local_nanos, parse_timestamp_str};
use super::*;

fn collect(
    input: &str,
    format: ReplayFormat,
    limits: &ReplayLimits,
) -> (Vec<ReplayEvent>, ReaderStats) {
    let mut events = Vec::new();
    let stats = read_events(input.as_bytes(), format, limits, &mut |e| {
        events.push(e);
        ControlFlow::Continue(())
    })
    .expect("read");
    (events, stats)
}

fn collect_default(input: &str, format: ReplayFormat) -> (Vec<ReplayEvent>, ReaderStats) {
    collect(input, format, &ReplayLimits::default())
}

const HAR: &str = r#"{
  "log": {
    "version": "1.2",
    "creator": {"name": "t", "version": "1"},
    "pages": [{"id": "p"}],
    "entries": [
      {"startedDateTime": "2024-01-01T00:00:00.000Z", "time": 5,
       "request": {"method": "GET", "url": "https://api.example.com/a?x=1",
         "headers": [{"name": "Accept", "value": "*/*"}, {"name": ":authority", "value": "x"},
                     {"name": "Authorization", "value": "Bearer dummy-token-for-tests"}]},
       "response": {"status": 200, "content": {"text": "ignored body"}}},
      {"startedDateTime": "2024-01-01T00:00:00.500Z",
       "request": {"method": "POST", "url": "https://api.example.com/b", "headers": [],
         "postData": {"mimeType": "application/json", "text": "{\"k\":1}"}}},
      {"startedDateTime": "2024-01-01T00:00:00.250Z",
       "request": {"method": "GET", "url": "https://api.example.com/late"}},
      {"request": {"method": "GET", "url": "https://api.example.com/no-ts"}}
    ]
  }
}"#;

#[test]
fn har_streams_entries_with_relative_offsets_and_clamps_out_of_order() {
    let (events, stats) = collect_default(HAR, ReplayFormat::Har);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].offset, Duration::ZERO);
    assert_eq!(events[0].method, "GET");
    assert_eq!(events[0].url, "https://api.example.com/a?x=1");
    assert_eq!(
        events[0].headers,
        vec![
            ("Accept".to_string(), "*/*".to_string()),
            (
                "Authorization".to_string(),
                "Bearer dummy-token-for-tests".to_string()
            )
        ]
    );
    assert_eq!(events[1].offset, Duration::from_millis(500));
    assert_eq!(events[1].body.as_deref(), Some(&b"{\"k\":1}"[..]));
    assert!(
        events[1]
            .headers
            .iter()
            .any(|(n, v)| n == "content-type" && v == "application/json")
    );
    // 250 ms entry follows the 500 ms entry: clamped, order preserved.
    assert_eq!(events[2].offset, Duration::from_millis(500));
    assert_eq!(events[2].url, "https://api.example.com/late");
    assert_eq!(stats.out_of_order, 1);
    assert_eq!(stats.skipped_invalid, 1);
    assert_eq!(stats.records_read, 4);
}

#[test]
fn har_form_params_become_replay_body_when_text_is_absent() {
    let har = r#"{
      "log": {"entries": [
        {"startedDateTime": "2024-01-01T00:00:00Z",
         "request": {"method": "POST", "url": "https://api.example.com/oauth/token", "headers": [],
           "postData": {"mimeType": "application/x-www-form-urlencoded", "params": [
             {"name": "grant_type", "value": "client_credentials"},
             {"name": "scope", "value": "read write"},
             {"name": "empty"}
           ]}}}
      ]}
    }"#;
    let (events, stats) = collect_default(har, ReplayFormat::Har);
    assert_eq!(stats.skipped_invalid, 0);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].body.as_deref(),
        Some(&b"grant_type=client_credentials&scope=read+write&empty="[..])
    );
}

#[test]
fn auto_detects_each_format() {
    assert_eq!(detect_format(HAR.as_bytes()), ReplayFormat::Har);
    assert_eq!(
        detect_format(b"  {\"resourceSpans\":[]}"),
        ReplayFormat::Otlp
    );
    assert_eq!(
        detect_format(b"{\"resource_spans\":[]}"),
        ReplayFormat::Otlp
    );
    assert_eq!(detect_format(b"{\"time\":1}\n"), ReplayFormat::Ndjson);
    assert_eq!(detect_format(b""), ReplayFormat::Ndjson);
    let (events, _) = collect_default(HAR, ReplayFormat::Auto);
    assert_eq!(events.len(), 3);
}

#[test]
fn ndjson_reads_nginx_json_fields() {
    let log = concat!(
        "{\"time_iso8601\":\"2024-05-01T10:00:00+00:00\",\"request\":\"GET /v1/items?page=2 HTTP/1.1\",",
        "\"host\":\"shop.example.com\",\"http_authorization\":\"Bearer dummy-token-for-tests\",",
        "\"http_user_agent\":\"curl/8\",\"status\":\"200\"}\n",
        "\n",
        "{\"time_iso8601\":\"2024-05-01T10:00:01.500+00:00\",\"request_method\":\"POST\",",
        "\"request_uri\":\"/v1/orders\",\"http_host\":\"shop.example.com\",\"scheme\":\"https\",",
        "\"request_body\":\"{}\"}\n",
        "not json\n",
    );
    let (events, stats) = collect_default(log, ReplayFormat::Ndjson);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].url, "http://shop.example.com/v1/items?page=2");
    assert!(events[0].headers.contains(&(
        "authorization".to_string(),
        "Bearer dummy-token-for-tests".to_string()
    )));
    assert!(
        events[0]
            .headers
            .contains(&("user-agent".to_string(), "curl/8".to_string()))
    );
    assert_eq!(events[1].method, "POST");
    assert_eq!(events[1].url, "https://shop.example.com/v1/orders");
    assert_eq!(events[1].offset, Duration::from_millis(1500));
    assert_eq!(events[1].body.as_deref(), Some(&b"{}"[..]));
    assert_eq!(stats.skipped_invalid, 1);
}

#[test]
fn ndjson_reads_envoy_json_fields_and_epoch_numbers() {
    let log = concat!(
        "{\"start_time\":\"2024-05-01T10:00:00.250Z\",\"method\":\"get\",",
        "\"path\":\"/healthz\",\"authority\":\"svc.internal\",\"x_forwarded_proto\":\"https\"}\n",
        "{\"start_time\":1714557601.75,\"method\":\"GET\",\"x_envoy_original_path\":\"/ready\"}\n",
        "{\"ts\":1714557602000,\"method\":\"DELETE\",\"path\":\"/x\"}\n",
    );
    let (events, _) = collect_default(log, ReplayFormat::Ndjson);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].method, "GET");
    assert_eq!(events[0].url, "https://svc.internal/healthz");
    // 2024-05-01T10:00:00.25Z == 1714557600.25
    assert_eq!(events[1].offset, Duration::from_millis(1500));
    assert_eq!(events[1].url, "/ready", "no host keeps origin form");
    assert_eq!(events[2].offset, Duration::from_millis(1750));
}

#[test]
fn timestamp_parsers_agree() {
    let iso = parse_iso8601_nanos("2000-10-10T13:55:36-07:00").unwrap();
    let nginx = parse_nginx_local_nanos("10/Oct/2000:13:55:36 -0700").unwrap();
    assert_eq!(iso, nginx);
    assert_eq!(iso / 1_000_000_000, 971_211_336);
    assert_eq!(parse_timestamp_str("971211336").unwrap(), iso);
    assert_eq!(parse_timestamp_str("971211336000").unwrap(), iso);
    assert_eq!(parse_timestamp_str("2000-10-10 20:55:36").unwrap(), iso);
    assert!(parse_timestamp_str("garbage").is_none());
}

#[test]
fn iso8601_fractional_nanoseconds_and_minute_offsets_are_exact() {
    let utc = parse_iso8601_nanos("2024-02-29T12:00:00.123456789Z").unwrap();
    assert_eq!(utc % 1_000_000_000, 123_456_789);
    assert_eq!(
        parse_iso8601_nanos("2024-02-29T17:30:00.123456789+05:30"),
        Some(utc)
    );
    assert_eq!(
        parse_iso8601_nanos("2024-02-29T06:30:00.123456789-05:30"),
        Some(utc)
    );
    assert_eq!(
        parse_iso8601_nanos("2024-02-29T12:00:00.123456789"),
        Some(utc),
        "an omitted offset defaults to UTC"
    );
}

#[test]
fn epoch_scales_preserve_exact_subsecond_ordering() {
    let sec = parse_timestamp_str("1714557600").unwrap();
    assert_eq!(sec, 1_714_557_600_000_000_000);

    let ms = parse_timestamp_str("1714557600123").unwrap();
    assert_eq!(ms, sec + 123_000_000);

    let us = parse_timestamp_str("1714557600123456").unwrap();
    assert_eq!(us, sec + 123_456_000);

    let ns = parse_timestamp_str("1714557600123456789").unwrap();
    assert_eq!(ns, 1_714_557_600_123_456_789);
    assert_eq!(ns - us, 789);
    assert!(parse_timestamp_str("-1").is_none());
}

#[test]
fn ndjson_preserves_nanosecond_epoch_precision_in_offsets() {
    let log = concat!(
        "{\"ts\":1714557600000000000,\"method\":\"GET\",\"path\":\"/first\"}\n",
        "{\"ts\":1714557600000000999,\"method\":\"GET\",\"path\":\"/plus-999ns\"}\n",
        "{\"ts\":1714557600000001000,\"method\":\"GET\",\"path\":\"/plus-1us\"}\n",
    );
    let (events, _) = collect_default(log, ReplayFormat::Ndjson);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].offset, Duration::ZERO);
    assert_eq!(events[1].offset, Duration::from_nanos(999));
    assert_eq!(events[2].offset, Duration::from_micros(1));
}

#[test]
fn iso8601_rejects_invalid_calendar_dates() {
    for bad in [
        "1900-02-29T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "2024-02-31T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-06-31T00:00:00Z",
        "2024-09-31T00:00:00Z",
        "2024-11-31T00:00:00Z",
    ] {
        assert_eq!(parse_iso8601_nanos(bad), None, "{bad}");
    }
    assert!(parse_iso8601_nanos("2000-02-29T00:00:00Z").is_some());
    assert!(parse_iso8601_nanos("2024-02-29T00:00:00Z").is_some());
    assert_eq!(parse_nginx_local_nanos("29/Feb/2023:00:00:00 +0000"), None);
    assert!(parse_nginx_local_nanos("29/Feb/2024:00:00:00 +0000").is_some());
}

const OTLP: &str = r#"{"resourceSpans":[{"resource":{"attributes":[]},"scopeSpans":[{"spans":[
  {"name":"GET /a","kind":2,"startTimeUnixNano":"1714557600000000000","attributes":[
    {"key":"http.request.method","value":{"stringValue":"GET"}},
    {"key":"url.scheme","value":{"stringValue":"https"}},
    {"key":"server.address","value":{"stringValue":"api.example.com"}},
    {"key":"server.port","value":{"intValue":"8443"}},
    {"key":"url.path","value":{"stringValue":"/a"}},
    {"key":"url.query","value":{"stringValue":"q=1"}},
    {"key":"http.request.header.authorization","value":{"arrayValue":{"values":[{"stringValue":"Bearer dummy-token-for-tests"}]}}}]},
  {"name":"client call","kind":3,"startTimeUnixNano":"1714557600500000000","attributes":[
    {"key":"http.request.method","value":{"stringValue":"GET"}},
    {"key":"url.full","value":{"stringValue":"https://other.example.com/"}}]},
  {"name":"db","kind":2,"startTimeUnixNano":"1714557600600000000","attributes":[]},
  {"name":"legacy","startTimeUnixNano":1714557601250000000,"attributes":[
    {"key":"http.method","value":{"stringValue":"POST"}},
    {"key":"http.url","value":{"stringValue":"https://api.example.com/legacy"}}]}
]}]}]}
{"resourceSpans":[{"scopeSpans":[{"spans":[
  {"kind":"SPAN_KIND_SERVER","startTimeUnixNano":"1714557602000000000","attributes":[
    {"key":"http.method","value":{"stringValue":"GET"}},
    {"key":"http.host","value":{"stringValue":"h.example.com"}},
    {"key":"http.target","value":{"stringValue":"/t?z=9"}}]}]}]}]}"#;

#[test]
fn otlp_reads_semantic_conventions_filters_non_server_spans_and_streams_documents() {
    let (events, stats) = collect_default(OTLP, ReplayFormat::Otlp);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].url, "https://api.example.com:8443/a?q=1");
    assert_eq!(
        events[0].headers,
        vec![(
            "authorization".to_string(),
            "Bearer dummy-token-for-tests".to_string()
        )]
    );
    assert_eq!(events[1].method, "POST");
    assert_eq!(events[1].url, "https://api.example.com/legacy");
    assert_eq!(events[1].offset, Duration::from_millis(1250));
    assert_eq!(events[2].url, "http://h.example.com/t?z=9");
    assert_eq!(events[2].offset, Duration::from_secs(2));
    assert_eq!(
        stats.filtered, 2,
        "client span and non-HTTP span are filtered"
    );
    assert_eq!(stats.skipped_invalid, 0);
}

#[test]
fn record_cap_truncates_and_sink_break_stops_early() {
    let log: String = (0..10)
        .map(|i| format!("{{\"ts\":{i},\"method\":\"GET\",\"path\":\"/{i}\"}}\n"))
        .collect();
    let limits = ReplayLimits {
        max_records: 4,
        ..ReplayLimits::default()
    };
    let (events, stats) = collect(&log, ReplayFormat::Ndjson, &limits);
    assert_eq!(events.len(), 4);
    assert!(stats.truncated);

    let mut seen = 0;
    let stats = read_events(
        log.as_bytes(),
        ReplayFormat::Ndjson,
        &ReplayLimits::default(),
        &mut |_| {
            seen += 1;
            if seen == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        },
    )
    .unwrap();
    assert_eq!(stats.events_emitted, 2);
}

#[test]
fn oversized_input_lines_and_bodies_are_guarded() {
    let limits = ReplayLimits {
        max_line_bytes: 64,
        max_body_bytes: 4,
        ..ReplayLimits::default()
    };
    let long = "x".repeat(500);
    let log = format!(
        "{{\"ts\":1,\"method\":\"GET\",\"path\":\"/{long}\"}}\n{{\"ts\":2,\"method\":\"POST\",\"path\":\"/ok\",\"body\":\"0123456789\"}}\n"
    );
    let (events, stats) = collect(&log, ReplayFormat::Ndjson, &limits);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].url, "/ok");
    assert!(events[0].body.is_none());
    assert_eq!(stats.skipped_invalid, 1);
    assert_eq!(stats.bodies_dropped, 1);

    let tiny = ReplayLimits {
        max_input_bytes: 32,
        ..ReplayLimits::default()
    };
    let err = read_events(HAR.as_bytes(), ReplayFormat::Har, &tiny, &mut |_| {
        ControlFlow::Continue(())
    })
    .expect_err("must refuse");
    assert!(
        matches!(err, ReplayReadError::InputTooLarge { max_bytes: 32 }),
        "{err}"
    );
}

#[test]
fn malformed_har_is_a_parse_error() {
    let err = read_events(
        &b"{\"log\": {\"entries\": [ {"[..],
        ReplayFormat::Har,
        &ReplayLimits::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .expect_err("truncated document");
    assert!(matches!(err, ReplayReadError::Parse { .. }), "{err}");
}

#[test]
fn nginx_year_bounds_and_days_from_civil_guard_overflow() {
    assert_eq!(
        parse_nginx_local_nanos("10/Oct/99999999999999999:13:55:36 +0000"),
        None
    );
    assert_eq!(parse_nginx_local_nanos("10/Oct/1899:13:55:36 +0000"), None);
    assert_eq!(parse_nginx_local_nanos("10/Oct/10000:13:55:36 +0000"), None);
    assert!(parse_nginx_local_nanos("10/Oct/1900:13:55:36 +0000").is_some());
    assert!(parse_nginx_local_nanos("10/Oct/9999:13:55:36 +0000").is_some());
    assert_eq!(days_from_civil(i64::MAX, 1, 1), None);
    assert_eq!(days_from_civil(i64::MIN, 1, 1), None);
}

#[test]
fn iso8601_preserves_leap_second_relaxed_offsets_and_pre_epoch_i128() {
    let base = parse_iso8601_nanos("2016-12-31T23:59:59Z").unwrap();
    assert_eq!(
        parse_iso8601_nanos("2016-12-31T23:59:60Z"),
        Some(base + 1_000_000_000)
    );
    assert_eq!(parse_iso8601_nanos("2017-01-01T01:59:59+02"), Some(base));
    assert_eq!(parse_iso8601_nanos("2016-12-31T18:29:59-0530"), Some(base));
    assert_eq!(parse_iso8601_nanos("2016-12-31T23:59:59"), Some(base));
    assert_eq!(
        parse_iso8601_nanos("1969-12-31T23:59:59Z"),
        Some(-1_000_000_000)
    );
}
