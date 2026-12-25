use super::*;

#[test]
fn llm_cost_pointers_coerce_to_numbers() {
    assert_eq!(
        coercion_kind_for_pointer("/safety/max_estimated_cost_usd"),
        ScalarCoercionKind::Number
    );
    for field in [
        "input_per_1m",
        "output_per_1m",
        "cached_per_1m",
        "reasoning_per_1m",
    ] {
        assert_eq!(
            coercion_kind_for_pointer(&format!("/pricing/test-model/{field}")),
            ScalarCoercionKind::Number,
            "{field}"
        );
    }
    assert_eq!(
        coercion_kind_for_pointer("/pricing/test-model/bogus"),
        ScalarCoercionKind::StringOnly
    );
}

#[test]
fn v04_pointers_resolve_expected_coercion_kinds_and_preserve_header_keys() {
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/prometheus_remote_write/timeout"),
        ScalarCoercionKind::Duration
    );
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/prometheus_remote_write/interval"),
        ScalarCoercionKind::Duration
    );
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/otlp/timeout"),
        ScalarCoercionKind::Duration
    );
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/otlp/interval"),
        ScalarCoercionKind::Duration
    );
    assert_eq!(
        coercion_kind_for_pointer("/hooks/max_operations"),
        ScalarCoercionKind::Integer
    );
    assert_eq!(
        coercion_kind_for_pointer("/grpc/reflection"),
        ScalarCoercionKind::Boolean
    );

    for prefix in [
        "/scenarios/0/steps/0",
        "/setup/0",
        "/teardown/0",
        "/auth/step",
    ] {
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/hooks/max_operations")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/grpc/calls_per_connection")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/ws/frames")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/ws/ping_interval")),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/ws/send_interval")),
            ScalarCoercionKind::Duration
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/sse/max_events")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/sse/collect_events")),
            ScalarCoercionKind::Boolean
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/checks/0/grpc_status")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/checks/0/min_events")),
            ScalarCoercionKind::Integer
        );
        assert_eq!(
            coercion_kind_for_pointer(&format!("{prefix}/checks/0/max_events")),
            ScalarCoercionKind::Integer
        );
    }

    // Map keys named like typed sibling fields must stay StringOnly.
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/prometheus_remote_write/headers/timeout"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/telemetry/otlp/headers/interval"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/scenarios/0/steps/0/grpc/metadata/calls_per_connection"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/scenarios/0/steps/0/ws/headers/ping_interval"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/scenarios/0/steps/0/sse/headers/max_events"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/scenarios/0/steps/0/sse/headers/collect_events"),
        ScalarCoercionKind::StringOnly
    );
}

#[test]
fn resolve_and_coerce_rejects_invalid_v04_scalars_without_echoing_secrets() {
    let doc = serde_json::json!({
        "grpc": { "reflection": "${GRPC_REFL}" },
        "telemetry": {
            "otlp": {
                "endpoint": "https://otel.example.com/v1/metrics",
                "timeout": "${OTLP_TIMEOUT}"
            }
        }
    });
    let spans = HashMap::new();
    let bad_bool = HashMap::from([
        ("GRPC_REFL".to_string(), "yes-secret-flag".to_string()),
        ("OTLP_TIMEOUT".to_string(), "10s".to_string()),
    ]);
    let err = resolve_and_coerce(&doc, &spans, &bad_bool, EnvOptions::default())
        .expect_err("non-boolean reflection env must fail");
    let rendered = format!("{err:?}");
    assert!(!rendered.contains("yes-secret-flag"));

    let bad_dur = HashMap::from([
        ("GRPC_REFL".to_string(), "true".to_string()),
        ("OTLP_TIMEOUT".to_string(), "invalid-secret-dur".to_string()),
    ]);
    let err2 = resolve_and_coerce(&doc, &spans, &bad_dur, EnvOptions::default())
        .expect_err("non-duration timeout env must fail");
    let rendered2 = format!("{err2:?}");
    assert!(!rendered2.contains("invalid-secret-dur"));
}

#[test]
fn replay_pointers_resolve_expected_coercion_kinds_and_redact_invalid_secrets() {
    assert_eq!(
        coercion_kind_for_pointer("/replay/speed"),
        ScalarCoercionKind::Number
    );
    assert_eq!(
        coercion_kind_for_pointer("/replay/allow_mutations"),
        ScalarCoercionKind::Boolean
    );
    assert_eq!(
        coercion_kind_for_pointer("/replay/preserve_auth"),
        ScalarCoercionKind::Boolean
    );
    assert_eq!(
        coercion_kind_for_pointer("/replay/replay_recorded_hosts"),
        ScalarCoercionKind::Boolean
    );
    assert_eq!(
        coercion_kind_for_pointer("/replay/source"),
        ScalarCoercionKind::StringOnly
    );
    assert_eq!(
        coercion_kind_for_pointer("/replay/format"),
        ScalarCoercionKind::StringOnly
    );

    let doc = serde_json::json!({
        "replay": {
            "source": "./trace.har",
            "speed": "${REPLAY_SPEED}",
            "allow_mutations": "${ALLOW_MUT}",
            "preserve_auth": "${PRESERVE_AUTH}",
            "replay_recorded_hosts": "${REPLAY_HOSTS}"
        }
    });
    let spans = HashMap::new();

    let valid = HashMap::from([
        ("REPLAY_SPEED".to_string(), "2.5".to_string()),
        ("ALLOW_MUT".to_string(), "true".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "true".to_string()),
    ]);
    let coerced = resolve_and_coerce(&doc, &spans, &valid, EnvOptions::default())
        .expect("valid replay env scalars must coerce");
    assert_eq!(coerced.value["replay"]["speed"], serde_json::json!(2.5));
    assert_eq!(
        coerced.value["replay"]["allow_mutations"],
        serde_json::json!(true)
    );
    assert_eq!(
        coerced.value["replay"]["preserve_auth"],
        serde_json::json!(false)
    );
    assert_eq!(
        coerced.value["replay"]["replay_recorded_hosts"],
        serde_json::json!(true)
    );

    let bad_speed = HashMap::from([
        ("REPLAY_SPEED".to_string(), "bad-speed-secret".to_string()),
        ("ALLOW_MUT".to_string(), "false".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "false".to_string()),
    ]);
    let err = resolve_and_coerce(&doc, &spans, &bad_speed, EnvOptions::default())
        .expect_err("non-numeric replay.speed env must fail");
    assert!(!format!("{err:?}").contains("bad-speed-secret"));

    let non_finite_speed = HashMap::from([
        ("REPLAY_SPEED".to_string(), "NaN".to_string()),
        ("ALLOW_MUT".to_string(), "false".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "false".to_string()),
    ]);
    assert!(resolve_and_coerce(&doc, &spans, &non_finite_speed, EnvOptions::default()).is_err());

    let bad_bool = HashMap::from([
        ("REPLAY_SPEED".to_string(), "1.0".to_string()),
        ("ALLOW_MUT".to_string(), "yes-bool-secret".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "false".to_string()),
    ]);
    let err2 = resolve_and_coerce(&doc, &spans, &bad_bool, EnvOptions::default())
        .expect_err("non-boolean replay.allow_mutations env must fail");
    assert!(!format!("{err2:?}").contains("yes-bool-secret"));
}
