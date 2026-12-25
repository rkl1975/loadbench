//! gRPC streaming schema, semantics, and coercion tests (M5-F2).

use std::collections::HashMap;

use super::loader::normalize_unresolved_placeholders_for_semantics;
use super::semantics::validate_spec_semantics_inner;
use super::*;

fn yaml(grpc_fields: &str, checks: &str) -> String {
    format!(
        "version: \"1\"\nkind: grpc\ntarget: \"http://grpc.example.com\"\ngrpc: {{ reflection: true }}\nfeeders:\n  rows: {{ path: rows.csv }}\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n      - grpc: {{ method: a.B/C, {grpc_fields} }}\n        checks: [{checks}]\n"
    )
}

fn check(grpc_fields: &str, checks: &str) -> Result<Spec, ConfigError> {
    let doc = validate_str(&yaml(grpc_fields, checks))?;
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    validate_spec_semantics(&spec)?;
    Ok(spec)
}

fn mode_of(spec: &Spec) -> GrpcMode {
    spec.scenarios[0].steps[0].grpc.as_ref().unwrap().mode
}

#[test]
fn mode_defaults_to_unary_and_every_mode_parses() {
    assert_eq!(mode_of(&check("json: {}", "").unwrap()), GrpcMode::Unary);
    for (fields, mode) in [
        (
            "mode: server_streaming, json: {}, max_messages: 3",
            GrpcMode::ServerStreaming,
        ),
        (
            "mode: client_streaming, messages: [{}, {}], send_interval: 5ms",
            GrpcMode::ClientStreaming,
        ),
        (
            "mode: bidi_streaming, messages: [{}], max_messages: 1",
            GrpcMode::BidiStreaming,
        ),
        (
            "mode: bidi_streaming, stream_feeder: rows, json: { a: \"{{rows.a}}\" }, max_messages: 2",
            GrpcMode::BidiStreaming,
        ),
    ] {
        let spec = check(fields, "{ min_messages: 1, max_messages: 4 }").unwrap();
        assert_eq!(mode_of(&spec), mode);
    }
}

#[test]
fn invalid_streaming_combinations_are_rejected() {
    for (fields, checks, path) in [
        ("max_messages: 1", "", "grpc/max_messages"),
        ("messages: [{}]", "", "grpc/messages"),
        (
            "mode: server_streaming, send_interval: 1s",
            "",
            "grpc/send_interval",
        ),
        (
            "mode: server_streaming, stream_feeder: rows",
            "",
            "grpc/stream_feeder",
        ),
        (
            "mode: server_streaming, max_messages: 0",
            "",
            "grpc/max_messages",
        ),
        ("mode: client_streaming", "", "grpc/messages"),
        (
            "mode: client_streaming, messages: [{}], max_messages: 2",
            "",
            "grpc/max_messages",
        ),
        (
            "mode: client_streaming, messages: [{}], json: {}",
            "",
            "grpc/json",
        ),
        (
            "mode: client_streaming, messages: [{}], send_interval: 0ms",
            "",
            "grpc/send_interval",
        ),
        (
            "mode: bidi_streaming, messages: [{}], stream_feeder: rows",
            "",
            "grpc/messages",
        ),
        (
            "mode: bidi_streaming, stream_feeder: rows, max_messages: 1",
            "",
            "grpc/json",
        ),
        (
            "mode: bidi_streaming, stream_feeder: rows, json: {}",
            "",
            "grpc/max_messages",
        ),
        (
            "mode: bidi_streaming, stream_feeder: rows, json: {}, max_messages: 10001",
            "",
            "grpc/max_messages",
        ),
        (
            "mode: bidi_streaming, stream_feeder: nope, json: {}, max_messages: 1",
            "",
            "grpc/stream_feeder",
        ),
        ("json: {}", "{ min_messages: 1 }", "checks/0"),
        (
            "mode: server_streaming",
            "{ min_messages: 3, max_messages: 2 }",
            "checks/0",
        ),
    ] {
        match check(fields, checks) {
            Err(ConfigError::SemanticValidation { instance_path, .. }) => {
                assert_eq!(
                    instance_path,
                    format!("/scenarios/0/steps/0/{path}"),
                    "{fields}"
                );
            }
            other => panic!("{fields}: {other:?}"),
        }
    }
    for schema_invalid in [
        "mode: both",
        "bogus: 1",
        "max_messages: -1",
        "messages: [123]",
        "messages: [\"bad\"]",
    ] {
        assert!(matches!(
            check(schema_invalid, ""),
            Err(ConfigError::SchemaValidation(_))
        ));
    }
}

#[test]
fn message_checks_are_grpc_only() {
    let http = "version: \"1\"\nkind: http\ntarget: \"http://a.example.com\"\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n        checks: [{ min_messages: 1 }]\n";
    let doc = validate_str(http).unwrap();
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    assert!(validate_spec_semantics(&spec).is_err());
}

#[test]
fn env_placeholders_coerce() {
    let text = yaml(
        "mode: bidi_streaming, messages: [{}], max_messages: \"${MAX}\", send_interval: \"${GAP}\"",
        "{ min_messages: \"${MIN}\" }",
    );
    let parse = |max: &str| {
        let env: HashMap<String, String> = [("MAX", max), ("GAP", "5ms"), ("MIN", "1")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let initial = validate_str(&text).unwrap();
        env::resolve_and_coerce(&initial.value, &initial.spans, &env, EnvOptions::default())
    };
    let spec: Spec = serde_json::from_value(parse("7").unwrap().value).unwrap();
    let step = &spec.scenarios[0].steps[0];
    assert_eq!(step.grpc.as_ref().unwrap().max_messages, Some(7));
    assert_eq!(step.checks[0].min_messages, Some(1));
    assert!(parse("many").is_err());
}

#[test]
fn unresolved_message_bounds_do_not_fail_offline_validation() {
    let mut value = validate_str(&yaml(
        "mode: server_streaming, max_messages: \"${MAX}\"",
        "{ min_messages: 5, max_messages: \"${CAP}\" }",
    ))
    .unwrap()
    .value;
    normalize_unresolved_placeholders_for_semantics(&mut value);
    let spec: Spec = serde_json::from_value(value).unwrap();
    validate_spec_semantics_inner(&spec, true).unwrap();
}

#[test]
fn message_bounds_evaluate_deterministically() {
    use checks::{CheckFailure, evaluate_message_bounds};
    assert_eq!(evaluate_message_bounds(Some(2), Some(3), Some(2)), Ok(()));
    assert_eq!(
        evaluate_message_bounds(Some(2), None, Some(1)),
        Err(CheckFailure::TooFewMessages { min: 2, actual: 1 })
    );
    assert_eq!(
        evaluate_message_bounds(None, Some(2), Some(3)),
        Err(CheckFailure::TooManyMessages { max: 2, actual: 3 })
    );
    assert_eq!(
        evaluate_message_bounds(Some(1), None, None),
        Err(CheckFailure::MissingMessageCount)
    );
}

#[test]
fn streaming_steps_budget_exact_series() {
    use crate::metrics::{STATUS_CLASS_COUNT, validate_spec_json_cardinality};
    for (fields, series) in [
        ("json: {}", 1),
        ("mode: unary", 1),
        ("mode: server_streaming", 3),
        ("mode: client_streaming, messages: [{}]", 2),
        ("mode: bidi_streaming, messages: [{}]", 3),
    ] {
        let value = validate_str(&yaml(fields, "")).unwrap().value;
        assert_eq!(
            validate_spec_json_cardinality(&value, false, usize::MAX),
            Ok(series * STATUS_CLASS_COUNT),
            "{fields}"
        );
    }
}

#[test]
fn stream_feeder_columns_are_only_usable_in_their_step_json() {
    let stream =
        "mode: bidi_streaming, stream_feeder: rows, json: { a: \"{{ rows.a }}\" }, max_messages: 2";
    assert!(check(stream, "").is_ok());
    let in_metadata = format!("{stream}, metadata: {{ t: \"{{{{rows.tenant}}}}\" }}");
    match check(&in_metadata, "") {
        Err(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => {
            assert_eq!(instance_path, "/scenarios/0/steps/0");
            assert!(message.contains("stream_feeder"));
        }
        other => panic!("{other:?}"),
    }
    // Another feeder, or a name that merely shares the prefix, is fine.
    let other = format!("{stream}, metadata: {{ t: \"{{{{rowset.x}}}}\" }}");
    assert!(check(&other, "").is_ok());
}
