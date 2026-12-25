use super::*;

#[test]
fn validate_check_accepts_protocol_only_checks_and_bounds() {
    let grpc_ok = CheckConfig {
        grpc_status: Some(0),
        ..Default::default()
    };
    validate_check(&grpc_ok, "/scenarios/0/steps/0/checks/0").unwrap();

    let grpc_max_ok = CheckConfig {
        grpc_status: Some(16),
        ..Default::default()
    };
    validate_check(&grpc_max_ok, "/scenarios/0/steps/0/checks/0").unwrap();

    let grpc_out_of_range = CheckConfig {
        grpc_status: Some(17),
        ..Default::default()
    };
    let err = validate_check(&grpc_out_of_range, "/scenarios/0/steps/0/checks/0")
        .expect_err("grpc_status > 16 must fail");
    match err {
        ConfigError::SemanticValidation { instance_path, .. } => {
            assert_eq!(instance_path, "/scenarios/0/steps/0/checks/0/grpc_status");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let min_events_only = CheckConfig {
        min_events: Some(1),
        ..Default::default()
    };
    validate_check(&min_events_only, "/scenarios/0/steps/0/checks/0").unwrap();

    let max_events_only = CheckConfig {
        max_events: Some(5),
        ..Default::default()
    };
    validate_check(&max_events_only, "/scenarios/0/steps/0/checks/0").unwrap();

    let equal_events = CheckConfig {
        min_events: Some(3),
        max_events: Some(3),
        ..Default::default()
    };
    validate_check(&equal_events, "/scenarios/0/steps/0/checks/0").unwrap();

    let inverted_events = CheckConfig {
        min_events: Some(5),
        max_events: Some(2),
        ..Default::default()
    };
    let err = validate_check(&inverted_events, "/scenarios/0/steps/0/checks/1")
        .expect_err("min_events > max_events must fail");
    match err {
        ConfigError::SemanticValidation { instance_path, .. } => {
            assert_eq!(instance_path, "/scenarios/0/steps/0/checks/1");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn validate_check_rejects_empty_and_preserves_jsonpath_bounds() {
    let empty = CheckConfig::default();
    assert!(matches!(
        validate_check(&empty, "/scenarios/0/steps/0/checks/0"),
        Err(ConfigError::SemanticValidation { .. })
    ));

    let missing_jsonpath = CheckConfig {
        status: Some(200),
        min_len: Some(1),
        ..Default::default()
    };
    assert!(matches!(
        validate_check(&missing_jsonpath, "/scenarios/0/steps/0/checks/0"),
        Err(ConfigError::SemanticValidation { .. })
    ));

    let bad_len = CheckConfig {
        jsonpath: Some("$.items".to_string()),
        min_len: Some(5),
        max_len: Some(2),
        ..Default::default()
    };
    assert!(matches!(
        validate_check(&bad_len, "/scenarios/0/steps/0/checks/0"),
        Err(ConfigError::SemanticValidation { .. })
    ));

    let bad_matches = CheckConfig {
        jsonpath: Some("$.items[*]".to_string()),
        min_matches: Some(4),
        max_matches: Some(1),
        ..Default::default()
    };
    assert!(matches!(
        validate_check(&bad_matches, "/scenarios/0/steps/0/checks/0"),
        Err(ConfigError::SemanticValidation { .. })
    ));
}

#[test]
fn evaluate_check_with_protocol_validates_grpc_status() {
    let check = CheckConfig {
        grpc_status: Some(5),
        jsonpath: Some("$.detail".to_string()),
        ..Default::default()
    };
    let body = serde_json::json!({"detail": "missing"});
    evaluate_check_with_protocol(&check, None, Some(5), Some(&body)).unwrap();

    assert_eq!(
        evaluate_check_with_protocol(&check, None, Some(0), Some(&body)),
        Err(CheckFailure::GrpcStatusMismatch {
            expected: 5,
            actual: 0,
        })
    );
    assert_eq!(
        evaluate_check_with_protocol(&check, None, None, Some(&body)),
        Err(CheckFailure::MissingGrpcStatus)
    );
}

#[test]
fn evaluate_check_with_events_validates_event_bounds() {
    let check = CheckConfig {
        status: Some(200),
        min_events: Some(2),
        max_events: Some(4),
        ..Default::default()
    };
    evaluate_check_with_events(&check, Some(200), Some(2), None).unwrap();
    evaluate_check_with_events(&check, Some(200), Some(4), None).unwrap();

    assert_eq!(
        evaluate_check_with_events(&check, Some(200), Some(1), None),
        Err(CheckFailure::TooFewEvents { min: 2, actual: 1 })
    );
    assert_eq!(
        evaluate_check_with_events(&check, Some(200), Some(5), None),
        Err(CheckFailure::TooManyEvents { max: 4, actual: 5 })
    );
    assert_eq!(
        evaluate_check_with_events(&check, Some(200), None, None),
        Err(CheckFailure::MissingEventCount)
    );
}

#[test]
fn graphql_no_errors_is_deterministic() {
    use serde_json::json;
    for clean in [
        json!({ "data": { "a": 1 } }),
        json!({ "data": {}, "errors": [] }),
        json!({ "data": {}, "errors": null }),
        json!({ "type": "next", "payload": { "data": { "errors": "a field" } } }),
        json!([{ "data": {} }, { "data": {} }]),
    ] {
        assert_eq!(evaluate_graphql_no_errors(Some(&clean)), Ok(()), "{clean}");
    }
    for (dirty, count) in [
        (json!({ "data": {}, "errors": [{ "message": "x" }, {}] }), 2),
        (json!({ "errors": "oops" }), 1),
        (
            json!({ "type": "error", "payload": [{ "message": "x" }] }),
            1,
        ),
        (json!({ "type": "next", "payload": { "errors": [{}] } }), 1),
        (json!([{ "data": {} }, { "errors": [{}] }]), 1),
    ] {
        assert_eq!(
            evaluate_graphql_no_errors(Some(&dirty)),
            Err(CheckFailure::GraphQlErrors { count }),
            "{dirty}"
        );
    }
    assert_eq!(
        evaluate_graphql_no_errors(None),
        Err(CheckFailure::MissingGraphQlBody)
    );
    let disabled = CheckConfig {
        graphql_no_errors: Some(false),
        ..Default::default()
    };
    assert!(validate_check(&disabled, "/c").is_ok());
    assert_eq!(
        evaluate_check(&disabled, Some(200), Some(&json!({ "errors": [{}] }))),
        Ok(())
    );
    let enabled = CheckConfig {
        graphql_no_errors: Some(true),
        ..Default::default()
    };
    assert!(validate_check(&enabled, "/c").is_ok());
    assert!(evaluate_check(&enabled, Some(200), Some(&json!({ "errors": [{}] }))).is_err());
    let bounds_only = CheckConfig {
        status: Some(200),
        min_messages: Some(1),
        ..Default::default()
    };
    assert_eq!(evaluate_check(&bounds_only, Some(200), None), Ok(()));
}
