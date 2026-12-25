use super::*;

#[test]
fn unnamed_step_label_uses_idx_method_and_raw_template_path() {
    assert_eq!(
        derive_step_label(None, 0, "get", "/v1/users/{{users.id}}"),
        "0:GET:/v1/users/{{users.id}}"
    );
    assert_eq!(
        derive_step_label(Some("  "), 2, "post", "/v1/orders/{{order_id}}/pay"),
        "2:POST:/v1/orders/{{order_id}}/pay"
    );
    assert_eq!(
        derive_step_label(Some("login"), 0, "post", "/v1/auth/login"),
        "login"
    );
}

#[test]
fn cardinality_cap_accounts_for_scenarios_steps_and_phase_timings() {
    // 2 scenarios with 3 and 2 steps => 5 * 6 = 30
    assert_eq!(validate_label_cardinality(&[3, 2], 4, false, 30), Ok(30));
    // With --phase-timings and 4 phases => 30 * 4 = 120 > 100
    let err = validate_label_cardinality(&[3, 2], 4, true, 100)
        .expect_err("over-cap cardinality must fail");
    assert_eq!(err.estimated, 120);
    assert_eq!(err.max, 100);
}

#[test]
fn protocol_multipliers_and_spec_json_cardinality_enforce_ws_sse_http3() {
    use crate::config::SpecKind;
    use serde_json::json;

    assert_eq!(protocol_series_multiplier(SpecKind::Http), 1);
    assert_eq!(protocol_series_multiplier(SpecKind::Grpc), 1);
    assert_eq!(protocol_series_multiplier(SpecKind::Ws), 2);
    assert_eq!(protocol_series_multiplier(SpecKind::Sse), 3);
    assert_eq!(protocol_series_multiplier(SpecKind::Http3), 2);

    // 1 scenario with 2 steps: base = 2 * 6 = 12.
    // http / grpc => 12; ws / http3 => 24; sse => 36.
    for (kind, expected) in [
        ("http", 12usize),
        ("grpc", 12usize),
        ("ws", 24usize),
        ("http3", 24usize),
        ("sse", 36usize),
    ] {
        let spec = json!({
            "kind": kind,
            "phases": [{ "name": "p1" }],
            "scenarios": [{ "name": "s1", "steps": [{}, {}] }],
        });
        assert_eq!(
            validate_spec_json_cardinality(&spec, false, expected),
            Ok(expected),
            "kind={kind} exact cap"
        );
        let err = validate_spec_json_cardinality(&spec, false, expected - 1)
            .expect_err("over-cap must fail");
        assert_eq!(err.estimated, expected, "kind={kind} estimated");

        // With include_phase_timings = true and 2 phases => expected * 2.
        let spec_2phases = json!({
            "kind": kind,
            "phases": [{ "name": "p1" }, { "name": "p2" }],
            "scenarios": [{ "name": "s1", "steps": [{}, {}] }],
        });
        assert_eq!(
            validate_spec_json_cardinality(&spec_2phases, true, expected * 2),
            Ok(expected * 2)
        );
    }
}
