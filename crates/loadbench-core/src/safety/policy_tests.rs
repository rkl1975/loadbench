use std::time::{Duration, Instant};

use crate::config::SafetyConfig;
use crate::metrics::CounterDelta;

use super::*;

#[test]
fn ac1_operator_policy_intersection_clamps_max_rps_and_allow_hosts() {
    let op_yaml = r#"
allow_hosts:
  - "a.example.com"
max_rps: 100
"#;
    let op = OperatorPolicy::from_yaml_str(op_yaml).expect("parse operator policy");

    let spec_safety = SafetyConfig {
        allow_hosts: vec!["a.example.com".to_string(), "b.example.com".to_string()],
        max_rps: Some(5000),
        max_in_flight: Some(200),
        abort_on: None,
        ..Default::default()
    };

    let effective = op.intersect(&spec_safety);
    assert_eq!(effective.max_rps, Some(100));
    assert_eq!(effective.allow_hosts, vec!["a.example.com".to_string()]);
    assert_eq!(effective.max_in_flight, Some(200));
    assert!(effective.is_host_allowed("a.example.com"));
    assert!(!effective.is_host_allowed("b.example.com"));
}

#[test]
fn spec_cannot_widen_operator_max_in_flight_or_cidrs() {
    let op = OperatorPolicy {
        allow_hosts: Some(vec!["*.staging.example.com".to_string()]),
        max_rps: Some(500),
        max_in_flight: Some(50),
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: false,
            allow_loopback_ports: vec![],
            allow_private_cidrs: false,
            allow_metadata: false,
            allow_proxy_env: false,
        },
        max_duration: None,
        ..Default::default()
    };

    let spec_safety = SafetyConfig {
        allow_hosts: vec![
            "api.staging.example.com".to_string(),
            "prod.example.com".to_string(),
        ],
        max_rps: Some(2000),
        max_in_flight: Some(1000),
        abort_on: None,
        ..Default::default()
    };

    let effective = op.intersect(&spec_safety);
    assert_eq!(effective.max_rps, Some(500));
    assert_eq!(effective.max_in_flight, Some(50));
    assert_eq!(
        effective.allow_hosts,
        vec!["api.staging.example.com".to_string()]
    );
    assert!(!effective.cidrs.allow_loopback);
    assert!(!effective.cidrs.allow_private_cidrs);
    assert!(!effective.cidrs.allow_metadata);
    assert!(!effective.cidrs.allow_proxy_env);
}

#[test]
fn cli_overrides_can_narrow_policy_file_but_never_widen() {
    let op_file = OperatorPolicy::from_yaml_str(
        r#"
allow_hosts: ["a.example.com", "b.example.com"]
max_rps: 200
max_in_flight: 100
cidrs:
  allow_loopback: false
  allow_private_cidrs: true
"#,
    )
    .expect("parse");

    let cli = OperatorCliOverrides {
        allow_hosts: Some(vec![
            "a.example.com".to_string(),
            "c.example.com".to_string(),
        ]),
        max_rps: Some(500),               // Attempted widen -> must stay 200
        max_in_flight: Some(40),          // Narrow -> becomes 40
        allow_loopback: Some(true),       // Attempted widen -> must stay false
        allow_private_cidrs: Some(false), // Narrow -> becomes false
        ..Default::default()
    };

    let combined = op_file.intersect_cli(&cli);
    assert_eq!(combined.max_rps, Some(200));
    assert_eq!(combined.max_in_flight, Some(40));
    assert_eq!(
        combined.allow_hosts,
        Some(vec!["a.example.com".to_string()])
    );
    assert!(!combined.cidrs.allow_loopback);
    assert!(!combined.cidrs.allow_private_cidrs);
}

#[test]
fn ac2_non_blocking_governor_sheds_burst_immediately_and_fails_ci_threshold() {
    let effective = EffectivePolicy {
        allow_hosts: vec!["a.example.com".to_string()],
        max_rps: Some(10),
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions::default(),
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };

    let limiter = effective.limiter();
    let mut delta = CounterDelta::default();
    let mut allowed = 0u64;

    let started = Instant::now();
    for _ in 0..25 {
        if limiter.check_with_delta(&mut delta).is_ok() {
            allowed += 1;
            delta.http_reqs_total += 1;
        }
    }
    let elapsed = started.elapsed();

    // Must never sleep or queue.
    assert!(
        elapsed < Duration::from_millis(50),
        "non-blocking check took too long: {elapsed:?}"
    );
    assert_eq!(allowed, 10);
    assert_eq!(delta.http_reqs_total, 10);
    assert_eq!(delta.policy_throttled_total, 15);
    assert_eq!(limiter.policy_throttled_total(), 15);
    assert_eq!(delta.http_req_failed, 0);

    // First-class CI gate threshold on `policy_throttled_total`.
    assert!(
        !evaluate_policy_throttled_threshold("policy_throttled_total == 0", &delta)
            .expect("valid threshold")
    );
    assert!(
        evaluate_policy_throttled_threshold("policy_throttled_total <= 15", &delta)
            .expect("valid threshold")
    );
}

#[test]
fn zero_max_rps_sheds_all_and_none_allows_all() {
    let zero_limiter = MaxRpsLimiter::new(Some(0));
    let mut delta = CounterDelta::default();
    for _ in 0..5 {
        assert!(zero_limiter.check_with_delta(&mut delta).is_err());
    }
    assert_eq!(delta.policy_throttled_total, 5);
    assert_eq!(delta.http_req_failed, 0);

    let unlimited = MaxRpsLimiter::new(None);
    for _ in 0..50 {
        assert!(unlimited.check().is_ok());
    }
    assert_eq!(unlimited.policy_throttled_total(), 0);
}

#[test]
fn rejects_unknown_fields_in_operator_policy_yaml() {
    let err =
        OperatorPolicy::from_yaml_str("unknown_field: 123\n").expect_err("unknown field must fail");
    assert!(matches!(err, SafetyPolicyError::Deserialize(_)));
}

#[test]
fn ssrf_policy_for_telemetry_uses_operator_policy_not_spec_allow_hosts() {
    let op = OperatorPolicy {
        allow_hosts: Some(vec!["otel.internal.example.com".to_string()]),
        max_rps: Some(100),
        max_in_flight: Some(10),
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![4318],
            allow_private_cidrs: true,
            allow_metadata: false,
            allow_proxy_env: true,
        },
        max_duration: None,
        ..Default::default()
    };
    let tel_policy = ssrf_policy_for_telemetry(&op);
    assert_eq!(
        tel_policy.allow_hosts,
        vec!["otel.internal.example.com".to_string()]
    );
    assert_eq!(tel_policy.allow_loopback, Some(vec![4318]));
    assert!(tel_policy.allow_private_cidrs);
    assert!(!tel_policy.allow_metadata);
    assert!(tel_policy.respect_proxy_env);

    let op_no_hosts = OperatorPolicy {
        allow_hosts: None,
        ..op
    };
    let tel_no_hosts = ssrf_policy_for_telemetry(&op_no_hosts);
    assert!(tel_no_hosts.allow_hosts.is_empty());
    assert!(
        tel_no_hosts
            .validate_host("any.collector.example.com")
            .is_ok()
    );
}

#[test]
fn allow_idp_hosts_parses_normalizes_and_survives_cli_intersection() {
    let op = OperatorPolicy::from_yaml_str(
        "allow_hosts: [\"api.example.com\"]\nallow_idp_hosts:\n  - \" Login.Example.COM \"\n  - \"*.okta.example\"\n  - \"login.example.com\"\n",
    )
    .expect("valid allow_idp_hosts");
    assert_eq!(
        op.allow_idp_hosts,
        Some(vec![
            "login.example.com".to_string(),
            "*.okta.example".to_string()
        ])
    );
    let narrowed = op.intersect_cli(&OperatorCliOverrides {
        allow_hosts: Some(vec!["api.example.com".to_string()]),
        ..Default::default()
    });
    assert_eq!(narrowed.allow_idp_hosts, op.allow_idp_hosts);
    assert_eq!(
        OperatorPolicy::from_cli(&OperatorCliOverrides::default()).allow_idp_hosts,
        None
    );
    assert!(OperatorPolicy::from_yaml_str("allow_idp_hosts: 5\n").is_err());
    assert!(OperatorPolicy::from_yaml_str("allow_idp_host: [\"x\"]\n").is_err());
}

#[test]
fn ssrf_policy_for_idp_pins_hosts_disables_redirects_and_proxy() {
    let op = OperatorPolicy {
        allow_hosts: Some(vec!["target.example.com".to_string()]),
        allow_idp_hosts: Some(vec!["*.okta.example".to_string()]),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8443],
            allow_private_cidrs: true,
            allow_metadata: false,
            allow_proxy_env: true,
        },
        ..Default::default()
    };
    let idp = ssrf_policy_for_idp(
        &op,
        &[
            "IdP.Example.com".to_string(),
            "keys.example.com".to_string(),
            "idp.example.com".to_string(),
        ],
    );
    assert_eq!(
        idp.allow_hosts,
        vec![
            "idp.example.com".to_string(),
            "keys.example.com".to_string(),
            "*.okta.example".to_string(),
        ]
    );
    assert_eq!(idp.max_redirects, 0);
    assert!(!idp.respect_proxy_env);
    assert_eq!(idp.allow_loopback, Some(vec![8443]));
    assert!(idp.allow_private_cidrs);
    assert!(!idp.allow_metadata);
    assert!(idp.validate_host("idp.example.com").is_ok());
    assert!(idp.validate_host("tenant.okta.example").is_ok());
    // Target allow_hosts never leak into the IdP policy.
    assert!(idp.validate_host("target.example.com").is_err());
    assert!(idp.validate_host("evil.example.net").is_err());
    assert!(
        idp.validate_ip("169.254.169.254".parse().unwrap(), 80)
            .is_err()
    );

    // Default policy: CIDRs default-deny, metadata never widened.
    let strict = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".to_string()]);
    assert_eq!(strict.allow_loopback, None);
    assert!(!strict.allow_private_cidrs);
    assert!(!strict.allow_metadata);
    assert!(
        strict
            .validate_ip("127.0.0.1".parse().unwrap(), 443)
            .is_err()
    );

    // Empty union fails closed rather than allowing every host.
    let empty = ssrf_policy_for_idp(&OperatorPolicy::default(), &[]);
    assert_eq!(
        empty.allow_hosts,
        vec![IDP_DENY_ALL_SENTINEL_HOST.to_string()]
    );
    assert!(empty.validate_host("idp.example.com").is_err());
    assert!(empty.validate_host("anything.example").is_err());
}

#[test]
fn operator_policy_parses_and_intersects_max_hook_operations_and_rejects_zero() {
    let op = OperatorPolicy::from_yaml_str("max_hook_operations: 2000\n")
        .expect("valid max_hook_operations");
    assert_eq!(op.max_hook_operations, Some(2000));

    let effective = op.intersect(&SafetyConfig::default());
    assert_eq!(effective.max_hook_operations, Some(2000));

    let err = OperatorPolicy::from_yaml_str("max_hook_operations: 0\n")
        .expect_err("max_hook_operations: 0 must be rejected");
    assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

    let cli = OperatorCliOverrides::default();
    let intersected_cli = op.intersect_cli(&cli);
    assert_eq!(intersected_cli.max_hook_operations, Some(2000));
}

#[test]
fn operator_policy_max_duration_parses_narrows_and_rejects_zero() {
    let op = OperatorPolicy::from_yaml_str("max_duration: 600\n").expect("valid max_duration");
    assert_eq!(op.max_duration, Some(600));
    assert_eq!(
        op.intersect(&SafetyConfig::default()).max_duration,
        Some(600)
    );

    let err = OperatorPolicy::from_yaml_str("max_duration: 0\n")
        .expect_err("max_duration: 0 must be rejected");
    assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

    let err = OperatorPolicy::from_yaml_str("max_duration: \"5m\"\n")
        .expect_err("max_duration accepts whole seconds only");
    assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

    // CLI can narrow but never widen the policy-file ceiling.
    let narrower = OperatorCliOverrides {
        max_duration: Some(120),
        ..OperatorCliOverrides::default()
    };
    assert_eq!(op.intersect_cli(&narrower).max_duration, Some(120));
    let wider = OperatorCliOverrides {
        max_duration: Some(3600),
        ..OperatorCliOverrides::default()
    };
    assert_eq!(op.intersect_cli(&wider).max_duration, Some(600));
    assert_eq!(OperatorPolicy::from_cli(&narrower).max_duration, Some(120));
}

#[test]
fn ssrf_policy_from_effective_maps_allow_hosts_and_cidrs_strictly() {
    let default_eff = OperatorPolicy::default().intersect(&SafetyConfig {
        allow_hosts: vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()],
        ..SafetyConfig::default()
    });
    let default_ssrf = ssrf_policy_from_effective(&default_eff);
    assert_eq!(
        default_ssrf.allow_hosts,
        vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()]
    );
    assert_eq!(default_ssrf.allow_loopback, None);
    assert!(!default_ssrf.allow_private_cidrs);
    assert!(!default_ssrf.allow_metadata);
    assert!(!default_ssrf.respect_proxy_env);
    assert_eq!(default_ssrf.max_redirects, 10);

    let permissive_op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        allow_loopback_ports: Some(vec![8080, 8443]),
        allow_private_cidrs: Some(true),
        allow_metadata: Some(true),
        allow_proxy_env: Some(true),
        ..Default::default()
    });
    let permissive_eff = permissive_op.intersect(&SafetyConfig {
        allow_hosts: vec!["api.internal.example".to_string()],
        ..SafetyConfig::default()
    });
    let permissive_ssrf = ssrf_policy_from_effective(&permissive_eff);
    assert_eq!(
        permissive_ssrf.allow_hosts,
        vec!["api.internal.example".to_string()]
    );
    assert_eq!(permissive_ssrf.allow_loopback, Some(vec![8080, 8443]));
    assert!(permissive_ssrf.allow_private_cidrs);
    assert!(permissive_ssrf.allow_metadata);
    assert!(permissive_ssrf.respect_proxy_env);
    assert_eq!(permissive_ssrf.max_redirects, 10);
}

#[test]
fn max_estimated_cost_usd_parses_to_nano_usd_and_rejects_invalid_values() {
    let op = OperatorPolicy::from_yaml_str(
        "max_estimated_cost_usd: 2.5\npricing:\n  m1:\n    input_per_1m: 3\n    output_per_1m: 15\n    reasoning_per_1m: 20\n",
    )
    .unwrap();
    assert_eq!(op.max_estimated_cost_usd, Some(2_500_000_000));
    assert!(op.operator_managed, "policy files are operator-managed");
    let m1 = op.pricing.get("m1").unwrap();
    assert_eq!(m1.input_per_1m, 3_000_000_000);
    assert_eq!(m1.output_per_1m, 15_000_000_000);
    assert_eq!(m1.reasoning_per_1m, Some(20_000_000_000));
    assert_eq!(m1.cached_per_1m, None);

    for bad in [
        "max_estimated_cost_usd: 0\n",
        "max_estimated_cost_usd: -1\n",
        "max_estimated_cost_usd: .nan\n",
        "max_estimated_cost_usd: .inf\n",
        "max_estimated_cost_usd: \"five\"\n",
        "pricing:\n  m1:\n    input_per_1m: -1\n    output_per_1m: 1\n",
        "pricing:\n  m1:\n    input_per_1m: 1\n",
        "pricing:\n  \"\":\n    input_per_1m: 1\n    output_per_1m: 1\n",
    ] {
        assert!(
            OperatorPolicy::from_yaml_str(bad).is_err(),
            "must reject: {bad}"
        );
    }
    assert!(!OperatorPolicy::from_cli(&OperatorCliOverrides::default()).operator_managed);
}

#[test]
fn max_estimated_cost_usd_intersects_via_min_across_policy_cli_and_spec() {
    let file = OperatorPolicy {
        max_estimated_cost_usd: Some(10),
        operator_managed: true,
        ..Default::default()
    };
    let narrower_cli = OperatorCliOverrides {
        max_estimated_cost_usd: Some(4),
        ..Default::default()
    };
    let wider_cli = OperatorCliOverrides {
        max_estimated_cost_usd: Some(40),
        ..Default::default()
    };
    assert_eq!(
        file.intersect_cli(&narrower_cli).max_estimated_cost_usd,
        Some(4)
    );
    assert_eq!(
        file.intersect_cli(&wider_cli).max_estimated_cost_usd,
        Some(10),
        "CLI can never widen the policy cap"
    );
    assert!(file.intersect_cli(&wider_cli).operator_managed);
    assert_eq!(
        OperatorPolicy::default()
            .intersect_cli(&narrower_cli)
            .max_estimated_cost_usd,
        Some(4)
    );

    let spec_low = SafetyConfig {
        max_estimated_cost_usd: Some(2),
        ..Default::default()
    };
    let spec_high = SafetyConfig {
        max_estimated_cost_usd: Some(99),
        ..Default::default()
    };
    assert_eq!(file.intersect(&spec_low).max_estimated_cost_usd, Some(2));
    assert_eq!(
        file.intersect(&spec_high).max_estimated_cost_usd,
        Some(10),
        "spec YAML can never widen the operator cap"
    );
    assert_eq!(
        OperatorPolicy::default()
            .intersect(&spec_high)
            .max_estimated_cost_usd,
        Some(99)
    );
    assert_eq!(
        OperatorPolicy::default()
            .intersect(&SafetyConfig::default())
            .max_estimated_cost_usd,
        None
    );
    let eff = file.intersect(&spec_low);
    assert!(eff.operator_managed);
    assert_eq!(EffectivePolicy::default().max_estimated_cost_usd, None);
    assert!(!EffectivePolicy::default().operator_managed);
}

#[test]
fn disjoint_host_allowlists_fail_closed_across_cli_spec_and_telemetry() {
    // operator intersect cli -> Some(vec![]) -> deny_all_hosts
    let op = OperatorPolicy::from_yaml_str("allow_hosts:\n  - \"a.example.com\"\n").unwrap();
    let cli_disjoint = OperatorCliOverrides {
        allow_hosts: Some(vec!["b.example.com".to_string()]),
        ..Default::default()
    };
    let narrowed = op.intersect_cli(&cli_disjoint);
    assert_eq!(narrowed.allow_hosts, Some(Vec::new()));

    // Subsequent narrowing preserves deny-all even when spec omits allow_hosts or names hosts.
    let eff_omitted = narrowed.intersect(&SafetyConfig::default());
    assert!(eff_omitted.deny_all_hosts);
    assert!(eff_omitted.allow_hosts.is_empty());
    assert!(eff_omitted.has_host_restrictions());
    assert!(!eff_omitted.is_host_allowed("a.example.com"));
    assert!(!eff_omitted.is_host_allowed("b.example.com"));

    let eff_with_spec = narrowed.intersect(&SafetyConfig {
        allow_hosts: vec!["a.example.com".to_string()],
        ..Default::default()
    });
    assert!(eff_with_spec.deny_all_hosts);
    assert!(!eff_with_spec.is_host_allowed("a.example.com"));

    // operator intersect spec (disjoint) -> deny_all_hosts: true
    let eff_disjoint_spec = op.intersect(&SafetyConfig {
        allow_hosts: vec!["c.example.com".to_string()],
        ..Default::default()
    });
    assert!(eff_disjoint_spec.deny_all_hosts);
    assert!(eff_disjoint_spec.allow_hosts.is_empty());
    assert!(!eff_disjoint_spec.is_host_allowed("a.example.com"));
    assert!(!eff_disjoint_spec.is_host_allowed("c.example.com"));
    let ssrf = ssrf_policy_from_effective(&eff_disjoint_spec);
    assert!(ssrf.deny_all_hosts);
    assert!(ssrf.has_host_restrictions());
    assert!(ssrf.validate_host("a.example.com").is_err());

    // Subsequent CLI narrowing after Some(vec![]) stays Some(vec![]).
    let narrowed_again = narrowed.intersect_cli(&OperatorCliOverrides {
        allow_hosts: Some(vec!["a.example.com".to_string()]),
        ..Default::default()
    });
    assert_eq!(narrowed_again.allow_hosts, Some(Vec::new()));
    let narrowed_none = narrowed.intersect_cli(&OperatorCliOverrides::default());
    assert_eq!(narrowed_none.allow_hosts, Some(Vec::new()));

    // Telemetry fails closed when OperatorPolicy has Some(vec![]).
    let tel_deny = ssrf_policy_for_telemetry(&narrowed);
    assert!(tel_deny.deny_all_hosts);
    assert!(tel_deny.has_host_restrictions());
    assert!(tel_deny.validate_host("otel.internal.example.com").is_err());
}

#[test]
fn wildcard_host_allowlist_overlaps_and_ipv6_normalization() {
    let op = OperatorPolicy {
        allow_hosts: Some(vec!["*.example.com".to_string()]),
        ..Default::default()
    };
    let sub_wild = op.intersect(&SafetyConfig {
        allow_hosts: vec!["*.staging.example.com".to_string()],
        ..Default::default()
    });
    assert!(!sub_wild.deny_all_hosts);
    assert_eq!(
        sub_wild.allow_hosts,
        vec!["*.staging.example.com".to_string()]
    );

    let op_staging = OperatorPolicy {
        allow_hosts: Some(vec!["*.staging.example.com".to_string()]),
        ..Default::default()
    };
    let exact_sub = op_staging.intersect(&SafetyConfig {
        allow_hosts: vec!["api.staging.example.com".to_string()],
        ..Default::default()
    });
    assert!(!exact_sub.deny_all_hosts);
    assert_eq!(
        exact_sub.allow_hosts,
        vec!["api.staging.example.com".to_string()]
    );

    let op_a = OperatorPolicy {
        allow_hosts: Some(vec!["*.a.example".to_string()]),
        ..Default::default()
    };
    let disjoint_wild = op_a.intersect(&SafetyConfig {
        allow_hosts: vec!["*.b.example".to_string()],
        ..Default::default()
    });
    assert!(disjoint_wild.deny_all_hosts);
    assert!(disjoint_wild.allow_hosts.is_empty());

    // Bracketed IPv6 literal normalization matches ssrf.rs.
    let op_v6 = OperatorPolicy::from_yaml_str("allow_hosts: [\"[2001:DB8::1]\"]\n").unwrap();
    assert_eq!(op_v6.allow_hosts, Some(vec!["2001:db8::1".to_string()]));
    let eff_v6 = op_v6.intersect(&SafetyConfig {
        allow_hosts: vec!["2001:db8::1".to_string()],
        ..Default::default()
    });
    assert!(!eff_v6.deny_all_hosts);
    assert!(eff_v6.is_host_allowed("[2001:db8::1]"));
    assert!(eff_v6.is_host_allowed("2001:DB8::1"));
}

#[test]
fn operator_policy_yaml_and_json_roundtrip_preserves_none_vs_empty_allow_hosts() {
    let omitted = OperatorPolicy::from_yaml_str("{}\n").unwrap();
    assert_eq!(omitted.allow_hosts, None);
    let omitted_json = serde_json::to_string_pretty(&omitted).unwrap();
    let omitted_rt = OperatorPolicy::from_yaml_str(&omitted_json).unwrap();
    assert_eq!(omitted_rt.allow_hosts, None);
    assert!(
        !omitted_rt
            .intersect(&SafetyConfig::default())
            .deny_all_hosts
    );

    let null_hosts = OperatorPolicy::from_yaml_str("allow_hosts: null\n").unwrap();
    assert_eq!(null_hosts.allow_hosts, None);

    let explicit_empty = OperatorPolicy::from_yaml_str("allow_hosts: []\n").unwrap();
    assert_eq!(explicit_empty.allow_hosts, Some(Vec::new()));
    let empty_json = serde_json::to_string_pretty(&explicit_empty).unwrap();
    let empty_rt = OperatorPolicy::from_yaml_str(&empty_json).unwrap();
    assert_eq!(empty_rt.allow_hosts, Some(Vec::new()));
    let eff_empty = empty_rt.intersect(&SafetyConfig::default());
    assert!(eff_empty.deny_all_hosts);
    assert!(!eff_empty.is_host_allowed("api.example.com"));

    let whitespace_only = OperatorPolicy::from_yaml_str("allow_hosts: [\"   \"]\n").unwrap();
    assert_eq!(whitespace_only.allow_hosts, Some(Vec::new()));
    assert!(
        whitespace_only
            .intersect(&SafetyConfig::default())
            .deny_all_hosts
    );
}

#[test]
fn disjoint_loopback_ports_close_loopback_and_stay_closed() {
    let op = CidrPermissions {
        allow_loopback: true,
        allow_loopback_ports: vec![8080],
        ..Default::default()
    };
    let disjoint = CidrPermissions {
        allow_loopback: true,
        allow_loopback_ports: vec![9090],
        ..Default::default()
    };
    let closed = op.intersect(&disjoint);
    assert!(!closed.allow_loopback);
    assert!(closed.allow_loopback_ports.is_empty());

    // Subsequent narrowing cannot reopen loopback.
    let still_closed = closed.intersect(&op);
    assert!(!still_closed.allow_loopback);
    assert!(still_closed.allow_loopback_ports.is_empty());

    // Overlapping port lists keep intersection (deduped, ordered).
    let a = CidrPermissions {
        allow_loopback: true,
        allow_loopback_ports: vec![8080, 8443, 8080],
        ..Default::default()
    };
    let b = CidrPermissions {
        allow_loopback: true,
        allow_loopback_ports: vec![8443, 9090],
        ..Default::default()
    };
    let inter = a.intersect(&b);
    assert!(inter.allow_loopback);
    assert_eq!(inter.allow_loopback_ports, vec![8443]);

    // Unrestricted loopback intersected with specific ports narrows to specific ports.
    let any_port = CidrPermissions {
        allow_loopback: true,
        allow_loopback_ports: Vec::new(),
        ..Default::default()
    };
    assert_eq!(
        any_port.intersect(&b).allow_loopback_ports,
        vec![8443, 9090]
    );
    assert!(any_port.intersect(&any_port).allow_loopback);
    assert!(
        any_port
            .intersect(&any_port)
            .allow_loopback_ports
            .is_empty()
    );
}

#[test]
fn effective_is_host_allowed_matches_ssrf_validate_host() {
    let op_cases = [
        OperatorPolicy::default(),
        OperatorPolicy {
            allow_hosts: Some(Vec::new()),
            ..Default::default()
        },
        OperatorPolicy {
            allow_hosts: Some(vec!["   ".to_string()]),
            ..Default::default()
        },
        OperatorPolicy {
            allow_hosts: Some(vec![
                "api.example.com".to_string(),
                "*.staging.example.com".to_string(),
                "[2001:DB8::1]".to_string(),
            ]),
            ..Default::default()
        },
    ];

    let mut cases: Vec<EffectivePolicy> = op_cases
        .iter()
        .map(|op| op.intersect(&SafetyConfig::default()))
        .collect();
    cases.push(
        OperatorPolicy {
            allow_hosts: Some(vec!["a.example.com".to_string()]),
            ..Default::default()
        }
        .intersect(&SafetyConfig {
            allow_hosts: vec!["b.example.com".to_string()],
            ..Default::default()
        }),
    );

    let probe_hosts = [
        "api.example.com",
        "API.EXAMPLE.COM",
        "v1.staging.example.com",
        "staging.example.com",
        "2001:db8::1",
        "[2001:db8::1]",
        "a.example.com",
        "b.example.com",
        "",
        "   ",
    ];

    for (op, eff) in op_cases.iter().zip(cases.iter()) {
        for host in probe_hosts {
            assert_eq!(
                op.is_host_allowed(host),
                eff.is_host_allowed(host),
                "OperatorPolicy vs EffectivePolicy mismatch for host '{host}' under {op:?}"
            );
        }
    }

    for eff in &cases {
        let ssrf = ssrf_policy_from_effective(eff);
        for host in probe_hosts {
            assert_eq!(
                eff.is_host_allowed(host),
                ssrf.validate_host(host).is_ok(),
                "mismatch for host '{host}' under {eff:?}"
            );
        }
    }
}
