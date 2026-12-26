use loadbench_core::safety::policy::CidrPermissions;

use super::*;
use crate::crd::{LoadTestSpec, SpecRef};

fn lt(workers: u32) -> LoadTest {
    LoadTest::new(
        "t",
        LoadTestSpec {
            spec_config_map_ref: SpecRef {
                name: "s".into(),
                key: None,
            },
            workers,
            image: None,
            cluster_ref: None,
            policy_config_map_ref: None,
            asset_refs: Vec::new(),
            heartbeat_interval_seconds: None,
            ttl_seconds_after_finished: None,
            resources: None,
        },
    )
}

fn op() -> OperatorPolicy {
    OperatorPolicy {
        allow_hosts: Some(vec!["a.example".into(), "b.example".into()]),
        max_rps: Some(100),
        max_in_flight: Some(50),
        operator_managed: true,
        ..Default::default()
    }
}

#[test]
fn narrowing_takes_min_and_never_widens() {
    let narrow = OperatorPolicy {
        allow_hosts: Some(vec!["b.example".into(), "evil.example".into()]),
        max_rps: Some(500),
        max_in_flight: Some(10),
        cidrs: CidrPermissions {
            allow_metadata: true,
            allow_private_cidrs: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let eff = effective_policy_for(&op(), Some(&narrow));
    assert_eq!(eff.max_rps, Some(100));
    assert_eq!(eff.max_in_flight, Some(10));
    assert_eq!(eff.allow_hosts, Some(vec!["b.example".to_string()]));
    assert!(!eff.cidrs.allow_metadata);
    assert!(!eff.cidrs.allow_private_cidrs);
    assert!(eff.operator_managed);
}

#[test]
fn no_narrowing_is_identity() {
    assert_eq!(effective_policy_for(&op(), None), op());
}

#[test]
fn narrowing_cannot_remove_operator_limit() {
    let eff = effective_policy_for(&op(), Some(&OperatorPolicy::default()));
    assert_eq!(eff.max_rps, Some(100));
}

#[test]
fn validate_rejects_bad_workers_and_rates() {
    assert!(validate_loadtest(&lt(0), &op()).is_err());
    assert!(validate_loadtest(&lt(1001), &OperatorPolicy::default()).is_err());
    assert!(validate_loadtest(&lt(10), &op()).is_ok());
    assert!(validate_loadtest(&lt(60), &op()).is_err()); // > max_in_flight 50
    assert!(validate_rate(10, 11, &op()).is_err());
    assert!(validate_rate(10, 10, &op()).is_ok());
    assert!(validate_rate(10, u64::MAX, &op()).is_err());
}

#[test]
fn disjoint_allow_hosts_and_loopback_ports_fail_closed_and_stay_closed() {
    let base = OperatorPolicy {
        allow_hosts: Some(vec!["a.example".into()]),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8080],
            ..Default::default()
        },
        operator_managed: true,
        ..Default::default()
    };
    let disjoint = OperatorPolicy {
        allow_hosts: Some(vec!["b.example".into()]),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![9090],
            ..Default::default()
        },
        ..Default::default()
    };

    let eff = effective_policy_for(&base, Some(&disjoint));
    assert_eq!(eff.allow_hosts, Some(Vec::new()));
    assert!(!eff.cidrs.allow_loopback);
    assert!(eff.cidrs.allow_loopback_ports.is_empty());

    // Subsequent narrowing cannot reopen hosts or loopback ports.
    let reopen = OperatorPolicy {
        allow_hosts: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8080],
            ..Default::default()
        },
        ..Default::default()
    };
    let eff2 = effective_policy_for(&eff, Some(&reopen));
    assert_eq!(eff2.allow_hosts, Some(Vec::new()));
    assert!(!eff2.cidrs.allow_loopback);
    assert!(eff2.cidrs.allow_loopback_ports.is_empty());

    let eff3 = effective_policy_for(&eff, Some(&base));
    assert_eq!(eff3.allow_hosts, Some(Vec::new()));
    assert!(!eff3.cidrs.allow_loopback);
    assert!(eff3.cidrs.allow_loopback_ports.is_empty());
}
