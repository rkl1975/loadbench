use std::collections::BTreeMap;
use std::time::Instant;

use super::super::dispatch::StepAccountingCtx;
use super::super::*;
use crate::config::{ExecutorKind, ExtractFailurePolicy, PhaseConfig};
use crate::metrics::PhaseStamp;
use crate::safety::Redactor;
use crate::transport::TransportConfig;

pub(super) fn base_runner_spec() -> Spec {
    use crate::config::{ScenarioConfig, SpecKind, StepConfig};

    Spec {
        version: "1".to_string(),
        kind: SpecKind::Http,
        target: "https://staging.example.com".to_string(),
        timeouts: Default::default(),
        safety: Default::default(),
        setup: Vec::new(),
        teardown: Vec::new(),
        auth: None,
        grpc: None,
        telemetry: None,
        hooks: None,
        feeders: BTreeMap::new(),
        phases: vec![PhaseConfig {
            name: "p1".to_string(),
            executor: ExecutorKind::ConstantArrivalRate,
            rate: Some(5),
            start_rate: None,
            end_rate: None,
            vus: None,
            start_vus: None,
            end_vus: None,
            duration: "1s".to_string(),
            max_in_flight: None,
            record_metrics: true,
        }],
        thresholds: Vec::new(),
        scenarios: vec![ScenarioConfig {
            name: "s1".to_string(),
            weight: None,
            on_extract_failure: ExtractFailurePolicy::AbortIteration,
            retry_on: None,
            steps: vec![StepConfig {
                get: Some("/healthz".to_string()),
                ..Default::default()
            }],
        }],
        pricing: BTreeMap::new(),
    }
}

pub(super) async fn build_accounting_test_runner(spec: Spec) -> ScenarioRunner {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut op = OperatorPolicy::default();
    op.cidrs.allow_loopback = true;
    let policy = op.intersect(&spec.safety);
    ScenarioRunner::new(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
    )
    .await
    .unwrap()
}

pub(super) fn make_accounting_ctx<'a>(
    runner: &'a ScenarioRunner,
    stamp: PhaseStamp,
    attempt_start: Instant,
    http_reqs_total: u64,
    retries_total: u64,
) -> StepAccountingCtx<'a> {
    let scenario = &runner.runtime.scenarios[0];
    StepAccountingCtx {
        rt: &runner.runtime,
        scenario_idx: 0,
        scenario,
        sc_metrics: &runner.runtime.scenario_metrics[0],
        step: &scenario.steps[0],
        stamp,
        record_metrics: true,
        url: "http://127.0.0.1:8080/healthz",
        req_method: "GET",
        req_hdrs: &[],
        req_body_bytes: None,
        attempt_start,
        http_reqs_total,
        retries_total,
    }
}
