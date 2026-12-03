//! Distributed LLM cost-cap tests (M6 #181): deterministic `floor(cap / W)` nano-USD sharding in
//! `StartRunCommand`, coordinator-side global cumulative spend tracking from worker telemetry,
//! and the existing `StopCommand` broadcast on a global breach.

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::{
    CoordinatorState, connect_coordinator_client, spawn_coordinator_server,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_cluster::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlCommand, ControlSubscribeRequest,
    MetricsDeltaMsg, RegisterWorkerRequest, StartRunCommand, control_command,
};
use tokio::sync::watch;
use tonic::Streaming;

fn plaintext_sec(addr: std::net::SocketAddr) -> EndpointSecurityConfig {
    EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    }
}

fn start_cmd(run_id: &str, cap: Option<u64>) -> StartRunCommand {
    StartRunCommand {
        run_id: run_id.to_string(),
        target_url: "http://127.0.0.1:9".to_string(),
        rate_per_sec: 0,
        vus: 3,
        max_in_flight: 3,
        max_rps: 0,
        duration_ms: 1_000,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml: String::new(),
        proto_bundle: None,
        connections: None,
        max_estimated_cost_nano_usd: cap,
        llm_operator_managed: false,
        llm_operator_pricing: Vec::new(),
    }
}

fn cost_delta(
    worker_id: &str,
    run_id: &str,
    seq: u64,
    cost: u64,
    exhausted: bool,
) -> MetricsDeltaMsg {
    MetricsDeltaMsg {
        worker_id: worker_id.to_string(),
        run_id: run_id.to_string(),
        bucket_seq: seq,
        elapsed_ms: 100 * seq,
        http_reqs: 1,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: Vec::new(),
        active_vus: 1,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: false,
        llm_cost_nano_usd: cost,
        llm_budget_exhausted: exhausted,
    }
}

/// Register `ids` as fake workers and subscribe each to its `ControlStream`.
async fn fake_workers(
    sec: &EndpointSecurityConfig,
    ids: &[&str],
) -> (
    ClusterServiceClient<tonic::transport::Channel>,
    Vec<Streaming<ControlCommand>>,
) {
    let (mut client, _) = connect_coordinator_client(sec).await.unwrap();
    let mut streams = Vec::new();
    for id in ids {
        client
            .register_worker(RegisterWorkerRequest {
                worker_id: (*id).to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures::default()),
            })
            .await
            .unwrap();
        streams.push(
            client
                .control_stream(ControlSubscribeRequest {
                    worker_id: (*id).to_string(),
                    join_token: String::new(),
                })
                .await
                .unwrap()
                .into_inner(),
        );
    }
    (client, streams)
}

/// Next control command matching `pick`, skipping pings / secret-set updates.
async fn next_matching<T>(
    stream: &mut Streaming<ControlCommand>,
    pick: impl Fn(control_command::Payload) -> Option<T>,
) -> T {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let cmd = stream
                .message()
                .await
                .unwrap()
                .expect("control stream open");
            if let Some(t) = cmd.payload.and_then(&pick) {
                return t;
            }
        }
    })
    .await
    .expect("expected control command")
}

#[tokio::test]
async fn start_run_shards_cap_floor_per_worker_and_global_breach_broadcasts_stop() {
    let run_id = "run-cost-shard";
    let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = plaintext_sec(addr);
    let (mut client, mut streams) = fake_workers(&sec, &["w-a", "w-b", "w-c"]).await;

    // Global cap 1_000 nano-USD over W = 3 workers -> floor(1_000 / 3) = 333 each.
    let delivered = state
        .broadcast_start_run(start_cmd(run_id, Some(1_000)))
        .await;
    assert_eq!(delivered, 3);
    assert_eq!(state.llm_cost_cap_nano_usd(), Some(1_000));
    let mut shard_sum = 0u64;
    for stream in &mut streams {
        let start = next_matching(stream, |p| match p {
            control_command::Payload::StartRun(s) => Some(s),
            _ => None,
        })
        .await;
        assert_eq!(start.max_estimated_cost_nano_usd, Some(333));
        shard_sum += start.max_estimated_cost_nano_usd.unwrap();
    }
    assert!(shard_sum <= 1_000, "shards never exceed the global cap");

    // Spend below the cap; a duplicate (worker, bucket_seq) packet is not double counted.
    client
        .stream_metrics(tokio_stream::iter(vec![
            cost_delta("w-a", run_id, 1, 300, false),
            cost_delta("w-a", run_id, 1, 300, false),
            cost_delta("w-b", run_id, 1, 333, false),
        ]))
        .await
        .unwrap();
    assert_eq!(state.total_llm_cost_nano_usd(), 633);
    assert!(!state.is_stopped());
    assert!(!state.llm_budget_exhausted());

    // Cluster-wide cumulative spend reaches the cap -> StopCommand to every worker.
    client
        .stream_metrics(tokio_stream::iter(vec![cost_delta(
            "w-c", run_id, 1, 367, false,
        )]))
        .await
        .unwrap();
    assert_eq!(state.total_llm_cost_nano_usd(), 1_000);
    assert!(state.llm_budget_exhausted());
    assert!(state.is_stopped(), "global breach stops the run (exit 2)");
    for stream in &mut streams {
        let stop = next_matching(stream, |p| match p {
            control_command::Payload::Stop(s) => Some(s),
            _ => None,
        })
        .await;
        assert_eq!(stop.run_id, run_id);
        assert!(
            stop.reason.contains("LLM cost cap reached") && stop.reason.contains("1000 nano-USD"),
            "unexpected stop reason: {}",
            stop.reason
        );
    }

    drop((client, streams));
    let _ = shutdown_tx.send(true);
    let _ = handle.await;
}

#[tokio::test]
async fn worker_shard_exhaustion_stops_cluster_and_no_cap_never_stops() {
    // A worker reporting its floor(cap / W) shard as exhausted stops the whole run.
    let run_id = "run-cost-exhausted";
    let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let (mut client, mut streams) = fake_workers(&plaintext_sec(addr), &["w-a", "w-b"]).await;
    assert_eq!(
        state.broadcast_start_run(start_cmd(run_id, Some(7))).await,
        2
    );
    for stream in &mut streams {
        let start = next_matching(stream, |p| match p {
            control_command::Payload::StartRun(s) => Some(s),
            _ => None,
        })
        .await;
        assert_eq!(start.max_estimated_cost_nano_usd, Some(3));
    }
    client
        .stream_metrics(tokio_stream::iter(vec![cost_delta(
            "w-a", run_id, 1, 3, true,
        )]))
        .await
        .unwrap();
    assert!(state.llm_budget_exhausted());
    assert!(state.is_stopped());
    let stop = next_matching(&mut streams[1], |p| match p {
        control_command::Payload::Stop(s) => Some(s),
        _ => None,
    })
    .await;
    assert!(
        stop.reason.contains("worker 'w-a' exhausted"),
        "{}",
        stop.reason
    );
    drop((client, streams));
    let _ = shutdown_tx.send(true);
    let _ = handle.await;

    // Without a cap: no shard is sent and spend is only tracked.
    let run_id = "run-cost-uncapped";
    let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let (mut client, mut streams) = fake_workers(&plaintext_sec(addr), &["w-a"]).await;
    assert_eq!(state.broadcast_start_run(start_cmd(run_id, None)).await, 1);
    let start = next_matching(&mut streams[0], |p| match p {
        control_command::Payload::StartRun(s) => Some(s),
        _ => None,
    })
    .await;
    assert_eq!(start.max_estimated_cost_nano_usd, None);
    client
        .stream_metrics(tokio_stream::iter(vec![cost_delta(
            "w-a",
            run_id,
            1,
            u64::MAX / 2,
            false,
        )]))
        .await
        .unwrap();
    assert_eq!(state.total_llm_cost_nano_usd(), u64::MAX / 2);
    assert!(!state.is_stopped());
    assert!(!state.llm_budget_exhausted());
    drop((client, streams));
    let _ = shutdown_tx.send(true);
    let _ = handle.await;
}

/// End to end: two real workers run a `kind: llm` spec against a loopback SSE mock. The global
/// cap is sharded `floor(cap / 2)`, so the cluster's total settled spend stays within the cap
/// (without sharding each worker would spend the full cap), and the first exhausted shard makes
/// the coordinator broadcast `StopCommand`.
#[cfg(feature = "llm")]
#[tokio::test]
async fn distributed_llm_run_enforces_sharded_cost_cap_end_to_end() {
    use loadbench_cluster::WorkerPolicyCeiling;
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{WorkerRuntimeState, run_worker_session};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::safety::OperatorCliOverrides;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Usage per call: prompt 11 (4 cached), completion 3 (1 reasoning).
    const FRAMES: &[&str] = &[
        r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}"#,
        r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#,
        "[DONE]",
    ];
    // input $1/1M = 1_000 nano/token, output $2/1M = 2_000 nano/token (cached = input,
    // reasoning = output): 7*1000 + 4*1000 + 2*2000 + 1*2000.
    const CALL_COST_NANO: u64 = 17_000;
    // ~13 char/4 prompt tokens * 1_000 + max_tokens 10 * 2_000.
    const RESERVATION_NANO: u64 = 33_000;
    const CAP_NANO: u64 = 100_000;

    let llm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = llm.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut read = 0usize;
                // Read headers + body (Content-Length) before answering.
                loop {
                    let n = tcp.read(&mut buf[read..]).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    read += n;
                    let text = String::from_utf8_lossy(&buf[..read]).to_string();
                    if let Some(hdr_end) = text.find("\r\n\r\n") {
                        let len = text[..hdr_end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if read >= hdr_end + 4 + len {
                            break;
                        }
                    }
                }
                let body: String = FRAMES.iter().map(|f| format!("data: {f}\n\n")).collect();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{llm_addr}"
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 2
    duration: "20s"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", max_tokens: 10, stream: true }}
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();

    let run_id = "run-llm-cost-e2e";
    let state = Arc::new(CoordinatorState::new(
        run_id,
        Duration::from_millis(200),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let sec = plaintext_sec(addr);
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let mut workers = Vec::new();
    for id in ["w1", "w2"] {
        let (s, c) = (sec.clone(), ceiling.clone());
        let st = Arc::new(WorkerRuntimeState::new(id));
        let (_tx, rx) = watch::channel(false);
        workers.push(tokio::spawn(async move {
            let _keep = _tx;
            run_worker_session(&s, id.to_string(), c, st, rx).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    state.check_worker_feature_parity(&spec).await.unwrap();

    let started = std::time::Instant::now();
    let (delivered, _) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: run_id.to_string(),
            target_url: spec.target.clone(),
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 2,
            max_rps: 0,
            duration_ms: 20_000,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml,
            proto_bundle: None,
            connections: None,
            max_estimated_cost_nano_usd: Some(CAP_NANO),
            llm_operator_managed: false,
            llm_operator_pricing: Vec::new(),
        })
        .await;
    assert_eq!(delivered, 2);

    tokio::time::timeout(Duration::from_secs(15), async {
        while !state.llm_budget_exhausted() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a worker exhausts its 50_000 nano-USD shard well before the 20s phase ends");
    assert!(state.is_stopped(), "coordinator broadcast StopCommand");
    assert!(started.elapsed() < Duration::from_secs(15));

    // Let every worker flush its final telemetry bucket.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Shard = floor(100_000 / 2) = 50_000: one call settles (17_000), the second reservation
    // fits (17_000 + 33_000 = 50_000), the third is refused -> at most 2 calls per worker.
    let shard = CAP_NANO / 2;
    let max_calls_per_worker = 1 + (shard - RESERVATION_NANO) / CALL_COST_NANO;
    assert_eq!(max_calls_per_worker, 2);
    let total = state.total_llm_cost_nano_usd();
    assert!(total > 0, "worker telemetry carries settled LLM spend");
    assert_eq!(
        total % CALL_COST_NANO,
        0,
        "exact integer per-call settlement"
    );
    assert!(
        total <= 2 * max_calls_per_worker * CALL_COST_NANO,
        "total {total} nano-USD exceeds the sharded budget"
    );
    assert!(
        total <= CAP_NANO,
        "cluster spend {total} exceeds global cap"
    );

    let _ = state.broadcast_stop(run_id, "done").await;
    for w in workers {
        let _ = tokio::time::timeout(Duration::from_secs(3), w).await;
    }
    let _ = shutdown_tx.send(true);
    let _ = handle.await;
}

/// Review round 1 (#120 AC3 / #181): a coordinator `--policy` cost cap carries the D5 strict
/// rules and operator pricing floors to every worker, and the coordinator runs the cost pre-flight
/// itself (exit 3) before dispatch.
#[cfg(feature = "llm")]
#[test]
fn coordinator_operator_policy_llm_rules_reach_workers() {
    use loadbench_cluster::data_sync::{apply_coordinator_llm_policy, coordinator_llm_preflight};
    use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
    use loadbench_core::safety::{
        DEFAULT_RESERVATION_MAX_TOKENS, ModelPricing, OperatorCliOverrides, OperatorPolicy,
        plan_llm_costs,
    };

    fn spec(pricing: &str, max_tokens: &str) -> Spec {
        let yaml = format!(
            r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
{pricing}phases:
  - {{ name: "p", executor: "constant-vus", vus: 1, duration: "1s" }}
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", stream: true{max_tokens} }}
"#
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }
    const SPEC_PRICING: &str = "pricing:\n  test-model: { input_per_1m: 1, output_per_1m: 2 }\n";
    let floor = ModelPricing {
        input_per_1m: 5_000_000_000,
        output_per_1m: 1_000_000_000,
        cached_per_1m: None,
        reasoning_per_1m: None,
    };

    // Coordinator: `--policy` with a cap and an operator price for the model.
    let mut coordinator_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        max_estimated_cost_usd: Some(1_000_000_000),
        ..Default::default()
    });
    coordinator_policy.operator_managed = true;
    coordinator_policy
        .pricing
        .insert("test-model".to_string(), floor);

    // (a) Missing max_tokens fails on the coordinator before dispatch.
    let no_max = spec(SPEC_PRICING, "");
    let err = coordinator_llm_preflight(&no_max, &coordinator_policy.intersect(&no_max.safety))
        .unwrap_err();
    assert!(err.to_string().contains("max_tokens"), "{err}");

    let with_max = spec(SPEC_PRICING, ", max_tokens: 10");
    let (managed, pricing) =
        coordinator_llm_preflight(&with_max, &coordinator_policy.intersect(&with_max.safety))
            .unwrap();
    assert!(managed);
    assert_eq!(pricing.len(), 1);
    assert_eq!(pricing[0].model, "test-model");
    assert_eq!(pricing[0].input_per_1m, 5_000_000_000);

    // Worker without its own `--policy`.
    let worker_policy = OperatorPolicy::from_cli(&OperatorCliOverrides::default());
    let mut cmd = start_cmd("run-policy", Some(500_000_000));
    cmd.llm_operator_managed = managed;
    cmd.llm_operator_pricing = pricing;
    let worker_effective = |s: &Spec| {
        let mut eff = worker_policy.intersect(&s.safety);
        eff.max_estimated_cost_usd = cmd.max_estimated_cost_nano_usd;
        eff
    };

    // Before the fix a worker silently reserved the 4096 default instead of failing.
    let rule = plan_llm_costs(&no_max, &worker_effective(&no_max)).unwrap()[&(0, 0)].clone();
    assert_eq!(rule.fallback_max_tokens, DEFAULT_RESERVATION_MAX_TOKENS);
    let mut eff = worker_effective(&no_max);
    apply_coordinator_llm_policy(&mut eff, &cmd);
    assert!(eff.operator_managed);
    let err = plan_llm_costs(&no_max, &eff).unwrap_err();
    assert!(err.to_string().contains("max_tokens"), "{err}");

    // (b) The coordinator floor applies on the worker: spec input $1/1M is raised to $5/1M.
    let mut eff = worker_effective(&with_max);
    apply_coordinator_llm_policy(&mut eff, &cmd);
    let rule = plan_llm_costs(&with_max, &eff).unwrap()[&(0, 0)].clone();
    assert_eq!(rule.pricing.input_per_1m, 5_000_000_000);
    assert_eq!(
        rule.pricing.output_per_1m, 2_000_000_000,
        "spec higher wins"
    );

    // (c) A model priced only by the coordinator policy no longer fails on every worker.
    let unpriced = spec("", ", max_tokens: 10");
    assert!(plan_llm_costs(&unpriced, &worker_effective(&unpriced)).is_err());
    let mut eff = worker_effective(&unpriced);
    apply_coordinator_llm_policy(&mut eff, &cmd);
    let rule = plan_llm_costs(&unpriced, &eff).unwrap()[&(0, 0)].clone();
    assert_eq!(rule.pricing, floor);

    // Without a coordinator policy nothing changes on the worker.
    let mut eff = worker_effective(&with_max);
    apply_coordinator_llm_policy(&mut eff, &start_cmd("run-plain", None));
    assert!(!eff.operator_managed);
    assert!(eff.pricing.is_empty());
}

/// Review round 2, finding 11: the coordinator copies `llm_operator_managed` /
/// `llm_operator_pricing` into every worker's sharded `StartRunCommand` unchanged, and the
/// worker-side policy built from the *received* shard enforces the strict `max_tokens` rule and
/// the operator price floor.
#[cfg(feature = "llm")]
#[tokio::test]
async fn start_run_shards_carry_coordinator_llm_policy_to_every_worker() {
    use loadbench_cluster::data_sync::apply_worker_llm_policy;
    use loadbench_cluster::pb::LlmModelPricing;
    use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
    use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, plan_llm_costs};

    fn spec(max_tokens: &str) -> Spec {
        let yaml = format!(
            r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - {{ name: "p", executor: "constant-vus", vus: 1, duration: "1s" }}
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", stream: true{max_tokens} }}
"#
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    let run_id = "run-cost-policy-shard";
    let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();
    let (client, mut streams) = fake_workers(&plaintext_sec(addr), &["w-a", "w-b"]).await;

    let pricing = vec![LlmModelPricing {
        model: "test-model".to_string(),
        input_per_1m: 5_000_000_000,
        output_per_1m: 1_000_000_000,
        cached_per_1m: Some(7),
        reasoning_per_1m: None,
    }];
    let mut template = start_cmd(run_id, Some(1_000_000_000));
    template.llm_operator_managed = true;
    template.llm_operator_pricing = pricing.clone();
    assert_eq!(state.broadcast_start_run(template).await, 2);

    let no_max = spec("");
    let with_max = spec(", max_tokens: 10");
    let worker_policy = OperatorPolicy::from_cli(&OperatorCliOverrides::default());
    for stream in &mut streams {
        let shard = next_matching(stream, |p| match p {
            control_command::Payload::StartRun(s) => Some(s),
            _ => None,
        })
        .await;
        assert!(
            shard.llm_operator_managed,
            "operator flag reaches the worker"
        );
        assert_eq!(
            shard.llm_operator_pricing, pricing,
            "pricing reaches the worker"
        );
        assert_eq!(shard.max_estimated_cost_nano_usd, Some(500_000_000));

        // Worker side, built from the received shard: strict max_tokens + operator floor.
        let mut eff = worker_policy.intersect(&no_max.safety);
        apply_worker_llm_policy(&mut eff, &shard);
        assert!(eff.operator_managed);
        assert_eq!(eff.max_estimated_cost_usd, Some(500_000_000));
        let err = plan_llm_costs(&no_max, &eff).unwrap_err();
        assert!(err.to_string().contains("max_tokens"), "{err}");
        let mut eff = worker_policy.intersect(&with_max.safety);
        apply_worker_llm_policy(&mut eff, &shard);
        let rule = plan_llm_costs(&with_max, &eff).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.pricing.input_per_1m, 5_000_000_000, "operator floor");
        assert_eq!(
            rule.pricing.output_per_1m, 2_000_000_000,
            "spec higher wins"
        );
    }

    drop((client, streams));
    let _ = shutdown_tx.send(true);
    let _ = handle.await;
}
