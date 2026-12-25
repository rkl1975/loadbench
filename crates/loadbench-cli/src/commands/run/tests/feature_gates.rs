use std::path::PathBuf;
use std::process::ExitCode;

use super::super::execute::run_async;
use super::super::execute_run;
use super::{default_run_args, minimal_spec};

#[test]
fn execute_run_exits_3_for_disabled_features_including_dry_run_and_smoke() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let cases = [
        (
            "grpc",
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
        ),
        (
            "ws",
            "version: \"1\"\nkind: \"ws\"\ntarget: \"wss://ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"ping\"\n",
        ),
        (
            "sse",
            "version: \"1\"\nkind: \"sse\"\ntarget: \"https://sse.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n",
        ),
        (
            "llm",
            "version: \"1\"\nkind: \"llm\"\ntarget: \"https://llm.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/v1/chat/completions\"\n          json:\n            model: \"test-model\"\n            stream: true\n",
        ),
        (
            "http3",
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "telemetry",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  otlp:\n    endpoint: \"https://otel.example.com/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "hooks",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  before_request: \"fn before_request(req) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
    ];

    for (label, yaml) in cases {
        let path = dir.join(format!("loadbench_run_gate_{pid}_{label}.yaml"));
        std::fs::write(&path, yaml).unwrap();

        for (dry_run, smoke) in [(false, false), (true, false), (false, true)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry_run;
            args.smoke = smoke;
            // In both slim builds (UnsupportedFeature) and pre-Phase-2 protocol builds (guard),
            // non-ready specs fail cleanly with ExitCode::from(3).
            if matches!(label, "grpc" | "ws" | "sse") && !cfg!(feature = "protocols")
                || label == "llm" && !cfg!(feature = "llm")
                || label == "http3" && !cfg!(feature = "http3")
                || label == "telemetry" && !cfg!(feature = "telemetry")
                || label == "hooks" && !cfg!(feature = "scripting")
            {
                assert_eq!(
                    execute_run(&args),
                    ExitCode::from(3),
                    "{label} (dry_run={dry_run}, smoke={smoke}) must exit 3"
                );
            }
        }

        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(any(not(feature = "http3"), not(feature = "protocols")))]
#[tokio::test]
async fn run_async_exits_3_for_ws_and_disabled_features() {
    use loadbench_core::config::SpecKind;

    #[cfg(not(feature = "http3"))]
    {
        let mut h3_spec = minimal_spec(Vec::new());
        h3_spec.kind = SpecKind::Http3;
        let args = default_run_args(PathBuf::from("http3.yaml"));
        assert_eq!(run_async(&args, h3_spec).await, ExitCode::from(3));
    }

    #[cfg(not(feature = "protocols"))]
    {
        use loadbench_core::config::{StepConfig, WsStepConfig};
        let mut ws_spec = minimal_spec(Vec::new());
        ws_spec.kind = SpecKind::Ws;
        ws_spec.target = "wss://ws.example.com".to_string();
        ws_spec.scenarios[0].steps[0] = StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        };
        let ws_args = default_run_args(PathBuf::from("ws.yaml"));
        assert_eq!(run_async(&ws_args, ws_spec).await, ExitCode::from(3));
    }
}

#[tokio::test]
async fn run_async_exits_3_for_unreadable_or_invalid_tls_ca() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let missing_ca = dir.join(format!("loadbench_missing_ca_{pid}.pem"));
    let _ = std::fs::remove_file(&missing_ca);
    let mut missing_args = default_run_args(PathBuf::from("spec.yaml"));
    missing_args.tls_ca = Some(missing_ca);
    assert_eq!(
        run_async(&missing_args, minimal_spec(Vec::new())).await,
        ExitCode::from(3)
    );

    let invalid_ca = dir.join(format!("loadbench_invalid_ca_{pid}.pem"));
    std::fs::write(&invalid_ca, "not a pem certificate").unwrap();
    let mut invalid_args = default_run_args(PathBuf::from("spec.yaml"));
    invalid_args.tls_ca = Some(invalid_ca.clone());
    assert_eq!(
        run_async(&invalid_args, minimal_spec(Vec::new())).await,
        ExitCode::from(3)
    );
    let _ = std::fs::remove_file(&invalid_ca);
}

#[cfg(feature = "telemetry")]
#[test]
fn execute_run_exits_3_for_non_loopback_metrics_and_telemetry_ssrf() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    // 1. Non-loopback metrics_server.bind without --allow-non-loopback-metrics -> exit 3
    //    in normal run, --dry-run, and --smoke.
    for bind in ["0.0.0.0:9090", "[::]:9090"] {
        let path = dir.join(format!(
            "loadbench_run_non_loopback_{pid}_{}.yaml",
            bind.replace([':', '[', ']'], "_")
        ));
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"{bind}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n"
        );
        std::fs::write(&path, yaml).unwrap();

        for (dry, smoke) in [(false, false), (true, false), (false, true)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry;
            args.smoke = smoke;
            assert_eq!(
                execute_run(&args),
                ExitCode::from(3),
                "bind={bind} dry={dry} smoke={smoke}"
            );
        }

        // With --allow-non-loopback-metrics, --dry-run passes validation (no bind in dry_run).
        let mut allowed_dry = default_run_args(path.clone());
        allowed_dry.dry_run = true;
        allowed_dry.allow_non_loopback_metrics = true;
        assert_eq!(execute_run(&allowed_dry), ExitCode::SUCCESS);

        let _ = std::fs::remove_file(&path);
    }

    // 2. Telemetry SSRF (metadata IP) fails run and --dry-run with exit code 3.
    let ssrf_path = dir.join(format!("loadbench_run_tel_ssrf_{pid}.yaml"));
    std::fs::write(
        &ssrf_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\", \"169.254.169.254\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://169.254.169.254/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
    )
    .unwrap();
    for dry in [false, true] {
        let mut args = default_run_args(ssrf_path.clone());
        args.dry_run = dry;
        assert_eq!(execute_run(&args), ExitCode::from(3));
    }
    let _ = std::fs::remove_file(&ssrf_path);

    // 3. Swarm Note N1: spec.safety.allow_hosts does NOT block external telemetry collector in --dry-run.
    let n1_path = dir.join(format!("loadbench_run_tel_n1_{pid}.yaml"));
    std::fs::write(
        &n1_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\"]\ntelemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.collector.example.org/api/v1/write\"\n  otlp:\n    endpoint: \"https://otel.collector.example.org/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
    )
    .unwrap();
    let mut n1_dry = default_run_args(n1_path.clone());
    n1_dry.dry_run = true;
    assert_eq!(execute_run(&n1_dry), ExitCode::SUCCESS);
    let _ = std::fs::remove_file(&n1_path);
}

#[cfg(feature = "scripting")]
#[test]
fn execute_run_exits_3_for_rhai_compile_missing_path_unknown_jump_and_zero_policy() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let compile_err_path = dir.join(format!("loadbench_run_rhai_compile_{pid}.yaml"));
    std::fs::write(
        &compile_err_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"let x = ???;\"\n",
    )
    .unwrap();

    let missing_rhai_path = dir.join(format!("loadbench_run_rhai_missing_{pid}.yaml"));
    std::fs::write(
        &missing_rhai_path,
        format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            path: \"{}\"\n",
            dir.join(format!("does_not_exist_{pid}.rhai")).display()
        ),
    )
    .unwrap();

    let unknown_jump_path = dir.join(format!("loadbench_run_rhai_jump_{pid}.yaml"));
    std::fs::write(
        &unknown_jump_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          after_response:\n            script: \"resp.jump_to(\\\"nonexistent_step\\\");\"\n",
    )
    .unwrap();

    for path in [&compile_err_path, &missing_rhai_path, &unknown_jump_path] {
        for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry_run;
            args.smoke = smoke;
            assert_eq!(
                execute_run(&args),
                ExitCode::from(3),
                "expected exit 3 for {} (dry_run={dry_run}, smoke={smoke})",
                path.display()
            );
        }
    }

    // Valid hooked spec with --policy max_hook_operations: 0 exits 3; without it, --dry-run exits 0.
    let valid_hook_path = dir.join(format!("loadbench_run_rhai_valid_{pid}.yaml"));
    std::fs::write(
        &valid_hook_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();
    let zero_policy_path = dir.join(format!("loadbench_run_rhai_zero_policy_{pid}.yaml"));
    std::fs::write(&zero_policy_path, "max_hook_operations: 0\n").unwrap();

    let mut zero_args = default_run_args(valid_hook_path.clone());
    zero_args.dry_run = true;
    zero_args.policy = Some(zero_policy_path.clone());
    assert_eq!(execute_run(&zero_args), ExitCode::from(3));

    let mut ok_dry = default_run_args(valid_hook_path.clone());
    ok_dry.dry_run = true;
    assert_eq!(execute_run(&ok_dry), ExitCode::SUCCESS);

    for p in [
        &compile_err_path,
        &missing_rhai_path,
        &unknown_jump_path,
        &valid_hook_path,
        &zero_policy_path,
    ] {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(not(feature = "scripting"))]
#[test]
fn execute_run_exits_3_for_hooks_when_scripting_disabled() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let hooked_path = dir.join(format!("loadbench_run_rhai_disabled_{pid}.yaml"));
    std::fs::write(
        &hooked_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();

    for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
        let mut args = default_run_args(hooked_path.clone());
        args.dry_run = dry_run;
        args.smoke = smoke;
        assert_eq!(
            execute_run(&args),
            ExitCode::from(3),
            "expected exit 3 when scripting disabled (dry_run={dry_run}, smoke={smoke})"
        );
    }
    let _ = std::fs::remove_file(&hooked_path);
}
