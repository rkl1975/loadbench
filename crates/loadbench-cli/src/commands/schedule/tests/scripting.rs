#[cfg(feature = "scripting")]
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(feature = "scripting")]
use loadbench_core::config::{self, EnvOptions, ProcessEnv};
#[cfg(feature = "scripting")]
use loadbench_core::safety::Redactor;
#[cfg(feature = "scripting")]
use loadbench_core::schedule::{AlertFormat, CronExpr};

#[cfg(feature = "scripting")]
use super::super::loop_runner::schedule_async;
use super::super::{ScheduleArgs, execute_schedule};

#[cfg(feature = "scripting")]
#[tokio::test]
async fn schedule_exits_3_for_rhai_compile_error_unknown_jump_and_zero_policy() {
    use std::time::Instant;

    let compile_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"let x = ???;\"\n";
    let compile_spec = config::validate_str_with_env(
        compile_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    let jump_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          after_response:\n            script: \"resp.jump_to(\\\"missing_target\\\");\"\n";
    let jump_spec = config::validate_str_with_env(
        jump_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    for spec in [compile_spec, jump_spec] {
        for once in [true, false] {
            let args = ScheduleArgs {
                max_cost_nano_usd: None,
                spec: PathBuf::from("rhai_err.yaml"),
                cron: (!once).then(|| "0 0 1 1 *".to_string()),
                webhook: None,
                alert_format: "generic".to_string(),
                baseline: None,
                once,
                policy: None,
                allow_loopback: false,
                allow_private_cidrs: false,
                allow_hosts: None,
                min_samples: 100,
                tls_ca: None,
                allow_non_loopback_metrics: false,
            };
            let started = Instant::now();
            let code = schedule_async(
                &args,
                spec.clone(),
                (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
                AlertFormat::Generic,
                Redactor::new(),
            )
            .await;
            assert_eq!(code, ExitCode::from(3), "once={once}");
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
    }
}

#[cfg(feature = "scripting")]
#[test]
fn execute_schedule_exits_3_for_zero_policy() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let spec_path = dir.join(format!("loadbench_sched_rhai_ok_{pid}.yaml"));
    let policy_path = dir.join(format!("loadbench_sched_rhai_zero_policy_{pid}.yaml"));
    std::fs::write(
        &spec_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();
    std::fs::write(&policy_path, "max_hook_operations: 0\n").unwrap();
    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: spec_path.clone(),
        cron: None,
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: None,
        once: true,
        policy: Some(policy_path.clone()),
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };
    assert_eq!(execute_schedule(&args), ExitCode::from(3));
    let _ = std::fs::remove_file(&spec_path);
    let _ = std::fs::remove_file(&policy_path);
}

#[cfg(not(feature = "scripting"))]
#[test]
fn execute_schedule_exits_3_when_scripting_disabled() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let spec_path = dir.join(format!("loadbench_sched_rhai_disabled_{pid}.yaml"));
    std::fs::write(
        &spec_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();
    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: spec_path.clone(),
        cron: None,
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: None,
        once: true,
        policy: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };
    assert_eq!(execute_schedule(&args), ExitCode::from(3));
    let _ = std::fs::remove_file(&spec_path);
}
