use std::time::{Duration, Instant};

use super::super::*;
use super::helpers::base_runner_spec;
use crate::config::{ExecutorKind, PhaseConfig};
use crate::engine::lifecycle::ShutdownSignal;
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{ShutdownController, TransportConfig};

#[tokio::test]
async fn run_reports_dispatch_lag_for_open_loop_and_zero_for_closed_loop() {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if sock
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    for (executor, expect_lag) in [
        (ExecutorKind::ConstantArrivalRate, true),
        (ExecutorKind::ConstantVus, false),
    ] {
        let mut spec = base_runner_spec();
        spec.target = format!("http://{addr}");
        spec.phases[0].executor = executor;
        spec.phases[0].rate = Some(20);
        spec.phases[0].vus = Some(1);
        spec.phases[0].duration = "300ms".to_string();
        let mut op = OperatorPolicy::default();
        op.cidrs.allow_loopback = true;
        let effective = op.intersect(&spec.safety);
        let runner = ScenarioRunner::new(
            spec,
            effective,
            Some(SsrfPolicy {
                allow_loopback: Some(vec![]),
                ..SsrfPolicy::default()
            }),
            Redactor::new(),
            TransportConfig::default(),
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            16,
        )
        .await
        .expect("runner");
        let summary = runner.run(false).await.expect("run");
        assert!(summary.completed_iterations > 0, "{executor:?}");
        if expect_lag {
            assert!(summary.dispatch_lag_p99_ms > 0.0, "{executor:?}");
        } else {
            assert_eq!(summary.dispatch_lag_p99_ms, 0.0, "{executor:?}");
        }
    }
}

#[test]
fn shutdown_signal_separates_sigint_from_internal_graceful_stop() {
    let sig = ShutdownSignal::new(ShutdownController::new(), ShutdownController::new());
    assert_eq!(sig.stage(), 0);
    assert!(!sig.sigint_triggered());

    sig.trigger_graceful_stop();
    assert_eq!(sig.stage(), 1);
    assert!(
        !sig.sigint_triggered(),
        "internal graceful stop must not mark sigint_triggered"
    );

    sig.trigger_hard_stop();
    assert_eq!(sig.stage(), 2);
    assert!(
        !sig.sigint_triggered(),
        "internal hard stop must not mark sigint_triggered"
    );

    let sig2 = ShutdownSignal::new(ShutdownController::new(), ShutdownController::new());
    assert_eq!(sig2.handle_sigint(), 1);
    assert!(sig2.sigint_triggered());
}

#[tokio::test]
async fn h1_runner_exposes_client_cert_reloader_with_preloaded_pem_and_redacted_debug() {
    use crate::config::{AuthConfig, MtlsClientRotationConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let key_a = rcgen::KeyPair::generate().unwrap();
    let cert_a = rcgen::CertificateParams::new(vec!["a.test".to_owned()])
        .unwrap()
        .self_signed(&key_a)
        .unwrap();
    let key_b = rcgen::KeyPair::generate().unwrap();
    let cert_b = rcgen::CertificateParams::new(vec!["b.test".to_owned()])
        .unwrap()
        .self_signed(&key_b)
        .unwrap();

    let mut spec = base_runner_spec();
    spec.auth = Some(AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: "<preloaded:mtls_client_cert>".to_owned(),
            client_key: "<preloaded:mtls_client_key>".to_owned(),
            refresh_interval: Some("10ms".to_owned()),
        }),
        ..Default::default()
    });

    let opts = RunnerOptions::default().with_preloaded_client_cert_pem(
        cert_a.pem().into_bytes(),
        zeroize::Zeroizing::new(key_a.serialize_pem().into_bytes()),
    );
    let dbg = format!("{opts:?}");
    assert!(dbg.contains("has_preloaded_client_cert_pem: true"), "{dbg}");
    assert!(!dbg.contains("PRIVATE KEY"), "{dbg}");

    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let runner = ScenarioRunner::new_with_options(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        opts,
    )
    .await
    .unwrap();

    let reloader = runner.client_cert_reloader().expect("reloader exposed");
    assert_eq!(reloader.generation(), 0);
    reloader
        .reload_from_pem(cert_b.pem().as_bytes(), key_b.serialize_pem().as_bytes())
        .unwrap();
    assert_eq!(reloader.generation(), 1);
}

#[tokio::test]
async fn m8_runner_uses_filtered_aws_env_instead_of_ambient_process_env() {
    use crate::config::{AuthConfig, AwsCredentialSource, AwsSigV4Config};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.auth = Some(AuthConfig {
        aws_sigv4: Some(AwsSigV4Config {
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
            credentials: Some(AwsCredentialSource::Env),
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            role_arn: None,
            web_identity_token_file: None,
        }),
        ..Default::default()
    });
    let policy = OperatorPolicy::default().intersect(&spec.safety);

    // 1. Empty filtered env fails credential resolution even if ambient env vars exist.
    let empty_env: crate::transport::aws_credentials::EnvLookup = Arc::new(|_| None);
    let err = match ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_aws_env(empty_env),
    )
    .await
    {
        Ok(_) => panic!("empty filtered aws_env must reject env credentials"),
        Err(e) => e,
    };
    assert!(
        matches!(err, RunnerError::TransportAuth(_)),
        "expected TransportAuth error, got {err:?}"
    );

    // 2. Allowlisted filtered env resolves credentials and signs requests with those values.
    let filtered_env: crate::transport::aws_credentials::EnvLookup = Arc::new(|name| match name {
        "AWS_ACCESS_KEY_ID" => Some("AKIDFILTERED00000001".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("filtered-secret-not-real".to_owned()),
        _ => None,
    });
    let runner = ScenarioRunner::new_with_options(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_aws_env(filtered_env),
    )
    .await
    .unwrap();
    let signer = runner
        .runtime
        .transport_auth
        .signer
        .as_ref()
        .expect("signer constructed");
    let creds = signer.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "AKIDFILTERED00000001");
}

#[tokio::test]
async fn zero_work_phase_sleep_opt_in_preserves_default_fast_skip_and_cancels_on_shutdown() {
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.phases = vec![PhaseConfig {
        name: "zero".to_owned(),
        executor: ExecutorKind::ConstantVus,
        vus: Some(1),
        start_vus: None,
        end_vus: None,
        rate: None,
        start_rate: None,
        end_rate: None,
        max_in_flight: Some(0),
        duration: "200ms".to_owned(),
        record_metrics: true,
    }];
    let policy = crate::safety::OperatorPolicy::default().intersect(&spec.safety);

    // 1. Default RunnerOptions (`sleep_zero_work_phases: false`) fast-skips `max_in_flight: 0`.
    let default_runner = ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    let summary = default_runner.run(false).await.unwrap();
    assert_eq!(summary.http_reqs_total, 0);
    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "default RunnerOptions must fast-skip zero-work phase, took {:?}",
        t0.elapsed()
    );

    // 2. Opt-in `with_sleep_zero_work_phases(true)` sleeps `schedule.duration()`.
    let sleep_runner = ScenarioRunner::new_with_options(
        spec.clone(),
        policy.clone(),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_sleep_zero_work_phases(true),
    )
    .await
    .unwrap();
    let t1 = Instant::now();
    let summary = sleep_runner.run(false).await.unwrap();
    assert_eq!(summary.http_reqs_total, 0);
    assert!(
        t1.elapsed() >= Duration::from_millis(150),
        "sleep_zero_work_phases(true) must sleep phase duration, took {:?}",
        t1.elapsed()
    );

    // 3. Opt-in sleep cancels promptly on shutdown signal.
    let mut long_spec = spec;
    long_spec.phases[0].duration = "5s".to_owned();
    let cancel_runner = ScenarioRunner::new_with_options(
        long_spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default().with_sleep_zero_work_phases(true),
    )
    .await
    .unwrap();
    let t2 = Instant::now();
    let ((), run_res) = tokio::join!(
        async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_runner.shutdown_signal().trigger_graceful_stop();
        },
        cancel_runner.run(false),
    );
    let _ = run_res.unwrap();
    assert!(
        t2.elapsed() < Duration::from_millis(500),
        "zero-work phase sleep must cancel promptly on shutdown, took {:?}",
        t2.elapsed()
    );
}
