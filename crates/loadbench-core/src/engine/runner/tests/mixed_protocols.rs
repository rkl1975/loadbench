use super::super::*;
use super::helpers::base_runner_spec;
use crate::config::ConfigError;
#[cfg(feature = "protocols")]
use crate::protocols::ProtocolConnector;
use crate::safety::Redactor;
use crate::transport::TransportConfig;

#[cfg(feature = "protocols")]
#[tokio::test]
async fn mixed_runner_initializes_only_referenced_protocol_runtimes() {
    use crate::config::{GrpcSpecConfig, GrpcStepConfig, SpecKind, StepConfig, WsStepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    const PROTO: &str = "syntax = \"proto3\"; package a; message M {} \
                             service S { rpc Call (M) returns (M); }";
    let http = StepConfig {
        get: Some("/".to_string()),
        ..Default::default()
    };
    let grpc = StepConfig {
        grpc: Some(GrpcStepConfig {
            method: "a.S/Call".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let ws = StepConfig {
        ws: Some(WsStepConfig::default()),
        ..Default::default()
    };
    for (steps, want_grpc, want_ws) in [
        (vec![http.clone(), grpc.clone()], true, false),
        (vec![http.clone(), ws], false, true),
        (vec![http], false, false),
    ] {
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Mixed;
        spec.scenarios[0].steps = steps;
        spec.grpc = want_grpc.then(|| GrpcSpecConfig {
            reflection: true,
            ..Default::default()
        });
        let mut options = RunnerOptions::default().with_max_ws_connections(4);
        options.grpc_descriptor_pool = Some(
            crate::protocols::load_descriptor_pool_from_proto_source("a.proto", PROTO).unwrap(),
        );
        let runner = ScenarioRunner::new_with_options(
            spec,
            OperatorPolicy::default().intersect(&Default::default()),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
            4,
            options,
        )
        .await
        .unwrap();
        let rt = &runner.runtime;
        assert_eq!(rt.grpc.is_some(), want_grpc);
        assert_eq!(rt.ws.is_some(), want_ws);
        assert_eq!(
            rt.target_connectors.len(),
            usize::from(want_grpc) + usize::from(want_ws)
        );
        #[cfg(feature = "http3")]
        assert!(rt.h3.is_none());
    }
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn mixed_targets_get_isolated_tls_and_share_the_connection_budget() {
    use crate::config::{GrpcSpecConfig, GrpcStepConfig, SpecKind, StepConfig, WsStepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    const PROTO: &str = "syntax = \"proto3\"; package a; message M {} \
                             service S { rpc Call (M) returns (M); }";
    let grpc = |target: &str| StepConfig {
        target: Some(target.to_string()),
        grpc: Some(GrpcStepConfig {
            method: "a.S/Call".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    // Same host, different ports: rustls would otherwise share sessions by server name.
    spec.scenarios[0].steps = vec![
        grpc("https://svc.example.com:8443"),
        grpc("https://svc.example.com:9443"),
        StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        },
    ];
    spec.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    let mut options = RunnerOptions::default()
        .with_max_grpc_connections(7)
        .with_max_ws_connections(7);
    options.grpc_descriptor_pool =
        Some(crate::protocols::load_descriptor_pool_from_proto_source("a.proto", PROTO).unwrap());
    let runner = ScenarioRunner::new_with_options(
        spec,
        OperatorPolicy::default().intersect(&Default::default()),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        options,
    )
    .await
    .unwrap();
    let rt = &runner.runtime;
    let connectors: Vec<&Arc<ProtocolConnector>> = rt.target_connectors.values().collect();
    assert_eq!(connectors.len(), 3);
    for (i, a) in connectors.iter().enumerate() {
        assert!(!Arc::ptr_eq(
            a.tls_config(),
            rt.protocol_connector.tls_config()
        ));
        for b in &connectors[i + 1..] {
            assert!(!Arc::ptr_eq(a.tls_config(), b.tls_config()));
        }
    }
    // 7 connections over 3 pooled targets: 2 slots each.
    assert_eq!(rt.grpc.as_ref().unwrap().max_connections, Some(2));
    assert_eq!(rt.ws.as_ref().unwrap().max_connections, Some(2));
    assert_eq!(rt.grpc.as_ref().unwrap().slot_id(5), 1);
}

#[tokio::test]
async fn scenario_runner_fails_fast_on_disabled_features_before_feeder_io() {
    use crate::config::SpecKind;
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::default().intersect(&Default::default());

    #[cfg(not(feature = "protocols"))]
    {
        use crate::config::{
            FeederConfig, GrpcStepConfig, SseStepConfig, StepConfig, WsStepConfig,
        };
        for (kind, step, expected_cap) in [
            (
                SpecKind::Grpc,
                StepConfig {
                    grpc: Some(GrpcStepConfig {
                        method: "orders.v1.OrderService/Create".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                "grpc",
            ),
            (
                SpecKind::Ws,
                StepConfig {
                    ws: Some(WsStepConfig::default()),
                    ..Default::default()
                },
                "ws",
            ),
            (
                SpecKind::Sse,
                StepConfig {
                    sse: Some(SseStepConfig {
                        path: "/events".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                "sse",
            ),
        ] {
            let mut spec = base_runner_spec();
            spec.kind = kind;
            spec.scenarios[0].steps[0] = step;
            // Non-existent feeder path proves ScenarioRunner::new checks features BEFORE feeder I/O.
            spec.feeders.insert(
                "missing".to_string(),
                FeederConfig {
                    path: "/nonexistent/loadbench_must_not_open.csv".to_string(),
                    mode: Default::default(),
                    on_exhausted: Default::default(),
                    sensitive_columns: Vec::new(),
                    object_store: None,
                },
            );

            let err_new = match ScenarioRunner::new(
                spec.clone(),
                policy.clone(),
                None,
                Redactor::new(),
                TransportConfig::default(),
                Arc::clone(&dns),
                16,
            )
            .await
            {
                Ok(_) => panic!("disabled protocols must fail in ScenarioRunner::new"),
                Err(e) => e,
            };
            assert!(matches!(
                err_new,
                RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "protocols",
                    capability,
                    ref path,
                }) if capability == expected_cap && path == "/kind"
            ));

            let err_feeders = match ScenarioRunner::new_with_feeders(
                spec,
                policy.clone(),
                None,
                Redactor::new(),
                TransportConfig::default(),
                Arc::clone(&dns),
                16,
                Vec::new(),
            )
            .await
            {
                Ok(_) => {
                    panic!("disabled protocols must fail in ScenarioRunner::new_with_feeders")
                }
                Err(e) => e,
            };
            assert!(matches!(
                err_feeders,
                RunnerError::Config(ConfigError::UnsupportedFeature {
                    feature: "protocols",
                    capability,
                    ref path,
                }) if capability == expected_cap && path == "/kind"
            ));
        }
    }

    #[cfg(not(feature = "http3"))]
    {
        use crate::config::FeederConfig;
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Http3;
        spec.feeders.insert(
            "missing".to_string(),
            FeederConfig {
                path: "/nonexistent/loadbench_must_not_open.csv".to_string(),
                mode: Default::default(),
                on_exhausted: Default::default(),
                sensitive_columns: Vec::new(),
                object_store: None,
            },
        );
        let err = match ScenarioRunner::new(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
        )
        .await
        {
            Ok(_) => panic!("disabled http3 must fail before feeder I/O"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "http3",
                capability: "http3",
                ref path,
            }) if path == "/kind"
        ));
    }

    #[cfg(not(feature = "telemetry"))]
    {
        use crate::config::TelemetryConfig;
        let mut spec = base_runner_spec();
        spec.telemetry = Some(TelemetryConfig::default());
        let err = match ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        {
            Ok(_) => panic!("disabled telemetry must fail"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "telemetry",
                ref path,
            }) if path == "/telemetry"
        ));
    }

    #[cfg(not(feature = "scripting"))]
    {
        use crate::config::HooksConfig;
        let mut spec = base_runner_spec();
        spec.hooks = Some(HooksConfig {
            max_operations: Some(100),
            ..Default::default()
        });
        let err = match ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        {
            Ok(_) => panic!("disabled scripting must fail"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            }) if path == "/hooks"
        ));
    }

    #[cfg(feature = "http3")]
    {
        let mut spec = base_runner_spec();
        spec.kind = SpecKind::Http3;
        let runner = ScenarioRunner::new_with_feeders(
            spec,
            policy.clone(),
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            16,
            Vec::new(),
        )
        .await
        .expect("http3 runner construction should succeed when http3 feature is enabled");
        let dry = runner
            .dry_run()
            .await
            .expect("http3 dry_run should succeed");
        assert_eq!(dry.scenarios, 1);
        assert_eq!(dry.rendered_preview_urls.len(), 1);
    }

    let _ = (dns, policy);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn mixed_http3_targets_get_isolated_h3_clients_and_tls_configs() {
    use crate::config::{SpecKind, StepConfig, StepProtocol};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    spec.scenarios[0].steps = vec![
        StepConfig {
            target: Some("https://h3.example.com:443".to_string()),
            protocol: Some(StepProtocol::Http3),
            get: Some("/a".to_string()),
            ..Default::default()
        },
        StepConfig {
            target: Some("https://h3.example.com:8443".to_string()),
            protocol: Some(StepProtocol::Http3),
            get: Some("/b".to_string()),
            ..Default::default()
        },
    ];
    let runner = ScenarioRunner::new_with_options(
        spec,
        OperatorPolicy::default().intersect(&Default::default()),
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let rt = &runner.runtime;
    assert!(rt.h3.is_none());
    assert_eq!(rt.h3_targets.len(), 2);
    let c1 = rt.h3_targets.get("https://h3.example.com:443").unwrap();
    let c2 = rt.h3_targets.get("https://h3.example.com:8443").unwrap();
    assert!(!Arc::ptr_eq(c1, c2));
    assert!(!Arc::ptr_eq(
        c1.connector().tls_config(),
        c2.connector().tls_config()
    ));
}

#[tokio::test]
async fn scenario_runner_enforces_effective_allow_hosts_even_when_ssrf_policy_is_none() {
    use crate::config::{SpecKind, StepConfig};
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.kind = SpecKind::Mixed;
    spec.safety.allow_hosts = vec!["allowed.example.com".to_string()];
    spec.scenarios[0].steps = vec![StepConfig {
        target: Some("https://evil.example.com".to_string()),
        get: Some("/".to_string()),
        ..Default::default()
    }];
    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let err = match ScenarioRunner::new(
        spec,
        policy,
        None,
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        4,
    )
    .await
    {
        Ok(_) => panic!("disallowed step target must be rejected even with ssrf_policy: None"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        RunnerError::Config(ConfigError::SemanticValidation { .. })
    ));
}

#[cfg(feature = "protocols")]
#[test]
fn top_level_grpc_error_mentions_mixed() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://example.com"
grpc:
  reflection: true
phases:
  - { name: p, executor: constant-vus, vus: 1, duration: 1s }
scenarios:
  - name: s
    steps:
      - { get: / }
"#;
    let err = crate::config::validate_str_with_env(
        yaml,
        &crate::config::ProcessEnv,
        crate::config::EnvOptions::default(),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("mixed"), "{msg}");
}
