use super::super::*;
use super::helpers::minimal_http_spec;

#[cfg(not(feature = "protocols"))]
#[test]
fn check_spec_features_rejects_protocols_when_disabled() {
    for (kind, expected_cap) in [
        (SpecKind::Grpc, "grpc"),
        (SpecKind::Ws, "ws"),
        (SpecKind::Sse, "sse"),
    ] {
        let mut s = minimal_http_spec();
        s.kind = kind;
        let err = check_spec_features(&s).expect_err("disabled protocols must fail");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability,
                ref path,
            } if capability == expected_cap && path == "/kind"
        ));
    }

    let mut s_grpc = minimal_http_spec();
    s_grpc.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_grpc),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "grpc",
            ref path,
        }) if path == "/grpc"
    ));

    let mut s_step_ws = minimal_http_spec();
    s_step_ws.scenarios[0].steps[0].ws = Some(WsStepConfig::default());
    assert!(matches!(
        check_spec_features(&s_step_ws),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "ws",
            ref path,
        }) if path == "/scenarios/0/steps/0/ws"
    ));

    let mut s_setup_sse = minimal_http_spec();
    s_setup_sse.setup = vec![StepConfig {
        sse: Some(SseStepConfig::default()),
        ..Default::default()
    }];
    assert!(matches!(
        check_spec_features(&s_setup_sse),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "sse",
            ref path,
        }) if path == "/setup/0/sse"
    ));
}

#[cfg(not(feature = "http3"))]
#[test]
fn check_spec_features_rejects_http3_when_disabled() {
    let mut s = minimal_http_spec();
    s.kind = SpecKind::Http3;
    let err = check_spec_features(&s).expect_err("disabled http3 must fail");
    assert!(matches!(
        err,
        ConfigError::UnsupportedFeature {
            feature: "http3",
            capability: "http3",
            ref path,
        } if path == "/kind"
    ));
}

#[cfg(not(feature = "telemetry"))]
#[test]
fn check_spec_features_rejects_telemetry_when_disabled() {
    let mut s = minimal_http_spec();
    s.telemetry = Some(TelemetryConfig::default());
    assert!(matches!(
        check_spec_features(&s),
        Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "telemetry",
            ref path,
        }) if path == "/telemetry"
    ));

    s.telemetry = Some(TelemetryConfig {
        otlp: Some(OtlpSpecConfig {
            endpoint: "https://otel.example.com/v1/metrics".to_string(),
            headers: Default::default(),
            timeout: "10s".to_string(),
            interval: "10s".to_string(),
        }),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s),
        Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "otlp",
            ref path,
        }) if path == "/telemetry/otlp"
    ));
}

#[cfg(not(feature = "scripting"))]
#[test]
fn check_spec_features_rejects_scripting_when_disabled() {
    let mut s_top = minimal_http_spec();
    s_top.hooks = Some(HooksConfig {
        max_operations: Some(100),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_top),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/hooks"
    ));

    let mut s_step = minimal_http_spec();
    s_step.scenarios[0].steps[0].hooks = Some(HooksConfig::default());
    assert!(matches!(
        check_spec_features(&s_step),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/scenarios/0/steps/0/hooks"
    ));

    let mut s_auth = minimal_http_spec();
    s_auth.auth = Some(AuthConfig {
        refresh_interval: Some("5m".to_string()),
        step: Some(StepConfig {
            post: Some("/auth".to_string()),
            hooks: Some(HooksConfig::default()),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_auth),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/auth/step/hooks"
    ));
}

#[test]
fn required_features_flag_llm_for_spec_and_policy_cost_controls() {
    let mut s = minimal_http_spec();
    assert!(required_spec_features(&s).is_empty());

    s.safety.max_estimated_cost_usd = Some(100_000);
    let req = required_spec_features(&s);
    assert_eq!(
        req,
        vec![(
            "llm",
            "max_estimated_cost_usd",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    let slim = CompiledFeatures {
        protocols: true,
        http3: true,
        telemetry: true,
        scripting: true,
        llm: false,
        m5_spec: true,
        wasm_hooks: false,
        object_store: false,
        ceiling_presence: false,
    };
    assert!(CompiledFeatures::current().ceiling_presence);
    assert!(CompiledFeatures::current().supports("ceiling-presence"));
    assert!(CompiledFeatures::current().supports("ceiling_presence"));
    assert!(!slim.supports("ceiling-presence"));
    assert!(!slim.supports("ceiling_presence"));
    assert!(matches!(
        check_spec_features_against(&s, slim),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "max_estimated_cost_usd",
            ref path,
        }) if path == "/safety/max_estimated_cost_usd"
    ));

    s.safety.max_estimated_cost_usd = None;
    s.pricing.insert(
        "gpt-4o-mini".to_string(),
        crate::safety::ModelPricing {
            input_per_1m: 150,
            output_per_1m: 600,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    assert_eq!(
        required_spec_features(&s),
        vec![("llm", "pricing", "/pricing".to_string())]
    );

    let val = serde_json::json!({
        "version": "1",
        "kind": "http",
        "target": "http://127.0.0.1:8080",
        "safety": { "max_estimated_cost_usd": 0.5 },
        "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
    });
    #[cfg(not(feature = "llm"))]
    assert!(matches!(
        check_value_features(&val),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "max_estimated_cost_usd",
            ref path,
        }) if path == "/safety/max_estimated_cost_usd"
    ));
    #[cfg(feature = "llm")]
    assert!(check_value_features(&val).is_ok());

    // Policy-level helpers: plain HTTP spec + active policy cap or pricing requires `llm`.
    let plain = minimal_http_spec();
    let cap_policy = crate::safety::EffectivePolicy {
        max_estimated_cost_usd: Some(50_000),
        ..Default::default()
    };
    assert_eq!(
        required_policy_features(&cap_policy),
        vec![(
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    assert!(matches!(
        check_policy_features_against(&cap_policy, slim),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "llm_cost_cap",
            ..
        })
    ));
    let mut pricing_policy = crate::safety::EffectivePolicy::default();
    pricing_policy.pricing.insert(
        "*".to_string(),
        crate::safety::ModelPricing {
            input_per_1m: 100,
            output_per_1m: 200,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    assert_eq!(
        required_policy_features(&pricing_policy),
        vec![("llm", "llm_pricing", "/pricing".to_string())]
    );
    assert_eq!(
        required_run_features(&plain, &cap_policy),
        vec![(
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    // No duplicate `"llm"` entry when both spec and policy require `llm`.
    let mut llm_spec = minimal_http_spec();
    llm_spec.kind = SpecKind::Llm;
    let merged = required_run_features(&llm_spec, &cap_policy);
    assert_eq!(
        merged.iter().filter(|(f, _, _)| *f == "llm").count(),
        1,
        "{merged:?}"
    );
}

#[test]
fn secret_bearing_config_debug_impls_redact_values() {
    use std::collections::{BTreeMap, HashMap};
    let secret_tok = "synthetic-cfg-debug-tok";
    let secret_hdr = "synthetic-cfg-hdr-val";
    let secret_q = "synthetic-cfg-query-val";
    let headers = BTreeMap::from([
        ("Authorization".to_string(), format!("Bearer {secret_hdr}")),
        ("X-Custom".to_string(), "visible-custom".to_string()),
    ]);
    let rw = RemoteWriteSpecConfig {
        endpoint: format!("https://metrics.example.com/write?api_key={secret_q}"),
        headers: headers.clone(),
        timeout: "10s".to_string(),
        interval: "15s".to_string(),
    };
    let otlp = OtlpSpecConfig {
        endpoint: format!("https://otel.example.com/v1?api_key={secret_q}"),
        headers,
        timeout: "10s".to_string(),
        interval: "15s".to_string(),
    };
    let ms = MetricsServerSpecConfig {
        bind: "127.0.0.1:9090".to_string(),
        auth_token: Some(secret_tok.to_string()),
    };
    let resolved = crate::config::env::ResolvedEnvResult {
        value: serde_json::json!({ "secret": secret_tok }),
        has_unresolved: false,
        resolved_secrets: vec![secret_tok.to_string()],
    };
    let mut leaked_spec = minimal_http_spec();
    leaked_spec.target = format!("https://user:{secret_tok}@api.example.com/?api_key={secret_q}");
    leaked_spec.scenarios[0].steps[0]
        .headers
        .insert("Authorization".to_string(), format!("Bearer {secret_hdr}"));
    let validated = ValidatedSpec {
        document: ValidatedDocument {
            value: serde_json::json!({ "secret": secret_tok }),
            spans: HashMap::new(),
        },
        spec: Some(leaked_spec),
        has_unresolved_env: true,
        resolved_secrets: vec![secret_tok.to_string()],
    };

    for (name, out) in [
        ("rw", format!("{rw:?}")),
        ("rw#", format!("{rw:#?}")),
        ("otlp", format!("{otlp:?}")),
        ("otlp#", format!("{otlp:#?}")),
        ("ms", format!("{ms:?}")),
        ("ms#", format!("{ms:#?}")),
        ("resolved", format!("{resolved:?}")),
        ("resolved#", format!("{resolved:#?}")),
        ("validated", format!("{validated:?}")),
        ("validated#", format!("{validated:#?}")),
    ] {
        assert!(!out.contains(secret_tok), "{name} leaked tok: {out}");
        assert!(!out.contains(secret_hdr), "{name} leaked hdr: {out}");
        assert!(!out.contains(secret_q), "{name} leaked query: {out}");
    }
    let rw_dbg = format!("{rw:?}");
    assert!(rw_dbg.contains("<redacted>"), "{rw_dbg}");
    assert!(rw_dbg.contains("visible-custom"), "{rw_dbg}");
    assert!(rw_dbg.contains("15s"), "{rw_dbg}");
    let ms_dbg = format!("{ms:?}");
    assert!(ms_dbg.contains("127.0.0.1:9090"), "{ms_dbg}");
    assert!(ms_dbg.contains("<redacted>"), "{ms_dbg}");
}
