//! Setup, teardown, hook, and periodic auth refresh lifecycle validation.

use super::ConfigError;
use super::auth::validate_auth_config;
use super::step_validation::validate_step_for_kind_with_options;
use super::types::{HooksConfig, RhaiScriptSource, SpecKind, StepConfig};

pub(crate) use super::auth::is_valid_aws_region;
pub use super::auth::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, DEFAULT_JWT_ASSERTION_TTL,
    DEFAULT_MTLS_ROTATION_INTERVAL, DEFAULT_TOKEN_VAR, JwtAssertionConfig, MAX_JWT_ASSERTION_TTL,
    MtlsClientRotationConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig,
    WORKER_PRELOADED_MTLS_CERT_PATH, WORKER_PRELOADED_MTLS_KEY_PATH,
    WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH,
};
pub use super::step_validation::{validate_step, validate_step_for_kind};

/// Ordered list of HTTP steps executed once before load phases begin.
pub type Setup = Vec<StepConfig>;

/// Ordered list of HTTP steps executed best-effort on run completion or abort.
pub type Teardown = Vec<StepConfig>;

/// Validate `setup`, `teardown`, and `auth` blocks without requiring live HTTP transport.
pub fn validate_lifecycle(
    setup: &[StepConfig],
    teardown: &[StepConfig],
    auth: Option<&AuthConfig>,
) -> Result<(), ConfigError> {
    validate_lifecycle_with_options(setup, teardown, auth, false)
}

pub(super) fn validate_lifecycle_with_options(
    setup: &[StepConfig],
    teardown: &[StepConfig],
    auth: Option<&AuthConfig>,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    for (idx, step) in setup.iter().enumerate() {
        validate_step_for_kind_with_options(
            SpecKind::Http,
            step,
            &format!("/setup/{idx}"),
            allow_unresolved_placeholders,
        )?;
    }
    for (idx, step) in teardown.iter().enumerate() {
        validate_step_for_kind_with_options(
            SpecKind::Http,
            step,
            &format!("/teardown/{idx}"),
            allow_unresolved_placeholders,
        )?;
    }
    if let Some(auth_cfg) = auth {
        validate_auth_config(auth_cfg, allow_unresolved_placeholders)?;
    }
    Ok(())
}

/// Validate [`HooksConfig`] (`max_operations > 0` and exactly one non-empty
/// `script`/`path`/`wasm_path`/`wasm_inline` source per hook value; Rhai/WASM hybrids rejected).
pub fn validate_hooks(hooks: &HooksConfig, instance_path: &str) -> Result<(), ConfigError> {
    if hooks.max_operations == Some(0) {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/max_operations"),
            message: "hooks.max_operations must be greater than 0".to_string(),
        });
    }
    if let Some(src) = &hooks.before_request {
        validate_rhai_source(src, &format!("{instance_path}/before_request"))?;
    }
    if let Some(src) = &hooks.after_response {
        validate_rhai_source(src, &format!("{instance_path}/after_response"))?;
    }
    Ok(())
}

fn validate_rhai_source(src: &RhaiScriptSource, instance_path: &str) -> Result<(), ConfigError> {
    src.check_shape()
        .map(|_| ())
        .map_err(|(suffix, message)| ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}{suffix}"),
            message: message.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CheckConfig, GrpcStepConfig, SseStepConfig, WsStepConfig};
    use std::collections::BTreeMap;

    #[test]
    fn validate_hooks_enforces_max_operations_and_rhai_sources() {
        let valid = HooksConfig {
            before_request: Some(RhaiScriptSource {
                script: Some("fn before_request(req) {}".to_string()),
                path: None,
                ..Default::default()
            }),
            after_response: Some(RhaiScriptSource {
                script: None,
                path: Some("scripts/after.rhai".to_string()),
                ..Default::default()
            }),
            max_operations: Some(5000),
        };
        validate_hooks(&valid, "/hooks").unwrap();

        let zero_ops = HooksConfig {
            max_operations: Some(0),
            ..Default::default()
        };
        let err = validate_hooks(&zero_ops, "/hooks").expect_err("max_operations 0 must fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/hooks/max_operations"
        ));

        let both = HooksConfig {
            before_request: Some(RhaiScriptSource {
                script: Some("a".to_string()),
                path: Some("b.rhai".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            validate_hooks(&both, "/hooks"),
            Err(ConfigError::SemanticValidation { ref instance_path, .. }) if instance_path == "/hooks/before_request"
        ));

        let neither = HooksConfig {
            after_response: Some(RhaiScriptSource {
                script: None,
                path: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            validate_hooks(&neither, "/hooks"),
            Err(ConfigError::SemanticValidation { ref instance_path, .. }) if instance_path == "/hooks/after_response"
        ));

        let blank_script = HooksConfig {
            before_request: Some(RhaiScriptSource {
                script: Some("   ".to_string()),
                path: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            validate_hooks(&blank_script, "/hooks"),
            Err(ConfigError::SemanticValidation { ref instance_path, .. }) if instance_path == "/hooks/before_request/script"
        ));
    }

    #[test]
    fn validate_step_for_kind_enforces_cross_protocol_and_http_lifecycle_isolation() {
        let http_step = StepConfig {
            get: Some("/health".to_string()),
            hooks: Some(HooksConfig {
                max_operations: Some(100),
                ..Default::default()
            }),
            checks: vec![CheckConfig {
                status: Some(200),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_step_for_kind(SpecKind::Http, &http_step, "/scenarios/0/steps/0").unwrap();
        validate_step_for_kind(SpecKind::Http3, &http_step, "/scenarios/0/steps/0").unwrap();
        validate_step(&http_step, "/setup/0").unwrap();

        let http_with_grpc = StepConfig {
            grpc: Some(GrpcStepConfig {
                method: "pkg.Svc/Call".to_string(),
                ..Default::default()
            }),
            ..http_step.clone()
        };
        assert!(validate_step_for_kind(SpecKind::Http, &http_with_grpc, "/s/0").is_err());
        assert!(validate_step(&http_with_grpc, "/setup/0").is_err());

        let http_with_grpc_check = StepConfig {
            checks: vec![CheckConfig {
                grpc_status: Some(0),
                ..Default::default()
            }],
            ..http_step.clone()
        };
        assert!(validate_step_for_kind(SpecKind::Http, &http_with_grpc_check, "/s/0").is_err());

        let http_with_sse_check = StepConfig {
            checks: vec![CheckConfig {
                min_events: Some(1),
                ..Default::default()
            }],
            ..http_step
        };
        assert!(validate_step_for_kind(SpecKind::Http3, &http_with_sse_check, "/s/0").is_err());
    }

    #[test]
    fn validate_step_for_kind_validates_grpc_ws_and_sse_rules() {
        // gRPC valid
        let grpc_ok = StepConfig {
            grpc: Some(GrpcStepConfig {
                method: "/orders.v1.OrderService/CreateOrder".to_string(),
                calls_per_connection: Some(4),
                ..Default::default()
            }),
            checks: vec![
                CheckConfig {
                    grpc_status: Some(0),
                    ..Default::default()
                },
                CheckConfig {
                    jsonpath: Some("$.id".to_string()),
                    min_len: Some(1),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        validate_step_for_kind(SpecKind::Grpc, &grpc_ok, "/scenarios/0/steps/0").unwrap();

        // gRPC invalid method, 0 calls_per_connection, step-level headers/json, HTTP status check
        for bad_method in [
            "",
            "NoSlash",
            "//pkg.Svc/Method",
            "pkg..Svc/Method",
            "pkg.Svc/",
            "pkg.Svc/Bad.Method",
            "pkg.Svc/Bad Method",
        ] {
            let mut bad = grpc_ok.clone();
            bad.grpc.as_mut().unwrap().method = bad_method.to_string();
            assert!(
                validate_step_for_kind(SpecKind::Grpc, &bad, "/s/0").is_err(),
                "method '{bad_method}' must fail"
            );
        }
        let mut bad_calls = grpc_ok.clone();
        bad_calls.grpc.as_mut().unwrap().calls_per_connection = Some(0);
        assert!(validate_step_for_kind(SpecKind::Grpc, &bad_calls, "/s/0").is_err());

        let mut bad_hdrs = grpc_ok.clone();
        bad_hdrs.headers = BTreeMap::from([("x-a".to_string(), "1".to_string())]);
        assert!(validate_step_for_kind(SpecKind::Grpc, &bad_hdrs, "/s/0").is_err());

        let mut bad_chk = grpc_ok;
        bad_chk.checks = vec![CheckConfig {
            status: Some(200),
            ..Default::default()
        }];
        assert!(validate_step_for_kind(SpecKind::Grpc, &bad_chk, "/s/0").is_err());

        // WS valid
        let ws_ok = StepConfig {
            ws: Some(WsStepConfig {
                path: Some("/ws".to_string()),
                send_binary_base64: Some("AQID".to_string()),
                frames: Some(2),
                ping_interval: Some("10s".to_string()),
                send_interval: Some("50ms".to_string()),
                ..Default::default()
            }),
            checks: vec![CheckConfig {
                jsonpath: Some("$.ok".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_step_for_kind(SpecKind::Ws, &ws_ok, "/scenarios/0/steps/0").unwrap();

        // WS template base64 allowed; invalid literal base64 rejected; mutual exclusion; zero intervals/frames rejected
        let mut ws_tmpl = ws_ok.clone();
        ws_tmpl.ws.as_mut().unwrap().send_binary_base64 = Some("{{row.b64}}".to_string());
        validate_step_for_kind(SpecKind::Ws, &ws_tmpl, "/s/0").unwrap();

        let mut ws_bad_b64 = ws_ok.clone();
        ws_bad_b64.ws.as_mut().unwrap().send_binary_base64 = Some("not!valid!b64!".to_string());
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_bad_b64, "/s/0").is_err());

        let mut ws_both = ws_ok.clone();
        ws_both.ws.as_mut().unwrap().send_text = Some("hi".to_string());
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_both, "/s/0").is_err());

        let mut ws_zero_ping = ws_ok.clone();
        ws_zero_ping.ws.as_mut().unwrap().ping_interval = Some("0s".to_string());
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_zero_ping, "/s/0").is_err());

        let mut ws_zero_send = ws_ok.clone();
        ws_zero_send.ws.as_mut().unwrap().send_interval = Some("0ms".to_string());
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_zero_send, "/s/0").is_err());

        let mut ws_zero_frames = ws_ok.clone();
        ws_zero_frames.ws.as_mut().unwrap().frames = Some(0);
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_zero_frames, "/s/0").is_err());

        let mut ws_status_chk = ws_ok;
        ws_status_chk.checks = vec![CheckConfig {
            status: Some(101),
            ..Default::default()
        }];
        assert!(validate_step_for_kind(SpecKind::Ws, &ws_status_chk, "/s/0").is_err());

        // SSE valid GET & POST
        let sse_get = StepConfig {
            sse: Some(SseStepConfig {
                method: None,
                path: "/events".to_string(),
                ..Default::default()
            }),
            checks: vec![
                CheckConfig {
                    status: Some(200),
                    ..Default::default()
                },
                CheckConfig {
                    min_events: Some(1),
                    max_events: Some(10),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        validate_step_for_kind(SpecKind::Sse, &sse_get, "/s/0").unwrap();

        let mut sse_get_body = sse_get.clone();
        sse_get_body.sse.as_mut().unwrap().body = Some("x".to_string());
        assert!(validate_step_for_kind(SpecKind::Sse, &sse_get_body, "/s/0").is_err());

        let mut sse_post_both = sse_get;
        sse_post_both.sse.as_mut().unwrap().method = Some("POST".to_string());
        sse_post_both.sse.as_mut().unwrap().json = Some(serde_json::json!({"a": 1}));
        validate_step_for_kind(SpecKind::Sse, &sse_post_both, "/s/0").unwrap();
        sse_post_both.sse.as_mut().unwrap().body = Some("raw".to_string());
        assert!(validate_step_for_kind(SpecKind::Sse, &sse_post_both, "/s/0").is_err());
    }
}
