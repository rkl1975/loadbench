use std::collections::HashMap;

use super::super::*;

pub(super) const VALID_SPEC: &str = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 50
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        checks:
          - status: 200
"#;

pub(super) fn minimal_http_spec() -> Spec {
    let env: HashMap<String, String> = HashMap::new();
    validate_str_with_env(VALID_SPEC, &env, EnvOptions::default())
        .expect("VALID_SPEC must pass")
        .spec
        .expect("Spec must materialize")
}
