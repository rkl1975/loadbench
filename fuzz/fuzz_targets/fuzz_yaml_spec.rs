//! Fuzz the v1 YAML spec pipeline: YAML 1.2 parse -> embedded JSON Schema -> `${ENV}`
//! interpolation / scalar coercion -> typed `Spec` (M10 #161).
//!
//! Invariants: never panics, never reads the process environment (a fixed fake env is used),
//! an accepted document stays accepted when re-validated with the same options, and the
//! `validate --strict` lint over an accepted document never panics and prints one-line warnings.
#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use loadbench_core::config::{self, EnvOptions};

/// Gitleaks-safe dummy values only; never the real process environment.
fn fake_env() -> &'static BTreeMap<String, String> {
    static ENV: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    ENV.get_or_init(|| {
        [
            ("TARGET_URL", "https://staging.example.com"),
            ("RATE", "25"),
            ("DURATION", "10s"),
            ("API_TOKEN", "dummydummydummy"),
            ("ENABLED", "true"),
            ("EMPTY", ""),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Ok(yaml) = std::str::from_utf8(rest) else {
        return;
    };

    // Raw parse + schema validation with phase timings / cardinality knobs varied.
    let include_phase_timings = selector & 0x01 != 0;
    let max_label_cardinality = match (selector >> 1) & 0x03 {
        0 => 0,
        1 => 1,
        2 => 64,
        _ => loadbench_core::metrics::DEFAULT_MAX_LABEL_CARDINALITY,
    };
    let first =
        config::validate_str_with_options(yaml, include_phase_timings, max_label_cardinality);
    let second =
        config::validate_str_with_options(yaml, include_phase_timings, max_label_cardinality);
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "validate_str_with_options must be deterministic"
    );

    // Full pipeline with env interpolation against the fixed fake env.
    let options = EnvOptions {
        allow_unresolved_env: selector & 0x08 != 0,
    };
    let env_result = config::validate_str_with_env(yaml, fake_env(), options);
    if let Ok(validated) = &env_result {
        // Anything the full pipeline accepts must also pass the raw (pre-env) stage.
        assert!(
            config::validate_str(yaml).is_ok(),
            "validate_str_with_env accepted a document validate_str rejects"
        );
        // `validate --strict` lint: never panics, every warning prints as a single line.
        for warning in config::strict::lint_strict(validated) {
            let printed = warning.to_string();
            assert!(
                !printed.chars().any(char::is_control),
                "strict warning must be one line without control characters: {printed:?}"
            );
        }
    }

    // The strict URL classifier on the raw input (arbitrary, possibly multibyte text).
    let _ = config::strict::plaintext_non_loopback_host(yaml);
});
