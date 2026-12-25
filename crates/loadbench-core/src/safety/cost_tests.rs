use serde::{Deserialize, Serialize};

use super::*;

fn price(input: f64, output: f64) -> ModelPricing {
    ModelPricing {
        input_per_1m: rate_usd_to_nano(input).unwrap(),
        output_per_1m: rate_usd_to_nano(output).unwrap(),
        cached_per_1m: None,
        reasoning_per_1m: None,
    }
}

#[test]
fn usd_conversion_rejects_nan_inf_and_non_positive() {
    assert_eq!(usd_to_nano(1.0), Ok(NANO_USD_PER_USD));
    assert_eq!(usd_to_nano(0.25), Ok(250_000_000));
    assert_eq!(usd_to_nano(0.000_000_001), Ok(1));
    assert!(matches!(
        usd_to_nano(f64::NAN),
        Err(CostParseError::NotFinite(_))
    ));
    assert!(matches!(
        usd_to_nano(f64::INFINITY),
        Err(CostParseError::NotFinite(_))
    ));
    assert!(matches!(
        usd_to_nano(f64::NEG_INFINITY),
        Err(CostParseError::NotFinite(_))
    ));
    assert!(matches!(
        usd_to_nano(0.0),
        Err(CostParseError::NotPositive(_))
    ));
    assert!(matches!(
        usd_to_nano(-1.0),
        Err(CostParseError::NotPositive(_))
    ));
    assert!(matches!(
        usd_to_nano(1e-12),
        Err(CostParseError::NotPositive(_))
    ));
    assert!(matches!(usd_to_nano(2e9), Err(CostParseError::TooLarge(_))));
    assert_eq!(rate_usd_to_nano(0.0), Ok(0));
    assert!(matches!(
        rate_usd_to_nano(-0.5),
        Err(CostParseError::Negative(_))
    ));
}

#[test]
fn cli_parser_accepts_dollar_prefix_and_rejects_garbage() {
    assert_eq!(parse_max_cost_usd("5"), Ok(5 * NANO_USD_PER_USD));
    assert_eq!(parse_max_cost_usd("$0.5"), Ok(NANO_USD_PER_USD / 2));
    assert!(parse_max_cost_usd("NaN").is_err());
    assert!(parse_max_cost_usd("inf").is_err());
    assert!(parse_max_cost_usd("0").is_err());
    assert!(parse_max_cost_usd("-3").is_err());
    assert!(parse_max_cost_usd("five").is_err());
}

#[test]
fn serde_budget_round_trips_and_rejects_invalid() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct W {
        #[serde(default, with = "serde_budget_usd")]
        cap: Option<u64>,
    }
    let w: W = serde_json::from_str(r#"{"cap": 2.5}"#).unwrap();
    assert_eq!(w.cap, Some(2_500_000_000));
    let back: W = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
    assert_eq!(back, w);
    let w: W = serde_json::from_str(r#"{"cap": 3}"#).unwrap();
    assert_eq!(w.cap, Some(3 * NANO_USD_PER_USD));
    assert!(serde_json::from_str::<W>(r#"{"cap": 0}"#).is_err());
    assert!(serde_json::from_str::<W>(r#"{"cap": -1}"#).is_err());
    assert_eq!(serde_json::from_str::<W>("{}").unwrap().cap, None);
}

#[test]
fn pricing_cost_is_exact_integer_and_rounds_up() {
    let p = ModelPricing {
        input_per_1m: rate_usd_to_nano(3.0).unwrap(),
        output_per_1m: rate_usd_to_nano(15.0).unwrap(),
        cached_per_1m: Some(rate_usd_to_nano(0.3).unwrap()),
        reasoning_per_1m: Some(rate_usd_to_nano(20.0).unwrap()),
    };
    // 1M uncached prompt tokens = $3 exactly.
    let c = p.cost_nano(ChargedTokens {
        prompt: 1_000_000,
        ..ChargedTokens::default()
    });
    assert_eq!(c, 3 * NANO_USD_PER_USD);
    // $3 / 1M tokens = 3000 nano-USD per token. prompt 100 (40 cached), completion 50
    // (10 reasoning) -> 60 input + 40 cached + 40 output + 10 reasoning tokens.
    let c = p.cost_nano(ChargedTokens {
        prompt: 100,
        cached: 40,
        completion: 50,
        reasoning: 10,
    });
    assert_eq!(c, 60 * 3000 + 40 * 300 + 40 * 15_000 + 10 * 20_000);
    // A single token at $0.000001/1M rounds up to 1 nano-USD.
    let tiny = ModelPricing {
        input_per_1m: 1,
        ..ModelPricing::FREE
    };
    assert_eq!(
        tiny.cost_nano(ChargedTokens {
            prompt: 1,
            ..ChargedTokens::default()
        }),
        1
    );
    // Cached/reasoning greater than totals are clamped.
    assert_eq!(
        p.cost_nano(ChargedTokens {
            prompt: 1,
            cached: 5,
            completion: 1,
            reasoning: 9,
        }),
        300 + 20_000
    );
}

#[test]
fn reservation_uses_worst_case_rates() {
    let p = ModelPricing {
        input_per_1m: 2_000,
        output_per_1m: 10_000,
        cached_per_1m: None,
        reasoning_per_1m: Some(30_000),
    };
    // ceil((1000*2000 + 500*30000) / 1e6) = ceil(17_000_000/1e6) = 17
    assert_eq!(p.reservation_nano(1000, 500), 17);
    assert_eq!(p.aborted_cost_nano(1000, 0, 500), 17);
    assert_eq!(ModelPricing::FREE.reservation_nano(1_000_000, 1_000_000), 0);
}

#[test]
fn at_least_floors_every_rate() {
    let spec = ModelPricing {
        input_per_1m: 1,
        output_per_1m: 50,
        cached_per_1m: Some(1),
        reasoning_per_1m: None,
    };
    let floor = ModelPricing {
        input_per_1m: 10,
        output_per_1m: 20,
        cached_per_1m: None,
        reasoning_per_1m: Some(100),
    };
    let eff = spec.at_least(&floor);
    assert_eq!(eff.input_per_1m, 10);
    assert_eq!(eff.output_per_1m, 50);
    assert_eq!(eff.cached_per_1m, Some(10));
    assert_eq!(eff.reasoning_per_1m, Some(100));
    assert_eq!(price(1.0, 2.0).at_least(&price(0.5, 0.5)), price(1.0, 2.0));
}

#[test]
fn pricing_yaml_shape_deserializes_and_rejects_unknown_fields() {
    let p: ModelPricing = serde_json::from_value(serde_json::json!({
        "input_per_1m": 3, "output_per_1m": 15.5, "cached_per_1m": 0.3, "reasoning_per_1m": 15.5
    }))
    .unwrap();
    assert_eq!(p.input_per_1m, 3_000_000_000);
    assert_eq!(p.output_per_1m, 15_500_000_000);
    assert_eq!(p.cached_per_1m, Some(300_000_000));
    assert!(
        serde_json::from_value::<ModelPricing>(serde_json::json!({
            "input_per_1m": 1, "output_per_1m": 1, "bogus": 1
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ModelPricing>(serde_json::json!({
            "input_per_1m": -1, "output_per_1m": 1
        }))
        .is_err()
    );
}

#[test]
fn lookup_prefers_exact_then_wildcard() {
    let mut t = PricingTable::new();
    t.insert("a".into(), price(1.0, 1.0));
    assert_eq!(lookup_pricing(&t, Some("a")), Some(&price(1.0, 1.0)));
    assert_eq!(lookup_pricing(&t, Some("b")), None);
    assert_eq!(lookup_pricing(&t, None), None);
    t.insert("*".into(), price(2.0, 2.0));
    assert_eq!(lookup_pricing(&t, Some("b")), Some(&price(2.0, 2.0)));
    assert_eq!(lookup_pricing(&t, None), Some(&price(2.0, 2.0)));
    assert!(builtin_pricing_table().is_empty());
}

#[test]
fn merged_pricing_floors_take_the_fieldwise_max_per_lookup() {
    let mut local = PricingTable::new();
    local.insert("m1".into(), price(1.0, 9.0));
    local.insert("*".into(), price(0.5, 0.5));
    let mut coord = PricingTable::new();
    coord.insert("*".into(), price(4.0, 4.0));
    coord.insert("m2".into(), price(2.0, 2.0));
    let m = merge_pricing_floors(&local, &coord);
    // m1: local exact (1, 9) vs coordinator wildcard (4, 4).
    assert_eq!(lookup_pricing(&m, Some("m1")), Some(&price(4.0, 9.0)));
    // m2: local wildcard (0.5, 0.5) vs coordinator exact (2, 2).
    assert_eq!(lookup_pricing(&m, Some("m2")), Some(&price(2.0, 2.0)));
    // Anything else: both wildcards.
    assert_eq!(lookup_pricing(&m, Some("zz")), Some(&price(4.0, 4.0)));
    assert_eq!(lookup_pricing(&m, None), Some(&price(4.0, 4.0)));
    // Merging with an empty table is the identity.
    assert_eq!(merge_pricing_floors(&coord, &PricingTable::new()), coord);
    assert_eq!(merge_pricing_floors(&PricingTable::new(), &coord), coord);
}

#[test]
fn request_helpers_extract_model_and_max_tokens() {
    let body = serde_json::json!({"model": "m-1", "max_tokens": 64});
    assert_eq!(request_model(Some(&body), "/v1/chat"), Some("m-1".into()));
    assert_eq!(request_max_tokens(&body), Some(64));
    let body = serde_json::json!({"model": "{{model}}", "max_completion_tokens": "128"});
    assert_eq!(request_model(Some(&body), "/v1/chat"), None);
    assert_eq!(request_max_tokens(&body), Some(128));
    let gem = serde_json::json!({"generationConfig": {"maxOutputTokens": 10}});
    assert_eq!(request_max_tokens(&gem), Some(10));
    assert_eq!(
        request_model(
            Some(&gem),
            "/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
        ),
        Some("gemini-x".into())
    );
    assert_eq!(request_model(None, "/generate_stream"), None);
    assert_eq!(
        request_max_tokens(&serde_json::json!({"max_tokens": "{{n}}"})),
        None
    );
}

/// Review round 2, findings 2 and 8: a small decoy limit at a higher-priority pointer must
/// not shrink the reservation below the limit the server may actually honour.
#[test]
fn request_max_tokens_takes_the_largest_present_limit_and_fails_closed() {
    let decoys = [
        serde_json::json!({"model": "m", "max_completion_tokens": 1, "max_tokens": 100000}),
        serde_json::json!({"max_tokens": 1, "options": {"num_predict": 100000}}),
        serde_json::json!({"max_tokens": 1, "parameters": {"max_new_tokens": 100000}}),
        serde_json::json!({"max_tokens": "1", "generationConfig": {"maxOutputTokens": 100000}}),
    ];
    for body in &decoys {
        assert_eq!(request_max_tokens(body), Some(100_000), "{body}");
    }
    // Any unreadable / negative / templated pointer next to a decoy: unbounded (None).
    for body in [
        serde_json::json!({"max_tokens": 1, "options": {"num_predict": -1}}),
        serde_json::json!({"max_tokens": 1, "max_new_tokens": "{{n}}"}),
        serde_json::json!({"max_completion_tokens": 1, "max_tokens": null}),
        serde_json::json!({"max_tokens": 1.5}),
    ] {
        assert_eq!(request_max_tokens(&body), None, "{body}");
    }
    // The runtime reservation follows the largest limit too.
    let rule = LlmCostRule {
        model: Some("m".into()),
        pricing: ModelPricing::FREE,
        loopback: false,
        fallback_max_tokens: 7,
    };
    let body = br#"{"max_tokens": 1, "options": {"num_predict": 100000}}"#;
    assert_eq!(rule.max_tokens_for(Some(body)), 100_000);
    let body = br#"{"max_tokens": 1, "options": {"num_predict": -1}}"#;
    assert_eq!(rule.max_tokens_for(Some(body)), 7, "unbounded -> fallback");
}

#[test]
fn loopback_detection() {
    assert!(is_loopback_url("http://127.0.0.1:11434"));
    assert!(is_loopback_url("http://localhost:8000/v1"));
    assert!(is_loopback_url("http://[::1]:8000"));
    assert!(is_loopback_url("http://[::ffff:127.0.0.1]:8000"));
    assert!(!is_loopback_url("https://llm.example.com"));
    assert!(!is_loopback_url("http://10.0.0.1"));
    assert!(!is_loopback_url("not a url"));
    // `{`/`}` are legal WHATWG domain code points: templated hosts must fail closed.
    assert!(!is_loopback_url("http://{{h}}.localhost:8000"));
    assert!(!is_loopback_url("http://127.0.0.1:8000/${PATH}"));
}

#[cfg(feature = "llm")]
mod plan {
    use super::super::*;
    use crate::config::{ConfigError, EnvOptions, ProcessEnv, Spec, validate_str_with_env};
    use crate::safety::EffectivePolicy;

    fn spec(kind: &str, target: &str, extra: &str, steps: &str) -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: \"{kind}\"\ntarget: \"{target}\"\n{extra}phases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n{steps}"
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    const STEP_NO_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", stream: true }\n";
    const STEP_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 64 }\n";
    const PRICING: &str =
        "pricing:\n  m1: { input_per_1m: 1, output_per_1m: 2, reasoning_per_1m: 3 }\n";

    fn standalone(cap: Option<u64>) -> EffectivePolicy {
        EffectivePolicy {
            max_estimated_cost_usd: cap,
            ..Default::default()
        }
    }

    /// Operator `"*"` entry at `$0`: satisfies the operator-pricing requirement without
    /// raising any spec rate.
    fn free_floor() -> PricingTable {
        let mut t = PricingTable::new();
        t.insert(WILDCARD_MODEL.into(), ModelPricing::FREE);
        t
    }

    fn managed(cap: Option<u64>, pricing: PricingTable) -> EffectivePolicy {
        EffectivePolicy {
            max_estimated_cost_usd: cap,
            pricing,
            operator_managed: true,
            ..Default::default()
        }
    }

    #[test]
    fn llm_dial_targets_cover_profiles_step_targets_and_absolute_paths() {
        let s = spec("llm", "https://llm.example.com", "", STEP_MAX);
        let t = llm_dial_targets(&s);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].instance_path, "/scenarios/0/steps/0");
        assert_eq!(t[0].url, "https://llm.example.com");
        assert!(!t[0].loopback);
        assert_eq!(t[0].max_tokens, Some(64));
        assert_eq!(t[0].max_tokens_path, "/scenarios/0/steps/0/sse/json");

        let s = spec("llm", "http://127.0.0.1:11434", "", STEP_NO_MAX);
        let t = llm_dial_targets(&s);
        assert!(t[0].loopback);
        assert_eq!(t[0].max_tokens, None);

        // `kind: mixed`: only steps with an LLM marker count; per-step target and absolute
        // `sse.path` decide the dial URL.
        let steps = "      - get: \"/plain\"\n      - sse:\n          path: \"/events\"\n      - target: \"https://api.example.com\"\n        sse:\n          method: \"POST\"\n          path: \"/v1/messages\"\n          profile: \"anthropic_messages\"\n          json: { model: \"m1\", max_tokens: 8 }\n      - sse:\n          method: \"POST\"\n          path: \"https://other.example.com/v1/chat/completions\"\n          profile: \"openai_chat\"\n          json: { model: \"m1\" }\n";
        let s = spec("mixed", "http://127.0.0.1:9", "", steps);
        let t = llm_dial_targets(&s);
        assert_eq!(t.len(), 2, "{t:?}");
        assert_eq!(t[0].instance_path, "/scenarios/0/steps/2");
        assert_eq!(t[0].url, "https://api.example.com");
        assert_eq!(t[0].max_tokens, Some(8));
        assert_eq!(t[1].instance_path, "/scenarios/0/steps/3");
        assert_eq!(t[1].url, "https://other.example.com/v1/chat/completions");
        assert!(!t[1].loopback);
        assert_eq!(t[1].max_tokens, None);
    }

    #[test]
    fn unknown_non_loopback_model_fails_closed() {
        let s = spec("llm", "https://llm.example.com", "", STEP_NO_MAX);
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/sse"),
            "{msg}"
        );
        // A wildcard spec entry or an operator-policy entry prices it.
        let s = spec(
            "llm",
            "https://llm.example.com",
            "pricing:\n  \"*\": { input_per_1m: 1, output_per_1m: 1 }\n",
            STEP_NO_MAX,
        );
        assert!(plan_llm_costs(&s, &standalone(None)).is_ok());
        let s = spec("llm", "https://llm.example.com", "", STEP_NO_MAX);
        let mut op = PricingTable::new();
        op.insert("m1".into(), ModelPricing::FREE);
        assert!(plan_llm_costs(&s, &managed(None, op)).is_ok());
    }

    #[test]
    fn loopback_targets_are_free_without_pricing() {
        let s = spec("llm", "http://127.0.0.1:11434", "", STEP_NO_MAX);
        let plan = plan_llm_costs(&s, &standalone(None)).unwrap();
        let rule = &plan[&(0, 0)];
        assert!(rule.loopback);
        assert_eq!(rule.pricing, ModelPricing::FREE);
        assert_eq!(rule.model.as_deref(), Some("m1"));
        let s = spec("llm", "http://localhost:8000", PRICING, STEP_MAX);
        let rule = plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].clone();
        assert_eq!(
            rule.pricing.output_per_1m, 2_000_000_000,
            "explicit pricing wins"
        );
    }

    #[test]
    fn missing_max_tokens_fails_only_when_operator_managed_with_a_cap() {
        let s = spec("llm", "https://llm.example.com", PRICING, STEP_NO_MAX);
        let err = plan_llm_costs(&s, &managed(Some(1), PricingTable::new())).unwrap_err();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, ref message }
                if instance_path == "/scenarios/0/steps/0/sse/json" && message.contains("max_tokens")),
            "{err:?}"
        );
        // Standalone CLI: reserve the conservative default.
        let rule = plan_llm_costs(&s, &standalone(Some(1))).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, DEFAULT_RESERVATION_MAX_TOKENS);
        // No cap: nothing to reserve against, so no error even when operator-managed.
        assert!(plan_llm_costs(&s, &managed(None, PricingTable::new())).is_ok());
        // Literal max_tokens satisfies the strict rule and becomes the fallback (an
        // operator `"*"` price is required under an operator cap, see
        // `operator_cap_requires_operator_pricing`).
        let s = spec("llm", "https://llm.example.com", PRICING, STEP_MAX);
        let rule = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, 64);
    }

    /// Review round 2, findings 2 and 8: a decoy `max_tokens: 1` next to a larger provider
    /// field reserves the larger limit, and an unbounded (`-1`) field next to a decoy no
    /// longer satisfies the operator-cap literal-`max_tokens` rule.
    #[test]
    fn decoy_max_tokens_cannot_shrink_the_plan() {
        const DECOY: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 1, options: { num_predict: 100000 } }\n";
        const UNBOUNDED: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 1, options: { num_predict: -1 } }\n";
        let s = spec("llm", "https://llm.example.com", PRICING, DECOY);
        let rule = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, 100_000);
        assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(100_000));
        let s = spec("llm", "https://llm.example.com", PRICING, UNBOUNDED);
        let err = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap_err();
        assert!(err.to_string().contains("max_tokens"), "{err}");
        assert_eq!(llm_dial_targets(&s)[0].max_tokens, None);
        let rule = plan_llm_costs(&s, &standalone(Some(1))).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, DEFAULT_RESERVATION_MAX_TOKENS);
    }

    /// M6 integration: `sse.llm` presets (#116) are priced from `sse.llm.model` /
    /// `sse.llm.max_tokens` (there is no static `sse.json` body to read).
    #[test]
    fn sse_llm_preset_model_and_max_tokens_drive_the_cost_plan() {
        const PRESET: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 48 }\n";
        const PRESET_NO_MAX: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"unpriced\", prompt: \"hi\" }\n";
        let s = spec("llm", "https://llm.example.com", PRICING, PRESET);
        let rule = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.model.as_deref(), Some("m1"));
        assert_eq!(rule.pricing.output_per_1m, 2_000_000_000);
        assert_eq!(rule.fallback_max_tokens, 48);
        // An unpriced preset model fails closed on a non-loopback target.
        let s = spec("llm", "https://llm.example.com", "", PRESET_NO_MAX);
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        assert!(err.to_string().contains("unpriced"), "{err}");
        // Operator-managed cap without `sse.llm.max_tokens` points at the preset field.
        let s = spec(
            "llm",
            "https://llm.example.com",
            "pricing:\n  unpriced: { input_per_1m: 1, output_per_1m: 1 }\n",
            PRESET_NO_MAX,
        );
        let err = plan_llm_costs(&s, &managed(Some(1), PricingTable::new())).unwrap_err();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, .. }
                if instance_path == "/scenarios/0/steps/0/sse/llm/max_tokens"),
            "{err:?}"
        );
    }

    #[test]
    fn spec_pricing_cannot_undercut_operator_floor() {
        let s = spec("llm", "https://llm.example.com", PRICING, STEP_MAX);
        let mut floor = PricingTable::new();
        floor.insert(
            "*".into(),
            ModelPricing {
                input_per_1m: 5_000_000_000,
                output_per_1m: 1,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        let rule = plan_llm_costs(&s, &managed(Some(10), floor.clone())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.pricing.input_per_1m, 5_000_000_000, "floored");
        assert_eq!(
            rule.pricing.output_per_1m, 2_000_000_000,
            "spec higher wins"
        );
        assert_eq!(rule.pricing.reasoning_per_1m, Some(3_000_000_000));
        // Without operator management the YAML price is used as written.
        let eff = EffectivePolicy {
            pricing: floor,
            ..Default::default()
        };
        let rule = plan_llm_costs(&s, &eff).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.pricing.input_per_1m, 1_000_000_000);
    }

    /// Review round 1, finding 5: under an operator cap, caller-supplied zero spec pricing
    /// must not make every reservation `$0`.
    #[test]
    fn operator_cap_requires_operator_pricing() {
        let zero = "pricing:\n  \"*\": { input_per_1m: 0, output_per_1m: 0 }\n";
        let s = spec("llm", "https://llm.example.com", zero, STEP_MAX);
        let err = plan_llm_costs(&s, &managed(Some(10), PricingTable::new())).unwrap_err();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, ref message }
                if instance_path == "/scenarios/0/steps/0/sse" && message.contains("operator policy has no `pricing`")),
            "{err:?}"
        );
        // An operator floor for the model prices it (and floors the zero spec rates).
        let mut op = PricingTable::new();
        op.insert(
            "m1".into(),
            ModelPricing {
                input_per_1m: 7,
                output_per_1m: 9,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        let rule = plan_llm_costs(&s, &managed(Some(10), op)).unwrap()[&(0, 0)].clone();
        assert_eq!(
            (rule.pricing.input_per_1m, rule.pricing.output_per_1m),
            (7, 9)
        );
        // Loopback targets stay `$0` and need no operator price.
        let s = spec("llm", "http://127.0.0.1:11434", "", STEP_MAX);
        assert!(plan_llm_costs(&s, &managed(Some(10), PricingTable::new())).is_ok());
        // Without a cap there is nothing to protect; standalone CLI uses spec pricing as-is.
        let s = spec("llm", "https://llm.example.com", zero, STEP_MAX);
        assert!(plan_llm_costs(&s, &managed(None, PricingTable::new())).is_ok());
        assert!(plan_llm_costs(&s, &standalone(Some(10))).is_ok());
    }

    /// Review round 1, finding 6: a templated model never matches an exact operator entry,
    /// so it needs an operator `"*"` price under an operator cap.
    #[test]
    fn templated_model_needs_operator_wildcard_under_cap() {
        const TPL: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          json: { model: \"{{m}}\", max_tokens: 8 }\n";
        let zero = "pricing:\n  \"*\": { input_per_1m: 0, output_per_1m: 0 }\n";
        let s = spec("llm", "https://llm.example.com", zero, TPL);
        let mut exact_only = PricingTable::new();
        exact_only.insert(
            "m1".into(),
            ModelPricing {
                input_per_1m: 5,
                output_per_1m: 5,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        let err = plan_llm_costs(&s, &managed(Some(10), exact_only.clone())).unwrap_err();
        assert!(err.to_string().contains("<templated or unknown>"), "{err}");
        let mut with_wildcard = exact_only;
        with_wildcard.insert(
            WILDCARD_MODEL.into(),
            ModelPricing {
                input_per_1m: 3,
                output_per_1m: 4,
                cached_per_1m: None,
                reasoning_per_1m: None,
            },
        );
        let rule = plan_llm_costs(&s, &managed(Some(10), with_wildcard)).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.model, None);
        assert_eq!(
            (rule.pricing.input_per_1m, rule.pricing.output_per_1m),
            (3, 4)
        );
    }

    /// Review round 1, finding 4: the static loopback classification must match the runtime
    /// dial (`join_target_and_path` / case-insensitive `is_full_url`) and fail closed for
    /// templated paths that can render into an absolute URL.
    #[test]
    fn loopback_classification_matches_runtime_dial() {
        let upper = "      - sse:\n          path: \"HTTPS://api.example.com/v1/chat/completions\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
        let s = spec(
            "llm",
            "http://127.0.0.1:11434",
            "safety:\n  allow_hosts: [\"api.example.com\", \"127.0.0.1\"]\n",
            upper,
        );
        let t = llm_dial_targets(&s);
        assert_eq!(t[0].url, "HTTPS://api.example.com/v1/chat/completions");
        assert!(!t[0].loopback);
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        assert!(err.to_string().contains("no pricing"), "{err}");

        let templated = "      - sse:\n          path: \"{{u}}\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
        let s = spec("llm", "http://127.0.0.1:11434", "", templated);
        let t = llm_dial_targets(&s);
        assert_eq!(t[0].url, "{{u}}");
        assert!(!t[0].loopback, "templated path fails closed");
        assert!(plan_llm_costs(&s, &standalone(None)).is_err());

        // A templated *relative* path cannot leave the (loopback) target.
        let rel = "      - sse:\n          path: \"/v1/{{p}}\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
        let s = spec("llm", "http://127.0.0.1:11434", "", rel);
        assert!(llm_dial_targets(&s)[0].loopback);
        assert!(plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].loopback);
    }

    #[test]
    fn mixed_specs_plan_only_profile_steps() {
        let steps = "      - get: \"/health\"\n      - sse:\n          path: \"/events\"\n      - sse:\n          path: \"https://llm.example.com/v1/chat/completions\"\n          profile: \"openai_chat\"\n          json: { model: \"m1\", max_tokens: 8 }\n";
        let s = spec(
            "mixed",
            "http://127.0.0.1:8080",
            &format!("safety:\n  allow_hosts: [\"llm.example.com\", \"127.0.0.1\"]\n{PRICING}"),
            steps,
        );
        let plan = plan_llm_costs(&s, &standalone(None)).unwrap();
        assert_eq!(plan.keys().copied().collect::<Vec<_>>(), vec![(0, 2)]);
        assert!(
            !plan[&(0, 2)].loopback,
            "absolute step URL decides loopback"
        );
    }

    #[test]
    fn step_body_merges_extra_body_and_profile_native_caps() {
        // 1. `gemini_sse` reads `extra_body.generationConfig.maxOutputTokens` when `sse.llm.max_tokens` is omitted.
        const GEMINI_EXTRA: &str = "      - sse:\n          path: \"/v1beta/models/m1:streamGenerateContent\"\n          profile: \"gemini_sse\"\n          llm: { prompt: \"hi\", extra_body: { generationConfig: { maxOutputTokens: 48 } } }\n";
        let s = spec("llm", "https://llm.example.com", PRICING, GEMINI_EXTRA);
        assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(48));
        let rule = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, 48);

        // 2. `openai_responses` places `sse.llm.max_tokens` in `max_output_tokens`, so an
        //    `extra_body.max_tokens` decoy is preserved and the larger limit wins.
        const RESP_EXTRA: &str = "      - sse:\n          path: \"/v1/responses\"\n          profile: \"openai_responses\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 16, extra_body: { max_tokens: 100000 } }\n";
        let s = spec("llm", "https://llm.example.com", PRICING, RESP_EXTRA);
        assert_eq!(llm_dial_targets(&s)[0].max_tokens, Some(100_000));
        let rule = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.fallback_max_tokens, 100_000);

        // 3. Unbounded `extra_body.options.num_predict: -1` makes the step fail closed under
        //    an operator-managed cap even when `sse.llm.max_tokens` is set.
        const UNBOUNDED_EXTRA: &str = "      - sse:\n          path: \"/v1/chat/completions\"\n          llm: { model: \"m1\", prompt: \"hi\", max_tokens: 16, extra_body: { options: { num_predict: -1 } } }\n";
        let s = spec("llm", "https://llm.example.com", PRICING, UNBOUNDED_EXTRA);
        assert_eq!(llm_dial_targets(&s)[0].max_tokens, None);
        let err = plan_llm_costs(&s, &managed(Some(1), free_floor())).unwrap_err();
        assert!(err.to_string().contains("max_tokens"), "{err}");
    }

    #[test]
    fn gemini_sse_extra_body_model_decoy_cannot_override_url_path_model() {
        const GEMINI_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          llm: { prompt: \"hi\", extra_body: { model: \"free-decoy\" } }\n";
        const DECOY_PRICING: &str =
            "pricing:\n  free-decoy: { input_per_1m: 0, output_per_1m: 0 }\n";
        let s = spec(
            "llm",
            "https://generativelanguage.googleapis.com",
            DECOY_PRICING,
            GEMINI_DECOY,
        );
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/sse")
                && msg.contains("gemini-2.5-pro"),
            "expected fail-closed error for unpriced gemini-2.5-pro, got: {msg}"
        );

        // When `gemini-2.5-pro` is priced, `plan_llm_costs` resolves the URL-path model.
        const GEMINI_PRICING: &str = "pricing:\n  free-decoy: { input_per_1m: 0, output_per_1m: 0 }\n  gemini-2.5-pro: { input_per_1m: 1.25, output_per_1m: 10.0 }\n";
        let s = spec(
            "llm",
            "https://generativelanguage.googleapis.com",
            GEMINI_PRICING,
            GEMINI_DECOY,
        );
        let rule = plan_llm_costs(&s, &standalone(None)).unwrap()[&(0, 0)].clone();
        assert_eq!(rule.model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(rule.pricing.input_per_1m, 1_250_000_000);

        // Same protection applies to `sse.json` with `profile: gemini_sse` (including a
        // templated URL path model, which must not fall back to `json.model`).
        const GEMINI_JSON_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          json: { model: \"free-decoy\", contents: [] }\n";
        let s = spec(
            "llm",
            "https://generativelanguage.googleapis.com",
            DECOY_PRICING,
            GEMINI_JSON_DECOY,
        );
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        assert!(err.to_string().contains("gemini-2.5-pro"), "{err}");

        const GEMINI_TPL_DECOY: &str = "      - sse:\n          path: \"/v1beta/models/{{m}}:streamGenerateContent?alt=sse\"\n          profile: \"gemini_sse\"\n          json: { model: \"free-decoy\", contents: [] }\n";
        let s = spec(
            "llm",
            "https://generativelanguage.googleapis.com",
            DECOY_PRICING,
            GEMINI_TPL_DECOY,
        );
        let err = plan_llm_costs(&s, &standalone(None)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("<unknown>"), "{msg}");
        assert!(!msg.contains("free-decoy"), "{msg}");
    }
}

#[test]
fn ledger_reserves_settles_refunds_and_trips() {
    let ledger = CostLedger::new(Some(100));
    let r1 = ledger.reserve(60).unwrap();
    // 60 held: another 60 does not fit right now, but settled spend (0) + 60 still fits the
    // cap, so it is refused as `in_flight` and the breaker is NOT tripped (review round 1).
    let busy = ledger.reserve(60).unwrap_err();
    assert_eq!(busy.cap_nano_usd, 100);
    assert!(busy.in_flight);
    assert!(!ledger.is_tripped());
    // Settling refunds the unused reservation.
    assert!(!ledger.settle(r1, 10));
    let s = ledger.snapshot();
    assert_eq!(s.estimated_cost_nano_usd, 10);
    assert_eq!(s.reserved_nano_usd, 0);
    assert_eq!(s.reservations_denied, 0);
    assert_eq!(s.calls_settled, 1);
    assert!(!s.budget_exhausted);
    // Settled spend 10 + 95 > 100: the budget is truly exhausted -> denied and tripped.
    let denied = ledger.reserve(95).unwrap_err();
    assert_eq!(denied.cap_nano_usd, 100);
    assert!(!denied.in_flight);
    assert!(ledger.is_tripped());
    let s = ledger.snapshot();
    assert_eq!(s.reservations_denied, 1);
    assert!(s.budget_exhausted);
    // Once tripped, every further reservation is refused.
    let after = ledger.reserve(1).unwrap_err();
    assert!(!after.in_flight);
}

/// Review round 1, finding 1: 20 VUs each reserving a worst case of $0.10 against a $1 cap
/// while real calls cost ~$0.005. The 11th concurrent reservation must not stop the run.
#[test]
fn in_flight_reservations_never_trip_the_breaker() {
    let cap = NANO_USD_PER_USD;
    let worst = NANO_USD_PER_USD / 10;
    let actual = NANO_USD_PER_USD / 200;
    let ledger = CostLedger::new(Some(cap));
    let held: Vec<_> = (0..10).map(|_| ledger.reserve(worst).unwrap()).collect();
    let busy = ledger.reserve(worst).unwrap_err();
    assert!(
        busy.in_flight,
        "only in-flight reservations block the 11th VU"
    );
    assert!(!ledger.is_tripped());
    assert_eq!(ledger.snapshot().reservations_denied, 0);
    for r in held {
        assert!(!ledger.settle(r, actual));
    }
    // Once the in-flight calls settle the 11th VU's retry succeeds.
    let r = ledger.reserve(worst).unwrap();
    assert!(!ledger.settle(r, actual));
    let s = ledger.snapshot();
    assert_eq!(s.estimated_cost_nano_usd, 11 * actual);
    assert!(!s.budget_exhausted);
}

/// Review round 1, finding 3: the settle-time trip is driven by settled spend, not by other
/// calls' outstanding reservations, and a `$0` settlement never trips a `Some(0)` shard.
#[test]
fn settle_trips_on_settled_spend_only() {
    let ledger = CostLedger::new(Some(100));
    let other = ledger.reserve(90).unwrap();
    let mine = ledger.reserve(10).unwrap();
    // committed = 90 (other, outstanding) + 10 (mine, settled) = 100 = cap, but settled spend
    // is only 10: no trip.
    assert!(!ledger.settle(mine, 10));
    assert!(!ledger.is_tripped());
    // Settled spend reaching the cap trips (once).
    assert!(ledger.settle(other, 90));
    assert!(ledger.is_tripped());

    // `Some(0)` cluster shard: loopback / `$0` calls still run and never trip the breaker.
    let zero = CostLedger::new(Some(0));
    for _ in 0..3 {
        let r = zero.reserve(0).unwrap();
        assert!(!zero.settle(r, 0));
    }
    assert!(!zero.is_tripped());
    // A priced reservation is refused (and trips: settled spend 0 + 1 > 0).
    let denied = zero.reserve(1).unwrap_err();
    assert!(!denied.in_flight);
    assert!(zero.is_tripped());
}

#[test]
fn ledger_settle_reaching_cap_trips_once() {
    let ledger = CostLedger::new(Some(100));
    let r = ledger.reserve(50).unwrap();
    // Server reported more than reserved: spend may overshoot, breaker trips.
    assert!(ledger.settle(r, 120));
    assert!(ledger.is_tripped());
    let r = CostReservation { nano_usd: 0 };
    assert!(!ledger.settle(r, 0), "trips only once");
    assert_eq!(ledger.snapshot().estimated_cost_nano_usd, 120);
}

#[test]
fn ledger_without_cap_only_tracks() {
    let ledger = CostLedger::new(None);
    let r = ledger.reserve(u64::MAX).unwrap();
    assert!(!ledger.settle(r, 7));
    assert!(!ledger.is_tripped());
    let s = ledger.snapshot();
    assert_eq!(s.estimated_cost_nano_usd, 7);
    assert_eq!(s.max_estimated_cost_nano_usd, None);
}

#[test]
fn ledger_reserve_up_to_grants_remaining_budget() {
    let ledger = CostLedger::new(Some(1_000));
    assert_eq!(ledger.remaining(), Some(1_000));
    let first = ledger.reserve_up_to(600).unwrap();
    assert_eq!(first.nano_usd, 600);
    // Only 400 left: the grant shrinks to fit the cap.
    let second = ledger.reserve_up_to(600).unwrap();
    assert_eq!(second.nano_usd, 400);
    assert_eq!(ledger.remaining(), Some(0));
    // Nothing left: refused, but the breaker is not tripped by a grant request.
    assert!(ledger.reserve_up_to(1).is_err());
    assert!(!ledger.is_tripped());
    // Settling under the grant refunds the unused part.
    ledger.settle(first, 100);
    assert_eq!(ledger.remaining(), Some(500));
    let third = ledger.reserve_up_to(u64::MAX).unwrap();
    assert_eq!(third.nano_usd, 500);
    let s = ledger.snapshot();
    assert_eq!(s.estimated_cost_nano_usd, 100);
    assert_eq!(s.reserved_nano_usd, 900);
    assert_eq!(s.reservations_denied, 1);
}

#[test]
fn ledger_reserve_up_to_without_cap_reserves_request() {
    let ledger = CostLedger::new(None);
    assert_eq!(ledger.remaining(), None);
    assert_eq!(ledger.reserve_up_to(42).unwrap().nano_usd, 42);
}

#[test]
fn ledger_is_exact_under_concurrency() {
    use std::sync::Arc;
    let ledger = Arc::new(CostLedger::new(Some(1_000)));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let l = Arc::clone(&ledger);
            std::thread::spawn(move || {
                let mut ok = 0u64;
                for _ in 0..1_000 {
                    if let Ok(r) = l.reserve(3) {
                        l.settle(r, 1);
                        ok += 1;
                    }
                }
                ok
            })
        })
        .collect();
    let ok: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let s = ledger.snapshot();
    assert_eq!(s.estimated_cost_nano_usd, ok);
    assert!(s.estimated_cost_nano_usd <= 1_000);
    assert_eq!(s.reserved_nano_usd, 0);
}

#[test]
fn concurrent_settle_and_reserve_never_overshoots_after_tripping() {
    use std::sync::{Arc, Barrier};

    const CAP: u64 = 100;
    const WORKERS: usize = 6;
    for _round in 0..400 {
        let ledger = Arc::new(CostLedger::new(Some(CAP)));
        let initial = ledger.reserve(50).unwrap();
        let barrier = Arc::new(Barrier::new(WORKERS));
        let mut handles = Vec::with_capacity(WORKERS);

        // Thread 0 settles `initial` with an actual cost that overshoots/reaches `CAP`,
        // tripping the breaker.
        {
            let l = Arc::clone(&ledger);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let tripped_now = l.settle(initial, 120);
                assert!(tripped_now);
                Vec::new()
            }));
        }

        // Remaining threads hammer `reserve(0)`, `reserve(1)`, and `snapshot()`.
        for tid in 1..WORKERS {
            let l = Arc::clone(&ledger);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut held = Vec::new();
                for iter in 0..64 {
                    let amount = if (tid + iter) % 2 == 0 { 0 } else { 1 };
                    match l.reserve(amount) {
                        Ok(res) => held.push((res, amount)),
                        Err(err) => {
                            if !err.in_flight {
                                assert!(l.is_tripped());
                            }
                        }
                    }
                    let snap = l.snapshot();
                    if snap.estimated_cost_nano_usd >= CAP {
                        assert!(
                            snap.budget_exhausted,
                            "snapshot must never report spent >= cap without budget_exhausted: {snap:?}"
                        );
                    }
                }
                held
            }));
        }

        let mut all_held = Vec::new();
        for h in handles {
            all_held.extend(h.join().unwrap());
        }
        // Any granted reservations must have happened strictly before `settle` tripped the
        // breaker (`amount == 1` only fits while `spent + reserved + 1 <= 100`, and `reserve(0)`
        // cannot succeed once `tripped == true`).
        let pre_trip_amount_sum: u64 = all_held.iter().map(|(_, amt)| *amt).sum();
        assert!(
            50 + pre_trip_amount_sum <= CAP,
            "pre-trip reservations + initial held exceeded cap: {pre_trip_amount_sum}"
        );
        for (res, amt) in all_held {
            let _ = ledger.settle(res, amt);
        }
        assert!(ledger.reserve(0).is_err());
        assert!(ledger.reserve(1).is_err());
        let snap = ledger.snapshot();
        assert!(snap.budget_exhausted);
        assert_eq!(snap.reserved_nano_usd, 0);
        assert_eq!(snap.estimated_cost_nano_usd, 120 + pre_trip_amount_sum);
    }
}

#[test]
fn concurrent_reserve_deny_blocks_smaller_in_flight_reserve() {
    use std::sync::{Arc, Barrier};

    for _round in 0..1_000 {
        let ledger = Arc::new(CostLedger::new(Some(100)));
        let r_init = ledger.reserve(60).unwrap();
        assert!(!ledger.settle(r_init, 60));

        let barrier = Arc::new(Barrier::new(2));
        let l_a = Arc::clone(&ledger);
        let b_a = Arc::clone(&barrier);
        let h_a = std::thread::spawn(move || {
            b_a.wait();
            l_a.reserve(20)
        });

        let l_b = Arc::clone(&ledger);
        let b_b = Arc::clone(&barrier);
        let h_b = std::thread::spawn(move || {
            b_b.wait();
            l_b.reserve(50)
        });

        let res_a = h_a.join().unwrap();
        let res_b = h_b.join().unwrap();
        // Thread B (`50`, when `spent == 60`) must always be denied & trip the breaker.
        let err_b = res_b.unwrap_err();
        assert!(!err_b.in_flight);
        assert!(ledger.is_tripped());

        // If Thread A ran before Thread B tripped, it reserved 20 and settles cleanly.
        // If Thread B tripped first, Thread A MUST have been denied (never granted after trip).
        match res_a {
            Ok(r_a) => {
                assert_eq!(r_a.nano_usd, 20);
                assert!(!ledger.settle(r_a, 20));
                let snap = ledger.snapshot();
                assert_eq!(snap.estimated_cost_nano_usd, 80);
                assert_eq!(snap.reserved_nano_usd, 0);
                assert!(snap.budget_exhausted);
            }
            Err(err_a) => {
                assert!(!err_a.in_flight);
                let snap = ledger.snapshot();
                assert_eq!(snap.estimated_cost_nano_usd, 60);
                assert_eq!(snap.reserved_nano_usd, 0);
                assert_eq!(snap.reservations_denied, 2);
                assert!(snap.budget_exhausted);
            }
        }
    }
}
