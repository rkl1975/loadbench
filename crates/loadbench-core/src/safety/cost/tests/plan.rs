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
    const DECOY_PRICING: &str = "pricing:\n  free-decoy: { input_per_1m: 0, output_per_1m: 0 }\n";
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
