use serde::{Deserialize, Serialize};

use super::super::*;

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
