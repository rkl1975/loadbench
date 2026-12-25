use std::collections::HashMap;

use saphyr::{LoadableYamlNode, MarkedYaml};
use serde_json::json;

use super::*;

#[test]
fn default_options_are_fail_closed() {
    let opts = YamlJsonOptions::default();
    assert!(opts.reject_duplicate_keys);
    assert!(!opts.allow_non_string_keys);
    assert!(!opts.allow_representation);
    assert_eq!(opts.max_depth, 64);
    assert_eq!(opts.max_nodes, Some(16_384));
}

#[test]
fn parse_yaml_str_rejects_wrong_document_count_and_syntax_error() {
    let opts = YamlJsonOptions::default();
    assert_eq!(
        parse_yaml_str_to_json("", &opts),
        Err(YamlJsonError::DocumentCount(0))
    );
    assert_eq!(
        parse_yaml_str_to_json("a: 1\n---\nb: 2\n", &opts),
        Err(YamlJsonError::DocumentCount(2))
    );
    assert!(matches!(
        parse_yaml_str_to_json("a: [1, 2", &opts),
        Err(YamlJsonError::Parse(_))
    ));
}

#[test]
fn duplicate_key_reports_duplicate_key_span() {
    // Identical keys are rejected by saphyr during parsing.
    let same_key = "alpha: 1\nbeta: 2\nalpha: 3\n";
    assert!(matches!(
        parse_yaml_str_to_json(same_key, &YamlJsonOptions::default()),
        Err(YamlJsonError::Parse(_))
    ));

    // Cross-type key collision (int 1 vs string "1") passes saphyr's parser and hits our
    // duplicate-key guard with the duplicate key's exact span.
    let colliding = "1: one\n\"1\": two\n";
    let reject = YamlJsonOptions {
        allow_non_string_keys: true,
        reject_duplicate_keys: true,
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        parse_yaml_str_to_json(colliding, &reject).unwrap_err(),
        YamlJsonError::Unsupported {
            line: 2,
            col: 1,
            detail: "duplicate mapping key",
        }
    );

    let permissive = YamlJsonOptions {
        allow_non_string_keys: true,
        reject_duplicate_keys: false,
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        parse_yaml_str_to_json(colliding, &permissive).expect("allowed duplicate"),
        json!({ "1": "two" })
    );
}

#[test]
fn non_string_keys_allow_only_integer_and_boolean_when_enabled() {
    let int_bool = "1: one\ntrue: yes\n";
    assert!(matches!(
        parse_yaml_str_to_json(int_bool, &YamlJsonOptions::default()),
        Err(YamlJsonError::Unsupported {
            detail: "non-string mapping key",
            ..
        })
    ));

    let allow_non_str = YamlJsonOptions {
        allow_non_string_keys: true,
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        parse_yaml_str_to_json(int_bool, &allow_non_str).expect("int/bool keys"),
        json!({ "1": "one", "true": "yes" })
    );

    for bad in [
        "1.5: float_key\n",
        "null: null_key\n",
        "[a, b]: seq_key\n",
        "{a: 1}: map_key\n",
    ] {
        assert!(
            matches!(
                parse_yaml_str_to_json(bad, &allow_non_str),
                Err(YamlJsonError::Unsupported {
                    detail: "mapping keys must be strings, integers, or booleans",
                    ..
                })
            ),
            "expected rejection for {bad:?}"
        );
    }
}

#[test]
fn enforces_depth_and_node_limits() {
    let deep = "a: { b: { c: 1 } }\n";
    let shallow_opts = YamlJsonOptions {
        max_depth: 2,
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        parse_yaml_str_to_json(deep, &shallow_opts),
        Err(YamlJsonError::MaxDepthExceeded)
    );

    let tiny_nodes = YamlJsonOptions {
        max_nodes: Some(3),
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        parse_yaml_str_to_json("a: [1, 2, 3]\n", &tiny_nodes),
        Err(YamlJsonError::MaxNodesExceeded)
    );
}

#[test]
fn rejects_aliases_bad_values_and_non_finite_floats() {
    let opts = YamlJsonOptions::default();
    let alias_node = MarkedYaml::from(YamlData::Alias(0));
    assert!(matches!(
        marked_to_json(&alias_node, &opts, None),
        Err(YamlJsonError::Unsupported {
            detail: "unresolved YAML alias",
            ..
        })
    ));
    let bad_node = MarkedYaml::from(YamlData::BadValue);
    assert!(matches!(
        marked_to_json(&bad_node, &opts, None),
        Err(YamlJsonError::Unsupported {
            detail: "invalid YAML value",
            ..
        })
    ));
    assert!(matches!(
        parse_yaml_str_to_json("x: .nan\n", &opts),
        Err(YamlJsonError::Unsupported {
            detail: "non-finite floating point value",
            ..
        })
    ));
    assert!(matches!(
        parse_yaml_str_to_json("x: .inf\n", &opts),
        Err(YamlJsonError::Unsupported {
            detail: "non-finite floating point value",
            ..
        })
    ));
}

#[test]
fn representation_node_is_gated_by_option() {
    let rep_node = MarkedYaml::from(YamlData::Representation(
        std::borrow::Cow::Borrowed("42"),
        saphyr::ScalarStyle::Plain,
        None,
    ));
    assert!(matches!(
        marked_to_json(&rep_node, &YamlJsonOptions::default(), None),
        Err(YamlJsonError::Unsupported {
            detail: "raw YAML representation",
            ..
        })
    ));
    let allow_rep = YamlJsonOptions {
        allow_representation: true,
        ..YamlJsonOptions::default()
    };
    assert_eq!(
        marked_to_json(&rep_node, &allow_rep, None).expect("representation allowed"),
        json!("42")
    );

    // Representation keys are rejected even when allow_non_string_keys and allow_representation
    // are both enabled.
    let map_with_rep_key = MarkedYaml::from(YamlData::Mapping(
        [(rep_node, MarkedYaml::value_from_str("v"))]
            .into_iter()
            .collect(),
    ));
    let permissive_keys = YamlJsonOptions {
        allow_non_string_keys: true,
        allow_representation: true,
        ..YamlJsonOptions::default()
    };
    assert!(matches!(
        marked_to_json(&map_with_rep_key, &permissive_keys, None),
        Err(YamlJsonError::Unsupported {
            detail: "mapping keys must be strings, integers, or booleans",
            ..
        })
    ));
}

#[test]
fn tagged_node_reports_inner_span_and_escapes_json_pointer() {
    let inner_docs = MarkedYaml::load_from_str("\n  hello\n").expect("valid inner yaml");
    let inner = inner_docs[0].clone();
    let expected_inner = (inner.span.start.line(), inner.span.start.col() + 1);
    assert_eq!(expected_inner, (2, 3));

    let tag = saphyr::Tag {
        handle: String::new(),
        suffix: "custom".to_string(),
    };
    let tagged = MarkedYaml::from(YamlData::Tagged(
        std::borrow::Cow::Owned(tag),
        Box::new(inner),
    ));
    let root = MarkedYaml::from(YamlData::Mapping(
        [(MarkedYaml::value_from_str("a/b~c"), tagged)]
            .into_iter()
            .collect(),
    ));
    let expected_root = (root.span.start.line(), root.span.start.col() + 1);

    let mut spans: HashMap<String, (usize, usize)> = HashMap::new();
    let val = marked_to_json(
        &root,
        &YamlJsonOptions::default(),
        Some(&mut |ptr, line, col| {
            spans.insert(ptr.to_string(), (line, col));
        }),
    )
    .expect("converted");

    assert_eq!(val, json!({ "a/b~c": "hello" }));
    assert_eq!(spans.get(""), Some(&expected_root));
    // Column is 1-based (`col() + 1`) and points at the inner node, not the outer tag span.
    assert_eq!(spans.get("/a~1b~0c"), Some(&expected_inner));
}
