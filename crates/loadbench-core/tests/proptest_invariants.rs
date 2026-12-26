//! Deterministic property-based invariants for untrusted-input parsers (M10 #162, ADR-0016).
//!
//! * YAML / config: `validate_str*` never panics on arbitrary text or on mutated valid specs.
//! * `validate --strict` lint: `plaintext_non_loopback_host` and `lint_document` / `lint_strict`
//!   never panic on arbitrary (incl. multibyte / placeholder-laden) URLs and keys, and every
//!   printed warning is a single line without control characters.
//! * SSRF: `canonicalize_ip` is idempotent, IPv4-mapped IPv6 canonicalizes to the IPv4 address,
//!   and loopback / private classification is stable under canonicalization.
//! * `.idx` sidecar (`object-store` feature): `SidecarIndex` encode -> decode round-trips and
//!   `decode` never panics on arbitrary or corrupted bytes.
//!
//! Case count comes from `PROPTEST_CASES` (CI sets `64`); the RNG seed is fixed unless
//! `PROPTEST_RNG_SEED` is set, so every run explores the same cases. Shrunk failures persist to
//! `crates/loadbench-core/proptest-regressions/proptest_invariants.txt` (committed) and are
//! replayed first on every run.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use loadbench_core::config::strict::{self, StrictWarning};
use loadbench_core::config::{self, EnvOptions};
use loadbench_core::safety::ssrf::{SsrfPolicy, canonicalize_ip};
use proptest::prelude::*;
use proptest::test_runner::{FileFailurePersistence, RngSeed};

/// Fixed default seed so CI runs are reproducible; override with `PROPTEST_RNG_SEED`.
const DEFAULT_RNG_SEED: u64 = 0x10AD_BE9C_0001_0000;

fn config() -> ProptestConfig {
    // `ProptestConfig::default()` honours `PROPTEST_CASES` / `PROPTEST_RNG_SEED`.
    let mut cfg = ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/proptest-regressions/proptest_invariants.txt"
        )))),
        ..ProptestConfig::default()
    };
    if std::env::var_os("PROPTEST_RNG_SEED").is_none() {
        cfg.rng_seed = RngSeed::Fixed(DEFAULT_RNG_SEED);
    }
    cfg
}

// ---------------------------------------------------------------------------------------------
// (a) YAML / config
// ---------------------------------------------------------------------------------------------

const VALID_SPEC: &str = include_str!("../../../examples/http-basic.yaml");

/// Gitleaks-safe dummy env; the process environment is never consulted.
fn fake_env() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "TARGET_URL".to_string(),
            "https://staging.example.com".to_string(),
        ),
        ("RATE".to_string(), "25".to_string()),
        ("API_TOKEN".to_string(), "dummydummydummy".to_string()),
    ])
}

#[derive(Debug, Clone)]
enum Mutation {
    Delete { at: usize, len: usize },
    Insert { at: usize, text: String },
    Replace { at: usize, with: char },
    Duplicate { at: usize, len: usize },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), 0usize..32).prop_map(|(at, len)| Mutation::Delete { at, len }),
        (any::<usize>(), "[ -~\t\n]{0,24}").prop_map(|(at, text)| Mutation::Insert { at, text }),
        (any::<usize>(), any::<char>()).prop_map(|(at, with)| Mutation::Replace { at, with }),
        (any::<usize>(), 0usize..64).prop_map(|(at, len)| Mutation::Duplicate { at, len }),
        // YAML-significant tokens.
        (
            any::<usize>(),
            prop::sample::select(vec![
                ":",
                "- ",
                "&a ",
                "*a",
                "!!str ",
                "${TARGET_URL}",
                "${UNSET_VAR}",
                "{",
                "[",
                "'",
                "\"",
                "\n  ",
                "\t",
                "---\n",
                "? ",
                "|\n",
                "~",
                "<<: *a\n",
                "\u{feff}",
            ])
        )
            .prop_map(|(at, tok)| Mutation::Insert {
                at,
                text: tok.to_string(),
            }),
    ]
}

fn apply(chars: &mut Vec<char>, m: &Mutation) {
    let n = chars.len();
    match m {
        Mutation::Delete { at, len } => {
            if n > 0 {
                let start = at % n;
                let end = (start + len).min(n);
                chars.drain(start..end);
            }
        }
        Mutation::Insert { at, text } => {
            let pos = at % (n + 1);
            chars.splice(pos..pos, text.chars());
        }
        Mutation::Replace { at, with } => {
            if n > 0 {
                chars[at % n] = *with;
            }
        }
        Mutation::Duplicate { at, len } => {
            if n > 0 {
                let start = at % n;
                let end = (start + len).min(n);
                let copy: Vec<char> = chars[start..end].to_vec();
                chars.splice(end..end, copy);
            }
        }
    }
}

fn check_yaml_no_panic(yaml: &str) {
    let first = config::validate_str(yaml).is_ok();
    let second = config::validate_str_with_options(
        yaml,
        false,
        loadbench_core::metrics::DEFAULT_MAX_LABEL_CARDINALITY,
    )
    .is_ok();
    assert_eq!(
        first, second,
        "validate_str must equal validate_str_with_options(defaults)"
    );
    let _ = config::validate_str_with_options(yaml, true, 1);
    let env = fake_env();
    for allow_unresolved_env in [false, true] {
        let res = config::validate_str_with_env(
            yaml,
            &env,
            EnvOptions {
                allow_unresolved_env,
            },
        );
        if let Ok(validated) = res {
            assert!(
                first,
                "env pipeline accepted a document the raw validator rejects"
            );
            assert_single_line_warnings(&strict::lint_strict(&validated));
        }
    }
}

#[test]
fn yaml_base_spec_is_valid() {
    assert!(
        config::validate_str(VALID_SPEC).is_ok(),
        "examples/http-basic.yaml must validate"
    );
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn yaml_validate_never_panics_on_arbitrary_text(yaml in any::<String>()) {
        check_yaml_no_panic(&yaml);
    }

    #[test]
    fn yaml_validate_never_panics_on_yamlish_text(yaml in "[ -~\t\n]{0,512}") {
        check_yaml_no_panic(&yaml);
    }

    #[test]
    fn yaml_validate_never_panics_on_mutated_valid_spec(
        mutations in prop::collection::vec(mutation(), 1..8)
    ) {
        let mut chars: Vec<char> = VALID_SPEC.chars().collect();
        for m in &mutations {
            apply(&mut chars, m);
        }
        let yaml: String = chars.into_iter().collect();
        check_yaml_no_panic(&yaml);
    }
}

// ---------------------------------------------------------------------------------------------
// (a2) validate --strict lint
// ---------------------------------------------------------------------------------------------

fn assert_single_line_warnings(warnings: &[StrictWarning]) {
    for w in warnings {
        let printed = w.to_string();
        assert!(
            !printed.chars().any(|c| c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')),
            "warning must print as one line without control / bidi characters: {printed:?}"
        );
    }
}

/// URL-ish text biased towards the strict lint's edge cases: plaintext schemes, `${…}` /
/// `{{…}}` placeholders (complete and unterminated), userinfo, ports, brackets, backslashes
/// and multibyte characters.
fn urlish() -> impl Strategy<Value = String> {
    let scheme = prop::sample::select(vec![
        "http://",
        "HTTP://",
        "ws://",
        "grpc://",
        "http:",
        "http:\\\\",
        "https://",
        "",
    ]);
    let piece = prop::sample::select(vec![
        "${H}",
        "${",
        "{{h}}",
        "{{",
        "}}",
        "}",
        "@",
        ":",
        "::",
        "[",
        "]",
        "/",
        "\\",
        "?",
        "#",
        "%",
        "%41",
        "ü",
        "例",
        "\u{202e}",
        "\t",
        "a",
        "evil.example",
        "127.0.0.1",
        "10.1",
        "[::1]",
        "localhost.",
        "80",
        "xn--",
        ".",
    ]);
    (scheme, prop::collection::vec(piece, 0..12))
        .prop_map(|(scheme, pieces)| format!("{scheme}{}", pieces.concat()))
}

fn lint_target_doc(url: &str, key: &str) -> serde_json::Value {
    serde_json::json!({
        "target": url,
        "scenarios": [{"name": "s", "steps": [{"get": url, "ws": {"path": url}}]}],
        "feeders": {key: {"path": url, "object_store": {"endpoint_url": url}}},
        "telemetry": {"otlp": {"endpoint": url}},
    })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn strict_classifier_never_panics_on_arbitrary_text(raw in any::<String>()) {
        let _ = strict::plaintext_non_loopback_host(&raw);
        let _ = strict::plaintext_non_loopback_host(&format!("http://{raw}"));
        let _ = strict::plaintext_non_loopback_host(&format!("http://{raw}/${{P}}"));
    }

    #[test]
    fn strict_classifier_never_panics_on_urlish_text(raw in urlish()) {
        if let Some((scheme, host)) = strict::plaintext_non_loopback_host(&raw) {
            prop_assert!(["http", "ws", "grpc"].contains(&scheme));
            prop_assert!(!host.is_empty());
            prop_assert!(!host.contains("${") && !host.contains("{{"), "{host}");
        }
    }

    #[test]
    fn strict_lint_never_panics_and_prints_single_lines(
        url in prop_oneof![urlish(), any::<String>()],
        key in any::<String>(),
    ) {
        let warnings = strict::lint_document(&lint_target_doc(&url, &key), &[]);
        assert_single_line_warnings(&warnings);
    }
}

// ---------------------------------------------------------------------------------------------
// (b) SSRF canonicalization
// ---------------------------------------------------------------------------------------------

fn policy() -> impl Strategy<Value = SsrfPolicy> {
    (
        prop_oneof![
            Just(None),
            Just(Some(Vec::new())),
            prop::collection::vec(1u16.., 1..4).prop_map(Some),
        ],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(allow_loopback, allow_private_cidrs, allow_metadata)| SsrfPolicy {
                allow_loopback,
                allow_private_cidrs,
                allow_metadata,
                ..SsrfPolicy::default()
            },
        )
}

/// IPv4 addresses biased toward the special-purpose ranges the policy classifies.
fn interesting_v4() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![
        any::<Ipv4Addr>(),
        any::<[u8; 3]>().prop_map(|[b, c, d]| Ipv4Addr::new(127, b, c, d)),
        any::<[u8; 3]>().prop_map(|[b, c, d]| Ipv4Addr::new(10, b, c, d)),
        any::<[u8; 2]>().prop_map(|[c, d]| Ipv4Addr::new(192, 168, c, d)),
        (16u8..32, any::<[u8; 2]>()).prop_map(|(b, [c, d])| Ipv4Addr::new(172, b, c, d)),
        any::<[u8; 2]>().prop_map(|[c, d]| Ipv4Addr::new(169, 254, c, d)),
        (64u8..128, any::<[u8; 2]>()).prop_map(|(b, [c, d])| Ipv4Addr::new(100, b, c, d)),
        any::<[u8; 3]>().prop_map(|[b, c, d]| Ipv4Addr::new(0, b, c, d)),
        Just(Ipv4Addr::BROADCAST),
        (224u8..240, any::<[u8; 3]>()).prop_map(|(a, [b, c, d])| Ipv4Addr::new(a, b, c, d)),
    ]
}

fn interesting_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        interesting_v4().prop_map(IpAddr::V4),
        interesting_v4().prop_map(|v4| IpAddr::V6(v4.to_ipv6_mapped())),
        interesting_v4().prop_map(|v4| IpAddr::V6(v4.to_ipv6_compatible())),
        any::<Ipv6Addr>().prop_map(IpAddr::V6),
        Just(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Just(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        any::<[u16; 7]>().prop_map(|s| IpAddr::V6(Ipv6Addr::new(
            0xfe80, s[0], s[1], s[2], s[3], s[4], s[5], s[6]
        ))),
        any::<[u16; 7]>().prop_map(|s| IpAddr::V6(Ipv6Addr::new(
            0xfd00, s[0], s[1], s[2], s[3], s[4], s[5], s[6]
        ))),
    ]
}

fn is_special_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn ssrf_canonicalize_is_idempotent(ip in interesting_ip()) {
        let once = canonicalize_ip(ip);
        prop_assert_eq!(canonicalize_ip(once), once);
        if let IpAddr::V6(v6) = once {
            prop_assert!(v6.to_ipv4_mapped().is_none(), "mapped address survived: {}", v6);
        }
    }

    #[test]
    fn ssrf_mapped_canonicalizes_to_ipv4(v4 in interesting_v4()) {
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        prop_assert_eq!(canonicalize_ip(mapped), IpAddr::V4(v4));
    }

    #[test]
    fn ssrf_classification_stable_under_canonicalization(
        ip in interesting_ip(),
        port in any::<u16>(),
        policy in policy(),
    ) {
        let canonical = canonicalize_ip(ip);
        let direct = policy.validate_ip(ip, port);
        prop_assert_eq!(&direct, &policy.validate_ip(canonical, port));
        if let Ok(addr) = direct {
            prop_assert_eq!(addr.ip(), canonical);
        }
    }

    #[test]
    fn ssrf_mapped_classified_like_ipv4(
        v4 in interesting_v4(),
        port in any::<u16>(),
        policy in policy(),
    ) {
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        prop_assert_eq!(
            policy.validate_ip(mapped, port),
            policy.validate_ip(IpAddr::V4(v4), port)
        );
    }

    #[test]
    fn ssrf_default_policy_blocks_loopback_and_private(
        v4 in interesting_v4(),
        port in any::<u16>(),
    ) {
        let default_policy = SsrfPolicy::default();
        if is_special_v4(v4) {
            prop_assert!(default_policy.validate_ip(IpAddr::V4(v4), port).is_err());
            prop_assert!(
                default_policy
                    .validate_ip(IpAddr::V6(v4.to_ipv6_mapped()), port)
                    .is_err()
            );
        }
    }
}

#[test]
fn ssrf_default_policy_blocks_v6_loopback_ula_link_local() {
    let default_policy = SsrfPolicy::default();
    for ip in [
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    ] {
        assert!(
            default_policy.validate_ip(IpAddr::V6(ip), 443).is_err(),
            "{ip}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// (c) `.idx` sidecar codec (object-store feature)
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "object-store")]
mod sidecar {
    use std::path::Path;

    use loadbench_core::feeders::FeederFormat;
    use loadbench_core::feeders::object_store::SidecarIndex;
    use proptest::prelude::*;

    use super::config;

    fn index() -> impl Strategy<Value = SidecarIndex> {
        (
            prop_oneof![Just(FeederFormat::Csv), Just(FeederFormat::Jsonl)],
            prop::collection::vec(any::<String>(), 0..8),
            prop::collection::btree_set(0u64..u64::MAX, 0..64),
        )
            .prop_flat_map(|(format, headers, offset_set)| {
                let offsets: Vec<u64> = offset_set.into_iter().collect();
                let min_len = offsets.last().map_or(0, |&last| last + 1);
                (
                    Just(format),
                    Just(headers),
                    Just(offsets),
                    min_len..=u64::MAX,
                )
            })
            .prop_map(|(format, headers, offsets, file_len)| SidecarIndex {
                format,
                file_len,
                headers,
                offsets,
            })
    }

    fn path() -> &'static Path {
        Path::new("proptest.idx")
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn idx_encode_decode_round_trip(idx in index()) {
            let bytes = idx.encode().expect("encode");
            let decoded = SidecarIndex::decode(&bytes, path()).expect("decode");
            prop_assert_eq!(decoded, idx);
        }

        #[test]
        fn idx_truncated_encoding_is_rejected(idx in index(), cut in any::<prop::sample::Index>()) {
            let bytes = idx.encode().expect("encode");
            let len = cut.index(bytes.len());
            prop_assert!(SidecarIndex::decode(&bytes[..len], path()).is_err());
        }

        #[test]
        fn idx_decode_never_panics_on_arbitrary_bytes(
            bytes in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(idx) = SidecarIndex::decode(&bytes, path()) {
                let again = SidecarIndex::decode(&idx.encode().expect("encode"), path())
                    .expect("decode re-encoded");
                prop_assert_eq!(again, idx);
            }
        }

        #[test]
        fn idx_decode_never_panics_on_corrupted_encoding(
            idx in index(),
            flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        ) {
            let mut bytes = idx.encode().expect("encode");
            for (at, value) in &flips {
                let i = at.index(bytes.len());
                bytes[i] = *value;
            }
            if let Ok(decoded) = SidecarIndex::decode(&bytes, path()) {
                let again = SidecarIndex::decode(&decoded.encode().expect("encode"), path())
                    .expect("decode re-encoded");
                prop_assert_eq!(again, decoded);
            }
        }
    }
}
