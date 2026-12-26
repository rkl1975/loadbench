use super::*;

#[test]
fn default_image_tag_has_v_prefix() {
    let args = Args::try_parse_from(["loadbench-operator"]).expect("parse default args");
    assert_eq!(
        args.image,
        concat!("ghcr.io/rkl1975/loadbench:v", env!("CARGO_PKG_VERSION"))
    );
    assert!(args.allowed_image_digests.is_empty());
    assert_eq!(
        args.max_bundle_bytes,
        loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES
    );
}

#[test]
fn max_bundle_bytes_accepts_positive_override_and_rejects_zero() {
    let args = Args::try_parse_from(["loadbench-operator", "--max-bundle-bytes", "1048576"])
        .expect("parse custom max-bundle-bytes");
    assert_eq!(args.max_bundle_bytes, 1_048_576);
    assert!(Args::try_parse_from(["loadbench-operator", "--max-bundle-bytes", "0"]).is_err());
}

#[test]
fn allowed_image_digest_flag_is_repeatable_and_comma_separated() {
    let digest_a = format!("ghcr.io/rkl1975/loadbench@sha256:{}", "a".repeat(64));
    let digest_b = format!("ghcr.io/rkl1975/loadbench@sha256:{}", "b".repeat(64));
    let args = Args::try_parse_from([
        "loadbench-operator",
        "--allowed-image-digest",
        &digest_a,
        "--allowed-image-digest",
        &format!("{digest_a},{digest_b}"),
    ])
    .expect("parse digest allowlist");
    assert_eq!(
        args.allowed_image_digests,
        vec![digest_a.clone(), digest_a, digest_b]
    );
}

#[test]
fn allowed_image_digest_flag_rejects_tags_and_malformed_digests() {
    for bad in [
        "ghcr.io/rkl1975/loadbench:latest".to_string(),
        "ghcr.io/rkl1975/loadbench".to_string(),
        format!("ghcr.io/rkl1975/loadbench@sha256:{}", "a".repeat(63)),
    ] {
        assert!(
            Args::try_parse_from(["loadbench-operator", "--allowed-image-digest", &bad,]).is_err(),
            "accepted {bad}"
        );
    }
}
