use super::*;

#[test]
fn default_image_tag_has_v_prefix() {
    let args = Args::try_parse_from(["loadbench-operator"]).expect("parse default args");
    assert_eq!(
        args.image,
        concat!("ghcr.io/rkl1975/loadbench:v", env!("CARGO_PKG_VERSION"))
    );
    assert!(args.allowed_image_digests.is_empty());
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
