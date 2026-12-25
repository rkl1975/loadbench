use super::*;

fn digest(suffix: char) -> String {
    format!(
        "ghcr.io/rkl1975/loadbench@sha256:{}",
        suffix.to_string().repeat(64)
    )
}

#[test]
fn accepts_canonical_exact_digest_references() {
    for image in [
        digest('a'),
        format!("localhost:5000/ns/loadbench@sha256:{}", "b".repeat(64)),
        format!("library/ubuntu@sha256:{}", "c".repeat(64)),
    ] {
        validate_exact_image_digest(&image).unwrap();
    }
}

#[test]
fn rejects_noncanonical_or_malformed_references() {
    let hex = "a".repeat(64);
    for image in [
        "ghcr.io/rkl1975/loadbench:latest".to_string(),
        "ghcr.io/rkl1975/loadbench".to_string(),
        format!("ghcr.io/rkl1975/loadbench:v1@sha256:{hex}"),
        format!("ghcr.io/rkl1975/loadbench@sha256:{}", "a".repeat(63)),
        format!("ghcr.io/rkl1975/loadbench@sha256:{}", "A".repeat(64)),
        format!("ghcr.io/rkl1975//loadbench@sha256:{hex}"),
        format!("ghcr.io/rkl1975/loadbench@sha256:{hex}@extra"),
    ] {
        assert!(
            validate_exact_image_digest(&image).is_err(),
            "accepted {image}"
        );
    }
}
