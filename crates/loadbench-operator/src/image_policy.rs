//! Operator-approved immutable image digest validation.

use std::collections::BTreeSet;

use crate::error::{OperatorError, Result};

const MAX_IMAGE_REFERENCE_LEN: usize = 256;

fn invalid_reference(reason: &'static str) -> String {
    format!("expected <repository>@sha256:<64 lowercase hex>: {reason}")
}

fn is_lower_hex_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_name_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn valid_host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_registry(component: &str) -> bool {
    let (host, port) = match component.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':')
                || port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return false;
            }
            (host, true)
        }
        None => (component, false),
    };
    if host.is_empty() {
        return false;
    }
    if !port && host == "localhost" {
        return true;
    }
    host.split('.').all(valid_host_label)
}

fn validate_repository(repository: &str) -> std::result::Result<(), &'static str> {
    if repository.is_empty() {
        return Err("missing repository");
    }
    if !repository.is_ascii() || repository.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("repository must be lowercase ASCII");
    }
    let components: Vec<&str> = repository.split('/').collect();
    if components.iter().any(|c| c.is_empty()) {
        return Err("repository contains an empty path component");
    }
    let first = components[0];
    let registry_like = first == "localhost" || first.contains('.') || first.contains(':');
    if registry_like {
        if components.len() < 2 {
            return Err("registry host requires a repository path");
        }
        if !valid_registry(first) {
            return Err("invalid registry host or port");
        }
        if components[1..].iter().all(|c| valid_name_component(c)) {
            return Ok(());
        }
        return Err("invalid repository path component");
    }
    if components.iter().all(|c| valid_name_component(c)) {
        Ok(())
    } else {
        Err("invalid repository path component")
    }
}

/// Validate the canonical untagged digest form accepted for operator-approved overrides.
///
/// This intentionally accepts a conservative lowercase subset of OCI image references so the
/// CRD schema, CLI allowlist, and reconciler all compare one canonical exact string form.
pub fn validate_exact_image_digest(image: &str) -> std::result::Result<(), String> {
    if image.len() > MAX_IMAGE_REFERENCE_LEN {
        return Err(invalid_reference("reference exceeds 256 bytes"));
    }
    let mut parts = image.split('@');
    let repository = parts.next().unwrap_or_default();
    let Some(digest) = parts.next() else {
        return Err(invalid_reference("missing @sha256 digest"));
    };
    if parts.next().is_some() {
        return Err(invalid_reference("multiple @ separators"));
    }
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(invalid_reference("digest algorithm must be sha256"));
    };
    if !is_lower_hex_sha256(hex) {
        return Err(invalid_reference(
            "sha256 digest must be exactly 64 lowercase hex characters",
        ));
    }
    validate_repository(repository).map_err(invalid_reference)
}

/// Resolve the image for a custom resource, enforcing exact operator approval of overrides.
///
/// `default_image` is operator-controlled and is returned unchanged when the custom resource
/// omits `spec.image`. A present override must equal one complete entry in
/// `allowed_image_digests`; substring, repository, tag, and digest-prefix matches never pass.
pub fn resolve_spec_image(
    spec_image: Option<&str>,
    default_image: &str,
    allowed_image_digests: &BTreeSet<String>,
) -> Result<String> {
    let Some(image) = spec_image else {
        return Ok(default_image.to_string());
    };
    if let Err(reason) = validate_exact_image_digest(image) {
        return Err(OperatorError::InvalidSpec(format!(
            "spec.image is not an exact immutable digest reference ({reason})"
        )));
    }
    if !allowed_image_digests.contains(image) {
        return Err(OperatorError::InvalidSpec(
            "spec.image digest is not approved by the operator image allowlist".to_string(),
        ));
    }
    Ok(image.to_string())
}

#[cfg(test)]
mod tests {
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
}
