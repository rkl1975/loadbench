//! Shared, always-compiled object-store URI validation and resolution (`s3://`, `gs://`, `az://`).
//!
//! Compiled unconditionally (not gated behind the `object-store` Cargo feature) so slim builds
//! and the MCP sandbox apply identical bucket/account/container allowlists, dot-segment rejection,
//! and key encoding as authenticated `HttpRangeStore` requests.

use http::Uri;
use url::Url;

use super::FeederError;
use crate::config::types::{FeederObjectStoreConfig, ObjectStoreScheme};
use crate::transport::sigv4::uri_encode;

/// Default AWS region when `object_store.region` is unset.
pub const DEFAULT_S3_REGION: &str = "us-east-1";

fn validate_object_key(raw: &str, key: &str, kind: &str) -> Result<String, FeederError> {
    if key.is_empty() {
        return Err(FeederError::InvalidConfig(format!(
            "invalid {kind} in '{raw}': must not be empty"
        )));
    }
    if key.contains('\\') || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(FeederError::InvalidConfig(format!(
            "invalid {kind} in '{raw}': contains forbidden backslash or control character"
        )));
    }
    if key.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(FeederError::InvalidConfig(format!(
            "invalid {kind} in '{raw}': dot path segments ('.' or '..') are not allowed"
        )));
    }
    Ok(uri_encode(key.as_bytes(), false))
}

fn validate_s3_bucket(raw: &str, bucket: &str) -> Result<(), FeederError> {
    let valid_chars = bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    let valid_edges = bucket
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !valid_chars || !valid_edges || bucket.contains("..") {
        return Err(FeederError::InvalidConfig(format!(
            "invalid s3 bucket name in '{raw}' (allowed: a-z 0-9 . -; no leading/trailing . or - or '..')"
        )));
    }
    Ok(())
}

fn validate_gs_bucket(raw: &str, bucket: &str) -> Result<(), FeederError> {
    let valid_chars = bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'));
    if bucket.is_empty() || !valid_chars || bucket == "." || bucket == ".." || bucket.contains("..")
    {
        return Err(FeederError::InvalidConfig(format!(
            "invalid gs bucket name in '{raw}' (allowed: a-z 0-9 . - _; no '..')"
        )));
    }
    Ok(())
}

fn validate_az_account_and_container(
    raw: &str,
    account: &str,
    container: &str,
) -> Result<(), FeederError> {
    if account.is_empty()
        || !account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(FeederError::InvalidConfig(format!(
            "invalid azure storage account name in '{raw}' (allowed: a-z 0-9)"
        )));
    }
    if container.is_empty()
        || !container
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'$')
    {
        return Err(FeederError::InvalidConfig(format!(
            "invalid azure container name in '{raw}' (allowed: a-z 0-9 - $)"
        )));
    }
    Ok(())
}

/// Validate an S3 region name (`[A-Za-z0-9-]+`, non-empty).
pub fn validate_s3_region(region: &str) -> Result<(), FeederError> {
    if region.is_empty()
        || !region
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(FeederError::InvalidConfig(format!(
            "invalid s3 region '{region}' (allowed: non-empty [A-Za-z0-9-])"
        )));
    }
    Ok(())
}

/// Validate a custom `object_store.endpoint_url` (must be `http://` or `https://` with a host
/// and without userinfo, query, or fragment).
pub fn validate_object_store_endpoint(raw: &str) -> Result<Url, FeederError> {
    let url = Url::parse(raw.trim()).map_err(|_| {
        FeederError::InvalidConfig(
            "object_store.endpoint_url must be an absolute http:// or https:// URL".to_string(),
        )
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(FeederError::InvalidConfig(
            "object_store.endpoint_url must be an http(s) URL without userinfo, query or fragment"
                .to_string(),
        ));
    }
    Ok(url)
}

fn resolve_object_uri_with_options(
    raw: &str,
    cfg: Option<&FeederObjectStoreConfig>,
) -> Result<Uri, FeederError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if cfg.is_none() && (lower.starts_with("http://") || lower.starts_with("https://")) {
        return trimmed
            .parse::<Uri>()
            .map_err(|err| FeederError::InvalidConfig(format!("invalid URI '{raw}': {err}")));
    }
    let scheme = ObjectStoreScheme::from_path(trimmed).ok_or_else(|| {
        if cfg.is_some() {
            FeederError::InvalidConfig(format!(
                "object_store is only valid for s3://, gs:// and az:// feeder paths (got '{raw}')"
            ))
        } else {
            FeederError::InvalidConfig(format!("unsupported remote object URI scheme in '{raw}'"))
        }
    })?;
    let rest = &trimmed[5..];
    let invalid = |expected: &str| {
        FeederError::InvalidConfig(format!(
            "invalid {}:// URI '{raw}' (expected {expected})",
            scheme.as_str()
        ))
    };
    let endpoint = match cfg.and_then(|c| c.endpoint_url.as_deref()) {
        Some(e) => Some(validate_object_store_endpoint(e)?),
        None => None,
    };

    let http_url = match scheme {
        ObjectStoreScheme::S3 => {
            let (bucket, key) = rest
                .split_once('/')
                .filter(|(b, k)| !b.is_empty() && !k.is_empty())
                .ok_or_else(|| invalid("s3://bucket/key"))?;
            validate_s3_bucket(raw, bucket)?;
            let key = validate_object_key(raw, key, "s3 key")?;
            if let Some(region) = cfg.and_then(|c| c.region.as_deref()) {
                validate_s3_region(region)?;
            }
            let path_style = cfg.and_then(|c| c.path_style).unwrap_or(endpoint.is_some());
            match (cfg, &endpoint, path_style) {
                (_, Some(ep), true) => {
                    format!("{}/{bucket}/{key}", ep.as_str().trim_end_matches('/'))
                }
                (_, Some(ep), false) => {
                    let host = ep.host_str().unwrap_or_default();
                    let port = ep.port().map(|p| format!(":{p}")).unwrap_or_default();
                    format!(
                        "{}://{bucket}.{host}{port}{}/{key}",
                        ep.scheme(),
                        ep.path().trim_end_matches('/')
                    )
                }
                (Some(c), None, path_style) => {
                    let region = c.region.as_deref().unwrap_or(DEFAULT_S3_REGION);
                    if path_style {
                        format!("https://s3.{region}.amazonaws.com/{bucket}/{key}")
                    } else {
                        format!("https://{bucket}.s3.{region}.amazonaws.com/{key}")
                    }
                }
                (None, None, _) => format!("https://{bucket}.s3.amazonaws.com/{key}"),
            }
        }
        ObjectStoreScheme::Gs => {
            let (bucket, key) = rest
                .split_once('/')
                .filter(|(b, k)| !b.is_empty() && !k.is_empty())
                .ok_or_else(|| invalid("gs://bucket/key"))?;
            validate_gs_bucket(raw, bucket)?;
            let key = validate_object_key(raw, key, "gs key")?;
            match &endpoint {
                Some(ep) => format!("{}/{bucket}/{key}", ep.as_str().trim_end_matches('/')),
                None => format!("https://storage.googleapis.com/{bucket}/{key}"),
            }
        }
        ObjectStoreScheme::Az => {
            let parts: Vec<&str> = rest.splitn(3, '/').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
                return Err(invalid("az://account/container/blob"));
            }
            let (account, container, blob) = (parts[0], parts[1], parts[2]);
            validate_az_account_and_container(raw, account, container)?;
            let blob = validate_object_key(raw, blob, "azure blob name")?;
            match &endpoint {
                Some(ep) => format!("{}/{container}/{blob}", ep.as_str().trim_end_matches('/')),
                None => format!("https://{account}.blob.core.windows.net/{container}/{blob}"),
            }
        }
    };

    http_url.parse::<Uri>().map_err(|err| {
        FeederError::InvalidConfig(format!("invalid object-store URI for '{raw}': {err}"))
    })
}

/// Resolve anonymous `http://`, `https://`, `s3://`, `gs://`, or `az://` into an HTTP(S) [`Uri`]
/// using strict bucket/account/container validation, dot-segment rejection, and key encoding.
pub fn resolve_object_uri(raw: &str) -> Result<Uri, FeederError> {
    resolve_object_uri_with_options(raw, None)
}

/// Resolve a `s3://`, `gs://`, or `az://` feeder path into an HTTP(S) [`Uri`] under an
/// `object_store` block (endpoint override, S3 path-style vs virtual-hosted) using strict
/// validation, dot-segment rejection, and key encoding.
pub fn resolve_object_store_uri(
    raw: &str,
    cfg: &FeederObjectStoreConfig,
) -> Result<Uri, FeederError> {
    resolve_object_uri_with_options(raw, Some(cfg))
}

#[cfg(test)]
#[path = "remote_uri_tests.rs"]
mod tests;
