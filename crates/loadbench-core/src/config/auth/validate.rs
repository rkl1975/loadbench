//! Validation for target authentication provider configurations (`auth`).

use super::super::ConfigError;
use super::super::step_validation::validate_step_for_kind_with_options;
use super::super::types::SpecKind;
use super::types::{AuthConfig, AwsCredentialSource};

/// Validates an AWS region identifier (`1..=64` ASCII `[A-Za-z0-9-]`).
#[must_use]
pub(crate) fn is_valid_aws_region(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 64
        && region
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn auth_err(path: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::SemanticValidation {
        instance_path: path.to_string(),
        message: message.into(),
    }
}

fn is_placeholder(raw: &str) -> bool {
    raw.contains("${")
}

fn require_non_empty(raw: &str, path: &str, field: &str) -> Result<(), ConfigError> {
    if raw.trim().is_empty() {
        return Err(auth_err(path, format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_http_url(raw: &str, path: &str, allow_placeholders: bool) -> Result<(), ConfigError> {
    require_non_empty(raw, path, path.trim_start_matches('/'))?;
    if allow_placeholders && is_placeholder(raw) {
        return Ok(());
    }
    match url::Url::parse(raw) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => Ok(()),
        _ => Err(auth_err(
            path,
            format!("'{raw}' must be an absolute http(s) URL"),
        )),
    }
}

fn validate_token_var(var: Option<&str>, path: &str) -> Result<(), ConfigError> {
    if let Some(v) = var
        && (v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    {
        return Err(auth_err(
            path,
            "token_var must be a non-empty [A-Za-z0-9_] identifier",
        ));
    }
    Ok(())
}

pub(in crate::config) fn validate_auth_config(
    auth: &AuthConfig,
    allow_placeholders: bool,
) -> Result<(), ConfigError> {
    let token_strategies = usize::from(auth.step.is_some())
        + usize::from(auth.oauth2_client_credentials.is_some())
        + usize::from(auth.jwt_assertion.is_some());
    if token_strategies > 1 {
        return Err(auth_err(
            "/auth",
            "auth may configure at most one token strategy (step, oauth2_client_credentials, jwt_assertion)",
        ));
    }
    if token_strategies == 0 && auth.aws_sigv4.is_none() && auth.mtls_client_rotation.is_none() {
        return Err(auth_err(
            "/auth",
            "auth must configure step, oauth2_client_credentials, jwt_assertion, aws_sigv4, or mtls_client_rotation",
        ));
    }
    match auth.refresh_interval.as_deref() {
        Some(raw) if allow_placeholders && is_placeholder(raw) => {}
        Some(_) => {
            auth.refresh_interval_duration()?;
        }
        None if auth.step.is_some() => {
            return Err(auth_err(
                "/auth/refresh_interval",
                "auth.refresh_interval is required when auth.step is set",
            ));
        }
        None => {}
    }
    if let Some(step) = &auth.step {
        validate_step_for_kind_with_options(
            SpecKind::Http,
            step,
            "/auth/step",
            allow_placeholders,
        )?;
    }
    if let Some(o) = &auth.oauth2_client_credentials {
        let base = "/auth/oauth2_client_credentials";
        validate_http_url(
            &o.token_url,
            &format!("{base}/token_url"),
            allow_placeholders,
        )?;
        require_non_empty(&o.client_id, &format!("{base}/client_id"), "client_id")?;
        require_non_empty(
            &o.client_secret,
            &format!("{base}/client_secret"),
            "client_secret",
        )?;
        validate_token_var(o.token_var.as_deref(), &format!("{base}/token_var"))?;
    }
    if let Some(j) = &auth.jwt_assertion {
        let base = "/auth/jwt_assertion";
        require_non_empty(
            &j.private_key_path,
            &format!("{base}/private_key_path"),
            "private_key_path",
        )?;
        if !(allow_placeholders && is_placeholder(&j.alg))
            && !matches!(j.alg.as_str(), "RS256" | "ES256" | "EdDSA")
        {
            return Err(auth_err(
                &format!("{base}/alg"),
                format!(
                    "unsupported alg '{}' (expected RS256, ES256, or EdDSA)",
                    j.alg
                ),
            ));
        }
        require_non_empty(&j.issuer, &format!("{base}/issuer"), "issuer")?;
        require_non_empty(&j.audience, &format!("{base}/audience"), "audience")?;
        if !(allow_placeholders && j.ttl.as_deref().is_some_and(is_placeholder)) {
            j.ttl_duration()?;
        }
        if let Some(u) = &j.token_url {
            validate_http_url(u, &format!("{base}/token_url"), allow_placeholders)?;
        }
        validate_token_var(j.token_var.as_deref(), &format!("{base}/token_var"))?;
    }
    if let Some(a) = &auth.aws_sigv4 {
        let base = "/auth/aws_sigv4";
        require_non_empty(&a.region, &format!("{base}/region"), "region")?;
        if !(allow_placeholders && is_placeholder(&a.region)) && !is_valid_aws_region(&a.region) {
            return Err(auth_err(
                &format!("{base}/region"),
                "aws_sigv4.region must be 1..=64 ASCII [A-Za-z0-9-] characters",
            ));
        }
        require_non_empty(&a.service, &format!("{base}/service"), "service")?;
        let cred_src = a.credential_source();
        match cred_src {
            AwsCredentialSource::Static => {
                if a.access_key_id
                    .as_deref()
                    .is_none_or(|v| v.trim().is_empty())
                    || a.secret_access_key
                        .as_deref()
                        .is_none_or(|v| v.trim().is_empty())
                {
                    return Err(auth_err(
                        base,
                        "aws_sigv4 credentials: static requires access_key_id and secret_access_key",
                    ));
                }
            }
            AwsCredentialSource::Env
            | AwsCredentialSource::Imds
            | AwsCredentialSource::WebIdentity => {
                if a.access_key_id.is_some()
                    || a.secret_access_key.is_some()
                    || a.session_token.is_some()
                {
                    return Err(auth_err(
                        base,
                        "aws_sigv4 inline keys are only valid with credentials: static",
                    ));
                }
            }
        }
        if cred_src != AwsCredentialSource::WebIdentity {
            if a.role_arn.is_some() {
                return Err(auth_err(
                    &format!("{base}/role_arn"),
                    "aws_sigv4.role_arn is only valid with credentials: web_identity",
                ));
            }
            if a.web_identity_token_file.is_some() {
                return Err(auth_err(
                    &format!("{base}/web_identity_token_file"),
                    "aws_sigv4.web_identity_token_file is only valid with credentials: web_identity",
                ));
            }
        }
    }
    if let Some(m) = &auth.mtls_client_rotation {
        let base = "/auth/mtls_client_rotation";
        require_non_empty(
            &m.client_cert,
            &format!("{base}/client_cert"),
            "client_cert",
        )?;
        require_non_empty(&m.client_key, &format!("{base}/client_key"), "client_key")?;
        if !(allow_placeholders && m.refresh_interval.as_deref().is_some_and(is_placeholder)) {
            m.refresh_interval_duration()?;
        }
    }
    Ok(())
}
