//! IMDSv2 and STS `AssumeRoleWithWebIdentity` HTTP helpers and credential pool setup.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use url::Url;
use zeroize::Zeroizing;

use super::types::{
    AwsCredentialError, AwsCredentialProviderOptions, IMDS_TOKEN_TTL_SECONDS,
    MAX_CREDENTIAL_RESPONSE_BYTES, endpoint_err,
};
use crate::engine::secret_files::SecretFileSource;
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::dns::{DnsMode, DnsResolver};
use crate::transport::pool::{RequestBody, ShutdownController, TransportPool, TransportRequest};
use crate::transport::sigv4::{
    IMDS_CREDENTIALS_PATH, IMDS_TOKEN_HEADER, IMDS_TOKEN_PATH, IMDS_TOKEN_TTL_HEADER,
    SigV4Credentials, SigV4Error, build_assume_role_with_web_identity_form_body,
    parse_assume_role_with_web_identity_xml, parse_imds_credentials_json,
};

pub(super) fn parse_endpoint(
    raw: &str,
    redactor: Option<&Redactor>,
) -> Result<Url, AwsCredentialError> {
    let scrubbed = || redactor.map_or_else(|| raw.to_owned(), |r| r.scrub_str(raw));
    let url = Url::parse(raw).map_err(|_| {
        AwsCredentialError::Transport(format!("invalid credential endpoint URL '{}'", scrubbed()))
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AwsCredentialError::Transport(format!(
            "invalid credential endpoint URL '{}'",
            scrubbed()
        )));
    }
    Ok(url)
}

/// Derive the credential-fetch SSRF policy: the effective policy's CIDR opt-ins, with
/// `allow_hosts` pinned to the endpoint host and redirects disabled.
pub(super) fn credential_policy(base: &SsrfPolicy, endpoint: &Url) -> SsrfPolicy {
    let allow_hosts = endpoint
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_owned())
        .filter(|h| !h.trim().is_empty())
        .into_iter()
        .collect::<Vec<_>>();
    SsrfPolicy {
        deny_all_hosts: base.deny_all_hosts || allow_hosts.is_empty(),
        allow_hosts,
        allow_loopback: base.allow_loopback.clone(),
        allow_private_cidrs: base.allow_private_cidrs,
        allow_metadata: base.allow_metadata,
        respect_proxy_env: false,
        max_redirects: 0,
    }
}

pub(super) fn credential_pool(
    options: &AwsCredentialProviderOptions,
    policy: &SsrfPolicy,
    endpoint: &Url,
) -> Result<TransportPool, AwsCredentialError> {
    let dns = match &options.dns {
        Some(d) => Arc::clone(d),
        None => Arc::new(
            DnsResolver::new(DnsMode::Cache)
                .map_err(|e| AwsCredentialError::Transport(e.to_string()))?,
        ),
    };
    let pool = TransportPool::new(options.transport.clone(), dns, ShutdownController::new())
        .map_err(|e| AwsCredentialError::Transport(e.to_string()))?
        .with_max_response_bytes(MAX_CREDENTIAL_RESPONSE_BYTES)
        .with_ssrf_policy(credential_policy(policy, endpoint));
    Ok(pool)
}

async fn send(
    pool: &TransportPool,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: RequestBody,
    endpoint: &'static str,
    redactor: Option<&Redactor>,
) -> Result<Zeroizing<Vec<u8>>, AwsCredentialError> {
    let resp = pool
        .execute(
            0,
            0,
            TransportRequest {
                method,
                uri,
                headers,
                body,
            },
            None,
        )
        .await
        .map_err(|e| endpoint_err(endpoint, &e, redactor))?;
    let body = Zeroizing::new(resp.body.to_vec());
    if resp.status != StatusCode::OK {
        // STS error bodies carry only an error code; surface it, never the body.
        if endpoint == "sts"
            && let Err(e @ SigV4Error::CredentialEndpointError(_)) =
                parse_assume_role_with_web_identity_xml(&body)
        {
            return Err(e.into());
        }
        return Err(AwsCredentialError::Endpoint {
            endpoint,
            detail: format!("HTTP {}", resp.status.as_u16()),
        });
    }
    Ok(body)
}

fn join(base: &Url, path: &str) -> Result<Uri, AwsCredentialError> {
    let mut url = base.clone();
    let prefix = base.path().trim_end_matches('/');
    url.set_path(&format!("{prefix}{path}"));
    url.set_query(None);
    url.as_str()
        .parse()
        .map_err(|_| AwsCredentialError::Transport("invalid IMDS URL".to_owned()))
}

pub(super) async fn fetch_imds(
    pool: &TransportPool,
    base: &Url,
    redactor: Option<&Redactor>,
) -> Result<SigV4Credentials, AwsCredentialError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(IMDS_TOKEN_TTL_HEADER),
        HeaderValue::from_static(IMDS_TOKEN_TTL_SECONDS),
    );
    let token = send(
        pool,
        Method::PUT,
        join(base, IMDS_TOKEN_PATH)?,
        headers,
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    let mut token_value =
        HeaderValue::from_bytes(token.trim_ascii()).map_err(|_| AwsCredentialError::Endpoint {
            endpoint: "imds",
            detail: "invalid session token".to_owned(),
        })?;
    token_value.set_sensitive(true);
    let mut auth = HeaderMap::new();
    auth.insert(HeaderName::from_static(IMDS_TOKEN_HEADER), token_value);

    let roles = send(
        pool,
        Method::GET,
        join(base, IMDS_CREDENTIALS_PATH)?,
        auth.clone(),
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    let role = std::str::from_utf8(&roles)
        .ok()
        .and_then(|s| s.lines().map(str::trim).find(|l| !l.is_empty()))
        .filter(|r| {
            r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        })
        .ok_or_else(|| AwsCredentialError::Endpoint {
            endpoint: "imds",
            detail: "no valid instance-profile role name".to_owned(),
        })?
        .to_owned();
    let doc = send(
        pool,
        Method::GET,
        join(base, &format!("{IMDS_CREDENTIALS_PATH}{role}"))?,
        auth,
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    Ok(parse_imds_credentials_json(&doc)?)
}

pub(super) async fn fetch_web_identity(
    sts: &Url,
    pool: &TransportPool,
    role_arn: &str,
    token_file: &str,
    session_name: &str,
    secret_files: &SecretFileSource,
    redactor: Option<&Redactor>,
) -> Result<SigV4Credentials, AwsCredentialError> {
    let token = secret_files.read(token_file)?;
    let token = Zeroizing::new(String::from_utf8_lossy(&token).trim().to_owned());
    if token.is_empty() {
        return Err(AwsCredentialError::MissingWebIdentity(
            "a non-empty web identity token file",
        ));
    }
    if let Some(r) = redactor {
        r.add_global_secret(&token);
    }
    let form_body = build_assume_role_with_web_identity_form_body(role_arn, session_name, &token);
    let mut url = sts.clone();
    url.set_query(None);
    let uri: Uri = url
        .as_str()
        .parse()
        .map_err(|_| AwsCredentialError::Transport("invalid STS URL".to_owned()))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/xml"),
    );
    let req_body = RequestBody::Bytes(Bytes::copy_from_slice(form_body.as_bytes()));
    let body = send(pool, Method::POST, uri, headers, req_body, "sts", redactor).await?;
    Ok(parse_assume_role_with_web_identity_xml(&body)?)
}
