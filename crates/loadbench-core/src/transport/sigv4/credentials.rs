//! Pure AWS credential constants and IMDS / STS parsers (no HTTP).

use std::time::SystemTime;

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use super::canonical::uri_encode;
use super::datetime::parse_rfc3339;
use super::signer::{SigV4Credentials, SigV4Error};

/// IMDS base endpoint (link-local; fetching it must be gated on `allow_metadata`).
pub const IMDS_ENDPOINT: &str = "http://169.254.169.254";
/// IMDSv2 session token path (`PUT`).
pub const IMDS_TOKEN_PATH: &str = "/latest/api/token";
/// IMDSv2 request header carrying the requested session-token TTL in seconds (on the `PUT`).
pub const IMDS_TOKEN_TTL_HEADER: &str = "x-aws-ec2-metadata-token-ttl-seconds";
/// IMDSv2 request header carrying the session token (on subsequent `GET`s).
pub const IMDS_TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";
/// IMDS role-credentials path prefix; append the role name to fetch credentials JSON.
pub const IMDS_CREDENTIALS_PATH: &str = "/latest/meta-data/iam/security-credentials/";
/// STS API version used for `AssumeRoleWithWebIdentity`.
pub const STS_API_VERSION: &str = "2011-06-15";
/// Environment variable: access key id.
pub const ENV_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
/// Environment variable: secret access key.
pub const ENV_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
/// Environment variable: session token.
pub const ENV_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";
/// Environment variable: web-identity token file path.
pub const ENV_WEB_IDENTITY_TOKEN_FILE: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
/// Environment variable: role ARN for web-identity federation.
pub const ENV_ROLE_ARN: &str = "AWS_ROLE_ARN";
/// Environment variable: role session name for web-identity federation.
pub const ENV_ROLE_SESSION_NAME: &str = "AWS_ROLE_SESSION_NAME";

/// Read static credentials from environment-style lookups
/// (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`).
/// Empty values count as missing.
///
/// # Errors
/// [`SigV4Error::MissingCredentials`] naming the first missing required variable.
pub fn credentials_from_env(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<SigV4Credentials, SigV4Error> {
    let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
    let access_key_id =
        get(ENV_ACCESS_KEY_ID).ok_or(SigV4Error::MissingCredentials(ENV_ACCESS_KEY_ID))?;
    let secret_access_key =
        get(ENV_SECRET_ACCESS_KEY).ok_or(SigV4Error::MissingCredentials(ENV_SECRET_ACCESS_KEY))?;
    Ok(SigV4Credentials {
        access_key_id,
        secret_access_key,
        session_token: get(ENV_SESSION_TOKEN),
        expiration: None,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImdsCredentialsJson {
    code: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    token: Option<String>,
    expiration: Option<String>,
}

/// Parse the IMDS `/latest/meta-data/iam/security-credentials/<role>` JSON document
/// (`AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`; `Code` must be `Success`
/// when present).
///
/// # Errors
/// [`SigV4Error::MalformedCredentials`], [`SigV4Error::CredentialEndpointError`],
/// [`SigV4Error::MissingCredentials`], or [`SigV4Error::InvalidTimestamp`].
pub fn parse_imds_credentials_json(body: &[u8]) -> Result<SigV4Credentials, SigV4Error> {
    let mut doc: ImdsCredentialsJson = serde_json::from_slice(body).map_err(|e| {
        SigV4Error::MalformedCredentials(format!("IMDS JSON: {}", e.classify_name()))
    })?;
    if let Some(code) = doc.code.take()
        && code != "Success"
    {
        zeroize_opt(&mut doc.secret_access_key);
        zeroize_opt(&mut doc.token);
        return Err(SigV4Error::CredentialEndpointError(code));
    }
    let expiration = doc.expiration.as_deref().map(parse_rfc3339).transpose();
    let mut creds = UncheckedCredentials {
        access_key_id: doc
            .access_key_id
            .take()
            .filter(|v| !v.is_empty())
            .ok_or(SigV4Error::MissingCredentials("AccessKeyId")),
        secret_access_key: doc.secret_access_key.take().unwrap_or_default(),
        session_token: doc.token.take().filter(|v| !v.is_empty()),
        expiration: None,
    }
    .into_checked()?;
    creds.expiration = expiration?;
    Ok(creds)
}

fn zeroize_opt(v: &mut Option<String>) {
    if let Some(s) = v.as_mut() {
        s.zeroize();
    }
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "unexpected data",
            serde_json::error::Category::Eof => "unexpected end of input",
        }
    }
}

/// Parse an STS `AssumeRoleWithWebIdentity` XML response (`AccessKeyId`, `SecretAccessKey`,
/// `SessionToken`, `Expiration` inside `<Credentials>`). An `<ErrorResponse>` yields
/// [`SigV4Error::CredentialEndpointError`] carrying only the error `<Code>`.
///
/// # Errors
/// [`SigV4Error::MalformedCredentials`], [`SigV4Error::CredentialEndpointError`],
/// [`SigV4Error::MissingCredentials`], or [`SigV4Error::InvalidTimestamp`].
pub fn parse_assume_role_with_web_identity_xml(
    body: &[u8],
) -> Result<SigV4Credentials, SigV4Error> {
    let text = std::str::from_utf8(body)
        .map_err(|_| SigV4Error::MalformedCredentials("STS XML is not UTF-8".to_owned()))?;
    if text.contains("<ErrorResponse") {
        let code = xml_tag(text, "Code").unwrap_or_else(|| "Unknown".to_owned());
        return Err(SigV4Error::CredentialEndpointError(code));
    }
    let creds_block = xml_inner(text, "Credentials").ok_or_else(|| {
        SigV4Error::MalformedCredentials("STS XML has no <Credentials> element".to_owned())
    })?;
    let expiration = xml_tag(creds_block, "Expiration")
        .as_deref()
        .map(parse_rfc3339)
        .transpose()?;
    UncheckedCredentials {
        access_key_id: xml_tag(creds_block, "AccessKeyId")
            .filter(|v| !v.is_empty())
            .ok_or(SigV4Error::MissingCredentials("AccessKeyId")),
        secret_access_key: xml_tag(creds_block, "SecretAccessKey").unwrap_or_default(),
        session_token: xml_tag(creds_block, "SessionToken").filter(|v| !v.is_empty()),
        expiration,
    }
    .into_checked()
}

/// Builder intermediate that carries a fallible access key id and validates the secret.
struct UncheckedCredentials {
    access_key_id: Result<String, SigV4Error>,
    secret_access_key: String,
    session_token: Option<String>,
    expiration: Option<SystemTime>,
}

impl UncheckedCredentials {
    fn into_checked(mut self) -> Result<SigV4Credentials, SigV4Error> {
        let access_key_id = match std::mem::replace(&mut self.access_key_id, Ok(String::new())) {
            Ok(id) => id,
            Err(e) => {
                self.secret_access_key.zeroize();
                zeroize_opt(&mut self.session_token);
                return Err(e);
            }
        };
        if self.secret_access_key.is_empty() {
            zeroize_opt(&mut self.session_token);
            return Err(SigV4Error::MissingCredentials("SecretAccessKey"));
        }
        Ok(SigV4Credentials {
            access_key_id,
            secret_access_key: std::mem::take(&mut self.secret_access_key),
            session_token: self.session_token.take(),
            expiration: self.expiration,
        })
    }
}

/// Inner text of the first `<tag>…</tag>` element (no attributes on the open tag), or
/// `None`.
fn xml_inner<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(&text[start..end])
}

/// Trimmed, entity-unescaped text of the first `<tag>…</tag>` element.
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    xml_inner(text, tag).map(|v| xml_unescape(v.trim()))
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Build the form-encoded STS `AssumeRoleWithWebIdentity` body
/// (`Action`, `RoleArn`, `RoleSessionName`, `Version=2011-06-15`, `WebIdentityToken`)
/// wrapped in [`Zeroizing<String>`].
#[must_use]
pub fn build_assume_role_with_web_identity_form_body(
    role_arn: &str,
    session_name: &str,
    web_identity_token: &str,
) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "Action=AssumeRoleWithWebIdentity&RoleArn={}&RoleSessionName={}&Version={STS_API_VERSION}&WebIdentityToken={}",
        uri_encode(role_arn.as_bytes(), true),
        uri_encode(session_name.as_bytes(), true),
        uri_encode(web_identity_token.as_bytes(), true),
    ))
}

/// Build the form-encoded STS `AssumeRoleWithWebIdentity` query string
/// (`Action`, `RoleArn`, `RoleSessionName`, `Version=2011-06-15`, `WebIdentityToken`),
/// usable as a GET query or a POST `application/x-www-form-urlencoded` body.
///
/// The result contains the web-identity token; treat it as a secret.
#[cfg(test)]
#[must_use]
pub(crate) fn build_assume_role_with_web_identity_query(
    role_arn: &str,
    session_name: &str,
    web_identity_token: &str,
) -> String {
    build_assume_role_with_web_identity_form_body(role_arn, session_name, web_identity_token)
        .to_string()
}
