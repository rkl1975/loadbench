//! Test-data feeder and authenticated object-store configuration types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::lifecycle::AwsCredentialSource;

/// Test-data feeder configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeederConfig {
    pub path: String,
    #[serde(default)]
    pub mode: FeederMode,
    #[serde(default)]
    pub on_exhausted: OnExhausted,
    #[serde(default)]
    pub sensitive_columns: Vec<String>,
    /// Authenticated object-store access for `s3://`, `gs://` and `az://` paths (ADR-0015).
    /// Absent = anonymous Range GETs (pre-M9 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_store: Option<FeederObjectStoreConfig>,
}

/// Credential keys accepted under `feeders.<name>.object_store.credentials` whose values
/// must be `${ENV}` placeholders in the raw spec (literal secrets are rejected).
pub const OBJECT_STORE_SECRET_CREDENTIAL_KEYS: &[&str] = &[
    "access_key_id",
    "secret_access_key",
    "session_token",
    "access_token",
    "account_key",
    "sas_token",
];

/// Object-store scheme of a feeder `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectStoreScheme {
    /// `s3://bucket/key` (AWS SigV4).
    S3,
    /// `gs://bucket/object` (GCP service-account OAuth2 bearer token).
    Gs,
    /// `az://account/container/blob` (Azure SharedKey or SAS).
    Az,
}

impl ObjectStoreScheme {
    /// Detect the scheme of `path` (case-insensitive), or `None` for any other path.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.trim().to_ascii_lowercase();
        if lower.starts_with("s3://") {
            Some(Self::S3)
        } else if lower.starts_with("gs://") {
            Some(Self::Gs)
        } else if lower.starts_with("az://") {
            Some(Self::Az)
        } else {
            None
        }
    }

    /// Scheme name used in error messages (`s3`, `gs`, `az`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Gs => "gs",
            Self::Az => "az",
        }
    }
}

/// Per-feeder `object_store` block: endpoint override and credentials for authenticated
/// `s3://` / `gs://` / `az://` Range GETs.
///
/// `Debug` never prints credential values; secret fields are zeroized on drop.
#[derive(
    Clone, Default, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
pub struct FeederObjectStoreConfig {
    /// Custom endpoint (`http(s)://host[:port][/base]`), e.g. MinIO, Azurite or a GCS emulator.
    /// Validated against the SSRF policy at open time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub endpoint_url: Option<String>,
    /// AWS region for SigV4 (`s3://` only; default `us-east-1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub region: Option<String>,
    /// Path-style (`<endpoint>/<bucket>/<key>`) vs virtual-hosted (`<bucket>.<endpoint>`)
    /// S3 addressing. Default: `true` when `endpoint_url` is set, else virtual-hosted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub path_style: Option<bool>,
    /// Credential file path: GCP service-account JSON for `gs://`, or the web-identity token
    /// file for `s3://` with `credentials.source: web_identity`. Read through
    /// `SecretFileSource` (jailed + pre-loaded in MCP mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub credentials_file: Option<String>,
    /// Credential values (only via `${ENV}` interpolation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<ObjectStoreCredentials>,
}

impl std::fmt::Debug for FeederObjectStoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeederObjectStoreConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("path_style", &self.path_style)
            .field("credentials_file", &self.credentials_file)
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// Credentials under `feeders.<name>.object_store.credentials`.
///
/// Every value except `source` must be an exact `${ENV_VAR}` placeholder in the raw spec.
#[derive(
    Clone, Default, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
pub struct ObjectStoreCredentials {
    /// `s3://` credential source (default `static` when `access_key_id` is set, else `env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub source: Option<AwsCredentialSource>,
    /// `s3://` static access key id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    /// `s3://` static secret access key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    /// `s3://` static session token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// `gs://` pre-minted OAuth2 access token (alternative to a service-account file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// `az://` base64 storage account key (SharedKey).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_key: Option<String>,
    /// `az://` SAS token (`sv=...&sig=...`, with or without a leading `?`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_token: Option<String>,
}

impl std::fmt::Debug for ObjectStoreCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ObjectStoreCredentials")
            .field("source", &self.source)
            .field("access_key_id", &redact(&self.access_key_id))
            .field("secret_access_key", &redact(&self.secret_access_key))
            .field("session_token", &redact(&self.session_token))
            .field("access_token", &redact(&self.access_token))
            .field("account_key", &redact(&self.account_key))
            .field("sas_token", &redact(&self.sas_token))
            .finish()
    }
}

impl FeederObjectStoreConfig {
    /// Validate this block for feeder `path`, returning `(json pointer suffix, message)` on
    /// failure. `allow_unresolved` skips checks on values still holding `${...}` placeholders.
    ///
    /// # Errors
    /// A `(field, message)` pair; messages never contain credential values.
    pub fn validate_for_path(
        &self,
        path: &str,
        allow_unresolved: bool,
    ) -> Result<(), (String, String)> {
        let unresolved = |v: &str| allow_unresolved && v.contains("${");
        let Some(scheme) = ObjectStoreScheme::from_path(path) else {
            if unresolved(path) {
                return Ok(());
            }
            return Err((
                String::new(),
                "object_store is only valid for s3://, gs:// and az:// feeder paths".to_string(),
            ));
        };
        if let Some(endpoint) = self.endpoint_url.as_deref()
            && !unresolved(endpoint)
        {
            let url = url::Url::parse(endpoint).map_err(|_| {
                (
                    "/endpoint_url".to_string(),
                    "endpoint_url must be an absolute http:// or https:// URL".to_string(),
                )
            })?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none_or(str::is_empty)
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err((
                    "/endpoint_url".to_string(),
                    "endpoint_url must be an http(s) URL without userinfo, query or fragment"
                        .to_string(),
                ));
            }
        }
        if let Some(region) = self.region.as_deref()
            && !unresolved(region)
            && (region.is_empty()
                || !region
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err((
                "/region".to_string(),
                "region must be a non-empty [A-Za-z0-9-] string".to_string(),
            ));
        }
        let creds = self.credentials.clone().unwrap_or_default();
        let reject = |field: &str, allowed: &str| {
            Err((
                format!("/credentials/{field}"),
                format!(
                    "credentials.{field} is not valid for {}:// feeders ({allowed})",
                    scheme.as_str()
                ),
            ))
        };
        match scheme {
            ObjectStoreScheme::S3 => {
                const ALLOWED: &str =
                    "allowed: source, access_key_id, secret_access_key, session_token";
                if creds.access_token.is_some() {
                    return reject("access_token", ALLOWED);
                }
                if creds.account_key.is_some() {
                    return reject("account_key", ALLOWED);
                }
                if creds.sas_token.is_some() {
                    return reject("sas_token", ALLOWED);
                }
                use AwsCredentialSource as Src;
                let source = creds.source.unwrap_or(if creds.access_key_id.is_some() {
                    Src::Static
                } else {
                    Src::Env
                });
                let has_static = creds.access_key_id.is_some()
                    || creds.secret_access_key.is_some()
                    || creds.session_token.is_some();
                if source == Src::Static
                    && (creds.access_key_id.is_none() || creds.secret_access_key.is_none())
                {
                    return Err((
                        "/credentials".to_string(),
                        "credentials.source static requires access_key_id and secret_access_key"
                            .to_string(),
                    ));
                }
                if source != Src::Static && has_static {
                    return Err((
                        "/credentials".to_string(),
                        "access_key_id / secret_access_key / session_token require credentials.source static"
                            .to_string(),
                    ));
                }
                if self.credentials_file.is_some() && source != Src::WebIdentity {
                    return Err((
                        "/credentials_file".to_string(),
                        "credentials_file for s3:// feeders is the web-identity token file and requires credentials.source web_identity"
                            .to_string(),
                    ));
                }
            }
            ObjectStoreScheme::Gs => {
                const ALLOWED: &str = "allowed: access_token, or credentials_file";
                for (field, set) in [
                    ("source", creds.source.is_some()),
                    ("access_key_id", creds.access_key_id.is_some()),
                    ("secret_access_key", creds.secret_access_key.is_some()),
                    ("session_token", creds.session_token.is_some()),
                    ("account_key", creds.account_key.is_some()),
                    ("sas_token", creds.sas_token.is_some()),
                ] {
                    if set {
                        return reject(field, ALLOWED);
                    }
                }
                if creds.access_token.is_some() && self.credentials_file.is_some() {
                    return Err((
                        "/credentials".to_string(),
                        "gs:// feeders take either credentials_file (service account) or credentials.access_token, not both"
                            .to_string(),
                    ));
                }
                if self.path_style == Some(false) {
                    return Err((
                        "/path_style".to_string(),
                        "path_style: false is only supported for s3:// feeders".to_string(),
                    ));
                }
            }
            ObjectStoreScheme::Az => {
                const ALLOWED: &str = "allowed: account_key or sas_token";
                for (field, set) in [
                    ("source", creds.source.is_some()),
                    ("access_key_id", creds.access_key_id.is_some()),
                    ("secret_access_key", creds.secret_access_key.is_some()),
                    ("session_token", creds.session_token.is_some()),
                    ("access_token", creds.access_token.is_some()),
                ] {
                    if set {
                        return reject(field, ALLOWED);
                    }
                }
                if creds.account_key.is_some() && creds.sas_token.is_some() {
                    return Err((
                        "/credentials".to_string(),
                        "az:// feeders take either credentials.account_key or credentials.sas_token, not both"
                            .to_string(),
                    ));
                }
                if self.credentials_file.is_some() {
                    return Err((
                        "/credentials_file".to_string(),
                        "credentials_file is not supported for az:// feeders (Azure AD / managed identity are out of scope)"
                            .to_string(),
                    ));
                }
                if self.path_style == Some(false) {
                    return Err((
                        "/path_style".to_string(),
                        "path_style: false is only supported for s3:// feeders".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Raw-spec check (before `${ENV}` interpolation): every secret value under
/// `feeders.<name>.object_store.credentials` must be an exact `${ENV_VAR}` placeholder.
///
/// Returns the offending JSON pointer and a message that never echoes the value.
#[must_use]
pub fn find_literal_object_store_secret(raw_spec: &Value) -> Option<(String, String)> {
    let feeders = raw_spec.get("feeders")?.as_object()?;
    for (name, feeder) in feeders {
        let Some(creds) = feeder
            .get("object_store")
            .and_then(|o| o.get("credentials"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for key in OBJECT_STORE_SECRET_CREDENTIAL_KEYS {
            let Some(value) = creds.get(*key) else {
                continue;
            };
            let is_placeholder = value.as_str().is_some_and(is_exact_env_placeholder);
            if !is_placeholder {
                let escaped = name.replace('~', "~0").replace('/', "~1");
                return Some((
                    format!("/feeders/{escaped}/object_store/credentials/{key}"),
                    format!(
                        "object_store credentials.{key} must be an exact ${{ENV_VAR}} placeholder; literal secrets are not allowed in specs"
                    ),
                ));
            }
        }
    }
    None
}

fn is_exact_env_placeholder(raw: &str) -> bool {
    // Mirrors `config::env` exact-placeholder syntax: `${[A-Z_][A-Z0-9_]*}`.
    let Some(inner) = raw.strip_prefix("${").and_then(|r| r.strip_suffix('}')) else {
        return false;
    };
    let mut bytes = inner.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Distribution mode for feeder rows across VUs and iterations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeederMode {
    #[default]
    Shared,
    Unique,
    PerVu,
    Random,
    Zipf,
}

/// Action taken when a finite feeder runs out of rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnExhausted {
    #[default]
    Stop,
    Error,
    Wrap,
}
