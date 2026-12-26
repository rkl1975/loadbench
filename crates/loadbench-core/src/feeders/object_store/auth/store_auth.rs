//! URI resolution, per-store authentication state, and request signing for object stores.

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderValue, Method, Uri};
use zeroize::Zeroizing;

use super::bearer::BearerTokenSource;
use crate::config::AwsSigV4Config;
use crate::config::types::{FeederObjectStoreConfig, ObjectStoreScheme};
use crate::feeders::{FeederError, ObjectStoreAuthOptions};
use crate::safety::{GcpServiceAccountKey, Redactor, SsrfPolicy};
use crate::transport::azure::{AzureSharedKeyCredentials, apply_sas_token, sign_shared_key};
use crate::transport::{
    AwsCredentialProvider, DnsMode, DnsResolver, SharedDnsResolver, SigV4RequestSigner,
};

pub use crate::feeders::remote_uri::{DEFAULT_S3_REGION, resolve_object_store_uri};

/// Per-store authentication state (shared by derived `.idx` sidecar stores).
#[derive(Clone)]
pub(crate) enum StoreAuth {
    /// No credentials (pre-M9 behaviour).
    Anonymous,
    /// SigV4: the signer is installed on the pool and signs every same-origin hop.
    SigV4(Arc<SigV4RequestSigner>),
    /// `gs://` bearer token source.
    Bearer(Arc<BearerTokenSource>),
    /// `az://` Shared Key.
    AzureSharedKey(Arc<AzureSharedKeyCredentials>),
    /// `az://` SAS token (query string, without the leading `?`).
    AzureSas(Arc<Zeroizing<String>>),
}

impl fmt::Debug for StoreAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Anonymous => "anonymous",
            Self::SigV4(_) => "aws_sigv4",
            Self::Bearer(_) => "gcs_bearer",
            Self::AzureSharedKey(_) => "azure_shared_key",
            Self::AzureSas(_) => "azure_sas",
        };
        f.write_str(kind)
    }
}

impl StoreAuth {
    /// `true` unless anonymous.
    pub(crate) fn is_authenticated(&self) -> bool {
        !matches!(self, Self::Anonymous)
    }

    /// Apply non-SigV4 credentials to a same-origin hop, returning the URI to request.
    /// SigV4 is applied by the pool (`execute_hop(.., sign = true)`).
    pub(crate) async fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        redactor: &Redactor,
    ) -> Result<Uri, FeederError> {
        match self {
            Self::Anonymous | Self::SigV4(_) => Ok(uri.clone()),
            Self::Bearer(source) => {
                let token = source.bearer().await?;
                let mut value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                    .map_err(|_| {
                        FeederError::ObjectStore(
                            "gs:// access token is not a valid header value".to_string(),
                        )
                    })?;
                value.set_sensitive(true);
                headers.insert(AUTHORIZATION, value);
                Ok(uri.clone())
            }
            Self::AzureSharedKey(creds) => {
                sign_shared_key(method, uri, headers, 0, creds, SystemTime::now())
                    .map_err(|e| FeederError::ObjectStore(redactor.scrub_str(&e.to_string())))?;
                Ok(uri.clone())
            }
            Self::AzureSas(sas) => {
                // A same-origin redirect target that already carries a SAS keeps it.
                let has_sig = uri
                    .query()
                    .is_some_and(|q| q.split('&').any(|p| p.starts_with("sig=")));
                if has_sig {
                    return Ok(uri.clone());
                }
                apply_sas_token(uri, sas).map_err(|e| FeederError::ObjectStore(e.to_string()))
            }
        }
    }
}

/// Build the [`StoreAuth`] for `cfg` / `scheme`, installing the SigV4 signer on `pool` for
/// `s3://`. Secrets are registered with `redactor`.
pub(crate) fn build_store_auth(
    scheme: ObjectStoreScheme,
    cfg: &FeederObjectStoreConfig,
    raw_uri: &str,
    ssrf_policy: &SsrfPolicy,
    options: &ObjectStoreAuthOptions,
    redactor: &Redactor,
    dns: &SharedDnsResolver,
) -> Result<StoreAuth, FeederError> {
    let creds = cfg.credentials.clone().unwrap_or_default();
    let register = |v: &Option<String>| {
        if let Some(v) = v.as_deref() {
            redactor.add_header_secret(v);
        }
    };
    register(&creds.secret_access_key);
    register(&creds.session_token);
    register(&creds.access_token);
    register(&creds.account_key);
    register(&creds.sas_token);
    let scrub = |e: &dyn fmt::Display| FeederError::ObjectStore(redactor.scrub_str(&e.to_string()));

    match scheme {
        ObjectStoreScheme::S3 => {
            let region = cfg
                .region
                .clone()
                .unwrap_or_else(|| DEFAULT_S3_REGION.to_string());
            let sig_cfg = AwsSigV4Config {
                region: region.clone(),
                service: "s3".to_string(),
                credentials: creds.source,
                access_key_id: creds.access_key_id.clone(),
                secret_access_key: creds.secret_access_key.clone(),
                session_token: creds.session_token.clone(),
                role_arn: None,
                web_identity_token_file: cfg.credentials_file.clone(),
            };
            let mut aws = options.aws.clone();
            aws.redactor = Some(redactor.clone());
            if aws.transport.tls.custom_ca_pem.is_none() {
                aws.transport.tls.custom_ca_pem = options.custom_ca_pem.clone();
            }
            if aws.dns.is_none() {
                aws.dns = Some(Arc::clone(dns));
            }
            let clock = Arc::clone(&aws.clock);
            let provider =
                AwsCredentialProvider::new(&sig_cfg, &options.secret_files, Some(ssrf_policy), aws)
                    .map_err(|e| scrub(&e))?;
            Ok(StoreAuth::SigV4(Arc::new(SigV4RequestSigner::new(
                region,
                "s3",
                Arc::new(provider),
                clock,
            ))))
        }
        ObjectStoreScheme::Gs => {
            if let Some(token) = creds.access_token.as_deref() {
                if token.trim().is_empty() {
                    return Err(FeederError::ObjectStore(
                        "gs:// credentials.access_token is empty".to_string(),
                    ));
                }
                return Ok(StoreAuth::Bearer(Arc::new(BearerTokenSource::fixed(token))));
            }
            let Some(path) = cfg.credentials_file.as_deref() else {
                return Ok(StoreAuth::Anonymous);
            };
            let bytes = options.secret_files.read(path).map_err(|e| scrub(&e))?;
            let key = GcpServiceAccountKey::from_json(&bytes).map_err(|e| {
                FeederError::ObjectStore(format!(
                    "gs:// service account '{path}': {}",
                    redactor.scrub_str(&e.to_string())
                ))
            })?;
            let source = BearerTokenSource::service_account(
                path.to_string(),
                &bytes,
                key,
                options.secret_files.clone(),
                ssrf_policy,
                dns,
                redactor.clone(),
                raw_uri,
                options.custom_ca_pem.clone(),
            )?;
            Ok(StoreAuth::Bearer(Arc::new(source)))
        }
        ObjectStoreScheme::Az => {
            if let Some(key) = creds.account_key.as_deref() {
                let account = raw_uri.trim()[5..]
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                return Ok(StoreAuth::AzureSharedKey(Arc::new(
                    AzureSharedKeyCredentials::new(account, key.trim()),
                )));
            }
            if let Some(sas) = creds.sas_token.as_deref() {
                let sas = sas.trim().trim_start_matches('?');
                if sas.is_empty() {
                    return Err(FeederError::ObjectStore(
                        "az:// credentials.sas_token is empty".to_string(),
                    ));
                }
                redactor.add_global_secret(sas);
                for pair in sas.split('&') {
                    if let Some((k, sig)) = pair.split_once('=')
                        && k.eq_ignore_ascii_case("sig")
                    {
                        redactor.add_global_secret(sig);
                        let decoded = crate::util::text::percent_decode_lenient(sig);
                        if let Ok(decoded_str) = std::str::from_utf8(&decoded)
                            && !decoded_str.is_empty()
                            && decoded_str != sig
                        {
                            redactor.add_global_secret(decoded_str);
                        }
                    }
                }
                return Ok(StoreAuth::AzureSas(Arc::new(Zeroizing::new(
                    sas.to_string(),
                ))));
            }
            Ok(StoreAuth::Anonymous)
        }
    }
}

/// Build the DNS resolver for a store (shared one from options, else a fresh cache).
pub(crate) fn store_dns(
    options: &ObjectStoreAuthOptions,
) -> Result<SharedDnsResolver, FeederError> {
    match &options.dns {
        Some(d) => Ok(Arc::clone(d)),
        None => Ok(Arc::new(DnsResolver::new(DnsMode::Cache).map_err(|e| {
            FeederError::InvalidConfig(format!("DNS init failed: {e}"))
        })?)),
    }
}
