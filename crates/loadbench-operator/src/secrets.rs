//! Per-run mTLS Secret generation and operator client credential loading.

use std::fmt;

use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::{Api, Client};

use crate::error::{OperatorError, Result};
use crate::naming::{
    SECRET_KEY_CA_CRT, SECRET_KEY_CA_PIN, SECRET_KEY_JOIN_TOKEN, SECRET_KEY_OPERATOR_CRT,
    SECRET_KEY_OPERATOR_KEY,
};

/// Build the mTLS Secret (CA cert + pin, coordinator / worker-pool / operator certs and keys,
/// join token) owned by `owner`. The CA private key is never stored.
pub fn build_mtls_secret(
    name: &str,
    ns: &str,
    owner: OwnerReference,
    sans: &[String],
) -> Result<Secret> {
    let _ = (name, ns, owner, sans);
    todo!("M8 B4: build_mtls_secret")
}

/// Create the mTLS Secret if it does not already exist (never rotates a live run's PKI).
pub async fn ensure_mtls_secret(
    client: &Client,
    ns: &str,
    name: &str,
    owner: OwnerReference,
    sans: &[String],
) -> Result<()> {
    let _ = (client, ns, name, owner, sans);
    todo!("M8 B4: ensure_mtls_secret")
}

/// Operator client credentials for calling the coordinator's control RPCs.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorClientCreds {
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pin: String,
    pub join_token: String,
}

impl fmt::Debug for OperatorClientCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorClientCreds")
            .field("ca_pin", &self.ca_pin)
            .field("ca_pem", &"<redacted>")
            .field("cert_pem", &"<redacted>")
            .field("key_pem", &"<redacted>")
            .field("join_token", &"<redacted>")
            .finish()
    }
}

/// Load [`OperatorClientCreds`] from the mTLS Secret `secret` in `ns`.
pub async fn load_operator_creds(
    client: &Client,
    ns: &str,
    secret: &str,
) -> Result<OperatorClientCreds> {
    let api: Api<Secret> = Api::namespaced(client.clone(), ns);
    let s = api.get(secret).await?;
    let data = s.data.unwrap_or_default();
    let get = |key: &'static str| -> Result<String> {
        let bytes = data.get(key).ok_or(OperatorError::MissingField(key))?;
        String::from_utf8(bytes.0.clone())
            .map_err(|_| OperatorError::Cert(format!("secret key '{key}' is not UTF-8")))
    };
    Ok(OperatorClientCreds {
        ca_pem: get(SECRET_KEY_CA_CRT)?,
        cert_pem: get(SECRET_KEY_OPERATOR_CRT)?,
        key_pem: get(SECRET_KEY_OPERATOR_KEY)?,
        ca_pin: get(SECRET_KEY_CA_PIN)?.trim().to_string(),
        join_token: get(SECRET_KEY_JOIN_TOKEN)?.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creds_debug_is_redacted() {
        let creds = OperatorClientCreds {
            ca_pem: "CA-PEM-DUMMY".to_string(),
            cert_pem: "CERT-PEM-DUMMY".to_string(),
            key_pem: "KEY-PEM-DUMMY".to_string(),
            ca_pin: "ab".repeat(32),
            join_token: "dummy-join-token".to_string(),
        };
        let dbg = format!("{creds:?}");
        for needle in [
            "CA-PEM-DUMMY",
            "CERT-PEM-DUMMY",
            "KEY-PEM-DUMMY",
            "dummy-join-token",
        ] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }
}
