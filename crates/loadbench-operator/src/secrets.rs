//! Per-run mTLS Secret generation and operator client credential loading.

use std::collections::BTreeMap;
use std::fmt;

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use kube::api::PostParams;
use kube::{Api, Client};
use loadbench_cluster::certs::generate_cluster_pki_in_memory;

use crate::error::{OperatorError, Result};
use crate::naming::{
    FIELD_MANAGER, SECRET_KEY_CA_CRT, SECRET_KEY_CA_PIN, SECRET_KEY_COORDINATOR_CRT,
    SECRET_KEY_COORDINATOR_KEY, SECRET_KEY_JOIN_TOKEN, SECRET_KEY_OPERATOR_CRT,
    SECRET_KEY_OPERATOR_KEY, SECRET_KEY_WORKER_CRT, SECRET_KEY_WORKER_KEY, has_controller_owner,
};

/// Build the mTLS Secret (CA cert + pin, coordinator / worker-pool / operator certs and keys,
/// join token) owned by `owner`. The CA private key is never stored.
pub fn build_mtls_secret(
    name: &str,
    ns: &str,
    owner: OwnerReference,
    sans: &[String],
) -> Result<Secret> {
    let pki =
        generate_cluster_pki_in_memory(sans).map_err(|e| OperatorError::Cert(e.to_string()))?;
    let join_token = generate_join_token()?;
    let mut data: BTreeMap<String, ByteString> = BTreeMap::new();
    let mut put = |key: &str, val: &str| {
        data.insert(key.to_string(), ByteString(val.as_bytes().to_vec()));
    };
    put(SECRET_KEY_CA_CRT, &pki.ca.cert_pem);
    put(SECRET_KEY_CA_PIN, &pki.ca.fingerprint_sha256);
    put(SECRET_KEY_COORDINATOR_CRT, &pki.coordinator.cert_pem);
    put(SECRET_KEY_COORDINATOR_KEY, &pki.coordinator.key_pem);
    put(SECRET_KEY_WORKER_CRT, &pki.worker_pool.cert_pem);
    put(SECRET_KEY_WORKER_KEY, &pki.worker_pool.key_pem);
    put(SECRET_KEY_OPERATOR_CRT, &pki.operator.cert_pem);
    put(SECRET_KEY_OPERATOR_KEY, &pki.operator.key_pem);
    put(SECRET_KEY_JOIN_TOKEN, &join_token);
    Ok(Secret {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            owner_references: Some(vec![owner]),
            labels: Some(BTreeMap::from([(
                "app.kubernetes.io/managed-by".to_string(),
                FIELD_MANAGER.to_string(),
            )])),
            ..Default::default()
        },
        type_: Some("Opaque".to_string()),
        data: Some(data),
        ..Default::default()
    })
}

/// 256-bit join token (hex) from the `ring` system CSPRNG.
fn generate_join_token() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OperatorError::Cert("system RNG failure".to_string()))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn verify_secret_owner(existing: &Secret, owner: &OwnerReference, name: &str) -> Result<()> {
    if existing.metadata.deletion_timestamp.is_some() {
        return Err(OperatorError::Policy(format!(
            "mTLS Secret '{name}' is terminating; retrying"
        )));
    }
    if !has_controller_owner(&existing.metadata, owner) {
        return Err(OperatorError::InvalidSpec(format!(
            "mTLS Secret '{name}' already exists and is not owned by {}/{}",
            owner.kind, owner.name
        )));
    }
    Ok(())
}

/// Create the mTLS Secret if it does not already exist (never rotates a live run's PKI),
/// failing closed when an existing Secret is not owned by `owner`.
pub async fn ensure_mtls_secret(
    client: &Client,
    ns: &str,
    name: &str,
    owner: OwnerReference,
    sans: &[String],
) -> Result<()> {
    let api: Api<Secret> = Api::namespaced(client.clone(), ns);
    if let Some(existing) = api.get_opt(name).await? {
        return verify_secret_owner(&existing, &owner, name);
    }
    let secret = build_mtls_secret(name, ns, owner.clone(), sans)?;
    match api.create(&PostParams::default(), &secret).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 => match api.get_opt(name).await? {
            Some(existing) => verify_secret_owner(&existing, &owner, name),
            None => Err(OperatorError::Policy(format!(
                "mTLS Secret '{name}' vanished during 409 conflict; retrying"
            ))),
        },
        Err(e) => Err(e.into()),
    }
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
#[path = "secrets_tests.rs"]
mod tests;
