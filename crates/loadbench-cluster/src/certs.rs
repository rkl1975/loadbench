//! Certificate authority and mTLS leaf certificate generation via `rcgen`.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use ring::digest::{SHA256, digest};

use crate::ClusterError;
use crate::authz::{OU_COORDINATOR, OU_OPERATOR, OU_WORKER, WORKER_POOL_CN};

/// Generated Certificate Authority bundle (PEM certificate, PEM private key, SHA-256 fingerprint).
#[derive(Debug, Clone)]
pub struct CaBundle {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

/// Generated leaf certificate and private key in PEM format.
#[derive(Debug, Clone)]
pub struct CertKeyPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Paths written by [`write_cluster_certs`].
#[derive(Debug, Clone)]
pub struct WrittenClusterCerts {
    pub out_dir: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub ca_fingerprint_sha256: String,
    pub coordinator_cert: PathBuf,
    pub coordinator_key: PathBuf,
    pub worker_certs: Vec<(String, PathBuf, PathBuf)>,
    /// Operator client certs (`OU=loadbench-operator`) written by
    /// [`write_cluster_certs_with_operators`].
    pub operator_certs: Vec<(String, PathBuf, PathBuf)>,
}

/// In-memory cluster PKI for the Kubernetes operator (the CA private key is never returned).
#[derive(Clone)]
pub struct ClusterPki {
    pub ca: CaBundle,
    pub coordinator: CertKeyPair,
    pub worker_pool: CertKeyPair,
    pub operator: CertKeyPair,
}

impl std::fmt::Debug for ClusterPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterPki")
            .field("ca_fingerprint_sha256", &self.ca.fingerprint_sha256)
            .field("ca", &"<redacted>")
            .field("coordinator", &"<redacted>")
            .field("worker_pool", &"<redacted>")
            .field("operator", &"<redacted>")
            .finish()
    }
}

/// Compute lowercase hex SHA-256 fingerprint of DER-encoded certificate bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Compute lowercase hex SHA-256 fingerprint of the first certificate in a PEM bundle.
pub fn pem_cert_sha256_hex(cert_pem: &[u8]) -> Result<String, ClusterError> {
    let mut cursor = std::io::Cursor::new(cert_pem);
    let mut certs = rustls_pki_types::pem::PemObject::pem_reader_iter(&mut cursor);
    let first = certs
        .next()
        .ok_or_else(|| ClusterError::CertGen("no certificate found in PEM".to_string()))?
        .map_err(|e| ClusterError::CertGen(format!("invalid PEM certificate: {e}")))?;
    let der: rustls_pki_types::CertificateDer<'_> = first;
    Ok(sha256_hex(der.as_ref()))
}

/// Generate a self-signed ECDSA P-256 Certificate Authority.
pub fn generate_ca(common_name: &str) -> Result<(CaBundle, Certificate, KeyPair), ClusterError> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| ClusterError::CertGen(e.to_string()))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let key = KeyPair::generate().map_err(|e| ClusterError::CertGen(e.to_string()))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| ClusterError::CertGen(e.to_string()))?;

    let fingerprint_sha256 = sha256_hex(cert.der().as_ref());
    let bundle = CaBundle {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        fingerprint_sha256,
    };
    Ok((bundle, cert, key))
}

/// Generate a leaf certificate signed by `ca_cert` / `ca_key`.
pub fn generate_leaf_cert(
    ca_cert: &Certificate,
    ca_key: &KeyPair,
    common_name: &str,
    san_dns: &[String],
    san_ips: &[IpAddr],
    is_server: bool,
    is_client: bool,
) -> Result<CertKeyPair, ClusterError> {
    build_leaf_cert(
        ca_cert,
        ca_key,
        common_name,
        None,
        san_dns,
        san_ips,
        is_server,
        is_client,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_leaf_cert(
    ca_cert: &Certificate,
    ca_key: &KeyPair,
    common_name: &str,
    org_unit: Option<&str>,
    san_dns: &[String],
    san_ips: &[IpAddr],
    is_server: bool,
    is_client: bool,
) -> Result<CertKeyPair, ClusterError> {
    let mut params = CertificateParams::new(san_dns.to_vec())
        .map_err(|e| ClusterError::CertGen(e.to_string()))?;
    for ip in san_ips {
        params.subject_alt_names.push(SanType::IpAddress(*ip));
    }
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    if let Some(ou) = org_unit {
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, ou);
    }
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];

    let mut ekus = Vec::new();
    if is_server {
        ekus.push(ExtendedKeyUsagePurpose::ServerAuth);
    }
    if is_client {
        ekus.push(ExtendedKeyUsagePurpose::ClientAuth);
    }
    params.extended_key_usages = ekus;

    let key = KeyPair::generate().map_err(|e| ClusterError::CertGen(e.to_string()))?;
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .map_err(|e| ClusterError::CertGen(e.to_string()))?;

    Ok(CertKeyPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// Generate a leaf certificate with `CN=common_name` and `OU=org_unit`, signed by the CA.
#[allow(clippy::too_many_arguments)]
pub fn generate_leaf_cert_with_ou(
    ca_cert: &Certificate,
    ca_key: &KeyPair,
    common_name: &str,
    org_unit: &str,
    san_dns: &[String],
    san_ips: &[IpAddr],
    is_server: bool,
    is_client: bool,
) -> Result<CertKeyPair, ClusterError> {
    build_leaf_cert(
        ca_cert,
        ca_key,
        common_name,
        Some(org_unit),
        san_dns,
        san_ips,
        is_server,
        is_client,
    )
}

/// Split coordinator SANs into DNS names and IPs (defaults to `localhost` / `127.0.0.1`).
fn split_sans(coordinator_sans: &[String]) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    for san in coordinator_sans {
        let trimmed = san.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            ip_sans.push(ip);
        } else {
            dns_sans.push(trimmed.to_string());
        }
    }
    if dns_sans.is_empty() && ip_sans.is_empty() {
        dns_sans.push("localhost".to_string());
        ip_sans.push("127.0.0.1".parse().expect("valid loopback IP"));
    }
    (dns_sans, ip_sans)
}

/// Generate an in-memory cluster PKI: CA, coordinator server cert, shared worker-pool client
/// cert (`CN=loadbench-worker-pool`), and an operator client cert. The CA key is dropped.
pub fn generate_cluster_pki_in_memory(
    coordinator_sans: &[String],
) -> Result<ClusterPki, ClusterError> {
    let (ca_bundle, ca_cert, ca_key) = generate_ca("loadbench-cluster-ca")?;
    let (dns_sans, ip_sans) = split_sans(coordinator_sans);
    let coordinator = generate_leaf_cert_with_ou(
        &ca_cert,
        &ca_key,
        "loadbench-coordinator",
        OU_COORDINATOR,
        &dns_sans,
        &ip_sans,
        true,
        false,
    )?;
    let worker_pool = generate_leaf_cert_with_ou(
        &ca_cert,
        &ca_key,
        WORKER_POOL_CN,
        OU_WORKER,
        &[],
        &[],
        false,
        true,
    )?;
    let operator = generate_leaf_cert_with_ou(
        &ca_cert,
        &ca_key,
        "loadbench-operator",
        OU_OPERATOR,
        &[],
        &[],
        false,
        true,
    )?;
    Ok(ClusterPki {
        ca: CaBundle {
            cert_pem: ca_bundle.cert_pem,
            key_pem: String::new(),
            fingerprint_sha256: ca_bundle.fingerprint_sha256,
        },
        coordinator,
        worker_pool,
        operator,
    })
}

/// Generate a complete cluster mTLS PKI (`ca`, `coordinator`, and N `worker` certs)
/// and write them to `out_dir`.
pub fn write_cluster_certs(
    out_dir: &Path,
    coordinator_sans: &[String],
    worker_names: &[String],
) -> Result<WrittenClusterCerts, ClusterError> {
    write_cluster_certs_with_operators(out_dir, coordinator_sans, worker_names, &[])
}

/// [`write_cluster_certs`] plus N operator client certs (`OU=loadbench-operator`).
pub fn write_cluster_certs_with_operators(
    out_dir: &Path,
    coordinator_sans: &[String],
    worker_names: &[String],
    operator_names: &[String],
) -> Result<WrittenClusterCerts, ClusterError> {
    fs::create_dir_all(out_dir)?;

    let (ca_bundle, ca_cert, ca_key) = generate_ca("loadbench-cluster-ca")?;
    let ca_cert_path = out_dir.join("ca.crt");
    let ca_key_path = out_dir.join("ca.key");
    write_pem_file(&ca_cert_path, &ca_bundle.cert_pem, false)?;
    write_pem_file(&ca_key_path, &ca_bundle.key_pem, true)?;

    let (dns_sans, ip_sans) = split_sans(coordinator_sans);

    let coord_pair = generate_leaf_cert_with_ou(
        &ca_cert,
        &ca_key,
        "loadbench-coordinator",
        OU_COORDINATOR,
        &dns_sans,
        &ip_sans,
        true,
        true,
    )?;
    let coord_cert_path = out_dir.join("coordinator.crt");
    let coord_key_path = out_dir.join("coordinator.key");
    write_pem_file(&coord_cert_path, &coord_pair.cert_pem, false)?;
    write_pem_file(&coord_key_path, &coord_pair.key_pem, true)?;

    let mut worker_certs = Vec::with_capacity(worker_names.len());
    for worker in worker_names {
        let name = worker.trim();
        if name.is_empty() {
            continue;
        }
        let pair = generate_leaf_cert_with_ou(
            &ca_cert,
            &ca_key,
            name,
            OU_WORKER,
            &[name.to_string()],
            &[],
            false,
            true,
        )?;
        let cert_path = out_dir.join(format!("{name}.crt"));
        let key_path = out_dir.join(format!("{name}.key"));
        write_pem_file(&cert_path, &pair.cert_pem, false)?;
        write_pem_file(&key_path, &pair.key_pem, true)?;
        worker_certs.push((name.to_string(), cert_path, key_path));
    }

    let mut operator_certs = Vec::with_capacity(operator_names.len());
    for operator in operator_names {
        let name = operator.trim();
        if name.is_empty() {
            continue;
        }
        let pair = generate_leaf_cert_with_ou(
            &ca_cert,
            &ca_key,
            name,
            OU_OPERATOR,
            &[],
            &[],
            false,
            true,
        )?;
        let cert_path = out_dir.join(format!("{name}.crt"));
        let key_path = out_dir.join(format!("{name}.key"));
        write_pem_file(&cert_path, &pair.cert_pem, false)?;
        write_pem_file(&key_path, &pair.key_pem, true)?;
        operator_certs.push((name.to_string(), cert_path, key_path));
    }

    Ok(WrittenClusterCerts {
        out_dir: out_dir.to_path_buf(),
        ca_cert: ca_cert_path,
        ca_key: ca_key_path,
        ca_fingerprint_sha256: ca_bundle.fingerprint_sha256,
        coordinator_cert: coord_cert_path,
        coordinator_key: coord_key_path,
        worker_certs,
        operator_certs,
    })
}

fn write_pem_file(path: &Path, content: &str, is_private_key: bool) -> Result<(), ClusterError> {
    fs::write(path, content)?;
    #[cfg(unix)]
    if is_private_key {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    let _ = is_private_key;
    Ok(())
}
