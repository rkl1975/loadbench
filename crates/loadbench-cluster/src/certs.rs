//! Certificate authority and mTLS leaf certificate generation via `rcgen`.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use ring::digest::{SHA256, digest};

use crate::ClusterError;
use crate::authz::{OU_COORDINATOR, OU_OPERATOR, OU_WORKER, WORKER_POOL_CN};

/// Generated Certificate Authority bundle (PEM certificate, PEM private key, SHA-256 fingerprint).
///
/// `Debug` is hand-written and never prints PEM material; PEM strings are zeroized on drop
/// (ADR-0015 / M9 #177).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CaBundle {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

/// Generated leaf certificate and private key in PEM format.
///
/// `Debug` is hand-written and never prints PEM material; PEM strings are zeroized on drop.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CertKeyPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Paths written by [`write_cluster_certs`].
///
/// Holds only paths and the public CA fingerprint; `Debug` is hand-written so that adding
/// secret-bearing fields later cannot leak them by accident.
#[derive(Clone)]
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

const REDACTED: &str = loadbench_core::safety::REDACTED;

impl std::fmt::Debug for CaBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaBundle")
            .field("cert_pem", &REDACTED)
            .field("key_pem", &REDACTED)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

impl std::fmt::Debug for CertKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertKeyPair")
            .field("cert_pem", &REDACTED)
            .field("key_pem", &REDACTED)
            .finish()
    }
}

impl std::fmt::Debug for WrittenClusterCerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn names(v: &[(String, PathBuf, PathBuf)]) -> Vec<&str> {
            v.iter().map(|(n, _, _)| n.as_str()).collect()
        }
        f.debug_struct("WrittenClusterCerts")
            .field("out_dir", &self.out_dir)
            .field("ca_cert", &self.ca_cert)
            .field("ca_key", &self.ca_key)
            .field("ca_fingerprint_sha256", &self.ca_fingerprint_sha256)
            .field("coordinator_cert", &self.coordinator_cert)
            .field("coordinator_key", &self.coordinator_key)
            .field("worker_certs", &names(&self.worker_certs))
            .field("operator_certs", &names(&self.operator_certs))
            .finish()
    }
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
            .field("ca", &REDACTED)
            .field("coordinator", &REDACTED)
            .field("worker_pool", &REDACTED)
            .field("operator", &REDACTED)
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
pub fn generate_ca(
    common_name: &str,
) -> Result<(CaBundle, CertificateParams, KeyPair), ClusterError> {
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
    Ok((bundle, params, key))
}

/// Generate a leaf certificate signed by `ca_params` / `ca_key`.
pub fn generate_leaf_cert(
    ca_params: &CertificateParams,
    ca_key: &KeyPair,
    common_name: &str,
    san_dns: &[String],
    san_ips: &[IpAddr],
    is_server: bool,
    is_client: bool,
) -> Result<CertKeyPair, ClusterError> {
    build_leaf_cert(
        ca_params,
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
    ca_params: &CertificateParams,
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

    let issuer = Issuer::from_params(ca_params, ca_key);
    let key = KeyPair::generate().map_err(|e| ClusterError::CertGen(e.to_string()))?;
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|e| ClusterError::CertGen(e.to_string()))?;

    Ok(CertKeyPair {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// Generate a leaf certificate with `CN=common_name` and `OU=org_unit`, signed by the CA.
#[allow(clippy::too_many_arguments)]
pub fn generate_leaf_cert_with_ou(
    ca_params: &CertificateParams,
    ca_key: &KeyPair,
    common_name: &str,
    org_unit: &str,
    san_dns: &[String],
    san_ips: &[IpAddr],
    is_server: bool,
    is_client: bool,
) -> Result<CertKeyPair, ClusterError> {
    build_leaf_cert(
        ca_params,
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
            cert_pem: ca_bundle.cert_pem.clone(),
            key_pem: String::new(),
            fingerprint_sha256: ca_bundle.fingerprint_sha256.clone(),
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
    let worker_names = sanitize_cert_names(worker_names);
    let operator_names = sanitize_cert_names(operator_names);
    validate_cert_names(&worker_names, &operator_names)?;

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
        // Coordinator is a server only (ADR-0014 Driver 1): no ClientAuth EKU.
        false,
    )?;
    let coord_cert_path = out_dir.join("coordinator.crt");
    let coord_key_path = out_dir.join("coordinator.key");
    write_pem_file(&coord_cert_path, &coord_pair.cert_pem, false)?;
    write_pem_file(&coord_key_path, &coord_pair.key_pem, true)?;

    let mut worker_certs = Vec::with_capacity(worker_names.len());
    for name in &worker_names {
        let name = name.as_str();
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
    for name in &operator_names {
        let name = name.as_str();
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
        ca_fingerprint_sha256: ca_bundle.fingerprint_sha256.clone(),
        coordinator_cert: coord_cert_path,
        coordinator_key: coord_key_path,
        worker_certs,
        operator_certs,
    })
}

/// Trim names and drop empty entries.
fn sanitize_cert_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

/// Names become `<name>.crt` / `<name>.key` in `out_dir` and the leaf `CN`, so reject path
/// traversal, collisions with the CA / coordinator files, and duplicates (which would silently
/// overwrite another identity's key).
fn validate_cert_names(workers: &[String], operators: &[String]) -> Result<(), ClusterError> {
    let mut seen = std::collections::HashSet::new();
    for name in workers.iter().chain(operators) {
        let bad_char = name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
        if bad_char || name.starts_with('.') {
            return Err(ClusterError::CertGen(format!(
                "invalid certificate name '{name}': use ASCII letters, digits, '-', '_' or '.' \
                 (not starting with '.')"
            )));
        }
        // Case-insensitive: on case-insensitive filesystems (APFS / NTFS defaults) `CA.key`
        // and `ca.key` are the same file.
        let folded = name.to_ascii_lowercase();
        if folded == "ca" || folded == "coordinator" {
            return Err(ClusterError::CertGen(format!(
                "certificate name '{name}' is reserved"
            )));
        }
        if !seen.insert(folded) {
            return Err(ClusterError::CertGen(format!(
                "duplicate certificate name '{name}' across --workers / --operators"
            )));
        }
    }
    Ok(())
}

fn write_pem_file(path: &Path, content: &str, is_private_key: bool) -> Result<(), ClusterError> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    // Private keys are created 0600 so the key never exists on disk with wider permissions.
    #[cfg(unix)]
    if is_private_key {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // `mode` only applies at creation: tighten a pre-existing file before writing the key.
    #[cfg(unix)]
    if is_private_key {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = is_private_key;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
