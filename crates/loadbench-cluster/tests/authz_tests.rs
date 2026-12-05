//! M8 #135: mTLS peer identity parsing, OU/CN authz matrix, pooled-worker session tokens,
//! and redacted `Debug` on certificate structs.

use std::path::PathBuf;

use loadbench_cluster::authz::{
    OU_COORDINATOR, OU_OPERATOR, OU_WORKER, PeerAuth, PeerIdentity, SESSION_TOKEN_METADATA,
    WORKER_POOL_CN, WorkerCredential, mint_session_token, parse_peer_identity,
    peer_auth_from_request, require_operator, require_worker, require_worker_cert,
    session_token_from_metadata, verify_session_token, verify_session_token_for_peer,
};
use loadbench_cluster::certs::{
    generate_ca, generate_cluster_pki_in_memory, generate_leaf_cert, generate_leaf_cert_with_ou,
    pem_cert_sha256_hex, write_cluster_certs, write_cluster_certs_with_operators,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use x509_parser::prelude::{FromDer, X509Certificate};

fn pem_to_der(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .expect("valid PEM")
        .as_ref()
        .to_vec()
}

fn leaf_der(cn: &str, ou: Option<&str>) -> Vec<u8> {
    let (_, ca_cert, ca_key) = generate_ca("authz-test-ca").unwrap();
    let pair = match ou {
        Some(ou) => {
            generate_leaf_cert_with_ou(&ca_cert, &ca_key, cn, ou, &[], &[], false, true).unwrap()
        }
        None => generate_leaf_cert(&ca_cert, &ca_key, cn, &[], &[], false, true).unwrap(),
    };
    pem_to_der(&pair.cert_pem)
}

fn ident(cn: &str, ous: &[&str]) -> PeerIdentity {
    PeerIdentity {
        common_name: cn.to_string(),
        org_units: ous.iter().map(|s| (*s).to_string()).collect(),
        cert_sha256: "ab".repeat(32),
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "loadbench-authz-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// ---------------------------------------------------------------- identity parsing

#[test]
fn parse_identity_extracts_cn_ou_and_fingerprint() {
    let (_, ca_cert, ca_key) = generate_ca("authz-test-ca").unwrap();
    let pair =
        generate_leaf_cert_with_ou(&ca_cert, &ca_key, "w1", OU_WORKER, &[], &[], false, true)
            .unwrap();
    let der = pem_to_der(&pair.cert_pem);
    let id = parse_peer_identity(&der).unwrap();
    assert_eq!(id.common_name, "w1");
    assert_eq!(id.org_units, vec![OU_WORKER.to_string()]);
    assert_eq!(
        id.cert_sha256,
        pem_cert_sha256_hex(pair.cert_pem.as_bytes()).unwrap()
    );
    assert_eq!(id.cert_sha256.len(), 64);
}

#[test]
fn parse_identity_without_ou_yields_empty_org_units() {
    let id = parse_peer_identity(&leaf_der("legacy", None)).unwrap();
    assert_eq!(id.common_name, "legacy");
    assert!(id.org_units.is_empty());
}

#[test]
fn parse_identity_rejects_garbage_and_trailing_bytes() {
    assert!(parse_peer_identity(b"not a certificate").is_err());
    assert!(parse_peer_identity(&[]).is_err());
    let mut der = leaf_der("w1", Some(OU_WORKER));
    der.push(0);
    assert!(parse_peer_identity(&der).is_err());
}

#[test]
fn written_certs_carry_expected_ous_and_coordinator_is_server_only() {
    let dir = temp_dir("ous");
    let written = write_cluster_certs_with_operators(
        &dir,
        &["localhost".to_string()],
        &["w1".to_string(), WORKER_POOL_CN.to_string()],
        &["alice".to_string()],
    )
    .unwrap();

    let read_id = |p: &PathBuf| {
        let pem = std::fs::read_to_string(p).unwrap();
        parse_peer_identity(&pem_to_der(&pem)).unwrap()
    };

    let coord_pem = std::fs::read_to_string(&written.coordinator_cert).unwrap();
    let coord = parse_peer_identity(&pem_to_der(&coord_pem)).unwrap();
    assert_eq!(coord.org_units, vec![OU_COORDINATOR.to_string()]);

    // Coordinator cert: ServerAuth only, no ClientAuth (ADR-0014 Driver 1).
    let coord_der = pem_to_der(&coord_pem);
    let (_, x509) = X509Certificate::from_der(&coord_der).unwrap();
    let eku = x509
        .extended_key_usage()
        .unwrap()
        .expect("EKU present")
        .value;
    assert!(eku.server_auth);
    assert!(!eku.client_auth);

    assert_eq!(written.worker_certs.len(), 2);
    let w1 = read_id(&written.worker_certs[0].1);
    assert_eq!(w1.common_name, "w1");
    assert_eq!(w1.org_units, vec![OU_WORKER.to_string()]);
    let pool = read_id(&written.worker_certs[1].1);
    assert_eq!(pool.common_name, WORKER_POOL_CN);
    assert_eq!(pool.org_units, vec![OU_WORKER.to_string()]);

    assert_eq!(written.operator_certs.len(), 1);
    let op = read_id(&written.operator_certs[0].1);
    assert_eq!(op.common_name, "alice");
    assert_eq!(op.org_units, vec![OU_OPERATOR.to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn in_memory_pki_has_expected_identities() {
    let pki = generate_cluster_pki_in_memory(&[]).unwrap();
    assert!(pki.ca.key_pem.is_empty(), "CA key never returned");
    let pool = parse_peer_identity(&pem_to_der(&pki.worker_pool.cert_pem)).unwrap();
    assert_eq!(pool.common_name, WORKER_POOL_CN);
    assert_eq!(pool.org_units, vec![OU_WORKER.to_string()]);
    let op = parse_peer_identity(&pem_to_der(&pki.operator.cert_pem)).unwrap();
    assert_eq!(op.org_units, vec![OU_OPERATOR.to_string()]);
    let coord = parse_peer_identity(&pem_to_der(&pki.coordinator.cert_pem)).unwrap();
    assert_eq!(coord.org_units, vec![OU_COORDINATOR.to_string()]);
}

#[test]
fn write_rejects_unsafe_reserved_and_duplicate_names() {
    for (workers, operators) in [
        (vec!["../evil"], vec![]),
        (vec!["a/b"], vec![]),
        (vec!["coordinator"], vec![]),
        (vec![], vec!["ca"]),
        (vec![".hidden"], vec![]),
        (vec!["dup"], vec!["dup"]),
        (vec!["dup", "dup"], vec![]),
    ] {
        let dir = temp_dir("badname");
        let w: Vec<String> = workers.iter().map(|s| s.to_string()).collect();
        let o: Vec<String> = operators.iter().map(|s| s.to_string()).collect();
        let res = write_cluster_certs_with_operators(&dir, &[], &w, &o);
        assert!(res.is_err(), "{workers:?} / {operators:?} must be rejected");
        assert!(
            !dir.exists(),
            "nothing written for {workers:?} / {operators:?}"
        );
    }
}

#[test]
fn write_rejects_reserved_and_duplicate_names_case_insensitively() {
    // On case-insensitive filesystems (APFS default) these alias existing key files.
    for (workers, operators) in [
        (vec!["Coordinator"], vec![]),
        (vec!["COORDINATOR"], vec![]),
        (vec![], vec!["CA"]),
        (vec!["Ca"], vec![]),
        (vec!["dup"], vec!["DUP"]),
        (vec!["Worker-1", "worker-1"], vec![]),
    ] {
        let dir = temp_dir("casename");
        let w: Vec<String> = workers.iter().map(|s| s.to_string()).collect();
        let o: Vec<String> = operators.iter().map(|s| s.to_string()).collect();
        let res = write_cluster_certs_with_operators(&dir, &[], &w, &o);
        assert!(res.is_err(), "{workers:?} / {operators:?} must be rejected");
        assert!(!dir.exists());
    }
}

#[cfg(unix)]
#[test]
fn written_private_keys_are_0600_and_existing_keys_are_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("keymode");
    std::fs::create_dir_all(&dir).unwrap();
    // A pre-existing world-readable key file must not keep its wide mode.
    let stale = dir.join("w1.key");
    std::fs::write(&stale, "old").unwrap();
    std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
    let written = write_cluster_certs_with_operators(
        &dir,
        &["localhost".to_string()],
        &["w1".to_string()],
        &["op1".to_string()],
    )
    .unwrap();
    let mode = |p: &PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let mut keys = vec![written.ca_key.clone(), written.coordinator_key.clone()];
    keys.extend(written.worker_certs.iter().map(|(_, _, k)| k.clone()));
    keys.extend(written.operator_certs.iter().map(|(_, _, k)| k.clone()));
    for k in &keys {
        assert_eq!(mode(k), 0o600, "{}", k.display());
    }
    assert_ne!(std::fs::read_to_string(&stale).unwrap(), "old");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- authz matrix

#[test]
fn require_operator_matrix() {
    assert!(require_operator(&PeerAuth::Insecure).is_ok());
    assert!(require_operator(&PeerAuth::Mtls(ident("alice", &[OU_OPERATOR]))).is_ok());

    for ous in [
        vec![OU_WORKER],
        vec![OU_COORDINATOR],
        vec![],
        vec!["something-else"],
        // Worker OU always loses, even when combined with operator OU.
        vec![OU_WORKER, OU_OPERATOR],
    ] {
        let err = require_operator(&PeerAuth::Mtls(ident("x", &ous))).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{ous:?}");
    }
}

#[test]
fn require_worker_matrix() {
    assert_eq!(
        require_worker(&PeerAuth::Insecure, "w1").unwrap(),
        WorkerCredential::PerWorker
    );
    assert_eq!(
        require_worker(&PeerAuth::Mtls(ident("w1", &[OU_WORKER])), "w1").unwrap(),
        WorkerCredential::PerWorker
    );
    assert_eq!(
        require_worker(
            &PeerAuth::Mtls(ident(WORKER_POOL_CN, &[OU_WORKER])),
            "any-id"
        )
        .unwrap(),
        WorkerCredential::Pool
    );

    let denied = [
        // CN mismatch
        ident("w2", &[OU_WORKER]),
        // operator / coordinator / legacy / pool-without-worker-OU
        ident("w1", &[OU_OPERATOR]),
        ident("w1", &[OU_COORDINATOR]),
        ident("w1", &[]),
        ident(WORKER_POOL_CN, &[OU_OPERATOR]),
        // mixed-role certs
        ident("w1", &[OU_WORKER, OU_OPERATOR]),
    ];
    for id in denied {
        let err = require_worker(&PeerAuth::Mtls(id.clone()), "w1").unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{id:?}");
    }
}

#[test]
fn require_worker_cert_matrix() {
    assert_eq!(
        require_worker_cert(&PeerAuth::Insecure).unwrap(),
        WorkerCredential::PerWorker
    );
    assert_eq!(
        require_worker_cert(&PeerAuth::Mtls(ident("w1", &[OU_WORKER]))).unwrap(),
        WorkerCredential::PerWorker
    );
    assert_eq!(
        require_worker_cert(&PeerAuth::Mtls(ident(WORKER_POOL_CN, &[OU_WORKER]))).unwrap(),
        WorkerCredential::Pool
    );

    for id in [
        ident("op", &[OU_OPERATOR]),
        ident("coord", &[OU_COORDINATOR]),
        ident("legacy", &[]),
        ident("mix", &[OU_WORKER, OU_OPERATOR]),
        ident("mix2", &[OU_WORKER, OU_COORDINATOR]),
    ] {
        let err = require_worker_cert(&PeerAuth::Mtls(id.clone())).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{id:?}");
    }
}

#[test]
fn peer_auth_insecure_and_missing_client_cert() {
    let req = tonic::Request::new(());
    assert_eq!(
        peer_auth_from_request(&req, false).unwrap(),
        PeerAuth::Insecure
    );
    let err = peer_auth_from_request(&req, true).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

// ---------------------------------------------------------------- session tokens

#[test]
fn session_token_mint_and_verify() {
    let peer = parse_peer_identity(&leaf_der(WORKER_POOL_CN, Some(OU_WORKER))).unwrap();
    let (token, binding) = mint_session_token("pool-worker-1", &peer).unwrap();

    assert_eq!(token.as_str().len(), 64);
    assert!(token.as_str().chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(binding.worker_id, "pool-worker-1");
    assert_eq!(binding.peer_cert_sha256, peer.cert_sha256);
    assert_ne!(binding.token_hash, [0u8; 32]);

    assert!(verify_session_token(
        &binding,
        "pool-worker-1",
        &peer,
        token.as_str()
    ));

    // Wrong token (including empty / truncated / case-altered).
    let (other, _) = mint_session_token("pool-worker-1", &peer).unwrap();
    assert_ne!(other.as_str(), token.as_str(), "tokens are random");
    assert!(!verify_session_token(
        &binding,
        "pool-worker-1",
        &peer,
        other.as_str()
    ));
    assert!(!verify_session_token(&binding, "pool-worker-1", &peer, ""));
    assert!(!verify_session_token(
        &binding,
        "pool-worker-1",
        &peer,
        &token.as_str()[..63]
    ));
    assert!(!verify_session_token(
        &binding,
        "pool-worker-1",
        &peer,
        &token.as_str().to_ascii_uppercase()
    ));

    // Wrong worker id.
    assert!(!verify_session_token(
        &binding,
        "pool-worker-2",
        &peer,
        token.as_str()
    ));

    // Wrong peer certificate (same CN/OU, different cert).
    let other_peer = parse_peer_identity(&leaf_der(WORKER_POOL_CN, Some(OU_WORKER))).unwrap();
    assert_ne!(other_peer.cert_sha256, peer.cert_sha256);
    assert!(!verify_session_token(
        &binding,
        "pool-worker-1",
        &other_peer,
        token.as_str()
    ));

    // Pre-frame peer+token verification checks token and peer cert without worker_id.
    assert!(verify_session_token_for_peer(
        &binding,
        &peer,
        token.as_str()
    ));
    assert!(!verify_session_token_for_peer(
        &binding,
        &peer,
        other.as_str()
    ));
    assert!(!verify_session_token_for_peer(
        &binding,
        &other_peer,
        token.as_str()
    ));
}

#[test]
fn session_token_metadata_roundtrip() {
    let mut md = tonic::metadata::MetadataMap::new();
    assert!(session_token_from_metadata(&md).is_none());
    md.insert(SESSION_TOKEN_METADATA, "deadbeef".parse().unwrap());
    assert_eq!(session_token_from_metadata(&md), Some("deadbeef"));
}

// ---------------------------------------------------------------- Debug redaction

fn assert_no_secret_text(dbg: &str, secrets: &[&str]) {
    assert!(!dbg.contains("BEGIN"), "PEM header leaked: {dbg}");
    assert!(!dbg.contains("PRIVATE KEY"), "key text leaked: {dbg}");
    for s in secrets {
        if s.is_empty() {
            continue;
        }
        // Any PEM body line (base64) must not appear.
        for line in s
            .lines()
            .filter(|l| !l.starts_with("-----") && l.len() > 16)
        {
            assert!(!dbg.contains(line), "PEM body leaked: {dbg}");
        }
    }
}

#[test]
fn cert_structs_debug_is_redacted() {
    let (ca, ca_cert, ca_key) = generate_ca("authz-test-ca").unwrap();
    let dbg = format!("{ca:?} {ca:#?}");
    assert_no_secret_text(&dbg, &[&ca.cert_pem, &ca.key_pem]);
    assert!(dbg.contains(&ca.fingerprint_sha256));
    assert!(dbg.contains("[REDACTED]"));

    let pair =
        generate_leaf_cert_with_ou(&ca_cert, &ca_key, "w1", OU_WORKER, &[], &[], false, true)
            .unwrap();
    let dbg = format!("{pair:?} {pair:#?}");
    assert_no_secret_text(&dbg, &[&pair.cert_pem, &pair.key_pem]);
    assert!(dbg.contains("[REDACTED]"));

    let pki = generate_cluster_pki_in_memory(&[]).unwrap();
    let dbg = format!("{pki:?} {pki:#?}");
    assert_no_secret_text(
        &dbg,
        &[
            &pki.ca.cert_pem,
            &pki.coordinator.key_pem,
            &pki.worker_pool.key_pem,
            &pki.operator.key_pem,
        ],
    );
    assert!(dbg.contains("[REDACTED]"));

    let dir = temp_dir("dbg");
    let written = write_cluster_certs(&dir, &[], &["w1".to_string()]).unwrap();
    let key_pem = std::fs::read_to_string(&written.ca_key).unwrap();
    let dbg = format!("{written:?}");
    assert_no_secret_text(&dbg, &[&key_pem]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_types_debug_is_redacted() {
    let peer = ident(WORKER_POOL_CN, &[OU_WORKER]);
    let (token, binding) = mint_session_token("w", &peer).unwrap();
    let dbg = format!("{token:?} {binding:?} {binding:#?}");
    assert!(!dbg.contains(token.as_str()));
    let hash_hex: String = binding
        .token_hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!dbg.contains(&hash_hex));
    assert!(!dbg.contains(&format!("{:?}", binding.token_hash)));
}
