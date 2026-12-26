use super::*;

fn pair(cn: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[test]
fn valid_pair_loads_and_mismatch_is_rejected() {
    let (cert_a, key_a) = pair("a.test");
    let (_cert_b, key_b) = pair("b.test");
    assert!(certified_key_from_pem(cert_a.as_bytes(), key_a.as_bytes()).is_ok());
    assert!(matches!(
        certified_key_from_pem(cert_a.as_bytes(), key_b.as_bytes()),
        Err(ClientCertError::KeyMismatch(_))
    ));
    assert!(matches!(
        certified_key_from_pem(b"not pem", key_a.as_bytes()),
        Err(ClientCertError::InvalidCertificate(_))
    ));
    let sec1_pem = [
        "-----BEGIN EC ",
        "PRIVATE KEY-----\nAA==\n-----END EC ",
        "PRIVATE KEY-----\n",
    ]
    .concat();
    assert!(matches!(
        certified_key_from_pem(cert_a.as_bytes(), sec1_pem.as_bytes()),
        Err(ClientCertError::Sec1KeyUnsupported)
    ));
}

#[test]
fn reload_from_pem_retains_previous_on_error_and_debug_is_redacted() {
    let (cert_a, key_a) = pair("a.test");
    let (cert_b, key_b) = pair("b.test");
    let r = RotatingClientCert::from_pem(cert_a.as_bytes(), key_a.as_bytes()).unwrap();
    let leaf_a = r.current_leaf_der().unwrap();
    assert!(
        r.reload_from_pem(cert_b.as_bytes(), key_a.as_bytes())
            .is_err()
    );
    assert_eq!(r.current_leaf_der().unwrap(), leaf_a);
    assert_eq!(r.generation(), 0);
    assert!(r.last_error().is_some());
    r.reload_from_pem(cert_b.as_bytes(), key_b.as_bytes())
        .unwrap();
    assert_ne!(r.current_leaf_der().unwrap(), leaf_a);
    assert_eq!(r.generation(), 1);
    assert!(r.last_error().is_none());
    assert!(!r.reload().unwrap());
    let dbg = format!("{r:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(!dbg.contains("PRIVATE"), "{dbg}");
    assert!(r.resolve(&[], &[]).is_some());
}

#[test]
fn h1_current_pem_is_cached_and_updated_on_reload() {
    let (cert_a, key_a) = pair("a.test");
    let (cert_b, key_b) = pair("b.test");
    let r = RotatingClientCert::from_pem(cert_a.as_bytes(), key_a.as_bytes()).unwrap();
    let (c, k) = r.current_pem().unwrap();
    assert_eq!(c, cert_a.as_bytes());
    assert_eq!(k.as_slice(), key_a.as_bytes());
    assert_eq!(r.generation(), 0);

    r.reload_from_pem(cert_b.as_bytes(), key_b.as_bytes())
        .unwrap();
    let (c2, k2) = r.current_pem().unwrap();
    assert_eq!(c2, cert_b.as_bytes());
    assert_eq!(k2.as_slice(), key_b.as_bytes());
    assert_eq!(r.generation(), 1);
}

#[test]
fn h3_torn_write_does_not_advance_last_seen_and_retries_cleanly() {
    let (cert_a, key_a) = pair("a.test");
    // Use a distinct CN length so cert_b's byte length differs from cert_a's even when
    // all writes land inside the same coarse filesystem mtime tick.
    let (cert_b, key_b) = pair("rotated-b.example.test");
    assert_ne!(cert_a.len(), cert_b.len());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lb-cert-h3-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("client.pem");
    let key_path = dir.join("client.key");
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_path, &key_a).unwrap();

    let r = RotatingClientCert::from_files(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        SecretFileSource::filesystem(),
    )
    .unwrap();
    let leaf_a = r.current_leaf_der().unwrap();
    assert!(!r.files_changed());

    // Simulate torn write: new cert B written, key truncated/corrupt.
    std::fs::write(&cert_path, &cert_b).unwrap();
    std::fs::write(&key_path, b"-----BEGIN PRIVATE KEY-----\ntruncated").unwrap();
    assert!(r.files_changed());
    assert!(r.reload().is_err());
    // last_seen must NOT have advanced so the next poll retries!
    assert!(r.files_changed());
    assert_eq!(r.generation(), 0);
    assert_eq!(r.current_leaf_der().unwrap(), leaf_a);
    assert_eq!(r.current_pem().unwrap().0, cert_a.as_bytes());

    // Finish writing valid matching key B: next reload succeeds.
    std::fs::write(&key_path, &key_b).unwrap();
    assert!(r.files_changed());
    assert!(r.reload().unwrap());
    assert!(!r.files_changed());
    assert_eq!(r.generation(), 1);
    assert_ne!(r.current_leaf_der().unwrap(), leaf_a);
    assert_eq!(r.current_pem().unwrap().0, cert_b.as_bytes());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn h3_concurrent_reload_and_reload_from_pem_are_serialized() {
    let (cert_a, key_a) = pair("a.test");
    let (cert_b, key_b) = pair("b.test");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lb-cert-conc-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("client.pem");
    let key_path = dir.join("client.key");
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_path, &key_a).unwrap();

    let r = Arc::new(
        RotatingClientCert::from_files(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
            SecretFileSource::filesystem(),
        )
        .unwrap(),
    );

    let mut handles = Vec::new();
    for i in 0..8 {
        let r = Arc::clone(&r);
        let (c, k) = if i % 2 == 0 {
            (cert_a.clone(), key_a.clone())
        } else {
            (cert_b.clone(), key_b.clone())
        };
        handles.push(std::thread::spawn(move || {
            for _ in 0..10 {
                r.reload_from_pem(c.as_bytes(), k.as_bytes()).unwrap();
                let _ = r.reload().unwrap();
                // Every observed state must be internally consistent.
                let (pem_c, pem_k) = r.current_pem().unwrap();
                assert!(certified_key_from_pem(&pem_c, &pem_k).is_ok());
                assert!(r.resolve(&[], &[]).is_some());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(r.generation(), 8 * 10 * 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn l5_preloaded_source_never_touches_filesystem_metadata() {
    let (cert_a, key_a) = pair("a.test");
    let (cert_b, key_b) = pair("b.test");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lb-cert-l5-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let disk_cert = dir.join("client.pem");
    let disk_key = dir.join("client.key");
    std::fs::write(&disk_cert, &cert_b).unwrap();
    std::fs::write(&disk_key, &key_b).unwrap();

    let files = SecretFileSource::preloaded(std::collections::BTreeMap::from([
        (
            disk_cert.to_str().unwrap().to_owned(),
            cert_a.as_bytes().to_vec(),
        ),
        (
            disk_key.to_str().unwrap().to_owned(),
            key_a.as_bytes().to_vec(),
        ),
    ]));
    assert!(files.content_stamp(disk_cert.to_str().unwrap()).is_none());

    let r = RotatingClientCert::from_files(
        disk_cert.to_str().unwrap(),
        disk_key.to_str().unwrap(),
        files,
    )
    .unwrap();
    // Loaded preloaded A, not disk B.
    assert_eq!(r.current_pem().unwrap().0, cert_a.as_bytes());
    assert!(!r.files_changed());
    assert!(!r.reload().unwrap());
    assert_eq!(r.generation(), 0);
    assert_eq!(r.current_pem().unwrap().0, cert_a.as_bytes());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "cap-fs")]
#[test]
fn capability_source_detects_same_length_rotation_and_retries_torn_pair() {
    let (cert_a, key_a) = pair("a1.test");
    let (cert_b, key_b) = pair("b2.test");
    assert_eq!(cert_a.len(), cert_b.len());

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("lb-cert-cap-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(root.join("creds")).unwrap();
    let cert_path = root.join("creds/client.pem");
    let key_path = root.join("creds/client.key");
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_path, &key_a).unwrap();

    let src = SecretFileSource::capability(
        crate::safety::cap_fs::CapDir::open(&root).unwrap(),
        std::collections::BTreeSet::from([
            "creds/client.pem".to_string(),
            "creds/client.key".to_string(),
        ]),
    );
    assert!(src.supports_reload());
    assert!(src.forbids_filesystem());

    let r = RotatingClientCert::from_files("creds/client.pem", "creds/client.key", src).unwrap();
    let leaf_a = r.current_leaf_der().unwrap();
    assert!(!r.files_changed());

    // Torn same-length write: cert B + old key A.
    std::fs::write(&cert_path, &cert_b).unwrap();
    assert!(r.files_changed());
    assert!(r.reload().is_err());
    assert!(r.last_error().is_some());
    assert_eq!(r.generation(), 0);
    assert_eq!(r.current_leaf_der().unwrap(), leaf_a);
    assert!(r.files_changed());

    // Complete rotation with matching key B (same byte length as key A).
    std::fs::write(&key_path, &key_b).unwrap();
    assert!(r.files_changed());
    assert!(r.reload().unwrap());
    assert!(!r.files_changed());
    assert_eq!(r.generation(), 1);
    assert!(r.last_error().is_none());
    assert_ne!(r.current_leaf_der().unwrap(), leaf_a);
    assert_eq!(r.current_pem().unwrap().0, cert_b.as_bytes());

    // Removing or making the cert unreadable triggers reload(), records last_error(), and retains cert B.
    std::fs::remove_file(&cert_path).unwrap();
    assert!(r.files_changed());
    assert!(r.reload().is_err());
    assert!(r.last_error().is_some());
    assert_eq!(r.generation(), 1);
    assert_eq!(r.current_pem().unwrap().0, cert_b.as_bytes());

    let _ = std::fs::remove_dir_all(&root);
}
