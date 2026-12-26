use super::*;

#[test]
fn preloaded_source_forbids_filesystem_reads() {
    let src = SecretFileSource::preloaded(BTreeMap::from([(
        "keys/a.pem".to_string(),
        b"pem-not-real".to_vec(),
    )]));
    assert_eq!(src.read("keys/a.pem").unwrap().as_slice(), b"pem-not-real");
    assert!(matches!(
        src.read("/etc/hosts"),
        Err(SecretFileError::NotPreloaded { .. })
    ));
    let dbg = format!("{src:?}");
    assert!(!dbg.contains("pem-not-real"), "{dbg}");
}

#[test]
fn filesystem_source_enforces_size_cap() {
    let dir = std::env::temp_dir().join(format!("lb-secret-files-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let small = dir.join("small.pem");
    let big = dir.join("big.pem");
    std::fs::write(&small, b"ok").unwrap();
    std::fs::write(&big, vec![b'x'; (MAX_SECRET_FILE_BYTES + 1) as usize]).unwrap();
    let src = SecretFileSource::filesystem();
    assert_eq!(src.read(small.to_str().unwrap()).unwrap().as_slice(), b"ok");
    assert!(matches!(
        src.read(big.to_str().unwrap()),
        Err(SecretFileError::TooLarge { .. })
    ));
    assert!(matches!(
        src.read(dir.join("missing").to_str().unwrap()),
        Err(SecretFileError::Io { .. })
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn m6_filesystem_source_rejects_fifo_and_directory_without_blocking() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lb-secret-fifo-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("pipe.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should run");
    assert!(status.success(), "mkfifo failed");

    let src = SecretFileSource::filesystem();
    // Reading a FIFO with no writer must fail immediately without blocking.
    let err = src.read(fifo.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(err, SecretFileError::Io { ref detail, .. } if detail.contains("regular file")),
        "expected regular-file rejection for FIFO, got {err:?}"
    );
    // Directories are also rejected before open.
    let dir_err = src.read(dir.to_str().unwrap()).unwrap_err();
    assert!(
        matches!(dir_err, SecretFileError::Io { ref detail, .. } if detail.contains("regular file")),
        "expected regular-file rejection for directory, got {dir_err:?}"
    );
    // Symlinks to regular files remain valid.
    let regular = dir.join("real.pem");
    let link = dir.join("link.pem");
    std::fs::write(&regular, b"regular-pem").unwrap();
    std::os::unix::fs::symlink(&regular, &link).unwrap();
    assert_eq!(
        src.read(link.to_str().unwrap()).unwrap().as_slice(),
        b"regular-pem"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "cap-fs")]
#[test]
fn capability_source_enforces_allowlist_strict_paths_and_size_cap() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("lb-secret-cap-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(root.join("creds")).unwrap();
    std::fs::write(root.join("creds/ok.pem"), b"cap-secret-1").unwrap();
    std::fs::write(root.join("creds/unlisted.pem"), b"not-allowed").unwrap();
    std::fs::write(
        root.join("creds/huge.pem"),
        vec![b'x'; (MAX_SECRET_FILE_BYTES + 1) as usize],
    )
    .unwrap();

    let cap_dir = CapDir::open(&root).unwrap();
    let src = SecretFileSource::capability(
        cap_dir,
        BTreeSet::from(["creds/ok.pem".to_string(), "creds/huge.pem".to_string()]),
    );
    assert!(src.forbids_filesystem());
    assert!(src.supports_reload());
    assert_eq!(
        src.read("creds/ok.pem").unwrap().as_slice(),
        b"cap-secret-1"
    );
    assert!(matches!(
        src.read("creds/unlisted.pem"),
        Err(SecretFileError::NotPreloaded { .. })
    ));
    assert!(matches!(
        src.read("../etc/hosts"),
        Err(SecretFileError::NotPreloaded { .. })
    ));
    assert!(matches!(
        src.read("/etc/hosts"),
        Err(SecretFileError::NotPreloaded { .. })
    ));
    assert!(matches!(
        src.read("creds/huge.pem"),
        Err(SecretFileError::TooLarge { .. })
    ));

    let dbg = format!("{src:?}");
    assert!(dbg.contains("capability"), "{dbg}");
    assert!(!dbg.contains("cap-secret-1"), "{dbg}");

    #[cfg(unix)]
    {
        let outside =
            std::env::temp_dir().join(format!("lb-secret-cap-out-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&outside).unwrap();
        let escaped = outside.join("real.pem");
        std::fs::write(&escaped, b"outside").unwrap();
        std::os::unix::fs::symlink(&escaped, root.join("creds/esc.pem")).unwrap();
        let esc_src = SecretFileSource::capability(
            CapDir::open(&root).unwrap(),
            BTreeSet::from(["creds/esc.pem".to_string()]),
        );
        assert!(matches!(
            esc_src.read("creds/esc.pem"),
            Err(SecretFileError::Io { .. })
        ));
        let _ = std::fs::remove_dir_all(&outside);
    }

    let _ = std::fs::remove_dir_all(&root);
}
