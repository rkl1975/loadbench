use super::*;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lb-capfs-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn validate_relative_path_enforces_workspace_and_strict_policies() {
    let ws = PathPolicy::workspace();
    let strict = PathPolicy::operator_strict();

    assert!(validate_relative_path(".", ws).is_ok());
    assert!(validate_relative_path("a/./b", ws).is_ok());
    assert!(validate_relative_path("a//b", ws).is_ok());
    assert!(validate_relative_path("data/users.csv", strict).is_ok());
    assert!(validate_relative_path("data/sub/echo.proto", strict).is_ok());

    for bad in [
        "",
        "   ",
        "a\0b",
        "/etc/passwd",
        "\\etc\\passwd",
        "../secret",
        "a/../b",
        "file:///etc/passwd",
        "s3://bucket/key",
        "https://example.com/a.csv",
    ] {
        assert!(
            validate_relative_path(bad, ws).is_err(),
            "ws allowed {bad:?}"
        );
        assert!(
            validate_relative_path(bad, strict).is_err(),
            "strict allowed {bad:?}"
        );
    }

    for strict_bad in [
        " data/users.csv",
        "data/users.csv ",
        ".",
        "a/./b",
        "a//b",
        "a/",
        "a\\b",
        "file:/etc/passwd",
        "data:text/plain,hi",
        "urn:example:asset",
        "custom+scheme://foo/bar",
        "..data/users.csv",
        "..2026_12_26_12_00_00/users.csv",
    ] {
        assert!(
            validate_relative_path(strict_bad, strict).is_err(),
            "strict allowed {strict_bad:?}"
        );
    }
    assert!(matches!(
        validate_relative_path("file:///etc/hosts", strict),
        Err(CapFsError::RemoteUri { .. })
    ));
}

#[test]
fn cap_dir_reads_regular_files_enforces_caps_and_rejects_directories() {
    let root = temp_dir("basic");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("data/ok.txt"), b"hello").unwrap();
    std::fs::write(root.join("data/big.txt"), b"0123456789").unwrap();

    let cap = CapDir::open(&root).unwrap();
    assert_eq!(cap.root(), root.as_path());
    assert_eq!(
        cap.read_to_string_capped("data/ok.txt", PathPolicy::operator_strict(), 16)
            .unwrap(),
        "hello"
    );
    assert_eq!(
        cap.read_zeroizing_capped("data/ok.txt", PathPolicy::operator_strict(), 16)
            .unwrap()
            .as_slice(),
        b"hello"
    );
    assert_eq!(
        cap.metadata_len("data/big.txt", PathPolicy::operator_strict())
            .unwrap(),
        10
    );
    assert!(matches!(
        cap.read_bytes_capped("data/big.txt", PathPolicy::operator_strict(), 5),
        Err(CapFsError::TooLarge { max_bytes: 5, .. })
    ));
    assert!(matches!(
        cap.open_file_capped("data/big.txt", PathPolicy::operator_strict(), 5),
        Err(CapFsError::TooLarge { max_bytes: 5, .. })
    ));
    assert!(matches!(
        cap.open_file("data", PathPolicy::operator_strict()),
        Err(CapFsError::InvalidPath { .. })
    ));
    assert!(cap.open_dir(".", PathPolicy::workspace()).is_ok());
    assert!(cap.open_dir(".", PathPolicy::operator_strict()).is_err());
    assert!(cap.open_dir("data", PathPolicy::operator_strict()).is_ok());

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn cap_dir_blocks_symlink_escape_and_allows_in_root_projected_symlink() {
    let root = temp_dir("symlink");
    let outside = temp_dir("outside");
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, b"top-secret").unwrap();

    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(root.join("..snap")).unwrap();
    std::fs::write(root.join("..snap/item.txt"), b"projected-ok").unwrap();
    // Mirror Kubernetes projected-volume relative symlinks staying inside the capability root.
    std::os::unix::fs::symlink("..snap", root.join("..data")).unwrap();
    std::os::unix::fs::symlink("../..data/item.txt", root.join("data/item.txt")).unwrap();
    std::os::unix::fs::symlink(&secret, root.join("data/escape.txt")).unwrap();

    let cap = CapDir::open(&root).unwrap();
    assert_eq!(
        cap.read_bytes_capped("data/item.txt", PathPolicy::operator_strict(), 64)
            .unwrap(),
        b"projected-ok"
    );
    assert!(
        cap.read_bytes_capped("..snap/item.txt", PathPolicy::operator_strict(), 64)
            .is_err()
    );
    assert!(
        cap.read_bytes_capped("data/escape.txt", PathPolicy::operator_strict(), 64)
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn cap_dir_rejects_fifo_without_blocking() {
    let root = temp_dir("fifo");
    let fifo = root.join("pipe.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should run");
    assert!(status.success());

    let cap = CapDir::open(&root).unwrap();
    let err = cap
        .open_file("pipe.fifo", PathPolicy::operator_strict())
        .unwrap_err();
    assert!(
        matches!(err, CapFsError::InvalidPath { ref reason, .. } if reason.contains("regular file")),
        "expected regular-file error for FIFO, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
