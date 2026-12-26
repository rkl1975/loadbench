use super::*;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "lb-cap-proto-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn canonical_import_stripping_longest_root_transitive_and_wkt() {
    let root = temp_dir("canon");
    std::fs::create_dir_all(root.join("data/protos")).unwrap();
    std::fs::create_dir_all(root.join("alt")).unwrap();
    std::fs::write(
        root.join("data/protos/common.proto"),
        r#"syntax = "proto3"; package common; message Shared { string v = 1; }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("alt/common.proto"),
        r#"syntax = "proto3"; package common; message WrongShared { string w = 1; }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("data/protos/echo.proto"),
        r#"
syntax = "proto3";
package echo;
import "common.proto";
import "google/protobuf/empty.proto";
service Echo { rpc Ping(common.Shared) returns (google.protobuf.Empty); }
"#,
    )
    .unwrap();

    let cap = CapDir::open(&root).unwrap();
    // Explicit include_paths: longest root `data/protos` strips to `echo.proto`, first root wins for `common.proto`.
    let pool = load_descriptor_pool_from_cap_dir(
        &cap,
        &["data/protos/echo.proto".to_string()],
        &[
            "data/protos".to_string(),
            "data".to_string(),
            "alt".to_string(),
        ],
        PathPolicy::operator_strict(),
        1024 * 1024,
    )
    .unwrap();
    assert!(pool.get_service_by_name("echo.Echo").is_some());
    assert!(pool.get_message_by_name("common.Shared").is_some());
    assert!(pool.get_message_by_name("common.WrongShared").is_none());

    // Empty include_paths derives `data/protos` automatically in first-seen order.
    let pool2 = load_descriptor_pool_from_cap_dir(
        &cap,
        &["data/protos/echo.proto".to_string()],
        &[],
        PathPolicy::operator_strict(),
        1024 * 1024,
    )
    .unwrap();
    assert!(pool2.get_service_by_name("echo.Echo").is_some());

    // Under root `data` only, `data/protos/echo.proto` becomes canonical `protos/echo.proto`.
    std::fs::write(
        root.join("data/protos/nested.proto"),
        r#"syntax = "proto3"; package nested; message M { string x = 1; }"#,
    )
    .unwrap();
    let pool3 = load_descriptor_pool_from_cap_dir(
        &cap,
        &["data/protos/nested.proto".to_string()],
        &["data".to_string()],
        PathPolicy::operator_strict(),
        1024 * 1024,
    )
    .unwrap();
    assert!(pool3.get_file_by_name("protos/nested.proto").is_some());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rejects_outside_root_duplicates_missing_import_oversized_and_bad_paths() {
    let root = temp_dir("neg");
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(root.join("b")).unwrap();
    std::fs::write(
        root.join("a/dup.proto"),
        r#"syntax = "proto3"; package p; message A {}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("b/dup.proto"),
        r#"syntax = "proto3"; package p; message B {}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("a/miss.proto"),
        r#"syntax = "proto3"; package p; import "nope.proto"; message C {}"#,
    )
    .unwrap();
    let cap = CapDir::open(&root).unwrap();
    let strict = PathPolicy::operator_strict();

    // Outside include root.
    assert!(
        load_descriptor_pool_from_cap_dir(
            &cap,
            &["a/dup.proto".to_string()],
            &["b".to_string()],
            strict,
            1024
        )
        .is_err()
    );
    // Duplicate canonical name.
    assert!(
        load_descriptor_pool_from_cap_dir(
            &cap,
            &["a/dup.proto".to_string(), "b/dup.proto".to_string()],
            &["a".to_string(), "b".to_string()],
            strict,
            1024
        )
        .is_err()
    );
    // Missing transitive import.
    assert!(
        load_descriptor_pool_from_cap_dir(
            &cap,
            &["a/miss.proto".to_string()],
            &["a".to_string()],
            strict,
            1024
        )
        .is_err()
    );
    // Oversized proto (explicit and transitive import).
    assert!(
        load_descriptor_pool_from_cap_dir(
            &cap,
            &["a/dup.proto".to_string()],
            &["a".to_string()],
            strict,
            8
        )
        .is_err()
    );
    std::fs::write(
        root.join("a/big_dep.proto"),
        format!(
            "syntax = \"proto3\"; package p; message Big {{ string x = 1; // {}\n}}",
            "a".repeat(256)
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("a/use_big.proto"),
        r#"syntax = "proto3"; package p; import "big_dep.proto"; message Small {}"#,
    )
    .unwrap();
    assert!(
        load_descriptor_pool_from_cap_dir(
            &cap,
            &["a/use_big.proto".to_string()],
            &["a".to_string()],
            strict,
            128
        )
        .is_err()
    );
    // Bad relative paths.
    for bad in ["../a/dup.proto", "/etc/foo.proto", "a/./dup.proto"] {
        assert!(
            load_descriptor_pool_from_cap_dir(
                &cap,
                &[bad.to_string()],
                &["a".to_string()],
                strict,
                1024
            )
            .is_err(),
            "allowed {bad}"
        );
    }

    #[cfg(unix)]
    {
        let outside = temp_dir("outside");
        std::fs::write(
            outside.join("esc.proto"),
            r#"syntax = "proto3"; package p; message E {}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.join("esc.proto"), root.join("a/esc.proto")).unwrap();
        std::fs::write(
            root.join("a/use_esc.proto"),
            r#"syntax = "proto3"; package p; import "esc.proto"; message U {}"#,
        )
        .unwrap();
        assert!(
            load_descriptor_pool_from_cap_dir(
                &cap,
                &["a/use_esc.proto".to_string()],
                &["a".to_string()],
                strict,
                4096
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&outside);
    }

    let _ = std::fs::remove_dir_all(&root);
}
