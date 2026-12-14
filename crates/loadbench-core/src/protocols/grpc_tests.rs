use std::path::{Path, PathBuf};

use super::*;
use crate::metrics::StatusClass;
use crate::protocols::ProtocolError;

#[test]
fn merged_descriptor_sets_reject_same_name_with_different_contents() {
    let set = |src: &str| {
        encode_descriptor_pool(&load_descriptor_pool_from_proto_source("api.proto", src).unwrap())
    };
    let a = set("syntax = \"proto3\"; package a; message M {}");
    let b = set("syntax = \"proto3\"; package b; message M {}");
    let err = merge_descriptor_sets(&[a.clone(), b]).unwrap_err();
    assert!(err.to_string().contains("'api.proto' differs"), "{err}");

    let merged = merge_descriptor_sets(&[a.clone(), a.clone()]).unwrap();
    assert!(load_descriptor_pool_from_bytes(&merged).is_ok());
    let other = encode_descriptor_pool(
        &load_descriptor_pool_from_proto_source(
            "other.proto",
            "syntax = \"proto3\"; package o; message N {}",
        )
        .unwrap(),
    );
    let union =
        load_descriptor_pool_from_bytes(&merge_descriptor_sets(&[a, other]).unwrap()).unwrap();
    assert!(union.get_message_by_name("a.M").is_some());
    assert!(union.get_message_by_name("o.N").is_some());
}

#[test]
fn grpc_code_maps_to_expected_status_class() {
    assert_eq!(grpc_code_to_status_class(0), StatusClass::Success2xx);
    for client_code in [3, 5, 6, 7, 9, 11, 16] {
        assert_eq!(
            grpc_code_to_status_class(client_code),
            StatusClass::ClientError4xx,
            "code {client_code} should map to ClientError4xx"
        );
    }
    for server_code in [1, 2, 4, 8, 10, 12, 13, 14, 15, 99] {
        assert_eq!(
            grpc_code_to_status_class(server_code),
            StatusClass::ServerError5xx,
            "code {server_code} should map to ServerError5xx"
        );
    }
}

#[test]
fn load_descriptor_pool_from_proto_files_and_cap_handles_support_imports() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "loadbench_proto_cap_test_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create test proto dir");

    let common_proto = dir.join("common.proto");
    let orders_proto = dir.join("orders.proto");
    std::fs::write(
        &common_proto,
        r#"
syntax = "proto3";
package common.v1;
message Meta { string request_id = 1; }
"#,
    )
    .unwrap();
    std::fs::write(
        &orders_proto,
        r#"
syntax = "proto3";
package orders.v1;
import "google/protobuf/empty.proto";
import "common.proto";
message CreateOrderRequest { common.v1.Meta meta = 1; }
service OrderService {
  rpc CreateOrder (CreateOrderRequest) returns (google.protobuf.Empty);
}
"#,
    )
    .unwrap();

    // Empty include_paths should still succeed by falling back to parent directories.
    let pool_empty_inc = load_descriptor_pool_from_proto_files(&[&orders_proto], &[] as &[&Path])
        .expect("empty include_paths should fall back to parent dir");
    resolve_method_in_pool(&pool_empty_inc, "orders.v1.OrderService/CreateOrder")
        .expect("resolve method");

    // Explicit include_paths works too.
    let pool_with_inc = load_descriptor_pool_from_proto_files(&[&orders_proto], &[&dir])
        .expect("explicit include_paths");
    resolve_method_in_pool(&pool_with_inc, "/orders.v1.OrderService/CreateOrder")
        .expect("resolve method with leading slash");

    // cap_std handle compilation (zero std::fs calls inside loader).
    let cap_dir = cap_std::fs::Dir::open_ambient_dir(&dir, cap_std::ambient_authority()).unwrap();
    let cap_file = cap_dir.open("orders.proto").unwrap();
    let inc_dir = cap_dir.try_clone().unwrap();
    let cap_pool =
        load_descriptor_pool_from_cap_handles(&[("./orders.proto", cap_file)], &[inc_dir])
            .expect("cap_std handle loading with imports");
    resolve_method_in_pool(&cap_pool, "orders.v1.OrderService/CreateOrder")
        .expect("resolve method from cap_std pool");

    let _ = std::fs::remove_dir_all(&dir);
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench_grpc_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_descriptor_set_file_rejects_oversized_and_non_regular_files() {
    assert_eq!(MAX_DESCRIPTOR_BYTES, 16 * 1024 * 1024);
    let guard = TempDirGuard::new("desc_cap");

    // 1. Valid regular file succeeds.
    let valid_bytes = encode_descriptor_pool(
        &load_descriptor_pool_from_proto_source(
            "valid.proto",
            "syntax = \"proto3\"; package valid; message M {}",
        )
        .unwrap(),
    );
    let valid_path = guard.0.join("valid.binpb");
    std::fs::write(&valid_path, &valid_bytes).unwrap();
    let read_back = read_descriptor_set_file(&valid_path).expect("valid descriptor_set ok");
    assert_eq!(read_back, valid_bytes);

    // 2. Sparse oversized file (> MAX_DESCRIPTOR_BYTES) is rejected without reading into OOM.
    let huge_path = guard.0.join("huge.binpb");
    let huge_file = std::fs::File::create(&huge_path).unwrap();
    huge_file
        .set_len((MAX_DESCRIPTOR_BYTES as u64) + 1)
        .unwrap();
    let err = read_descriptor_set_file(&huge_path).expect_err("oversized descriptor_set fails");
    assert!(
        matches!(&err, ProtocolError::Proto(msg) if msg.contains("16777216") && msg.contains("exceeds maximum allowed size")),
        "unexpected oversized error: {err:?}"
    );

    // 3. Directory path is rejected as non-regular file.
    let dir_err = read_descriptor_set_file(&guard.0).expect_err("directory must fail");
    assert!(
        matches!(&dir_err, ProtocolError::Proto(msg) if msg.contains("not a regular file")),
        "unexpected directory error: {dir_err:?}"
    );
}
