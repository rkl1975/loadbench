use super::*;
use loadbench_core::config::{self, EnvOptions, GrpcMode};
use loadbench_core::protocols::{json_to_dynamic_message, resolve_method_in_pool};
use std::collections::HashMap;

const PROTO: &str = r#"
syntax = "proto3";
package shop.v1;
import "google/protobuf/timestamp.proto";
import "google/protobuf/wrappers.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/any.proto";
import "google/protobuf/empty.proto";
enum Tier { FREE = 0; PRO = 1; }
message Node { string id = 1; Node next = 2; repeated Node kids = 3; }
message Everything {
  string user_name = 1;
  string password = 2;
  int64 big = 3;
  uint32 small = 4;
  double ratio = 5;
  bool on = 6;
  bytes blob = 7;
  Tier tier = 8;
  repeated string tags = 9;
  map<string, int32> counts = 10;
  oneof pick { string a = 11; int32 b = 12; }
  optional string maybe = 13;
  google.protobuf.Timestamp at = 14;
  google.protobuf.Int64Value wrapped = 15;
  google.protobuf.Struct extra = 16;
  google.protobuf.Any any = 17;
  Node node = 18;
}
service Shop {
  rpc Get (Everything) returns (Node);
  rpc Watch (Node) returns (stream Node);
  rpc Upload (stream Node) returns (Node);
  rpc Chat (stream Node) returns (stream Node);
  rpc Ping (google.protobuf.Empty) returns (google.protobuf.Empty);
}
"#;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "loadbench_proto_import_{tag}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_generated_payload_matches_its_descriptor() {
    let dir = Dir::new("ok");
    let file = dir.0.join("shop.proto");
    std::fs::write(&file, PROTO).unwrap();
    let headers = [
        (
            "Authorization".to_string(),
            format!("{} live-tok-1", "Bearer"),
        ),
        ("x-team".to_string(), "core".to_string()),
    ];
    let res = import_proto_path_with_includes(&file, &[], &headers).unwrap();
    assert!(!res.yaml.contains("live-tok-1"));
    assert_eq!(
        res.required_env_vars,
        ["AUTH_TOKEN", "GRPC_TARGET", "PASSWORD"]
    );

    let env = HashMap::from([
        (
            "GRPC_TARGET".to_string(),
            "http://grpc.example.com".to_string(),
        ),
        ("AUTH_TOKEN".to_string(), "t".to_string()),
        ("PASSWORD".to_string(), "p".to_string()),
    ]);
    let spec = config::validate_str_with_env(&res.yaml, &env, EnvOptions::default())
        .expect("valid generated YAML")
        .spec
        .unwrap();
    let cfg = spec.grpc.as_ref().unwrap();
    let pool = load_descriptor_pool_from_proto_files(&cfg.proto_files, &cfg.include_paths).unwrap();
    let modes: Vec<GrpcMode> = spec.scenarios[0]
        .steps
        .iter()
        .map(|step| {
            let grpc = step.grpc.as_ref().unwrap();
            assert_eq!(grpc.metadata["authorization"], "Bearer t");
            assert_eq!(grpc.metadata["x-team"], "core");
            let input = resolve_method_in_pool(&pool, &grpc.method).unwrap().input();
            for payload in grpc.json.iter().chain(&grpc.messages) {
                json_to_dynamic_message(&input, payload).expect("payload matches descriptor");
            }
            grpc.mode
        })
        .collect();
    assert_eq!(
        modes,
        [
            GrpcMode::Unary,
            GrpcMode::ServerStreaming,
            GrpcMode::ClientStreaming,
            GrpcMode::BidiStreaming,
            GrpcMode::Unary
        ]
    );
    assert_eq!(
        spec.scenarios[0].steps[1]
            .grpc
            .as_ref()
            .unwrap()
            .max_messages,
        Some(DEFAULT_MAX_MESSAGES)
    );
    assert_eq!(
        spec.scenarios[0].steps[2]
            .grpc
            .as_ref()
            .unwrap()
            .max_messages,
        None
    );
    assert_eq!(
        spec.scenarios[0].steps[3]
            .grpc
            .as_ref()
            .unwrap()
            .max_messages,
        Some(DEFAULT_MAX_MESSAGES)
    );
    let json = spec.scenarios[0].steps[0]
        .grpc
        .as_ref()
        .unwrap()
        .json
        .clone()
        .unwrap();
    assert_eq!(json["userName"], "sample");
    assert_eq!(json["password"], "p");
    assert!(json.get("b").is_none() && json.get("a").is_some());
}

#[test]
fn self_referencing_messages_are_bounded() {
    let dir = Dir::new("fanout");
    let fields: String = (1..=200).map(|i| format!("Wide f{i} = {i}; ")).collect();
    std::fs::write(
        dir.0.join("wide.proto"),
        format!("syntax = \"proto3\"; package w; message Wide {{ {fields} }} service S {{ rpc A (Wide) returns (Wide); }}"),
    )
    .unwrap();
    let res = import_proto_path_with_includes(&dir.0.join("wide.proto"), &[], &[]).unwrap();
    assert!(res.yaml.len() < 500_000, "{} bytes", res.yaml.len());
}

#[test]
fn buf_style_trees_and_extra_include_roots() {
    let dir = Dir::new("buf");
    let root = dir.0.join("proto");
    std::fs::create_dir_all(root.join("acme/common/v1")).unwrap();
    std::fs::create_dir_all(root.join("acme/orders/v1")).unwrap();
    std::fs::write(
        root.join("acme/common/v1/money.proto"),
        "syntax = \"proto3\"; package acme.common.v1; message Money { int64 units = 1; }",
    )
    .unwrap();
    let orders = root.join("acme/orders/v1/orders.proto");
    std::fs::write(
        &orders,
        "syntax = \"proto3\"; package acme.orders.v1; import \"acme/common/v1/money.proto\"; message Order { acme.common.v1.Money total = 1; } service Orders { rpc Get (Order) returns (Order); }",
    )
    .unwrap();
    // The whole tree, rooted at the directory.
    let res = import_proto_path_with_includes(&root, &[], &[]).unwrap();
    assert!(res.yaml.contains("acme.orders.v1.Orders/Get"));
    // A single nested file needs the module root.
    let err = import_proto_path_with_includes(&orders, &[], &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("--proto-include"), "{err}");
    let res = import_proto_path_with_includes(&orders, std::slice::from_ref(&root), &[]).unwrap();
    assert!(res.yaml.contains("\"units\": \"1\""), "{}", res.yaml);
    let env = HashMap::from([(
        "GRPC_TARGET".to_string(),
        "http://a.example.com".to_string(),
    )]);
    let spec = config::validate_str_with_env(&res.yaml, &env, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let cfg = spec.grpc.unwrap();
    assert!(load_descriptor_pool_from_proto_files(&cfg.proto_files, &cfg.include_paths).is_ok());
}

#[test]
fn directories_and_errors() {
    let dir = Dir::new("dir");
    assert!(matches!(
        import_proto_path_with_includes(&dir.0, &[], &[]),
        Err(ProtoImportError::NoFiles(_))
    ));
    std::fs::write(
        dir.0.join("types.proto"),
        "syntax = \"proto3\"; package d; message M {}",
    )
    .unwrap();
    assert!(matches!(
        import_proto_path_with_includes(&dir.0, &[], &[]),
        Err(ProtoImportError::NoServices)
    ));
    std::fs::write(
        dir.0.join("svc.proto"),
        "syntax = \"proto3\"; package d; import \"types.proto\"; service S { rpc A (M) returns (M); }",
    )
    .unwrap();
    let res = import_proto_path_with_includes(&dir.0, &[], &[]).unwrap();
    assert!(res.yaml.contains("method: \"d.S/A\""));
    std::fs::write(dir.0.join("bad.proto"), "nonsense").unwrap();
    assert!(matches!(
        import_proto_path_with_includes(&dir.0, &[], &[]),
        Err(ProtoImportError::Protocol(_))
    ));
    assert!(matches!(
        import_proto_path_with_includes(&dir.0.join("missing"), &[], &[]),
        Err(ProtoImportError::Io { .. })
    ));
}
