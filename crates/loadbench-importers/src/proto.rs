//! `.proto` importer: one `kind: grpc` step per RPC, with sample payloads synthesized from
//! `MessageDescriptor` fields.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use prost_reflect::{Kind, MessageDescriptor, MethodDescriptor};
use serde_json::{Map, Value, json};
use thiserror::Error;

use super::common::{
    collect_env_vars, rewrite_secret_header, rewrite_secret_json, unique_name, write_default_phases,
};
use super::curl::{write_yaml_value, yaml_quote};
use loadbench_core::protocols::{ProtocolError, load_descriptor_pool_from_proto_files};

/// Maximum RPCs scaffolded from one import.
pub const MAX_SCAFFOLDED_RPCS: usize = 100;
/// Maximum `.proto` files read from a directory.
pub const MAX_PROTO_FILES: usize = 256;
/// Received-message cap written on scaffolded server-streaming steps.
const DEFAULT_MAX_MESSAGES: usize = 10;
const SAMPLE_DEPTH: usize = 4;
const MAX_SAMPLE_NODES: usize = 2_000;

/// Errors returned when importing `.proto` definitions.
#[derive(Debug, Error)]
pub enum ProtoImportError {
    #[error("failed to read '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no .proto files found in '{0}'")]
    NoFiles(String),
    #[error("more than {MAX_PROTO_FILES} .proto files in '{0}'")]
    TooManyFiles(String),
    #[error("no gRPC services found in the .proto definitions")]
    NoServices,
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

/// Result of importing `.proto` definitions into a `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoImportResult {
    /// Generated `loadbench.yaml` content.
    pub yaml: String,
    /// Deduplicated list of environment variable names referenced via `${ENV_VAR}`.
    pub required_env_vars: Vec<String>,
}

/// Import a `.proto` file, or every `.proto` file directly inside a directory.
///
/// The target is `${GRPC_TARGET}`; `headers` become per-step metadata with secrets rewritten.
pub fn import_proto_path(
    path: &Path,
    headers: &[(String, String)],
) -> Result<ProtoImportResult, ProtoImportError> {
    import_proto_path_with_includes(path, &[], headers)
}

/// [`import_proto_path`] with extra import roots (e.g. a buf module root or a vendored
/// `googleapis` checkout), searched before the input's own directory.
pub fn import_proto_path_with_includes(
    path: &Path,
    extra_includes: &[PathBuf],
    headers: &[(String, String)],
) -> Result<ProtoImportResult, ProtoImportError> {
    let (files, own_include) = proto_files(path)?;
    let mut includes: Vec<PathBuf> = extra_includes.to_vec();
    if !includes.contains(&own_include) {
        includes.push(own_include);
    }
    let pool = load_descriptor_pool_from_proto_files(&files, &includes).map_err(|err| {
        let message = err.to_string();
        if message.contains("not found") || message.contains("import") {
            ProtoImportError::Protocol(ProtocolError::Proto(format!(
                "{message} (add the directory that contains the imported file with --proto-include)"
            )))
        } else {
            ProtoImportError::Protocol(err)
        }
    })?;

    let mut env_vars = BTreeSet::from(["GRPC_TARGET".to_string()]);
    let metadata: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            let mut value = value.clone();
            rewrite_secret_header(name, &mut value, &mut env_vars);
            collect_env_vars(&value, &mut env_vars);
            (name.to_ascii_lowercase(), value)
        })
        .collect();

    let methods: Vec<MethodDescriptor> = pool
        .services()
        .flat_map(|service| service.methods().collect::<Vec<_>>())
        .collect();
    if methods.is_empty() {
        return Err(ProtoImportError::NoServices);
    }

    let mut out = String::new();
    if methods.len() > MAX_SCAFFOLDED_RPCS {
        let _ = writeln!(
            out,
            "# {} of {} RPCs omitted",
            methods.len() - MAX_SCAFFOLDED_RPCS,
            methods.len()
        );
    }
    let _ = writeln!(out, "version: \"1\"");
    let _ = writeln!(out, "kind: \"grpc\"");
    let _ = writeln!(out, "target: \"${{GRPC_TARGET}}\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "grpc:");
    let _ = writeln!(out, "  proto_files:");
    for file in &files {
        let _ = writeln!(out, "    - {}", yaml_quote(&file.to_string_lossy()));
    }
    let _ = writeln!(out, "  include_paths:");
    for include in &includes {
        let _ = writeln!(out, "    - {}", yaml_quote(&include.to_string_lossy()));
    }
    let _ = writeln!(out);
    write_default_phases(&mut out);
    let _ = writeln!(out, "scenarios:");
    let _ = writeln!(out, "  - name: \"imported_proto\"");
    let _ = writeln!(out, "    steps:");
    let mut used = BTreeSet::new();
    for method in methods.iter().take(MAX_SCAFFOLDED_RPCS) {
        write_rpc(&mut out, method, &metadata, &mut used, &mut env_vars);
    }
    Ok(ProtoImportResult {
        yaml: out,
        required_env_vars: env_vars.into_iter().collect(),
    })
}

fn proto_files(path: &Path) -> Result<(Vec<PathBuf>, PathBuf), ProtoImportError> {
    let io = |source| ProtoImportError::Io {
        path: path.display().to_string(),
        source,
    };
    if std::fs::metadata(path).map_err(io)?.is_dir() {
        // The directory is the import root, as in a buf module.
        let mut files = Vec::new();
        collect_protos(path, 0, &mut files).map_err(io)?;
        if files.len() > MAX_PROTO_FILES {
            return Err(ProtoImportError::TooManyFiles(path.display().to_string()));
        }
        if files.is_empty() {
            return Err(ProtoImportError::NoFiles(path.display().to_string()));
        }
        files.sort();
        return Ok((files, path.to_path_buf()));
    }
    let include = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Ok((vec![path.to_path_buf()], include))
}

/// Recursively collect `.proto` files, skipping symbolic links and hidden directories.
fn collect_protos(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > 16 || out.len() > MAX_PROTO_FILES {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        let hidden = entry.file_name().to_string_lossy().starts_with('.');
        if kind.is_dir() && !hidden {
            collect_protos(&path, depth + 1, out)?;
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "proto") {
            out.push(path);
        }
    }
    Ok(())
}

fn write_rpc(
    out: &mut String,
    method: &MethodDescriptor,
    metadata: &[(String, String)],
    used: &mut BTreeSet<String>,
    env_vars: &mut BTreeSet<String>,
) {
    let mut budget = MAX_SAMPLE_NODES;
    let mut sample = sample_message(&method.input(), SAMPLE_DEPTH, &mut budget);
    rewrite_secret_json(&mut sample, env_vars);
    let name = unique_name(method.name(), "rpc", used);
    let _ = writeln!(out, "      - name: {}", yaml_quote(&name));
    let _ = writeln!(out, "        grpc:");
    let full = format!("{}/{}", method.parent_service().full_name(), method.name());
    let _ = writeln!(out, "          method: {}", yaml_quote(&full));
    if !metadata.is_empty() {
        let _ = writeln!(out, "          metadata:");
        for (k, v) in metadata {
            let _ = writeln!(out, "            {}: {}", yaml_quote(k), yaml_quote(v));
        }
    }
    let mode = match (method.is_client_streaming(), method.is_server_streaming()) {
        (false, false) => None,
        (false, true) => Some("server_streaming"),
        (true, false) => Some("client_streaming"),
        (true, true) => Some("bidi_streaming"),
    };
    if let Some(mode) = mode {
        let _ = writeln!(out, "          mode: {mode}");
    }
    if method.is_client_streaming() {
        let _ = writeln!(out, "          messages:");
        write_yaml_value(out, &json!([sample]), 12);
    } else {
        let _ = writeln!(out, "          json:");
        write_yaml_value(out, &sample, 12);
    }
    if method.is_server_streaming() {
        let _ = writeln!(out, "          max_messages: {DEFAULT_MAX_MESSAGES}");
    }
    let _ = writeln!(out, "        checks:");
    let _ = writeln!(out, "          - grpc_status: 0");
}

/// Synthesize a proto3-JSON sample with one value per field (first member of each `oneof`).
fn sample_message(desc: &MessageDescriptor, depth: usize, budget: &mut usize) -> Value {
    if let Some(value) = well_known_sample(desc.full_name()) {
        return value;
    }
    let mut out = Map::new();
    let mut seen_oneofs = BTreeSet::new();
    for field in desc.fields() {
        if let Some(oneof) = field.containing_oneof()
            && !seen_oneofs.insert(oneof.name().to_string())
        {
            continue;
        }
        if field.is_map() {
            continue;
        }
        // Bound total output: messages with many self-referencing fields fan out exponentially.
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let value = match field.kind() {
            Kind::Message(inner) => {
                // `Any` needs a concrete type URL, which a generic sample cannot supply.
                if depth == 0 || inner.full_name() == "google.protobuf.Any" {
                    continue;
                }
                sample_message(&inner, depth - 1, budget)
            }
            Kind::Enum(e) => json!(e.default_value().name()),
            Kind::Double | Kind::Float => json!(1.0),
            Kind::Int32 | Kind::Uint32 | Kind::Sint32 | Kind::Fixed32 | Kind::Sfixed32 => json!(1),
            // Proto3 JSON encodes 64-bit integers as strings.
            Kind::Int64 | Kind::Uint64 | Kind::Sint64 | Kind::Fixed64 | Kind::Sfixed64 => {
                json!("1")
            }
            Kind::Bool => json!(true),
            Kind::String => json!("sample"),
            Kind::Bytes => json!("c2FtcGxl"),
        };
        let value = if field.is_list() {
            json!([value])
        } else {
            value
        };
        out.insert(field.json_name().to_string(), value);
    }
    Value::Object(out)
}

fn well_known_sample(full_name: &str) -> Option<Value> {
    Some(match full_name.strip_prefix("google.protobuf.")? {
        "Timestamp" => json!("2026-01-01T00:00:00Z"),
        "Duration" => json!("1s"),
        "FieldMask" => json!(""),
        "Struct" | "Empty" => json!({}),
        "ListValue" => json!([]),
        "Value" | "StringValue" => json!("sample"),
        "BoolValue" => json!(true),
        "BytesValue" => json!("c2FtcGxl"),
        "Int64Value" | "UInt64Value" => json!("1"),
        "Int32Value" | "UInt32Value" => json!(1),
        "DoubleValue" | "FloatValue" => json!(1.0),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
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
            ("Authorization".to_string(), "Bearer live-tok-1".to_string()),
            ("x-team".to_string(), "core".to_string()),
        ];
        let res = import_proto_path(&file, &headers).unwrap();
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
        let pool =
            load_descriptor_pool_from_proto_files(&cfg.proto_files, &cfg.include_paths).unwrap();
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
        let res = import_proto_path(&dir.0.join("wide.proto"), &[]).unwrap();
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
        let res = import_proto_path(&root, &[]).unwrap();
        assert!(res.yaml.contains("acme.orders.v1.Orders/Get"));
        // A single nested file needs the module root.
        let err = import_proto_path(&orders, &[]).unwrap_err().to_string();
        assert!(err.contains("--proto-include"), "{err}");
        let res =
            import_proto_path_with_includes(&orders, std::slice::from_ref(&root), &[]).unwrap();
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
        assert!(
            load_descriptor_pool_from_proto_files(&cfg.proto_files, &cfg.include_paths).is_ok()
        );
    }

    #[test]
    fn directories_and_errors() {
        let dir = Dir::new("dir");
        assert!(matches!(
            import_proto_path(&dir.0, &[]),
            Err(ProtoImportError::NoFiles(_))
        ));
        std::fs::write(
            dir.0.join("types.proto"),
            "syntax = \"proto3\"; package d; message M {}",
        )
        .unwrap();
        assert!(matches!(
            import_proto_path(&dir.0, &[]),
            Err(ProtoImportError::NoServices)
        ));
        std::fs::write(
            dir.0.join("svc.proto"),
            "syntax = \"proto3\"; package d; import \"types.proto\"; service S { rpc A (M) returns (M); }",
        )
        .unwrap();
        let res = import_proto_path(&dir.0, &[]).unwrap();
        assert!(res.yaml.contains("method: \"d.S/A\""));
        std::fs::write(dir.0.join("bad.proto"), "nonsense").unwrap();
        assert!(matches!(
            import_proto_path(&dir.0, &[]),
            Err(ProtoImportError::Protocol(_))
        ));
        assert!(matches!(
            import_proto_path(&dir.0.join("missing"), &[]),
            Err(ProtoImportError::Io { .. })
        ));
    }
}
