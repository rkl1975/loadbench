//! Canonical import-name compilation of `.proto` files through [`CapDir`] (ADR-0022).

use std::collections::{HashMap, HashSet};
use std::path::Component;

use prost_reflect::DescriptorPool;

use super::descriptors::{CapStdFileResolver, load_descriptor_pool_with_resolver};
use crate::protocols::ProtocolError;
use crate::safety::cap_fs::{CapDir, PathPolicy, validate_relative_path};

/// Compile `.proto` files strictly through `cap_dir` using canonical import names stripped
/// against the longest matching effective include root (ADR-0022).
///
/// Explicit `proto_files` are preloaded under their canonical names. Transitive imports resolve
/// against `include_dirs` in effective order (first matching root wins), with `GoogleFileResolver`
/// retained for well-known types.
// allow-public-api: consumed by loadbench-cluster strict gRPC preflight (#403)
pub fn load_descriptor_pool_from_cap_dir(
    cap_dir: &CapDir,
    proto_files: &[String],
    include_paths: &[String],
    policy: PathPolicy,
    max_file_bytes: usize,
) -> Result<DescriptorPool, ProtocolError> {
    if proto_files.is_empty() {
        return Err(ProtocolError::Proto(
            "grpc.proto_files must not be empty".to_string(),
        ));
    }

    let mut logical_protos = Vec::with_capacity(proto_files.len());
    for raw in proto_files {
        logical_protos.push((raw.as_str(), validate_to_logical(raw, policy)?));
    }

    let effective_includes: Vec<String> = if !include_paths.is_empty() {
        let mut out = Vec::with_capacity(include_paths.len());
        for raw in include_paths {
            out.push(validate_to_logical(raw, policy)?);
        }
        out
    } else {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (_, logical) in &logical_protos {
            let parent = match logical.rsplit_once('/') {
                Some((dir, _)) => dir.to_string(),
                None if policy.allow_cur_dir => ".".to_string(),
                None => {
                    return Err(ProtocolError::Proto(format!(
                        "proto file '{logical}' has no parent asset directory; specify include_paths"
                    )));
                }
            };
            if seen.insert(parent.clone()) {
                out.push(parent);
            }
        }
        out
    };

    let mut canonical_names = Vec::with_capacity(logical_protos.len());
    let mut seen_canonical = HashSet::new();
    let mut preloaded = HashMap::with_capacity(logical_protos.len());

    for (raw, logical) in &logical_protos {
        let canonical = strip_longest_include_root(logical, &effective_includes, policy)?;
        if !seen_canonical.insert(canonical.clone()) {
            return Err(ProtocolError::Proto(format!(
                "duplicate canonical proto import name '{canonical}' across explicit proto_files"
            )));
        }
        let source = cap_dir
            .read_to_string_capped(raw, policy, max_file_bytes)
            .map_err(|e| ProtocolError::Proto(format!("failed to read proto '{raw}': {e}")))?;
        preloaded.insert(canonical.clone(), source);
        canonical_names.push(canonical);
    }

    let mut include_dirs = Vec::with_capacity(effective_includes.len());
    for root in &effective_includes {
        let dir = cap_dir.open_dir(root, policy).map_err(|e| {
            ProtocolError::Proto(format!("failed to open include root '{root}': {e}"))
        })?;
        include_dirs.push(dir);
    }

    let resolver =
        CapStdFileResolver::from_preloaded_sources(preloaded, include_dirs, max_file_bytes);
    load_descriptor_pool_with_resolver(resolver, &canonical_names)
}

fn validate_to_logical(raw: &str, policy: PathPolicy) -> Result<String, ProtocolError> {
    let rel = validate_relative_path(raw, policy)
        .map_err(|e| ProtocolError::Proto(format!("invalid proto path '{raw}': {e}")))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let s = s
                    .to_str()
                    .ok_or_else(|| ProtocolError::Proto(format!("non-UTF-8 proto path '{raw}'")))?;
                parts.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ProtocolError::Proto(format!(
                    "disallowed path component in proto path '{raw}'"
                )));
            }
        }
    }
    if parts.is_empty() {
        if policy.allow_cur_dir {
            return Ok(".".to_string());
        }
        return Err(ProtocolError::Proto(format!("invalid proto path '{raw}'")));
    }
    Ok(parts.join("/"))
}

fn strip_longest_include_root(
    logical_proto: &str,
    effective_includes: &[String],
    policy: PathPolicy,
) -> Result<String, ProtocolError> {
    let mut best: Option<&str> = None;
    let mut best_len: usize = 0;

    for root in effective_includes {
        if root == "." && policy.allow_cur_dir {
            if best.is_none() {
                best = Some(logical_proto);
                best_len = 0;
            }
            continue;
        }
        let Some(rest) = logical_proto.strip_prefix(root.as_str()) else {
            continue;
        };
        let Some(canonical) = rest.strip_prefix('/') else {
            continue;
        };
        if canonical.is_empty() {
            continue;
        }
        if best.is_none() || root.len() > best_len {
            best = Some(canonical);
            best_len = root.len();
        }
    }

    best.map(str::to_owned).ok_or_else(|| {
        ProtocolError::Proto(format!(
            "proto file '{logical_proto}' is not inside any effective include root"
        ))
    })
}

#[cfg(test)]
#[path = "cap_descriptors_tests.rs"]
mod tests;
