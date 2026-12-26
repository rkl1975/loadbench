use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use http::Uri;
use prost::Message as ProstMessage;
use prost_reflect::prost_types::{FileDescriptorProto, FileDescriptorSet};
use prost_reflect::{DescriptorPool, MethodDescriptor};
use protox::file::{File, FileResolver, GoogleFileResolver};

use super::client::DynamicGrpcClient;
use crate::protocols::{ProtocolConnector, ProtocolError};

/// Maximum bytes read per `.proto` file when compiling from `cap_std` handles (16 MiB).
const MAX_CAP_PROTO_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized `FileDescriptorSet` file size read from disk (16 MiB).
pub const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024 * 1024;

/// Compile `.proto` files on disk into a [`DescriptorPool`] using `protox` (zero `protoc` binary).
pub fn load_descriptor_pool_from_proto_files<P1: AsRef<Path>, P2: AsRef<Path>>(
    files: &[P1],
    includes: &[P2],
) -> Result<DescriptorPool, ProtocolError> {
    let mut effective_includes: Vec<PathBuf> =
        includes.iter().map(|p| p.as_ref().to_path_buf()).collect();
    if effective_includes.is_empty() {
        let mut seen = HashSet::new();
        for file in files {
            let dir = file
                .as_ref()
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            if seen.insert(dir.clone()) {
                effective_includes.push(dir);
            }
        }
        if effective_includes.is_empty() {
            effective_includes.push(PathBuf::from("."));
        }
    }

    let mut compiler = protox::Compiler::new(&effective_includes)
        .map_err(|e| ProtocolError::Proto(format!("failed to initialize protox compiler: {e}")))?;
    compiler.include_imports(true);
    compiler.include_source_info(false);
    compiler
        .open_files(files)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile .proto files: {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// Compile `.proto` files into a [`DescriptorPool`] using a custom [`protox::file::FileResolver`].
pub fn load_descriptor_pool_with_resolver<R, P>(
    resolver: R,
    files: &[P],
) -> Result<DescriptorPool, ProtocolError>
where
    R: FileResolver + 'static,
    P: AsRef<Path>,
{
    let mut compiler = protox::Compiler::with_file_resolver(resolver);
    compiler.include_imports(true);
    compiler.include_source_info(false);
    compiler
        .open_files(files)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile .proto files: {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// [`protox::file::FileResolver`] backed strictly by pre-opened `cap_std::fs` handles (zero `std::fs` I/O).
pub struct CapStdFileResolver {
    preloaded: HashMap<String, String>,
    include_dirs: Vec<cap_std::fs::Dir>,
    max_file_bytes: usize,
    fallback: GoogleFileResolver,
}

impl CapStdFileResolver {
    /// Build a [`CapStdFileResolver`] by reading pre-opened `files` (capped at 16 MiB each)
    /// and cloning `include_dirs` handles for import lookup.
    pub fn new(
        files: &[(&str, cap_std::fs::File)],
        include_dirs: &[cap_std::fs::Dir],
    ) -> Result<Self, ProtocolError> {
        let mut preloaded = HashMap::with_capacity(files.len());
        for (raw_name, file) in files {
            let norm = normalize_cap_proto_name(raw_name)?;
            let contents = read_cap_file_bounded(&norm, file, MAX_CAP_PROTO_BYTES)?;
            preloaded.insert(norm, contents);
        }

        let mut dirs = Vec::with_capacity(include_dirs.len());
        for dir in include_dirs {
            dirs.push(dir.try_clone().map_err(ProtocolError::Io)?);
        }

        Ok(Self::from_preloaded_sources(
            preloaded,
            dirs,
            MAX_CAP_PROTO_BYTES,
        ))
    }

    pub(super) fn from_preloaded_sources(
        preloaded: HashMap<String, String>,
        include_dirs: Vec<cap_std::fs::Dir>,
        max_file_bytes: usize,
    ) -> Self {
        Self {
            preloaded,
            include_dirs,
            max_file_bytes,
            fallback: GoogleFileResolver::new(),
        }
    }
}

impl FileResolver for CapStdFileResolver {
    fn resolve_path(&self, path: &Path) -> Option<String> {
        let raw = path.to_string_lossy();
        let norm = normalize_cap_proto_name(&raw).ok()?;
        if self.preloaded.contains_key(&norm) {
            Some(norm)
        } else {
            None
        }
    }

    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        if let Some(source) = self.preloaded.get(name) {
            return File::from_source(name, source);
        }

        if let Ok(rel_name) = normalize_cap_proto_name(name) {
            if let Some(source) = self.preloaded.get(&rel_name) {
                return File::from_source(name, source);
            }
            for dir in &self.include_dirs {
                let meta = match dir.metadata(&rel_name) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(protox::Error::new(format!(
                            "failed to inspect '{name}' via cap_std: {e}"
                        )));
                    }
                };
                if !meta.is_file() {
                    return Err(protox::Error::new(format!(
                        "proto path '{name}' is not a regular file"
                    )));
                }
                let file = dir.open(&rel_name).map_err(|e| {
                    protox::Error::new(format!("failed to read '{name}' via cap_std: {e}"))
                })?;
                let contents = read_cap_file_bounded(&rel_name, &file, self.max_file_bytes)
                    .map_err(|e| {
                        protox::Error::new(format!("failed to read '{name}' via cap_std: {e}"))
                    })?;
                return File::from_source(name, &contents);
            }
        }

        self.fallback.open_file(name)
    }
}

/// Compile `.proto` files into a [`DescriptorPool`] strictly from `cap_std` file/dir handles
/// (zero `std::fs` path access).
pub fn load_descriptor_pool_from_cap_handles(
    files: &[(&str, cap_std::fs::File)],
    include_dirs: &[cap_std::fs::Dir],
) -> Result<DescriptorPool, ProtocolError> {
    let mut normalized_names = Vec::with_capacity(files.len());
    for (raw_name, _) in files {
        normalized_names.push(normalize_cap_proto_name(raw_name)?);
    }
    let resolver = CapStdFileResolver::new(files, include_dirs)?;
    load_descriptor_pool_with_resolver(resolver, &normalized_names)
}

fn normalize_cap_proto_name(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::Proto(
            "proto path must not be empty".to_string(),
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| ProtocolError::Proto(format!("non-UTF-8 proto path '{raw}'")))?;
                parts.push(s_str);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ProtocolError::Proto(format!(
                    "disallowed path component in proto path '{raw}'"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(ProtocolError::Proto(format!("invalid proto path '{raw}'")));
    }
    Ok(parts.join("/"))
}

fn read_cap_file_bounded(
    name: &str,
    file: &cap_std::fs::File,
    max_bytes: usize,
) -> Result<String, ProtocolError> {
    let meta = file.metadata().map_err(ProtocolError::Io)?;
    if !meta.is_file() {
        return Err(ProtocolError::Proto(format!(
            "proto path '{name}' is not a regular file"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(ProtocolError::Proto(format!(
            "proto file '{name}' exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let mut buf = Vec::new();
    let mut handle = file.try_clone().map_err(ProtocolError::Io)?;
    handle
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(ProtocolError::Io)?;
    if buf.len() > max_bytes {
        return Err(ProtocolError::Proto(format!(
            "proto file '{name}' exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| ProtocolError::Proto(format!("proto file '{name}' is not valid UTF-8: {e}")))
}

struct InMemoryFileResolver {
    files: HashMap<String, String>,
    fallback: GoogleFileResolver,
}

impl FileResolver for InMemoryFileResolver {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        if let Some(source) = self.files.get(name) {
            return File::from_source(name, source);
        }
        self.fallback.open_file(name)
    }
}

/// Compile an in-memory `.proto` source string into a [`DescriptorPool`] using `protox`.
pub fn load_descriptor_pool_from_proto_source(
    file_name: &str,
    source: &str,
) -> Result<DescriptorPool, ProtocolError> {
    let mut files = HashMap::new();
    files.insert(file_name.to_owned(), source.to_owned());
    let resolver = InMemoryFileResolver {
        files,
        fallback: GoogleFileResolver::new(),
    };
    let mut compiler = protox::Compiler::with_file_resolver(resolver);
    compiler.include_source_info(false);
    compiler
        .open_file(file_name)
        .map_err(|e| ProtocolError::Proto(format!("failed to compile '{file_name}': {e}")))?;
    let fds = compiler.file_descriptor_set();
    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtocolError::Proto(format!("invalid descriptor set: {e}")))
}

/// Read a serialized `FileDescriptorSet` file from disk, enforcing [`MAX_DESCRIPTOR_BYTES`].
pub fn read_descriptor_set_file(path: impl AsRef<Path>) -> Result<Vec<u8>, ProtocolError> {
    let path = path.as_ref();
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_DESCRIPTOR_BYTES as u64 {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' exceeds maximum allowed size ({MAX_DESCRIPTOR_BYTES} bytes)",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take((MAX_DESCRIPTOR_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_DESCRIPTOR_BYTES {
        return Err(ProtocolError::Proto(format!(
            "descriptor_set '{}' exceeds maximum allowed size ({MAX_DESCRIPTOR_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Decode a serialized `FileDescriptorSet` protobuf payload into a [`DescriptorPool`].
pub fn load_descriptor_pool_from_bytes(bytes: &[u8]) -> Result<DescriptorPool, ProtocolError> {
    DescriptorPool::decode(bytes)
        .map_err(|e| ProtocolError::Proto(format!("failed to decode FileDescriptorSet: {e}")))
}

/// Encode a [`DescriptorPool`] as serialized `FileDescriptorSet` protobuf bytes.
#[must_use]
pub fn encode_descriptor_pool(pool: &DescriptorPool) -> Vec<u8> {
    pool.encode_to_vec()
}

/// Merge several serialized `FileDescriptorSet`s (e.g. reflected from different targets) into one.
///
/// Identical files are deduplicated; the same file name with different contents is an error.
pub fn merge_descriptor_sets<B: AsRef<[u8]>>(sets: &[B]) -> Result<Vec<u8>, ProtocolError> {
    // `DescriptorPool` silently keeps the first file of a given name, so compare explicitly.
    let mut by_name: HashMap<String, FileDescriptorProto> = HashMap::new();
    for set in sets {
        let decoded = FileDescriptorSet::decode(set.as_ref())
            .map_err(|e| ProtocolError::Proto(format!("invalid FileDescriptorSet: {e}")))?;
        for file in decoded.file {
            let name = file.name().to_string();
            match by_name.get(&name) {
                Some(existing) if *existing != file => {
                    return Err(ProtocolError::Proto(format!(
                        "conflicting gRPC descriptors across targets: '{name}' differs"
                    )));
                }
                Some(_) => {}
                None => {
                    by_name.insert(name, file);
                }
            }
        }
    }
    let file = topo_sort_descriptors(by_name.into_values().collect());
    let pool = DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file })
        .map_err(|e| ProtocolError::Proto(format!("invalid merged descriptor set: {e}")))?;
    Ok(encode_descriptor_pool(&pool))
}

/// Resolve a `Spec`'s [`GrpcSpecConfig`](crate::config::GrpcSpecConfig) once into serialized
/// `FileDescriptorSet` bytes (supporting `descriptor_set`, `proto_files`+`include_paths`,
/// and `reflection: true`).
pub async fn resolve_grpc_descriptor_bytes(
    grpc_cfg: &crate::config::GrpcSpecConfig,
    connector: Arc<ProtocolConnector>,
    target_uri: &Uri,
) -> Result<Vec<u8>, ProtocolError> {
    let pool = if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
        let bytes = read_descriptor_set_file(desc_path)?;
        load_descriptor_pool_from_bytes(&bytes)?
    } else if !grpc_cfg.proto_files.is_empty() {
        load_descriptor_pool_from_proto_files(&grpc_cfg.proto_files, &grpc_cfg.include_paths)?
    } else if grpc_cfg.reflection {
        let client =
            DynamicGrpcClient::connect_with_reflection(connector, target_uri, &[], 0).await?;
        client.descriptor_pool().clone()
    } else {
        return Err(ProtocolError::Proto(
            "grpc configuration must specify 'proto_files', 'descriptor_set', or 'reflection: true'"
                .to_string(),
        ));
    };
    Ok(encode_descriptor_pool(&pool))
}

/// Resolve a gRPC method inside `pool` by `"package.Service/Method"`, `"/package.Service/Method"`,
/// or `"package.Service.Method"`.
pub fn resolve_method_in_pool(
    pool: &DescriptorPool,
    method: &str,
) -> Result<MethodDescriptor, ProtocolError> {
    let trimmed = method.trim_start_matches('/');
    let (service_name, method_name) = if let Some((svc, m)) = trimmed.split_once('/') {
        (svc, m)
    } else if let Some((svc, m)) = trimmed.rsplit_once('.') {
        (svc, m)
    } else {
        return Err(ProtocolError::Proto(format!(
            "invalid gRPC method identifier '{method}'; expected 'package.Service/Method'"
        )));
    };

    let service = pool.get_service_by_name(service_name).ok_or_else(|| {
        ProtocolError::Proto(format!(
            "gRPC service '{service_name}' not found in descriptors"
        ))
    })?;
    service
        .methods()
        .find(|m| m.name() == method_name)
        .ok_or_else(|| {
            ProtocolError::Proto(format!(
                "gRPC method '{method_name}' not found on service '{service_name}'"
            ))
        })
}

pub(super) fn topo_sort_descriptors(files: Vec<FileDescriptorProto>) -> Vec<FileDescriptorProto> {
    fn visit(
        name: &str,
        by_name: &mut HashMap<String, FileDescriptorProto>,
        visiting: &mut HashSet<String>,
        out: &mut Vec<FileDescriptorProto>,
    ) {
        if !visiting.insert(name.to_owned()) {
            return;
        }
        let deps = by_name
            .get(name)
            .map(|f| f.dependency.clone())
            .unwrap_or_default();
        for dep in deps {
            if by_name.contains_key(&dep) {
                visit(&dep, by_name, visiting, out);
            }
        }
        if let Some(fdp) = by_name.remove(name) {
            out.push(fdp);
        }
    }

    let names: Vec<String> = files
        .iter()
        .map(|f| f.name.clone().unwrap_or_default())
        .collect();
    let mut by_name: HashMap<String, FileDescriptorProto> = files
        .into_iter()
        .map(|f| (f.name.clone().unwrap_or_default(), f))
        .collect();
    let mut visiting = HashSet::new();
    let mut out = Vec::with_capacity(by_name.len());
    for name in names {
        if by_name.contains_key(&name) {
            visit(&name, &mut by_name, &mut visiting, &mut out);
        }
    }
    out
}
