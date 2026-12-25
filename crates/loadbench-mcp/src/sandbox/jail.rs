//! `cap-std` workspace jail, `--env-allow` environment isolation, and jailed resource loaders.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File as CapFile};
#[cfg(feature = "protocols")]
use loadbench_core::config::spec_requires_grpc;
use loadbench_core::config::{EnvLookup, Spec};
use loadbench_core::feeders::{
    Feeder, FeederError, FeederOptions, ObjectStoreAuthOptions, is_remote_uri,
};
use loadbench_core::safety::{Redactor, ssrf_policy_from_effective};
use loadbench_core::transport::{AwsCredentialProviderOptions, DnsMode, DnsResolver};

use super::{McpSandbox, SandboxError};

const REMOTE_URI_SCHEMES: &[&str] = &[
    "s3://", "gs://", "az://", "abfs://", "abfss://", "http://", "https://", "file://", "ftp://",
];

/// Maximum number of bytes read by [`WorkspaceJail::read_to_string`] (16 MiB).
pub const MAX_JAILED_READ_BYTES: usize = 16 * 1024 * 1024;

/// Allowlist-enforcing [`EnvLookup`] that never inherits ambient cloud credentials
/// (`AWS_*`, `GCP_*`, `AZURE_*`, or any other variable) unless explicitly listed in `--env-allow`.
#[derive(Debug, Clone)]
pub struct SandboxEnv {
    allowlist: BTreeSet<String>,
    override_vars: Option<BTreeMap<String, String>>,
}

impl SandboxEnv {
    /// Create a [`SandboxEnv`] backed by the process environment, filtered strictly by `allowlist`.
    #[must_use]
    pub fn from_process(allowlist: BTreeSet<String>) -> Self {
        Self {
            allowlist,
            override_vars: None,
        }
    }

    /// Create a [`SandboxEnv`] backed by an explicit map (for deterministic unit tests),
    /// filtered strictly by `allowlist`.
    #[must_use]
    // allow-public-api: used by fuzz_mcp_sandbox, integration tests, and loadbench-scripting tests
    pub fn from_map(allowlist: BTreeSet<String>, vars: BTreeMap<String, String>) -> Self {
        Self {
            allowlist,
            override_vars: Some(vars),
        }
    }

    /// Return the configured allowlist.
    #[must_use]
    pub fn allowlist(&self) -> &BTreeSet<String> {
        &self.allowlist
    }

    /// Build a [`Redactor`] seeded with allowlisted secrets (and ambient process secrets
    /// for defense-in-depth scrubbing of any error strings).
    #[must_use]
    pub fn build_redactor(&self) -> Redactor {
        let redactor = Redactor::new();
        if let Some(vars) = &self.override_vars {
            redactor.add_env_secrets(vars.iter().map(|(k, v)| (k.clone(), v.clone())));
        } else {
            redactor.add_env_secrets(std::env::vars());
        }
        redactor
    }

    /// Return an allowlist-filtered [`loadbench_core::transport::aws_credentials::EnvLookup`]
    /// backed by this sandbox environment (un-allowlisted process variables return `None`).
    #[must_use]
    pub fn env_lookup(&self) -> loadbench_core::transport::aws_credentials::EnvLookup {
        let env = self.clone();
        Arc::new(move |name| <Self as EnvLookup>::get(&env, name))
    }
}

impl EnvLookup for SandboxEnv {
    fn get(&self, name: &str) -> Option<String> {
        if !self.allowlist.contains(name) {
            return None;
        }
        match &self.override_vars {
            Some(vars) => vars.get(name).cloned(),
            None => std::env::var(name).ok(),
        }
    }
}

/// Symlink-safe workspace jail backed by `cap_std::fs::Dir`.
#[derive(Clone)]
pub struct WorkspaceJail {
    root: PathBuf,
    dir: Arc<Dir>,
}

impl std::fmt::Debug for WorkspaceJail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceJail")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl WorkspaceJail {
    /// Open `root` as a `cap-std` directory capability handle.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let root_path = root.as_ref().to_path_buf();
        let dir = Dir::open_ambient_dir(&root_path, ambient_authority()).map_err(|source| {
            SandboxError::WorkspaceOpen {
                path: root_path.display().to_string(),
                source,
            }
        })?;
        Ok(Self {
            root: root_path,
            dir: Arc::new(dir),
        })
    }

    /// Configured workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validate that `raw_path` is a relative, non-escaping regular file inside the workspace jail,
    /// and open it via `cap-std` (`Dir::open`) to prevent symlink escapes and TOCTOU races.
    pub fn open_file(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<CapFile, SandboxError> {
        let rel = validate_jail_relative_path(
            raw_path,
            allow_object_store,
            "remote URI cannot be opened as a local workspace file",
        )?;

        let file = self
            .dir
            .open(rel)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("cap-std rejected path under workspace root: {err}"),
            })?;

        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }

        Ok(file)
    }

    /// Verify that `raw_path` is a readable regular file inside the workspace jail.
    pub fn validate_readable(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<(), SandboxError> {
        let _ = self.open_file(raw_path, allow_object_store)?;
        Ok(())
    }

    /// Open a regular file inside the workspace jail via `cap-std` after verifying its byte
    /// length does not exceed `max_bytes` (single open, zero TOCTOU re-open).
    pub fn open_file_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<CapFile, SandboxError> {
        let file = self.open_file(raw_path, allow_object_store)?;
        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        if meta.len() > max_bytes as u64 {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }
        Ok(file)
    }

    /// Verify that `raw_path` is a readable regular file inside the workspace jail whose
    /// byte length does not exceed `max_bytes`.
    pub fn validate_readable_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<(), SandboxError> {
        let _ = self.open_file_capped(raw_path, allow_object_store, max_bytes)?;
        Ok(())
    }

    /// Validate that `raw_path` is a relative, non-escaping directory inside the workspace jail,
    /// and open it via `cap-std` (`Dir::open_dir`) to prevent symlink escapes and TOCTOU races.
    pub fn open_dir(&self, raw_path: &str, allow_object_store: bool) -> Result<Dir, SandboxError> {
        let rel = validate_jail_relative_path(
            raw_path,
            allow_object_store,
            "remote URI cannot be opened as a local workspace directory",
        )?;

        if rel.components().all(|c| matches!(c, Component::CurDir)) {
            return self
                .dir
                .try_clone()
                .map_err(|err| SandboxError::PathTraversal {
                    path: raw_path.to_string(),
                    reason: format!("cap-std rejected directory path under workspace root: {err}"),
                });
        }

        self.dir
            .open_dir(rel)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("cap-std rejected directory path under workspace root: {err}"),
            })
    }

    /// Verify that `raw_path` is a readable directory inside the workspace jail.
    pub fn validate_dir_readable(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<(), SandboxError> {
        let _ = self.open_dir(raw_path, allow_object_store)?;
        Ok(())
    }

    /// Read a UTF-8 file inside the workspace jail via `cap-std`, capped at [`MAX_JAILED_READ_BYTES`].
    pub fn read_to_string(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<String, SandboxError> {
        self.read_to_string_capped(raw_path, allow_object_store, MAX_JAILED_READ_BYTES)
    }

    /// Read raw bytes from a regular file inside the workspace jail via `cap-std`, enforcing a
    /// strict `max_bytes` upper bound on both metadata length and bytes read.
    pub fn read_bytes_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<Vec<u8>, SandboxError> {
        let file = self.open_file(raw_path, allow_object_store)?;
        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        if meta.len() > max_bytes as u64 {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }

        let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("failed to read jailed file: {err}"),
            })?;
        if buf.len() > max_bytes {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }

        Ok(buf)
    }

    /// Read a regular UTF-8 file inside the workspace jail via `cap-std`, enforcing a strict
    /// `max_bytes` upper bound on both metadata length and bytes read.
    pub fn read_to_string_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<String, SandboxError> {
        let buf = self.read_bytes_capped(raw_path, allow_object_store, max_bytes)?;
        String::from_utf8(buf).map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("jailed file is not valid UTF-8: {err}"),
        })
    }
}

fn validate_jail_relative_path<'a>(
    raw_path: &'a str,
    allow_object_store: bool,
    remote_reason: &str,
) -> Result<&'a Path, SandboxError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: "path must be non-empty and must not contain NUL bytes".to_string(),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if REMOTE_URI_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        if !allow_object_store {
            return Err(SandboxError::ObjectStoreDisabled(raw_path.to_string()));
        }
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: remote_reason.to_string(),
        });
    }

    let rel = Path::new(trimmed);
    if rel.is_absolute() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: "absolute paths are forbidden outside --workspace-root".to_string(),
        });
    }

    for component in rel.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_string(),
            });
        }
    }

    Ok(rel)
}

impl McpSandbox {
    /// Collect every M9 auth secret file referenced by `spec` (`auth.jwt_assertion.private_key_path`,
    /// `auth.mtls_client_rotation.client_cert` / `client_key`, `auth.aws_sigv4.web_identity_token_file`)
    /// plus `extra_paths`, read each strictly through the [`WorkspaceJail`] (`read_bytes_capped`),
    /// and install them as the runner's only secret-file source so it never calls `std::fs`
    /// (ADR-0015). Always forbids filesystem secret reads, even when no paths are referenced.
    pub fn attach_jailed_secret_files(
        &self,
        spec: &Spec,
        extra_paths: &[String],
        options: &mut loadbench_core::engine::RunnerOptions,
    ) -> Result<(), SandboxError> {
        let mut paths: BTreeSet<String> = extra_paths.iter().cloned().collect();
        if let Some(auth) = &spec.auth {
            if let Some(j) = &auth.jwt_assertion {
                paths.insert(j.private_key_path.clone());
            }
            if let Some(m) = &auth.mtls_client_rotation {
                paths.insert(m.client_cert.clone());
                paths.insert(m.client_key.clone());
            }
            if let Some(a) = &auth.aws_sigv4
                && let Some(p) = &a.web_identity_token_file
            {
                paths.insert(p.clone());
            }
        }
        // Feeder `object_store.credentials_file` (GCP service-account JSON / S3 web-identity
        // token) is read by the feeder through `SecretFileSource`, never `std::fs`.
        for feeder in spec.feeders.values() {
            if let Some(p) = feeder
                .object_store
                .as_ref()
                .and_then(|o| o.credentials_file.as_ref())
            {
                paths.insert(p.clone());
            }
        }
        let mut files = std::collections::BTreeMap::new();
        for path in paths {
            let bytes = self.jail.read_bytes_capped(
                &path,
                false,
                loadbench_core::engine::secret_files::MAX_SECRET_FILE_BYTES as usize,
            )?;
            files.insert(path, bytes);
        }
        let taken = std::mem::take(options);
        *options = taken.with_preloaded_secret_files(files);
        Ok(())
    }

    /// Load a `kind: grpc` (or `kind: mixed` with gRPC steps) spec's `.binpb` `descriptor_set` or `.proto` `proto_files` +
    /// `include_paths` strictly via `WorkspaceJail` (`cap-std`) handles and attach the resulting
    /// `DescriptorPool` to `options.grpc_descriptor_pool` so `ScenarioRunner` never touches `std::fs`.
    #[cfg(feature = "protocols")]
    pub fn attach_jailed_grpc_descriptor_pool(
        &self,
        spec: &Spec,
        options: &mut loadbench_core::engine::RunnerOptions,
    ) -> Result<(), SandboxError> {
        if !spec_requires_grpc(spec) {
            return Ok(());
        }
        let Some(grpc_cfg) = &spec.grpc else {
            return Ok(());
        };

        if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
            let bytes = self.jail.read_bytes_capped(
                desc_path,
                self.config.allow_object_store,
                MAX_JAILED_READ_BYTES,
            )?;
            let pool = loadbench_core::protocols::load_descriptor_pool_from_bytes(&bytes)?;
            options.grpc_descriptor_pool = Some(pool);
            return Ok(());
        }

        if !grpc_cfg.proto_files.is_empty() {
            let mut opened_files = Vec::with_capacity(grpc_cfg.proto_files.len());
            for path in &grpc_cfg.proto_files {
                let file = self.jail.open_file(path, self.config.allow_object_store)?;
                opened_files.push((path.as_str(), file));
            }

            let mut include_dirs = Vec::new();
            if !grpc_cfg.include_paths.is_empty() {
                for inc in &grpc_cfg.include_paths {
                    include_dirs.push(self.jail.open_dir(inc, self.config.allow_object_store)?);
                }
            } else {
                let mut seen_parents = BTreeSet::new();
                for path in &grpc_cfg.proto_files {
                    let parent = Path::new(path.trim())
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .map(|d| d.to_string_lossy().into_owned())
                        .unwrap_or_else(|| ".".to_string());
                    if seen_parents.insert(parent.clone()) {
                        include_dirs.push(
                            self.jail
                                .open_dir(&parent, self.config.allow_object_store)?,
                        );
                    }
                }
            }

            let pool = loadbench_core::protocols::load_descriptor_pool_from_cap_handles(
                &opened_files,
                &include_dirs,
            )?;
            options.grpc_descriptor_pool = Some(pool);
        }

        Ok(())
    }

    /// Validate that an importer input (file or directory) stays inside the workspace jail.
    ///
    /// No MCP tool runs importers today, so importer sources are deliberately *not* spec keys in
    /// `JAILED_PATH_KEYS`; any future `init` tool must call this before reading a path.
    // allow-public-api: used by fuzz_mcp_sandbox and sandbox_jail integration tests
    pub fn validate_importer_path(&self, raw_path: &str) -> Result<(), SandboxError> {
        match self.jail.open_dir(raw_path, false) {
            Ok(_) => Ok(()),
            Err(_) => self.jail.open_file(raw_path, false).map(|_| ()),
        }
    }

    /// Jail a replay log path: it must be a workspace-relative regular file (no absolute paths,
    /// `..` escapes, remote URIs or symlink escapes) no larger than the replay reader's input
    /// cap. Returns the single `cap-std`-opened handle to hand to the replay engine.
    pub fn jail_replay_source(&self, raw_path: &str) -> Result<std::fs::File, SandboxError> {
        let max = usize::try_from(loadbench_importers::replay::DEFAULT_MAX_INPUT_BYTES)
            .unwrap_or(usize::MAX);
        // Hand the engine the single cap-std handle itself: the trace is never re-opened by path,
        // so a symlink swapped in after validation cannot redirect the read outside the jail.
        Ok(self.jail.open_file_capped(raw_path, false, max)?.into_std())
    }

    /// Open all feeders declared in `spec` through the `cap-std` workspace jail (or via
    /// SSRF-pinned `object_store` when `is_remote_uri(&cfg.path)` and `--allow-object-store`
    /// is enabled). Any `object_store.credentials_file` is always preloaded through the jail.
    pub async fn open_jailed_feeders(
        &self,
        spec: &Spec,
    ) -> Result<Vec<(String, Arc<Feeder>)>, SandboxError> {
        if spec.feeders.is_empty() {
            return Ok(Vec::new());
        }

        let effective = self.config.operator_policy.intersect(&spec.safety);
        let ssrf_policy = ssrf_policy_from_effective(&effective);
        let redactor = self.env.build_redactor();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).map_err(|e| {
            SandboxError::Feeder(FeederError::InvalidConfig(format!(
                "DNS resolver init failed: {e}"
            )))
        })?);

        let mut secret_files_map = BTreeMap::new();
        for cfg in spec.feeders.values() {
            if let Some(cred_path) = cfg
                .object_store
                .as_ref()
                .and_then(|o| o.credentials_file.as_deref())
                && !secret_files_map.contains_key(cred_path)
            {
                let bytes = self.jail.read_bytes_capped(
                    cred_path,
                    false,
                    loadbench_core::engine::secret_files::MAX_SECRET_FILE_BYTES as usize,
                )?;
                secret_files_map.insert(cred_path.to_string(), bytes);
            }
        }
        let secret_files =
            loadbench_core::engine::secret_files::SecretFileSource::preloaded(secret_files_map);

        let feeder_opts = FeederOptions {
            ssrf_policy: Some(ssrf_policy),
            object_store_auth: ObjectStoreAuthOptions {
                secret_files,
                redactor: Some(redactor.clone()),
                dns: Some(Arc::clone(&dns)),
                aws: AwsCredentialProviderOptions {
                    env: self.env_lookup(),
                    redactor: Some(redactor),
                    dns: Some(dns),
                    ..Default::default()
                },
                custom_ca_pem: None,
            },
            ..Default::default()
        };

        let mut feeders = Vec::with_capacity(spec.feeders.len());
        for (name, cfg) in &spec.feeders {
            let feeder = if is_remote_uri(&cfg.path) {
                if !self.config.allow_object_store {
                    return Err(SandboxError::ObjectStoreDisabled(cfg.path.clone()));
                }
                Feeder::open_with_options(name.clone(), cfg.clone(), feeder_opts.clone()).await?
            } else {
                let cap_file = self.jail.open_file(&cfg.path, false)?;
                let std_file = cap_file.into_std();
                Feeder::open_std_file_with_options(
                    name.clone(),
                    cfg.clone(),
                    std_file,
                    feeder_opts.clone(),
                )
                .await?
            };
            feeders.push((name.clone(), Arc::new(feeder)));
        }
        Ok(feeders)
    }
}
