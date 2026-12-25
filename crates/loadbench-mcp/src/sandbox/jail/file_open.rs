use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "protocols")]
use std::path::Path;
use std::sync::Arc;

use loadbench_core::config::Spec;
#[cfg(feature = "protocols")]
use loadbench_core::config::spec_requires_grpc;
use loadbench_core::feeders::{
    Feeder, FeederError, FeederOptions, ObjectStoreAuthOptions, is_remote_uri,
};
use loadbench_core::safety::ssrf_policy_from_effective;
use loadbench_core::transport::{AwsCredentialProviderOptions, DnsMode, DnsResolver};

#[cfg(feature = "protocols")]
use super::MAX_JAILED_READ_BYTES;
#[cfg(doc)]
use super::WorkspaceJail;
use crate::sandbox::{McpSandbox, SandboxError};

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
        let mut files = BTreeMap::new();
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
