use loadbench_core::config::{self, ConfigError, EnvOptions, MAX_YAML_BYTES, Spec};
use loadbench_core::feeders::{is_remote_uri, resolve_object_store_uri, resolve_object_uri};
use loadbench_core::safety::{
    llm_dial_targets, ssrf_policy_for_telemetry, ssrf_policy_from_effective,
};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};

use super::config::{McpSandbox, ValidatedMcpSpec};
use super::llm_targets::document_llm_dial_targets;
use crate::sandbox::hooks::HookScanCtx;
use crate::sandbox::ssrf::{
    has_http_scheme, validate_remote_feeder_url, validate_telemetry_endpoint,
};
use crate::sandbox::{MAX_JAILED_READ_BYTES, SandboxError};

const JAILED_PATH_KEYS: &[&str] = &[
    "baseline_path",
    "ca_cert",
    "ca_bundle",
    "client_cert",
    "client_key",
    "cert",
    "key",
    "multipart_file",
    "file_path",
    "proto_files",
    "descriptor_set",
    // M9 (ADR-0015): auth / object-store credential files, read only via the jail.
    "private_key_path",
    "web_identity_token_file",
    "credentials_file",
    // M9 #155: `.wasm` hook modules, pre-loaded via the jail (`--allow-wasm` only).
    "wasm_path",
];

const JAILED_DIR_KEYS: &[&str] = &["include_paths"];

impl McpSandbox {
    /// Validate a `loadbench.yaml` string under all MCP sandbox rules.
    pub fn validate_spec_yaml(
        &self,
        spec_yaml: &str,
        allow_unresolved_env: bool,
    ) -> Result<ValidatedMcpSpec, SandboxError> {
        self.preflight_yaml_scan(spec_yaml)?;

        let validated = config::validate_str_with_env(
            spec_yaml,
            &self.env,
            EnvOptions {
                allow_unresolved_env,
            },
        )?;

        self.enforce_document_capabilities(
            &validated.document.value,
            validated.has_unresolved_env,
        )?;

        let mut effective_policy = if let Some(spec) = &validated.spec {
            self.enforce_spec_capabilities(spec, validated.has_unresolved_env)?;
            self.enforce_external_llm(&llm_dial_targets(spec))?;
            self.config.operator_policy.intersect(&spec.safety)
        } else {
            self.enforce_external_llm(&document_llm_dial_targets(&validated.document.value))?;
            let doc_safety = safety_config_from_document(&validated.document.value);
            self.config.operator_policy.intersect(&doc_safety)
        };
        // The MCP sandbox is always operator-managed (D5): under an active cost cap every LLM
        // request needs a literal `max_tokens`, and spec pricing is floored at operator rates.
        effective_policy.operator_managed = true;

        Ok(ValidatedMcpSpec {
            validated,
            effective_policy,
        })
    }

    fn enforce_spec_capabilities(
        &self,
        spec: &Spec,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        if !self.config.allow_setup_teardown
            && (!spec.setup.is_empty() || !spec.teardown.is_empty())
        {
            return Err(SandboxError::SetupTeardownDisabled);
        }

        self.check_hook_runtimes(spec)?;

        if self.config.allow_rhai {
            self.validate_spec_hook_paths(spec)?;
        }

        if self.config.allow_wasm {
            self.validate_spec_wasm_modules(spec, has_unresolved_env)?;
        }

        let feeder_ssrf =
            ssrf_policy_from_effective(&self.config.operator_policy.intersect(&spec.safety));
        for cfg in spec.feeders.values() {
            if is_remote_uri(&cfg.path) {
                if !self.config.allow_object_store {
                    return Err(SandboxError::ObjectStoreDisabled(cfg.path.clone()));
                }
                if has_http_scheme(&cfg.path) {
                    validate_remote_feeder_url(&cfg.path, &feeder_ssrf, has_unresolved_env)?;
                } else if !(has_unresolved_env && cfg.path.contains("${")) {
                    let endpoint_unresolved = has_unresolved_env
                        && cfg
                            .object_store
                            .as_ref()
                            .and_then(|o| o.endpoint_url.as_deref())
                            .is_some_and(|e| e.contains("${"));
                    if !endpoint_unresolved {
                        let resolved = match &cfg.object_store {
                            Some(os_cfg) => resolve_object_store_uri(&cfg.path, os_cfg),
                            None => resolve_object_uri(&cfg.path),
                        }
                        .map_err(SandboxError::Feeder)?;
                        validate_remote_feeder_url(
                            &resolved.to_string(),
                            &feeder_ssrf,
                            has_unresolved_env,
                        )?;
                    }
                }
                if let Some(endpoint) = cfg
                    .object_store
                    .as_ref()
                    .and_then(|o| o.endpoint_url.as_deref())
                {
                    validate_remote_feeder_url(endpoint, &feeder_ssrf, has_unresolved_env)?;
                }
            } else {
                self.jail.validate_readable(&cfg.path, false)?;
            }
            if let Some(cred) = cfg
                .object_store
                .as_ref()
                .and_then(|o| o.credentials_file.as_deref())
                && !(has_unresolved_env && cred.contains("${"))
            {
                self.jail.validate_readable(cred, false)?;
            }
        }

        if let Some(grpc) = &spec.grpc {
            for path in &grpc.proto_files {
                self.jail.validate_readable_capped(
                    path,
                    self.config.allow_object_store,
                    MAX_JAILED_READ_BYTES,
                )?;
            }
            for inc in &grpc.include_paths {
                self.jail
                    .validate_dir_readable(inc, self.config.allow_object_store)?;
            }
            if let Some(desc) = &grpc.descriptor_set {
                self.jail.validate_readable_capped(
                    desc,
                    self.config.allow_object_store,
                    MAX_JAILED_READ_BYTES,
                )?;
            }
        }

        if let Some(tel) = &spec.telemetry {
            if !self.config.allow_metrics_server && tel.metrics_server.is_some() {
                return Err(SandboxError::MetricsServerDisabled);
            }
            let tel_policy = ssrf_policy_for_telemetry(&self.config.operator_policy);
            let redactor = self.env.build_redactor();
            if let Some(ms) = &tel.metrics_server
                && let Some(tok) = &ms.auth_token
            {
                redactor.add_global_secret(tok);
            }
            if let Some(rw) = &tel.prometheus_remote_write {
                for val in rw.headers.values() {
                    redactor.add_header_secret(val);
                }
                validate_telemetry_endpoint(
                    &rw.endpoint,
                    &tel_policy,
                    &redactor,
                    has_unresolved_env,
                )?;
            }
            if let Some(otlp) = &tel.otlp {
                for val in otlp.headers.values() {
                    redactor.add_header_secret(val);
                }
                validate_telemetry_endpoint(
                    &otlp.endpoint,
                    &tel_policy,
                    &redactor,
                    has_unresolved_env,
                )?;
            }
        }

        Ok(())
    }

    fn enforce_document_capabilities(
        &self,
        doc: &serde_json::Value,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        if !self.config.allow_setup_teardown {
            let has_setup = doc
                .get("setup")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let has_teardown = doc
                .get("teardown")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            if has_setup || has_teardown {
                return Err(SandboxError::SetupTeardownDisabled);
            }
        }

        if let Some(replay) = doc.get("replay").and_then(serde_json::Value::as_object) {
            let flag = |key: &str| {
                replay
                    .get(key)
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            };
            Self::reject_replay_unsafe_switches(
                flag("preserve_auth"),
                flag("replay_recorded_hosts"),
            )?;
            if let Some(source) = replay.get("source").and_then(serde_json::Value::as_str) {
                self.jail_replay_source(source)?;
            }
        }

        if let Some(feeders) = doc.get("feeders").and_then(serde_json::Value::as_object) {
            let doc_safety = safety_config_from_document(doc);
            let doc_ssrf =
                ssrf_policy_from_effective(&self.config.operator_policy.intersect(&doc_safety));
            for cfg in feeders.values() {
                if let Some(path) = cfg.get("path").and_then(serde_json::Value::as_str) {
                    if is_remote_uri(path) {
                        if !self.config.allow_object_store {
                            return Err(SandboxError::ObjectStoreDisabled(path.to_string()));
                        }
                        if has_http_scheme(path) {
                            validate_remote_feeder_url(path, &doc_ssrf, has_unresolved_env)?;
                        } else if !(has_unresolved_env && path.contains("${")) {
                            let parsed_os = cfg
                                .get("object_store")
                                .filter(|v| !v.is_null())
                                .and_then(|v| {
                                    serde_json::from_value::<
                                        loadbench_core::config::types::FeederObjectStoreConfig,
                                    >(v.clone())
                                    .ok()
                                });
                            let endpoint_unresolved = has_unresolved_env
                                && cfg
                                    .get("object_store")
                                    .and_then(|o| o.get("endpoint_url"))
                                    .and_then(serde_json::Value::as_str)
                                    .is_some_and(|e| e.contains("${"));
                            if !endpoint_unresolved {
                                let resolved = match parsed_os.as_ref() {
                                    Some(os_cfg) => resolve_object_store_uri(path, os_cfg),
                                    None => resolve_object_uri(path),
                                }
                                .map_err(SandboxError::Feeder)?;
                                validate_remote_feeder_url(
                                    &resolved.to_string(),
                                    &doc_ssrf,
                                    has_unresolved_env,
                                )?;
                            }
                        }
                    } else {
                        self.jail.validate_readable(path, false)?;
                    }
                }
                if let Some(os) = cfg
                    .get("object_store")
                    .and_then(serde_json::Value::as_object)
                {
                    if self.config.allow_object_store
                        && let Some(endpoint) =
                            os.get("endpoint_url").and_then(serde_json::Value::as_str)
                    {
                        validate_remote_feeder_url(endpoint, &doc_ssrf, has_unresolved_env)?;
                    }
                    if let Some(cred_path) = os
                        .get("credentials_file")
                        .and_then(serde_json::Value::as_str)
                        && !(has_unresolved_env && cred_path.contains("${"))
                    {
                        self.jail.validate_readable(cred_path, false)?;
                    }
                }
            }
        }

        if let Some(tel) = doc.get("telemetry").filter(|v| !v.is_null()) {
            if !self.config.allow_metrics_server
                && tel.get("metrics_server").is_some_and(|v| !v.is_null())
            {
                return Err(SandboxError::MetricsServerDisabled);
            }
            let tel_policy = ssrf_policy_for_telemetry(&self.config.operator_policy);
            let redactor = self.env.build_redactor();
            if let Some(tok) = tel
                .get("metrics_server")
                .and_then(|v| v.get("auth_token"))
                .and_then(serde_json::Value::as_str)
            {
                redactor.add_global_secret(tok);
            }
            for section in ["prometheus_remote_write", "otlp"] {
                if let Some(cfg) = tel.get(section).filter(|v| !v.is_null()) {
                    if let Some(hdrs) = cfg.get("headers").and_then(serde_json::Value::as_object) {
                        for val in hdrs.values().filter_map(serde_json::Value::as_str) {
                            redactor.add_header_secret(val);
                        }
                    }
                    if let Some(endpoint) = cfg.get("endpoint").and_then(serde_json::Value::as_str)
                    {
                        validate_telemetry_endpoint(
                            endpoint,
                            &tel_policy,
                            &redactor,
                            has_unresolved_env,
                        )?;
                    }
                }
            }
        }

        self.scan_json_value_with_ctx(doc, HookScanCtx::None, has_unresolved_env)?;
        if self.config.allow_wasm {
            self.validate_document_wasm_modules(doc, has_unresolved_env)?;
        }
        Ok(())
    }

    fn scan_json_value_with_ctx(
        &self,
        value: &serde_json::Value,
        hook_ctx: HookScanCtx,
        has_unresolved_env: bool,
    ) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::Object(map) => {
                for (key, v) in map {
                    let key_lower = key.to_ascii_lowercase();
                    if key_lower == "hooks" {
                        self.check_json_hooks_block(v)?;
                    }
                    self.check_hook_key(&key_lower, hook_ctx)?;
                    if hook_ctx == HookScanCtx::InHooksObject
                        && (key_lower == "before_request" || key_lower == "after_response")
                    {
                        self.check_json_hook_value(v)?;
                    }
                    if JAILED_PATH_KEYS.contains(&key_lower.as_str()) {
                        if key_lower == "wasm_path" {
                            self.validate_json_file_paths_capped_for_wasm(v, has_unresolved_env)?;
                        } else if matches!(key_lower.as_str(), "proto_files" | "descriptor_set") {
                            self.validate_json_file_paths_capped(v, MAX_JAILED_READ_BYTES)?;
                        } else {
                            self.validate_json_file_paths(v)?;
                        }
                    }
                    if JAILED_DIR_KEYS.contains(&key_lower.as_str()) {
                        self.validate_json_dir_paths(v)?;
                    }
                    // Swarm Note N2: never add "path" globally to JAILED_PATH_KEYS;
                    // context-scope WorkspaceJail::open_file strictly to hooks.*.path.
                    if self.config.allow_rhai
                        && hook_ctx == HookScanCtx::InHookSourceObject
                        && key_lower == "path"
                        && let Some(path_val) = v.as_str()
                    {
                        self.jail.validate_readable_capped(
                            path_val,
                            self.config.allow_object_store,
                            MAX_YAML_BYTES,
                        )?;
                    }

                    let next_ctx = if key_lower == "hooks" {
                        HookScanCtx::InHooksObject
                    } else if hook_ctx == HookScanCtx::InHooksObject
                        && (key_lower == "before_request" || key_lower == "after_response")
                    {
                        HookScanCtx::InHookSourceObject
                    } else {
                        HookScanCtx::None
                    };
                    self.scan_json_value_with_ctx(v, next_ctx, has_unresolved_env)?;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    self.scan_json_value_with_ctx(item, HookScanCtx::None, has_unresolved_env)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn validate_json_file_paths(&self, value: &serde_json::Value) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(path_val) => self
                .jail
                .validate_readable(path_val, self.config.allow_object_store),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(path_val) = item.as_str() {
                        self.jail
                            .validate_readable(path_val, self.config.allow_object_store)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate_json_file_paths_capped(
        &self,
        value: &serde_json::Value,
        max_bytes: usize,
    ) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(path_val) => self.jail.validate_readable_capped(
                path_val,
                self.config.allow_object_store,
                max_bytes,
            ),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(path_val) = item.as_str() {
                        self.jail.validate_readable_capped(
                            path_val,
                            self.config.allow_object_store,
                            max_bytes,
                        )?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate_json_dir_paths(&self, value: &serde_json::Value) -> Result<(), SandboxError> {
        match value {
            serde_json::Value::String(dir_val) => self
                .jail
                .validate_dir_readable(dir_val, self.config.allow_object_store),
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(dir_val) = item.as_str() {
                        self.jail
                            .validate_dir_readable(dir_val, self.config.allow_object_store)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn preflight_yaml_scan(&self, spec_yaml: &str) -> Result<(), SandboxError> {
        if spec_yaml.len() > MAX_YAML_BYTES {
            return Err(SandboxError::Config(ConfigError::InputTooLarge {
                max_bytes: MAX_YAML_BYTES,
                actual_bytes: spec_yaml.len(),
            }));
        }

        let docs = MarkedYaml::load_from_str(spec_yaml)
            .map_err(|e| SandboxError::YamlParse(e.to_string()))?;
        if docs.len() != 1 {
            return Err(SandboxError::Config(ConfigError::DocumentCount(docs.len())));
        }

        self.scan_yaml_node(&docs[0])
    }

    fn scan_yaml_node(&self, node: &MarkedYaml<'_>) -> Result<(), SandboxError> {
        self.scan_yaml_node_ctx(node, HookScanCtx::None)
    }

    fn scan_yaml_node_ctx(
        &self,
        node: &MarkedYaml<'_>,
        hook_ctx: HookScanCtx,
    ) -> Result<(), SandboxError> {
        match &node.data {
            YamlData::Mapping(map) => {
                for (k, v) in map {
                    let mut next_ctx = HookScanCtx::None;
                    if let YamlData::Value(Scalar::String(key)) = &k.data {
                        let key_lower = key.to_ascii_lowercase();
                        if key_lower == "hooks" {
                            self.check_yaml_hooks_block(v)?;
                        }
                        self.check_hook_key(&key_lower, hook_ctx)?;
                        if key_lower == "hooks" {
                            next_ctx = HookScanCtx::InHooksObject;
                        } else if hook_ctx == HookScanCtx::InHooksObject
                            && (key_lower == "before_request" || key_lower == "after_response")
                        {
                            self.check_yaml_hook_value(v)?;
                            next_ctx = HookScanCtx::InHookSourceObject;
                        }
                    }
                    self.scan_yaml_node_ctx(v, next_ctx)?;
                }
            }
            YamlData::Sequence(items) => {
                for item in items {
                    self.scan_yaml_node_ctx(item, HookScanCtx::None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn safety_config_from_document(doc: &serde_json::Value) -> loadbench_core::config::SafetyConfig {
    let mut safety = loadbench_core::config::SafetyConfig::default();
    let Some(obj) = doc.get("safety").and_then(serde_json::Value::as_object) else {
        return safety;
    };
    if let Some(hosts) = obj.get("allow_hosts").and_then(serde_json::Value::as_array) {
        safety.allow_hosts = hosts
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
    }
    if let Some(max_rps) = obj.get("max_rps").and_then(serde_json::Value::as_u64) {
        safety.max_rps = Some(max_rps);
    }
    if let Some(max_in_flight) = obj.get("max_in_flight").and_then(serde_json::Value::as_u64) {
        safety.max_in_flight = Some(max_in_flight);
    }
    if let Some(abort_on_val) = obj.get("abort_on")
        && let Ok(abort_on) =
            serde_json::from_value::<loadbench_core::config::AbortOnConfig>(abort_on_val.clone())
    {
        safety.abort_on = Some(abort_on);
    }
    if let Some(usd) = obj
        .get("max_estimated_cost_usd")
        .and_then(serde_json::Value::as_f64)
        && let Ok(nano) = loadbench_core::safety::usd_to_nano(usd)
    {
        safety.max_estimated_cost_usd = Some(nano);
    }
    safety
}
