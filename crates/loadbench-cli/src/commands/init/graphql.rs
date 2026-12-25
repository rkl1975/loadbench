//! `loadbench init --from-graphql <PATH_OR_URL>` CLI handler.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use loadbench_importers::graphql;

use super::finalize_imported_yaml;

/// Network policy flags for endpoint introspection.
#[derive(Debug, Clone, Default, Args)]
pub struct InitNetworkArgs {
    /// Allow introspecting loopback endpoints (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow introspecting private RFC1918 / ULA / CGNAT endpoints
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Restrict introspection to these hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Optional PEM-encoded CA certificate bundle to trust
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Request header "Name: value" (repeatable; secrets become ${ENV_VAR} in the output)
    #[arg(long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,
    /// Optional read-only operator safety policy YAML path
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
}

impl InitNetworkArgs {
    /// Returns `true` if any flag was given.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.has_policy_flags() || !self.headers.is_empty()
    }

    /// Returns `true` if any flag that only affects network access was given.
    #[must_use]
    pub fn has_policy_flags(&self) -> bool {
        self.allow_loopback
            || self.allow_private_cidrs
            || self.allow_hosts.is_some()
            || self.tls_ca.is_some()
            || self.policy.is_some()
    }

    /// Parse `--header` values into `(name, value)` pairs.
    pub fn parsed_headers(&self) -> Result<Vec<(String, String)>, String> {
        self.headers
            .iter()
            .map(|raw| {
                let (name, value) = raw
                    .split_once(':')
                    .filter(|(name, _)| !name.trim().is_empty())
                    .ok_or("--header must be formatted as 'Name: value'")?;
                Ok((name.trim().to_string(), value.trim().to_string()))
            })
            .collect()
    }
}

/// Execute `loadbench init --from-graphql <PATH_OR_URL> [-o loadbench.yaml]`.
pub(super) fn run_init_from_graphql(
    source: &str,
    network: &InitNetworkArgs,
    output: Option<&Path>,
) -> ExitCode {
    let headers = match network.parsed_headers() {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };
    let lower = source.trim().to_ascii_lowercase();
    let result = if lower.starts_with("http://") || lower.starts_with("https://") {
        introspect(source.trim(), network, &headers)
    } else if network.has_policy_flags() {
        Err((
            "network flags only apply to a GraphQL endpoint URL, not a schema file".to_string(),
            3,
        ))
    } else {
        graphql::import_graphql_file(Path::new(source), &headers).map_err(|e| (e.to_string(), 3))
    };
    match result {
        Ok(res) => finalize_imported_yaml(&res.yaml, &res.required_env_vars, output),
        Err((message, code)) => {
            eprintln!("error: {message}");
            ExitCode::from(code)
        }
    }
}

#[cfg(not(feature = "protocols"))]
fn introspect(
    _url: &str,
    _network: &InitNetworkArgs,
    _headers: &[(String, String)],
) -> Result<graphql::GraphQlImportResult, (String, u8)> {
    Err((
        "GraphQL endpoint introspection requires a build with '--features protocols'; pass a .graphql/.sdl file instead"
            .to_string(),
        3,
    ))
}

#[cfg(feature = "protocols")]
fn introspect(
    url: &str,
    network: &InitNetworkArgs,
    headers: &[(String, String)],
) -> Result<graphql::GraphQlImportResult, (String, u8)> {
    use std::sync::Arc;

    use loadbench_core::protocols::ProtocolConnector;
    use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};

    let redactor = Redactor::new();
    for (_, value) in headers {
        redactor.add_header_secret(value);
    }
    let config_err = |e: String| (redactor.scrub_str(&e), 3);

    let overrides = OperatorCliOverrides {
        allow_hosts: network.allow_hosts.clone(),
        allow_loopback: network.allow_loopback.then_some(true),
        allow_private_cidrs: network.allow_private_cidrs.then_some(true),
        ..Default::default()
    };
    let policy = match &network.policy {
        Some(path) => OperatorPolicy::from_file(path)
            .map_err(|e| config_err(e.to_string()))?
            .intersect_cli(&overrides),
        None => OperatorPolicy::from_cli(&overrides),
    };
    let tls = TlsOptions {
        custom_ca_pem: network
            .tls_ca
            .as_deref()
            .map(crate::commands::common::load_tls_ca_pem)
            .transpose()
            .map_err(config_err)?,
        ..Default::default()
    };
    let dns = DnsResolver::new(DnsMode::Cache).map_err(|e| config_err(e.to_string()))?;
    let connector = ProtocolConnector::new(
        Arc::new(dns),
        &policy.intersect(&Default::default()),
        TransportTimeouts::default(),
        &tls,
    )
    .map_err(|e| config_err(e.to_string()))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| (format!("failed to start async runtime: {e}"), 4))?
        .block_on(graphql::import_graphql_introspection(
            &connector, url, headers,
        ))
        .map_err(|e| config_err(e.to_string()))
}

#[cfg(test)]
#[path = "graphql_tests.rs"]
mod tests;
