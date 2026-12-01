//! `loadbench init --from-graphql <PATH_OR_URL>` CLI handler.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use loadbench_core::importers::graphql;

use super::init_har::finalize_imported_yaml;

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
pub fn run_init_from_graphql(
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
            .map(super::run::load_tls_ca_pem)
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
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("loadbench_gql_{}_{name}", std::process::id()))
    }

    #[test]
    fn sdl_file_round_trips_through_schema_validation() {
        let (src, out) = (temp("schema.graphql"), temp("out.yaml"));
        std::fs::write(&src, "type Query { ping: String }").unwrap();
        let args = InitNetworkArgs {
            headers: vec!["X-Api-Key: abc123secret".to_string()],
            ..Default::default()
        };
        let code = run_init_from_graphql(src.to_str().unwrap(), &args, Some(&out));
        assert_eq!(code, ExitCode::SUCCESS);
        let yaml = std::fs::read_to_string(&out).unwrap();
        assert!(yaml.contains("query Ping { ping }") && yaml.contains("${API_KEY}"));
        assert!(!yaml.contains("abc123secret"));

        std::fs::write(&src, "not sdl").unwrap();
        let code = run_init_from_graphql(src.to_str().unwrap(), &args, Some(&out));
        assert_eq!(code, ExitCode::from(3));
        for header in ["nocolon", ": empty-name"] {
            let bad_header = InitNetworkArgs {
                headers: vec![header.to_string()],
                ..Default::default()
            };
            let code = run_init_from_graphql(src.to_str().unwrap(), &bad_header, None);
            assert_eq!(code, ExitCode::from(3), "{header}");
        }
        std::fs::write(&src, "type Query { ping: String }").unwrap();
        let file_with_net_flags = InitNetworkArgs {
            allow_loopback: true,
            ..Default::default()
        };
        let code = run_init_from_graphql(src.to_str().unwrap(), &file_with_net_flags, None);
        assert_eq!(code, ExitCode::from(3));
        for p in [src, out] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[cfg(not(feature = "protocols"))]
    #[test]
    fn url_introspection_is_gated() {
        let code = run_init_from_graphql("https://a.example.com", &Default::default(), None);
        assert_eq!(code, ExitCode::from(3));
    }

    /// One-shot HTTP mock returning `status` and `body`, reporting the raw request it saw.
    #[cfg(feature = "protocols")]
    fn mock(status: &'static str, body: String) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/graphql", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            // Never block forever: a request that fails before dialing must fail the test.
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut sock = loop {
                match listener.accept() {
                    Ok((sock, _)) => break sock,
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return String::new(),
                }
            };
            sock.set_nonblocking(false).unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while !String::from_utf8_lossy(&seen).contains("ofType { kind name } } }") {
                match sock.read(&mut buf) {
                    Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let _ = write!(
                sock,
                "HTTP/1.1 {status}\r\nlocation: http://169.254.169.254/\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            String::from_utf8_lossy(&seen).into_owned()
        });
        (url, handle)
    }

    #[cfg(feature = "protocols")]
    #[test]
    fn introspection_obeys_ssrf_policy_and_emits_valid_yaml() {
        const SCHEMA: &str = r#"{"data":{"__schema":{"queryType":{"name":"Q"},"types":[{"kind":"OBJECT","name":"Q","fields":[{"name":"ping","args":[],"type":{"kind":"SCALAR","name":"String"}}]}]}}}"#;
        // Loopback, RFC1918, and metadata targets are refused before any dial.
        for url in [
            "http://127.0.0.1:9/graphql",
            "http://10.0.0.1/graphql",
            "http://[::ffff:169.254.169.254]/graphql",
        ] {
            let err = introspect(url, &InitNetworkArgs::default(), &[]).unwrap_err();
            assert!(err.0.contains("SSRF policy blocked"), "{url}: {}", err.0);
            assert_eq!(err.1, 3);
        }
        let allow = InitNetworkArgs {
            allow_loopback: true,
            headers: vec!["Authorization: Bearer live-secret-99".to_string()],
            ..Default::default()
        };
        let headers = allow.parsed_headers().unwrap();

        let (url, seen) = mock("200 OK", SCHEMA.to_string());
        let res = introspect(&url, &allow, &headers).unwrap();
        assert!(seen.join().unwrap().contains("Bearer live-secret-99"));
        assert!(res.yaml.contains("query Ping { ping }"));
        assert!(!res.yaml.contains("live-secret-99"));

        // allow_hosts and operator policy narrow what loopback opt-in permits.
        let narrowed = InitNetworkArgs {
            allow_hosts: Some(vec!["api.example.com".to_string()]),
            ..allow.clone()
        };
        let err = introspect("http://127.0.0.1:9/", &narrowed, &headers).unwrap_err();
        assert!(err.0.contains("allow_hosts"), "{}", err.0);

        // Redirects are not followed and errors never echo header secrets.
        let (url, seen) = mock("302 Found", "live-secret-99".to_string());
        let err = introspect(&url, &allow, &headers).unwrap_err();
        seen.join().unwrap();
        assert!(err.0.contains("302") && !err.0.contains("live-secret-99"));

        // Credentials in the URL are refused before dialing and never echoed.

        let err = introspect("http://u:url-pw-77@127.0.0.1:9/g", &allow, &headers).unwrap_err();

        assert!(
            err.0.contains("--header") && !err.0.contains("url-pw-77"),
            "{}",
            err.0
        );

        let (url, seen) = mock(
            "200 OK",
            r#"{"errors":[{"message":"disabled"}]}"#.to_string(),
        );
        let err = introspect(&url, &allow, &headers).unwrap_err();
        seen.join().unwrap();
        assert!(err.0.contains("__schema"), "{}", err.0);
    }
}
