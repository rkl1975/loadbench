//! `loadbench init` subcommand dispatcher, cURL importer, and shared YAML finalizer.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use loadbench_core::config;
use loadbench_importers::curl;

use super::init_graphql::InitNetworkArgs;

/// Arguments for `loadbench init`.
#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Generate starter config from a cURL command
    #[arg(long, group = "init_source")]
    pub from_curl: Option<String>,
    /// Generate starter config from a HAR 1.2 archive file
    #[arg(long, value_name = "PATH", group = "init_source")]
    pub from_har: Option<PathBuf>,
    /// Generate starter config from an OpenAPI 3.0/3.1 YAML or JSON specification
    #[arg(long, value_name = "PATH", group = "init_source")]
    pub from_openapi: Option<PathBuf>,
    /// Generate starter config from a Postman v2.1 collection JSON file
    #[arg(long, value_name = "PATH", group = "init_source")]
    pub from_postman: Option<PathBuf>,
    /// Generate starter config from a GraphQL SDL file, introspection JSON, or endpoint URL
    #[arg(long, value_name = "PATH_OR_URL", group = "init_source")]
    pub from_graphql: Option<String>,
    /// Generate starter config from a .proto file or a directory of .proto files
    #[arg(long, value_name = "PATH", group = "init_source")]
    pub from_proto: Option<PathBuf>,
    /// Extra import root for --from-proto (repeatable), e.g. a buf module root
    #[arg(long = "proto-include", value_name = "DIR", requires = "from_proto")]
    pub proto_include: Vec<PathBuf>,
    /// Generate starter config from an Insomnia v4 export (JSON or YAML)
    #[arg(long, value_name = "PATH", group = "init_source")]
    pub from_insomnia: Option<PathBuf>,
    /// Generate starter config from a Bruno collection directory
    #[arg(long, value_name = "DIR", group = "init_source")]
    pub from_bruno: Option<PathBuf>,
    #[command(flatten)]
    pub network: Box<InitNetworkArgs>,
    /// Output file path (prints to stdout when omitted)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

const INIT_MISSING_SOURCE_ERROR: &str = "error: specify one of --from-curl, --from-har, --from-openapi, --from-postman, --from-graphql, --from-proto, --from-insomnia, or --from-bruno (e.g. loadbench init --from-curl 'curl https://example.com')";

/// Validate generated `loadbench.yaml`, warn about extracted `${ENV}` placeholders,
/// and write to `output` (or stdout if `None`).
pub fn finalize_imported_yaml(
    yaml: &str,
    required_env_vars: &[String],
    output: Option<&Path>,
) -> ExitCode {
    if let Err(err) = config::validate_str(yaml) {
        eprintln!("error: generated config failed schema validation: {err}");
        return ExitCode::from(3);
    }

    if !required_env_vars.is_empty() {
        eprintln!(
            "warning: extracted secrets into placeholders; set required environment variables before running: {}",
            required_env_vars.join(", ")
        );
    }

    match output {
        Some(path) => {
            if let Err(err) = std::fs::write(path, yaml) {
                eprintln!("error: failed to write '{}': {err}", path.display());
                return ExitCode::from(3);
            }
            println!("wrote: {}", path.display());
        }
        None => {
            print!("{yaml}");
        }
    }

    ExitCode::SUCCESS
}

fn run_init_from_curl(from_curl: Option<&str>, output: Option<&Path>) -> ExitCode {
    let Some(cmd) = from_curl else {
        eprintln!("{INIT_MISSING_SOURCE_ERROR}");
        return ExitCode::from(3);
    };

    let result = match curl::import_curl(cmd) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

/// Execute `loadbench init`.
pub fn execute_init(args: &InitArgs) -> ExitCode {
    match (&args.from_har, &args.from_openapi, &args.from_postman) {
        _ if args.from_graphql.is_some() => super::init_graphql::run_init_from_graphql(
            args.from_graphql.as_deref().unwrap_or_default(),
            &args.network,
            args.output.as_deref(),
        ),
        _ if args.from_proto.is_some() && !args.network.has_policy_flags() => {
            super::init_proto::run_init_from_proto(
                args.from_proto.as_deref().unwrap_or(Path::new("")),
                &args.proto_include,
                &args.network,
                args.output.as_deref(),
            )
        }
        _ if args.network.is_set() => {
            eprintln!(
                "error: network flags are only valid with --from-graphql (--header also with --from-proto)"
            );
            ExitCode::from(3)
        }
        _ if args.from_insomnia.is_some() => super::init_collection::run_init_from_insomnia(
            args.from_insomnia.as_deref().unwrap_or(Path::new("")),
            args.output.as_deref(),
        ),
        _ if args.from_bruno.is_some() => super::init_collection::run_init_from_bruno(
            args.from_bruno.as_deref().unwrap_or(Path::new("")),
            args.output.as_deref(),
        ),
        (Some(har_path), _, _) => {
            super::init_har::run_init_from_har(har_path, args.output.as_deref())
        }
        (_, Some(openapi_path), _) => {
            super::init_openapi::run_init_from_openapi(openapi_path, args.output.as_deref())
        }
        (_, _, Some(postman_path)) => {
            super::init_postman::run_init_from_postman(postman_path, args.output.as_deref())
        }
        (None, None, None) => run_init_from_curl(args.from_curl.as_deref(), args.output.as_deref()),
    }
}

#[cfg(test)]
#[path = "init_tests.rs"]
mod tests;
