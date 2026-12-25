use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use loadbench_core::config::SafetyConfig;
use loadbench_core::feeders::object_store::{
    build_local_sidecar_index, build_remote_sidecar_index, is_remote_uri,
};
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, SsrfPolicy, ssrf_policy_from_effective,
};

/// Arguments for `loadbench index`.
#[derive(Debug, Clone, Args)]
pub struct IndexArgs {
    /// Local file path or remote object_store URI (.csv, .jsonl, .ndjson)
    pub input: String,
    /// Output .idx sidecar file path (defaults to <input>.idx)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Allow loopback targets (127.0.0.0/8, ::1) when indexing remote URIs
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs when indexing remote URIs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Restrict allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Chunk size in bytes for streaming remote Range GETs
    #[arg(long, default_value_t = 65_536)]
    pub chunk_size: usize,
}

fn default_output_path(input: &str) -> PathBuf {
    if is_remote_uri(input) {
        let clean = input.split(['?', '#']).next().unwrap_or(input);
        let name = Path::new(clean)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("feeder");
        PathBuf::from(format!("{name}.idx"))
    } else {
        PathBuf::from(format!("{input}.idx"))
    }
}

/// Execute `loadbench index`.
pub fn execute_index(args: &IndexArgs) -> ExitCode {
    let out_path = args
        .output
        .clone()
        .unwrap_or_else(|| default_output_path(&args.input));

    let index = if is_remote_uri(&args.input) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("error: failed to start async runtime: {err}");
                return ExitCode::from(4);
            }
        };
        let ssrf_policy = index_ssrf_policy(args);
        match rt.block_on(build_remote_sidecar_index(
            &args.input,
            None,
            ssrf_policy,
            args.chunk_size,
        )) {
            Ok(idx) => idx,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(err.exit_code());
            }
        }
    } else {
        match build_local_sidecar_index(Path::new(&args.input), None) {
            Ok(idx) => idx,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(err.exit_code());
            }
        }
    };

    let encoded = match index.encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(err.exit_code());
        }
    };

    if let Err(err) = std::fs::write(&out_path, &encoded) {
        eprintln!("error: failed to write '{}': {err}", out_path.display());
        return ExitCode::from(4);
    }

    println!(
        "indexed {} rows ({} bytes) -> {}",
        index.offsets.len(),
        index.file_len,
        out_path.display()
    );
    ExitCode::SUCCESS
}

fn index_ssrf_policy(args: &IndexArgs) -> SsrfPolicy {
    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_hosts: args.allow_hosts.clone(),
        allow_loopback: args.allow_loopback.then_some(true),
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        ..Default::default()
    });
    let effective = op_policy.intersect(&SafetyConfig::default());
    ssrf_policy_from_effective(&effective)
}

#[cfg(test)]
#[path = "index_tests.rs"]
mod tests;
