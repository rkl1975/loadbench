//! `loadbench init --from-proto <PATH>` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use super::init_graphql::InitNetworkArgs;

/// Execute `loadbench init --from-proto <file.proto|dir> [-o loadbench.yaml]`.
#[cfg(feature = "protocols")]
pub fn run_init_from_proto(
    path: &Path,
    includes: &[std::path::PathBuf],
    network: &InitNetworkArgs,
    output: Option<&Path>,
) -> ExitCode {
    let result = network.parsed_headers().and_then(|headers| {
        loadbench_importers::proto::import_proto_path_with_includes(path, includes, &headers)
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(res) => super::init::finalize_imported_yaml(&res.yaml, &res.required_env_vars, output),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(3)
        }
    }
}

/// `.proto` compilation needs the `protocols` feature.
#[cfg(not(feature = "protocols"))]
pub fn run_init_from_proto(
    _path: &Path,
    _includes: &[std::path::PathBuf],
    _network: &InitNetworkArgs,
    _output: Option<&Path>,
) -> ExitCode {
    eprintln!("error: --from-proto requires a build with '--features protocols'");
    ExitCode::from(3)
}

#[cfg(test)]
#[path = "init_proto_tests.rs"]
mod tests;
