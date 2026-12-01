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
        loadbench_core::importers::proto::import_proto_path_with_includes(path, includes, &headers)
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(res) => {
            super::init_har::finalize_imported_yaml(&res.yaml, &res.required_env_vars, output)
        }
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
mod tests {
    use super::*;

    #[test]
    fn writes_a_valid_spec_or_exits_3() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let src = dir.join(format!("loadbench_cli_{pid}.proto"));
        let out = dir.join(format!("loadbench_cli_proto_{pid}.yaml"));
        std::fs::write(
            &src,
            "syntax = \"proto3\"; package c; message M { string id = 1; } service S { rpc A (M) returns (M); }",
        )
        .unwrap();
        let code = run_init_from_proto(&src, &[], &InitNetworkArgs::default(), Some(&out));
        if cfg!(feature = "protocols") {
            assert_eq!(code, ExitCode::SUCCESS);
            assert!(std::fs::read_to_string(&out).unwrap().contains("c.S/A"));
        } else {
            assert_eq!(code, ExitCode::from(3));
        }
        let missing = dir.join("loadbench_missing.proto");
        let code = run_init_from_proto(&missing, &[], &InitNetworkArgs::default(), None);
        assert_eq!(code, ExitCode::from(3));
        for p in [src, out] {
            let _ = std::fs::remove_file(p);
        }
    }
}
