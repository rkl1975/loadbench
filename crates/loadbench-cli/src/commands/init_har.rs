//! `loadbench init --from-har` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_importers::har;

use super::init::finalize_imported_yaml;

/// Execute `loadbench init --from-har <path.har> [-o loadbench.yaml]`.
pub fn run_init_from_har(har_path: &Path, output: Option<&Path>) -> ExitCode {
    let result = match har::import_har_file(har_path) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

#[cfg(test)]
#[path = "init_har_tests.rs"]
mod tests;
