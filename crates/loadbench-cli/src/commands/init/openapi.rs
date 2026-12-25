//! `loadbench init --from-openapi <spec.yaml|json>` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_importers::openapi;

use super::finalize_imported_yaml;

/// Execute `loadbench init --from-openapi <spec.yaml|json> [-o loadbench.yaml]`.
pub(super) fn run_init_from_openapi(openapi_path: &Path, output: Option<&Path>) -> ExitCode {
    let result = match openapi::import_openapi_file(openapi_path) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod tests;
