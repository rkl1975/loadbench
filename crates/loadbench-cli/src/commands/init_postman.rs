//! `loadbench init --from-postman <collection.json>` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_importers::postman;

use super::init::finalize_imported_yaml;

/// Execute `loadbench init --from-postman <collection.json> [-o loadbench.yaml]`.
pub fn run_init_from_postman(postman_path: &Path, output: Option<&Path>) -> ExitCode {
    let result = match postman::import_postman_file(postman_path) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

#[cfg(test)]
#[path = "init_postman_tests.rs"]
mod tests;
