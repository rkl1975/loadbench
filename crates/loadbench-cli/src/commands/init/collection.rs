//! `loadbench init --from-insomnia` and `--from-bruno` CLI handlers.

use std::path::Path;
use std::process::ExitCode;

use loadbench_importers::collection::{CollectionImportError, CollectionImportResult};
use loadbench_importers::{bruno, insomnia};

use super::finalize_imported_yaml;

/// Execute `loadbench init --from-insomnia <export.json|yaml> [-o loadbench.yaml]`.
pub(super) fn run_init_from_insomnia(path: &Path, output: Option<&Path>) -> ExitCode {
    finish(insomnia::import_insomnia_file(path), output)
}

/// Execute `loadbench init --from-bruno <dir> [-o loadbench.yaml]`.
pub(super) fn run_init_from_bruno(dir: &Path, output: Option<&Path>) -> ExitCode {
    finish(bruno::import_bruno_dir(dir), output)
}

fn finish(
    result: Result<CollectionImportResult, CollectionImportError>,
    output: Option<&Path>,
) -> ExitCode {
    match result {
        Ok(res) => finalize_imported_yaml(&res.yaml, &res.required_env_vars, output),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
#[path = "collection_tests.rs"]
mod tests;
