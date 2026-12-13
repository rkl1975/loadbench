//! `loadbench init --from-insomnia` and `--from-bruno` CLI handlers.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::importers::collection::{CollectionImportError, CollectionImportResult};
use loadbench_core::importers::{bruno, insomnia};

use super::init::finalize_imported_yaml;

/// Execute `loadbench init --from-insomnia <export.json|yaml> [-o loadbench.yaml]`.
pub fn run_init_from_insomnia(path: &Path, output: Option<&Path>) -> ExitCode {
    finish(insomnia::import_insomnia_file(path), output)
}

/// Execute `loadbench init --from-bruno <dir> [-o loadbench.yaml]`.
pub fn run_init_from_bruno(dir: &Path, output: Option<&Path>) -> ExitCode {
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
mod tests {
    use super::*;

    #[test]
    fn collections_write_valid_specs_or_exit_3() {
        let root = crate::test_support::TestTempDir::new("init_collection");
        let out = root.join("out.yaml");
        let export = root.write_file(
            "export.json",
            r#"{"__export_format":4,"resources":[{"_id":"r","_type":"request","name":"A","method":"GET","url":"https://a.example.com/x"}]}"#,
        );
        assert_eq!(
            run_init_from_insomnia(&export, Some(&out)),
            ExitCode::SUCCESS
        );
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("get: \"/x\"")
        );

        root.write_file("a.bru", "get {\n  url: https://b.example.com/y\n}\n");
        assert_eq!(
            run_init_from_bruno(root.path(), Some(&out)),
            ExitCode::SUCCESS
        );
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("get: \"/y\"")
        );

        let missing = root.join("missing");
        assert_eq!(run_init_from_insomnia(&missing, None), ExitCode::from(3));
        assert_eq!(run_init_from_bruno(&missing, None), ExitCode::from(3));
    }
}
