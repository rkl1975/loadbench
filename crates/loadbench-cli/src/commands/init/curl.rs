//! `loadbench init --from-curl` CLI handler.

use std::path::Path;
use std::process::ExitCode;

use loadbench_importers::curl;

use super::finalize_imported_yaml;

const INIT_MISSING_SOURCE_ERROR: &str = "error: specify one of --from-curl, --from-har, --from-openapi, --from-postman, --from-graphql, --from-proto, --from-insomnia, or --from-bruno (e.g. loadbench init --from-curl 'curl https://example.com')";

pub(super) fn run_init_from_curl(from_curl: Option<&str>, output: Option<&Path>) -> ExitCode {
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

#[cfg(test)]
#[path = "curl_tests.rs"]
mod tests;
