//! M9 (#178): feeder `object_store.credentials_file` paths are jailed and pre-loaded in MCP
//! mode, so the feeder never reads the filesystem directly.
//!
//! `McpSandbox::validate_spec_yaml` refuses remote feeder paths outright, so these tests parse
//! the spec with `loadbench-core` and exercise `attach_jailed_secret_files` directly.

use std::path::PathBuf;

use loadbench_core::config::Spec;
use loadbench_core::engine::RunnerOptions;
use loadbench_mcp::{McpSandbox, McpSandboxConfig};

fn temp_workspace(label: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "loadbench_m9_object_store_jail_{label}_{}",
        std::process::id()
    ));
    let workspace = base.join("workspace");
    let outside = base.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    (base, workspace)
}

fn spec_with_feeder(credentials_file: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nfeeders:\n  users:\n    path: \"gs://bucket/users.csv\"\n    object_store:\n      credentials_file: \"{credentials_file}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
    )
}

fn parse(yaml: &str) -> Spec {
    let doc = loadbench_core::config::validate_str(yaml).expect("schema-valid spec");
    serde_json::from_value(doc.value).expect("typed spec")
}

fn sandbox(workspace: &std::path::Path) -> McpSandbox {
    McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.to_path_buf(),
        allow_object_store: true,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn feeder_credentials_file_outside_the_workspace_is_rejected() {
    let (base, workspace) = temp_workspace("reject");
    std::fs::write(base.join("outside/sa.json"), b"{\"not\":\"real\"}").unwrap();
    let sandbox = sandbox(&workspace);
    for path in ["../outside/sa.json", "/etc/hosts"] {
        let spec = parse(&spec_with_feeder(path));
        let mut options = RunnerOptions::default();
        assert!(
            sandbox
                .attach_jailed_secret_files(&spec, &[], &mut options)
                .is_err(),
            "escaping credentials_file must be rejected: {path}"
        );
        assert!(!options.secret_files.forbids_filesystem());
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn feeder_credentials_file_is_preloaded_and_filesystem_reads_forbidden() {
    let (base, workspace) = temp_workspace("preload");
    std::fs::create_dir_all(workspace.join("creds")).unwrap();
    std::fs::write(workspace.join("creds/sa.json"), b"sa-json-not-real").unwrap();
    let sandbox = sandbox(&workspace);
    let spec = parse(&spec_with_feeder("creds/sa.json"));
    let mut options = RunnerOptions::default();
    sandbox
        .attach_jailed_secret_files(&spec, &[], &mut options)
        .expect("preload");
    assert!(options.secret_files.forbids_filesystem());
    assert_eq!(
        options
            .secret_files
            .read("creds/sa.json")
            .unwrap()
            .as_slice(),
        b"sa-json-not-real"
    );
    assert!(options.secret_files.read("/etc/hosts").is_err());
    let _ = std::fs::remove_dir_all(&base);
}
