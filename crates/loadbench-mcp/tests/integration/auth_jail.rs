//! M9 (#146 / #177 / #178): auth credential paths are jailed and pre-loaded in MCP mode.

use std::path::PathBuf;

use loadbench_core::engine::RunnerOptions;
use loadbench_mcp::{McpSandbox, McpSandboxConfig};

fn temp_workspace(label: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "loadbench_m9_auth_jail_{label}_{}",
        std::process::id()
    ));
    let workspace = base.join("workspace");
    let outside = base.join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    (base, workspace)
}

fn spec_with_auth(auth: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nauth:\n{auth}phases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
    )
}

#[test]
fn auth_key_paths_outside_the_workspace_are_rejected() {
    let (base, workspace) = temp_workspace("reject");
    std::fs::write(base.join("outside/key.pem"), b"pem-not-real").unwrap();
    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        ..Default::default()
    })
    .unwrap();
    for auth in [
        "  jwt_assertion:\n    private_key_path: \"../outside/key.pem\"\n    alg: \"ES256\"\n    issuer: \"svc\"\n    audience: \"aud\"\n".to_string(),
        "  mtls_client_rotation:\n    client_cert: \"../outside/key.pem\"\n    client_key: \"../outside/key.pem\"\n".to_string(),
        "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"s3\"\n    credentials: \"web_identity\"\n    web_identity_token_file: \"/etc/hosts\"\n".to_string(),
    ] {
        let yaml = spec_with_auth(&auth);
        assert!(
            sandbox.validate_spec_yaml(&yaml, false).is_err(),
            "escaping path must be rejected:\n{yaml}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn in_jail_auth_files_are_preloaded_and_filesystem_reads_forbidden() {
    let (base, workspace) = temp_workspace("preload");
    std::fs::create_dir_all(workspace.join("keys")).unwrap();
    std::fs::write(workspace.join("keys/signer.pem"), b"pem-not-real").unwrap();
    let sandbox = McpSandbox::new(McpSandboxConfig {
        workspace_root: workspace.clone(),
        ..Default::default()
    })
    .unwrap();
    let yaml = spec_with_auth(
        "  jwt_assertion:\n    private_key_path: \"keys/signer.pem\"\n    alg: \"ES256\"\n    issuer: \"svc\"\n    audience: \"aud\"\n",
    );
    let validated = sandbox
        .validate_spec_yaml(&yaml, false)
        .expect("in-jail path validates");
    let spec = validated.validated.spec.expect("spec");
    let mut options = RunnerOptions::default();
    sandbox
        .attach_jailed_secret_files(&spec, &[], &mut options)
        .expect("preload");
    assert!(options.secret_files.forbids_filesystem());
    assert_eq!(
        options
            .secret_files
            .read("keys/signer.pem")
            .unwrap()
            .as_slice(),
        b"pem-not-real"
    );
    assert!(options.secret_files.read("/etc/hosts").is_err());
    let _ = std::fs::remove_dir_all(&base);
}
