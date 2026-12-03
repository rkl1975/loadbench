//! `loadbench validate` behaviour for `kind: llm` across feature builds (M6-F1-S1).

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn validate_llm_example_exits_3_without_the_llm_feature() {
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args([
            "validate",
            "--allow-unresolved-env",
            "examples/llm-chat.yaml",
        ])
        .current_dir(repo_root())
        .output()
        .expect("run loadbench validate");
    let code = out.status.code();
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if cfg!(feature = "llm") {
        assert_eq!(code, Some(0), "{text}");
    } else {
        assert_eq!(code, Some(3), "{text}");
        assert!(text.contains("llm"), "{text}");
    }
}
