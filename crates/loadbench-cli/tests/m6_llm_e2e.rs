//! `loadbench validate` behaviour for `kind: llm` across feature builds (M6-F1-S1).

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn validate_llm_example_exits_3_without_the_llm_feature() {
    for example in [
        "examples/llm-chat.yaml",
        "examples/llm-prompt-dataset.yaml",
        "examples/llm-agentic-loop.yaml",
    ] {
        validate_example(example);
    }
}

fn validate_example(example: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["validate", "--allow-unresolved-env", example])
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
        assert_eq!(code, Some(0), "{example}: {text}");
    } else {
        assert_eq!(code, Some(3), "{example}: {text}");
        assert!(text.contains("llm"), "{text}");
    }
}

/// D7: `agentic_loop` tool round-tripping is only implemented for `openai_chat` and
/// `anthropic_messages`; other profiles exit 3 at validation (and slim builds exit 3 for the
/// missing `llm` feature).
#[test]
fn validate_agentic_loop_with_unsupported_profile_exits_3() {
    let dir = std::env::temp_dir().join(format!("lb_m6_117_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("agentic-gemini.yaml");
    std::fs::write(
        &path,
        r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "agent"
    steps:
      - sse:
          path: "/v1beta/models/m:streamGenerateContent?alt=sse"
          profile: "gemini_sse"
          llm: { prompt: "p", max_tokens: 8 }
          agentic_loop: { max_turns: 2, max_context_tokens: 100 }
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .args(["validate"])
        .arg(&path)
        .current_dir(repo_root())
        .output()
        .expect("run loadbench validate");
    let text = format!(
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(3), "{text}");
    if cfg!(feature = "llm") {
        assert!(text.contains("agentic_loop"), "{text}");
        assert!(text.contains("gemini_sse"), "{text}");
    } else {
        assert!(text.contains("llm"), "{text}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
