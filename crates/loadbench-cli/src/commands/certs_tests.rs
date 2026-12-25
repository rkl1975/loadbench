use super::*;
use clap::Parser;

#[derive(Debug, Parser)]
struct TestCli {
    #[command(flatten)]
    certs: CertsArgs,
}

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "loadbench-certs-cli-{tag}-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn certs_operators_flag_parses_and_defaults_empty() {
    let cli = TestCli::parse_from(["test"]);
    assert!(cli.certs.operators.is_empty());
    assert_eq!(cli.certs.workers, vec!["worker-1".to_string()]);

    let cli = TestCli::parse_from(["test", "--operators", "alice,ui-bot"]);
    assert_eq!(
        cli.certs.operators,
        vec!["alice".to_string(), "ui-bot".to_string()]
    );
}

#[test]
fn certs_operators_flag_writes_operator_files() {
    let dir = temp_dir("ops");
    let cli = TestCli::parse_from([
        "test",
        "--out-dir",
        dir.to_str().unwrap(),
        "--workers",
        "w1,loadbench-worker-pool",
        "--operators",
        "alice,ui-bot",
    ]);
    assert_eq!(execute_certs(&cli.certs), ExitCode::SUCCESS);
    for stem in [
        "ca",
        "coordinator",
        "w1",
        "loadbench-worker-pool",
        "alice",
        "ui-bot",
    ] {
        assert!(dir.join(format!("{stem}.crt")).is_file(), "{stem}.crt");
        assert!(dir.join(format!("{stem}.key")).is_file(), "{stem}.key");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn certs_rejects_reserved_or_unsafe_names() {
    for bad in ["coordinator", "../escape", "ca"] {
        let dir = temp_dir("bad");
        let cli = TestCli::parse_from([
            "test",
            "--out-dir",
            dir.to_str().unwrap(),
            "--operators",
            bad,
        ]);
        assert_eq!(execute_certs(&cli.certs), ExitCode::from(3), "{bad}");
        assert!(!dir.exists(), "nothing written for {bad}");
    }
}
