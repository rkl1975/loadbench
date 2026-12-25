use super::*;

#[test]
fn parses_linux_proc_statm_rss_bytes() {
    let bytes =
        parse_proc_statm_rss_bytes("12345 1024 512 100 0 800 0\n", 4096).expect("valid statm");
    assert_eq!(bytes, 1024 * 4096);
}

#[test]
fn parses_macos_ps_rss_kib() {
    let bytes = parse_ps_rss_kib("  16384 \n").expect("valid ps output");
    assert_eq!(bytes, 16384 * 1024);
}

#[test]
fn reads_current_process_rss_nonzero() {
    let rss = read_process_rss_bytes().expect("RSS should be readable on Linux/macOS");
    assert!(rss > 0, "expected non-zero RSS, got {rss}");
}

#[test]
fn binary_size_budget_check_passes_and_fails_accurately() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("loadbench-size-test-{}.bin", std::process::id()));
    std::fs::write(&path, vec![0u8; 4096]).expect("write temp file");

    let ok = enforce_binary_size_budget(&path, &BinarySizeBudget::new("test-ok", 4096))
        .expect("exact budget should pass");
    assert!(ok.within_budget);
    assert_eq!(ok.actual_bytes, 4096);

    let err = enforce_binary_size_budget(&path, &BinarySizeBudget::new("test-small", 1024))
        .expect_err("over-budget file must fail");
    assert!(matches!(
        err,
        BenchError::BinarySizeBudgetExceeded {
            actual_bytes: 4096,
            max_bytes: 1024,
            ..
        }
    ));

    let _ = std::fs::remove_file(&path);
}
