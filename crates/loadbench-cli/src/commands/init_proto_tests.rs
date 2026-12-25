use super::*;

#[test]
fn writes_a_valid_spec_or_exits_3() {
    let dir = crate::test_support::TestTempDir::new("init_proto");
    let src = dir.write_file(
            "service.proto",
            "syntax = \"proto3\"; package c; message M { string id = 1; } service S { rpc A (M) returns (M); }",
        );
    let out = dir.join("out.yaml");
    let code = run_init_from_proto(&src, &[], &InitNetworkArgs::default(), Some(&out));
    if cfg!(feature = "protocols") {
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(std::fs::read_to_string(&out).unwrap().contains("c.S/A"));
    } else {
        assert_eq!(code, ExitCode::from(3));
    }
    let missing = dir.join("loadbench_missing.proto");
    let code = run_init_from_proto(&missing, &[], &InitNetworkArgs::default(), None);
    assert_eq!(code, ExitCode::from(3));
}
