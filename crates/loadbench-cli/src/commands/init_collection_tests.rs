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
