use super::*;

#[test]
fn index_empty_allow_hosts_fails_closed() {
    let base = IndexArgs {
        input: "https://example.com/data.csv".to_string(),
        output: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        chunk_size: 65_536,
    };
    let unrestricted = index_ssrf_policy(&base);
    assert!(!unrestricted.deny_all_hosts);
    assert!(unrestricted.validate_host("example.com").is_ok());

    let empty_list = IndexArgs {
        allow_hosts: Some(vec![]),
        ..base.clone()
    };
    let deny_empty = index_ssrf_policy(&empty_list);
    assert!(deny_empty.deny_all_hosts);
    assert!(deny_empty.validate_host("example.com").is_err());

    let whitespace_list = IndexArgs {
        allow_hosts: Some(vec!["   ".to_string()]),
        ..base
    };
    let deny_ws = index_ssrf_policy(&whitespace_list);
    assert!(deny_ws.deny_all_hosts);
    assert!(deny_ws.validate_host("example.com").is_err());
}

#[test]
fn index_rejects_remote_gz_and_zst_with_exit_3() {
    for uri in [
        "https://example.com/users.csv.gz",
        "s3://bucket/events.jsonl.zst",
    ] {
        let args = IndexArgs {
            input: uri.to_string(),
            output: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            chunk_size: 65_536,
        };
        assert_eq!(execute_index(&args), ExitCode::from(3));
    }
}

#[test]
fn index_builds_local_sidecar_file() {
    let dir = std::env::temp_dir();
    let csv_path = dir.join(format!("loadbench_cli_index_{}.csv", std::process::id()));
    let idx_path = dir.join(format!("loadbench_cli_index_{}.idx", std::process::id()));
    std::fs::write(&csv_path, "id,name\n1,alice\n2,bob\n").unwrap();

    let args = IndexArgs {
        input: csv_path.to_string_lossy().into_owned(),
        output: Some(idx_path.clone()),
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        chunk_size: 65_536,
    };
    assert_eq!(execute_index(&args), ExitCode::SUCCESS);
    let raw = std::fs::read(&idx_path).unwrap();
    let decoded =
        loadbench_core::feeders::object_store::SidecarIndex::decode(&raw, &idx_path).unwrap();
    assert_eq!(decoded.offsets.len(), 2);
    assert_eq!(decoded.headers, vec!["id", "name"]);

    let _ = std::fs::remove_file(csv_path);
    let _ = std::fs::remove_file(idx_path);
}
