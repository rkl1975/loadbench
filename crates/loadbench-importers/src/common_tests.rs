use super::*;
use serde_json::json;

#[test]
fn uncommon_secret_headers_and_json_fields_are_rewritten() {
    let mut env = BTreeSet::new();
    for (name, value, want) in [
        ("Authorization", "Bearer abc", "Bearer ${AUTH_TOKEN}"),
        ("X-Vendor-Token", "abc", "${X_VENDOR_TOKEN}"),
        ("X-Vendor-Token", "${MY_TOKEN}", "${MY_TOKEN}"),
        ("Accept", "text/plain", "text/plain"),
    ] {
        let mut v = value.to_string();
        rewrite_secret_header(name, &mut v, &mut env);
        assert_eq!(v, want);
    }
    let mut body = json!({ "user": "a", "nested": [{ "password": "p" }], "max_tokens": 5 });
    rewrite_secret_json(&mut body, &mut env);
    assert_eq!(
        body,
        json!({ "user": "a", "nested": [{ "password": "${PASSWORD}" }], "max_tokens": 5 })
    );
    assert!(env.contains("X_VENDOR_TOKEN") && env.contains("PASSWORD"));
}

#[test]
fn env_names_and_unique_names() {
    assert_eq!(env_var_name("9 lives-key"), "_9_LIVES_KEY");
    let mut used = BTreeSet::new();
    assert_eq!(unique_name(" a ", "x", &mut used), "a");
    assert_eq!(unique_name("a", "x", &mut used), "a (2)");
    assert_eq!(unique_name("", "x", &mut used), "x");
    let mut env = BTreeSet::new();
    collect_env_vars("${A_1}/${bad}/${9X}/${B", &mut env);
    assert_eq!(env.into_iter().collect::<Vec<_>>(), ["A_1"]);
}

#[test]
fn userinfo_stripping_preserves_at_in_path_query_and_fragment() {
    assert_eq!(
        strip_userinfo("https://api.example.com/users/@me?email=a@b.com#frag"),
        "https://api.example.com/users/@me?email=a@b.com#frag"
    );
    assert_eq!(
        strip_userinfo("https://u:p@api.example.com/users/@me?email=a@b.com"),
        "https://api.example.com/users/@me?email=a@b.com"
    );
}

#[test]
fn shared_naming_helpers_preserve_exact_empty_fallbacks() {
    assert_eq!(sanitize_identifier("  Get /Org-Item! "), "get_org_item");
    assert_eq!(sanitize_identifier("!!!"), "");
    assert_eq!(sanitize_env_name("  x-my--key  ", ""), "X_MY_KEY");
    assert_eq!(sanitize_env_name("!!!", ""), "");
    assert_eq!(sanitize_env_name("!!!", "SECRET"), "SECRET");
    let mut used = HashSet::new();
    assert_eq!(deduplicate_name("op", &mut used), "op");
    assert_eq!(deduplicate_name("op", &mut used), "op_2");
    assert_eq!(deduplicate_name("op", &mut used), "op_3");
}

#[test]
fn read_bounded_utf8_file_rejects_directory_and_oversized_files() {
    let dir = std::env::temp_dir().join(format!("loadbench_bounded_read_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    assert!(matches!(
        read_bounded_utf8_file(&dir, 64),
        Err(BoundedReadError::NotRegularFile)
    ));
    let ok = dir.join("ok.txt");
    std::fs::write(&ok, "hello").unwrap();
    assert_eq!(read_bounded_utf8_file(&ok, 5).unwrap(), "hello");
    assert!(matches!(
        read_bounded_utf8_file(&ok, 4),
        Err(BoundedReadError::TooLarge { max_bytes: 4 })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
