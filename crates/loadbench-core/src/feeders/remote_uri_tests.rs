use super::*;

#[test]
fn resolves_valid_anonymous_and_configured_object_store_uris() {
    assert_eq!(
        resolve_object_uri("s3://my-bucket.1/dir/users.csv")
            .unwrap()
            .to_string(),
        "https://my-bucket.1.s3.amazonaws.com/dir/users.csv"
    );
    assert_eq!(
        resolve_object_uri("gs://my_bucket/dir/users.csv")
            .unwrap()
            .to_string(),
        "https://storage.googleapis.com/my_bucket/dir/users.csv"
    );
    assert_eq!(
        resolve_object_uri("az://myacct/my-container/blob.csv")
            .unwrap()
            .to_string(),
        "https://myacct.blob.core.windows.net/my-container/blob.csv"
    );
    // Query/fragment characters in keys are percent-encoded instead of altering URI structure.
    let encoded = resolve_object_uri("gs://my_bucket/dir/a?x=1#frag.csv").unwrap();
    assert_eq!(encoded.host(), Some("storage.googleapis.com"));
    assert_eq!(encoded.query(), None);
    assert_eq!(
        encoded.to_string(),
        "https://storage.googleapis.com/my_bucket/dir/a%3Fx%3D1%23frag.csv"
    );
}

#[test]
fn rejects_authority_confusion_and_dot_segment_traversal() {
    for bad in [
        "s3://attacker.example?x/key",
        "s3://.leading/key",
        "s3://trailing-/key",
        "s3://a..b/key",
        "s3://my-bucket/a/../b",
        "s3://my-bucket/./b",
        "s3://my-bucket/a\\b",
        "gs://bucket?param=val/key",
        "gs://bucket/../../other",
        "gs://../key",
        "az://attacker.example?x/c/b",
        "az://myacct/BadContainer/blob",
        "az://myacct/my-container/../other",
    ] {
        assert!(resolve_object_uri(bad).is_err(), "accepted bad URI: {bad}");
    }

    let cfg = FeederObjectStoreConfig::default();
    for bad in [
        "gs://bucket/../../other",
        "s3://bucket/a/../b",
        "az://myacct/my-container/../other",
    ] {
        assert!(
            resolve_object_store_uri(bad, &cfg).is_err(),
            "accepted bad configured URI: {bad}"
        );
    }
}

#[test]
fn validates_s3_region_in_resolve_object_store_uri() {
    for good in ["us-east-1", "eu-central-1", "ap-southeast-2"] {
        let cfg = FeederObjectStoreConfig {
            endpoint_url: None,
            region: Some(good.to_string()),
            path_style: None,
            credentials_file: None,
            credentials: None,
        };
        let uri = resolve_object_store_uri("s3://my-bucket/users.csv", &cfg).unwrap();
        assert_eq!(
            uri.to_string(),
            format!("https://my-bucket.s3.{good}.amazonaws.com/users.csv")
        );
    }
    for bad in [
        "",
        "us-east-1.attacker.example",
        "us-east-1/foo",
        "us-east-1?x=1",
        "us_east_1",
    ] {
        let cfg = FeederObjectStoreConfig {
            endpoint_url: None,
            region: Some(bad.to_string()),
            path_style: None,
            credentials_file: None,
            credentials: None,
        };
        assert!(
            resolve_object_store_uri("s3://my-bucket/users.csv", &cfg).is_err(),
            "accepted bad region: {bad}"
        );
    }
}
