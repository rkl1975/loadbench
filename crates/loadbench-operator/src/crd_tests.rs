use super::*;

#[test]
fn crd_manifest_is_valid_json_list() {
    let v: serde_json::Value = serde_json::from_str(&crd_manifest_json()).unwrap();
    assert_eq!(v["kind"], "List");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["metadata"]["name"], "loadtests.loadbench.dev");
    assert_eq!(
        items[1]["metadata"]["name"],
        "loadtestclusters.loadbench.dev"
    );
}

#[test]
fn loadtest_crd_exposes_asset_refs_schema_and_cel_rules() {
    let v: serde_json::Value = serde_json::from_str(&crd_manifest_json()).unwrap();
    let spec =
        &v["items"][0]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
    let required = spec["required"].as_array().unwrap();
    assert!(
        !required.iter().any(|r| r == "assetRefs"),
        "assetRefs must remain optional"
    );

    let asset_refs = &spec["properties"]["assetRefs"];
    assert_eq!(asset_refs["maxItems"].as_u64(), Some(32));
    let list_rules = asset_refs["x-kubernetes-validations"].as_array().unwrap();
    assert!(list_rules.iter().any(|r| {
        r["rule"]
            .as_str()
            .is_some_and(|s| s.contains("b.name == a.name"))
    }));

    let ref_schema = &asset_refs["items"];
    let ref_rules = ref_schema["x-kubernetes-validations"].as_array().unwrap();
    assert!(
        ref_rules
            .iter()
            .any(|r| r["rule"].as_str() == Some("has(self.configMap) != has(self.secret)"))
    );
    assert_eq!(
        ref_schema["properties"]["name"]["pattern"].as_str(),
        Some("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
    );

    for kind_key in ["configMap", "secret"] {
        let obj = &ref_schema["properties"][kind_key];
        assert!(obj["properties"]["name"]["pattern"].is_string());
        let items = &obj["properties"]["items"];
        assert_eq!(items["minItems"].as_u64(), Some(1));
        assert_eq!(items["maxItems"].as_u64(), Some(64));
        let item_list_rules = items["x-kubernetes-validations"].as_array().unwrap();
        assert_eq!(item_list_rules.len(), 2, "{kind_key} items CEL rules");
        let kp = &items["items"]["properties"];
        assert_eq!(
            kp["key"]["x-kubernetes-validations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            kp["path"]["x-kubernetes-validations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(kp["key"]["pattern"].is_string());
        assert!(kp["path"]["pattern"].is_string());
    }
}
