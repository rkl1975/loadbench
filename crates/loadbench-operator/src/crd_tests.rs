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
