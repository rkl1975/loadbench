//! Offline checks on the shipped `deploy/` manifests (text-based; no YAML dependency).

use std::collections::BTreeSet;
use std::path::PathBuf;

use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::crd_manifest_json;

fn deploy(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

/// Like [`deploy`] but with YAML comment lines removed.
fn deploy_nocomment(rel: &str) -> String {
    deploy(rel)
        .lines()
        .filter(|l| !l.trim_start().starts_with("#"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn quoted_items(line: &str) -> Vec<String> {
    line.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// Collect `group/resource` pairs from the Role document.
fn role_rules(rbac: &str) -> BTreeSet<String> {
    let role = rbac
        .split("\n---")
        .find(|d| d.contains("kind: Role\n"))
        .expect("Role document");
    let mut out = BTreeSet::new();
    let mut groups: Vec<String> = Vec::new();
    for line in role.lines().map(str::trim) {
        let line = line.trim_start_matches("- ");
        if let Some(rest) = line.strip_prefix("apiGroups:") {
            groups = quoted_items(rest);
        } else if let Some(rest) = line.strip_prefix("resources:") {
            for g in &groups {
                for r in quoted_items(rest) {
                    out.insert(format!("{g}/{r}"));
                }
            }
        }
    }
    out
}

#[test]
fn rbac_is_namespaced_and_exact() {
    let rbac = deploy_nocomment("operator/rbac.yaml");
    assert!(!rbac.contains("kind: ClusterRole"));
    assert!(!rbac.contains("kind: ClusterRoleBinding"));
    assert!(!rbac.contains("cluster-admin"));
    assert!(!rbac.contains("\"*\""), "no wildcards");
    assert!(!rbac.contains("customresourcedefinitions"));

    let expected: BTreeSet<String> = [
        "batch/jobs",
        "apps/deployments",
        "/services",
        "/secrets",
        "/configmaps",
        "coordination.k8s.io/leases",
        "loadbench.dev/loadtests",
        "loadbench.dev/loadtests/status",
        "loadbench.dev/loadtests/finalizers",
        "loadbench.dev/loadtestclusters",
        "loadbench.dev/loadtestclusters/status",
        "loadbench.dev/loadtestclusters/finalizers",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(role_rules(&rbac), expected);
}

#[test]
fn networkpolicy_is_default_deny_and_blocks_imds() {
    let np = deploy_nocomment("k8s/networkpolicy.yaml");
    assert!(np.contains("kind: NetworkPolicy"));
    assert!(np.contains("name: loadbench-default-deny"));
    assert!(np.contains("- Ingress") && np.contains("- Egress"));
    assert!(np.contains("169.254.169.254/32"));
    assert!(np.contains("port: 50051"));
    assert!(np.contains("port: 53"));
    // IMDS must only ever appear as an `except`, never as an allowed destination.
    assert_eq!(
        np.matches("169.254.169.254/32").count(),
        np.matches("except:").count()
    );
}

#[test]
fn static_jobs_are_hardened() {
    for f in ["k8s/coordinator-job.yaml", "k8s/worker-job.yaml"] {
        let y = deploy(f);
        assert!(y.contains("automountServiceAccountToken: false"), "{f}");
        assert!(y.contains("runAsNonRoot: true"), "{f}");
        assert!(y.contains("allowPrivilegeEscalation: false"), "{f}");
        assert!(y.contains("readOnlyRootFilesystem: true"), "{f}");
        assert!(y.contains("type: RuntimeDefault"), "{f}");
        assert!(y.contains("- ALL"), "{f}");
    }
}

#[test]
fn readme_uses_worker_pool_identity() {
    let r = deploy("k8s/README.md");
    assert!(r.contains("--workers loadbench-worker-pool"));
}

#[test]
fn crds_json_matches_generator() {
    let shipped: serde_json::Value = serde_json::from_str(&deploy("operator/crds.json")).unwrap();
    let generated: serde_json::Value = serde_json::from_str(&crd_manifest_json()).unwrap();
    assert_eq!(shipped, generated, "regenerate with --print-crd");
}

#[test]
fn crd_schema_has_bounds() {
    let v: serde_json::Value = serde_json::from_str(&crd_manifest_json()).unwrap();
    let spec = &v["items"][0]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
        ["properties"]["workers"];
    assert_eq!(spec["minimum"].as_f64(), Some(1.0));
    assert_eq!(spec["maximum"].as_f64(), Some(1000.0));
    let pool = &v["items"][1]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
        ["properties"]["poolSize"];
    assert_eq!(pool["minimum"].as_f64(), Some(1.0));
    assert_eq!(pool["maximum"].as_f64(), Some(1000.0));
}

#[test]
fn policy_configmap_is_immutable_and_parses() {
    let cm = deploy("operator/policy-configmap.yaml");
    assert!(cm.contains("immutable: true"));
    let body: String = cm
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("policy.yaml:"))
        .skip(1)
        .map(|l| format!("{}\n", l.strip_prefix("    ").unwrap_or(l)))
        .collect();
    let p = OperatorPolicy::from_yaml_str(&body).unwrap();
    assert!(p.max_rps.is_some());
    assert!(!p.cidrs.allow_metadata);
}

#[test]
fn operator_deployment_uses_policy_configmap() {
    let d = deploy("operator/deployment.yaml");
    assert!(d.contains("--operator-policy-configmap"));
    assert!(d.contains("loadbench-operator-policy"));
    assert!(d.contains("readOnlyRootFilesystem: true"));
    assert!(d.contains("serviceAccountName: loadbench-operator"));
}
