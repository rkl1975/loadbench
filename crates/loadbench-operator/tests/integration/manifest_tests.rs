//! Offline checks on the shipped `deploy/` manifests (parsed via `saphyr`) and CLI flag parity
//! between operator pod builders, static Kubernetes manifests, and the documented `loadbench`
//! `coordinator` / `worker` CLI contract.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use http::{Request, Response};
use kube::client::Body;
use loadbench_core::safety::OperatorPolicy;
use loadbench_operator::crd::{LoadTest, LoadTestCluster};
use loadbench_operator::reconcile_loadtest::{build_coordinator_job, build_worker_job};
use loadbench_operator::warm_pool::build_worker_deployment;
use loadbench_operator::{Context, OperatorConfig, crd_manifest_json};
use saphyr::{LoadableYamlNode, YamlOwned};
use tokio::sync::watch;

fn deploy(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn repo_file(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn collect_markup_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()))
    {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_markup_files(&path, out);
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("md" | "html")
        ) {
            out.push(path);
        }
    }
}

fn deploy_yaml(rel: &str) -> Vec<YamlOwned> {
    let raw = deploy(rel);
    YamlOwned::load_from_str(&raw).unwrap_or_else(|e| panic!("parse YAML {rel}: {e}"))
}

fn mapping_get<'a>(node: &'a YamlOwned, key: &str) -> Option<&'a YamlOwned> {
    let map = node.as_mapping()?;
    map.get(&YamlOwned::Value(saphyr::ScalarOwned::String(
        key.to_string(),
    )))
}

fn mapping_str<'a>(node: &'a YamlOwned, key: &str) -> Option<&'a str> {
    mapping_get(node, key)?.as_str()
}

fn mapping_bool(node: &YamlOwned, key: &str) -> Option<bool> {
    mapping_get(node, key)?.as_bool()
}

fn mapping_seq<'a>(node: &'a YamlOwned, key: &str) -> Option<&'a [YamlOwned]> {
    mapping_get(node, key)?.as_sequence().map(Vec::as_slice)
}

fn seq_strings(seq: &[YamlOwned]) -> Vec<String> {
    seq.iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("expected string scalar in YAML sequence, got {item:?}"))
                .to_string()
        })
        .collect()
}

/// Collect `group/resource -> sorted verbs` from the single structured `Role` document in `rbac.yaml`.
fn role_rule_verbs(docs: &[YamlOwned]) -> std::collections::BTreeMap<String, BTreeSet<String>> {
    let roles: Vec<&YamlOwned> = docs
        .iter()
        .filter(|d| mapping_str(d, "kind") == Some("Role"))
        .collect();
    assert_eq!(
        roles.len(),
        1,
        "rbac.yaml must contain exactly one Role document"
    );
    let role = roles[0];
    let rules = mapping_seq(role, "rules").expect("Role.rules sequence");
    let mut out: std::collections::BTreeMap<String, BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for rule in rules {
        let groups = seq_strings(mapping_seq(rule, "apiGroups").expect("rule.apiGroups"));
        let resources = seq_strings(mapping_seq(rule, "resources").expect("rule.resources"));
        let verbs = seq_strings(mapping_seq(rule, "verbs").expect("rule.verbs"));
        assert!(!groups.iter().any(|g| g == "*"), "no wildcard apiGroups");
        assert!(!resources.iter().any(|r| r == "*"), "no wildcard resources");
        assert!(!verbs.iter().any(|v| v == "*"), "no wildcard verbs");
        assert!(
            !resources.iter().any(|r| r == "customresourcedefinitions"),
            "operator must not manage CRDs"
        );
        for g in &groups {
            for r in &resources {
                out.entry(format!("{g}/{r}"))
                    .or_default()
                    .extend(verbs.iter().cloned());
            }
        }
    }
    out
}

#[test]
fn rbac_is_namespaced_and_exact() {
    let docs = deploy_yaml("operator/rbac.yaml");
    assert!(!docs.is_empty(), "rbac.yaml must contain YAML documents");

    for doc in &docs {
        let kind = mapping_str(doc, "kind").expect("document kind");
        assert_ne!(kind, "ClusterRole", "RBAC must stay namespaced");
        assert_ne!(kind, "ClusterRoleBinding", "RBAC must stay namespaced");
        if let Some(meta) = mapping_get(doc, "metadata") {
            assert_ne!(mapping_str(meta, "name"), Some("cluster-admin"));
        }
        if kind == "RoleBinding" {
            let role_ref = mapping_get(doc, "roleRef").expect("RoleBinding.roleRef");
            assert_eq!(mapping_str(role_ref, "kind"), Some("Role"));
            assert_eq!(mapping_str(role_ref, "name"), Some("loadbench-operator"));
            assert_ne!(mapping_str(role_ref, "name"), Some("cluster-admin"));
        }
    }

    let expected: std::collections::BTreeMap<String, BTreeSet<String>> = [
        (
            "batch/jobs",
            &["get", "list", "watch", "create", "delete"][..],
        ),
        (
            "apps/deployments",
            &["get", "list", "watch", "create", "patch"][..],
        ),
        ("/services", &["get", "create", "delete"][..]),
        ("/secrets", &["get", "create", "delete"][..]),
        ("/configmaps", &["get", "create"][..]),
        (
            "coordination.k8s.io/leases",
            &["get", "create", "update"][..],
        ),
        (
            "loadbench.dev/loadtests",
            &["get", "list", "watch", "patch"][..],
        ),
        (
            "loadbench.dev/loadtestclusters",
            &["get", "list", "watch"][..],
        ),
        ("loadbench.dev/loadtests/status", &["patch"][..]),
        ("loadbench.dev/loadtestclusters/status", &["patch"][..]),
        ("loadbench.dev/loadtests/finalizers", &["update"][..]),
        ("loadbench.dev/loadtestclusters/finalizers", &["update"][..]),
    ]
    .into_iter()
    .map(|(k, vs)| (k.to_string(), vs.iter().map(|v| (*v).to_string()).collect()))
    .collect();
    let actual = role_rule_verbs(&docs);
    assert_eq!(actual, expected);
    for forbidden in ["list", "watch", "update", "patch"] {
        assert!(
            !actual["/secrets"].contains(forbidden),
            "secrets must not allow {forbidden}"
        );
        assert!(
            !actual["/services"].contains(forbidden),
            "services must not allow {forbidden}"
        );
    }
    for forbidden in ["list", "watch", "update", "patch", "delete"] {
        assert!(
            !actual["/configmaps"].contains(forbidden),
            "configmaps must not allow {forbidden}"
        );
    }
    for forbidden in ["update", "patch"] {
        assert!(
            !actual["batch/jobs"].contains(forbidden),
            "jobs must not allow {forbidden}"
        );
    }
}

#[test]
fn networkpolicy_is_default_deny_and_blocks_imds() {
    let docs = deploy_yaml("k8s/networkpolicy.yaml");
    assert!(!docs.is_empty());

    let required_excepts = ["169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32"];
    let mut found_default_deny = false;
    let mut saw_port_50051 = false;
    let mut saw_port_53 = false;
    let mut saw_targets_policy = false;
    let mut imds_except_count = 0usize;
    let mut open_cidr_count = 0usize;

    for doc in &docs {
        assert_eq!(mapping_str(doc, "kind"), Some("NetworkPolicy"));
        let name = mapping_get(doc, "metadata")
            .and_then(|m| mapping_str(m, "name"))
            .expect("NetworkPolicy metadata.name");
        let spec = mapping_get(doc, "spec").expect("NetworkPolicy spec");

        if name == "loadbench-default-deny" {
            found_default_deny = true;
            let types = seq_strings(mapping_seq(spec, "policyTypes").expect("policyTypes"));
            assert!(types.iter().any(|t| t == "Ingress"));
            assert!(types.iter().any(|t| t == "Egress"));
            assert!(
                mapping_get(spec, "ingress").is_none(),
                "default-deny must not define ingress allow rules"
            );
            assert!(
                mapping_get(spec, "egress").is_none(),
                "default-deny must not define egress allow rules"
            );
        }

        if name == "loadbench-targets-egress" {
            saw_targets_policy = true;
            let exprs = mapping_get(spec, "podSelector")
                .and_then(|ps| mapping_seq(ps, "matchExpressions"))
                .expect("loadbench-targets-egress must exclude operator via matchExpressions");
            assert!(
                exprs.iter().any(|e| {
                    mapping_str(e, "key") == Some("app.kubernetes.io/component")
                        && mapping_str(e, "operator") == Some("NotIn")
                        && mapping_seq(e, "values")
                            .map(seq_strings)
                            .is_some_and(|v| v == vec!["operator".to_string()])
                }),
                "loadbench-targets-egress must exclude operator pods"
            );
        }

        for dir in ["ingress", "egress"] {
            let Some(rules) = mapping_seq(spec, dir) else {
                continue;
            };
            for rule in rules {
                if let Some(ports) = mapping_seq(rule, "ports") {
                    for p in ports {
                        match mapping_get(p, "port").and_then(YamlOwned::as_integer) {
                            Some(50051) => saw_port_50051 = true,
                            Some(53) => saw_port_53 = true,
                            Some(80 | 443) => {
                                assert_eq!(
                                    name, "loadbench-targets-egress",
                                    "80/443 egress must live in loadbench-targets-egress (excluding operator)"
                                );
                            }
                            _ => {}
                        }
                    }
                }
                let peer_key = if dir == "ingress" { "from" } else { "to" };
                let Some(peers) = mapping_seq(rule, peer_key) else {
                    continue;
                };
                for peer in peers {
                    let Some(ip_block) = mapping_get(peer, "ipBlock") else {
                        continue;
                    };
                    let cidr = mapping_str(ip_block, "cidr").expect("ipBlock.cidr");
                    assert_ne!(
                        cidr, "169.254.169.254/32",
                        "IMDS must never be an allowed destination"
                    );
                    let excepts = mapping_seq(ip_block, "except")
                        .map(seq_strings)
                        .unwrap_or_default();
                    for exc in &excepts {
                        assert!(
                            !exc.contains(':'),
                            "IPv4 ipBlock.except in {name} must not contain IPv6 CIDR {exc}"
                        );
                    }
                    if cidr == "0.0.0.0/0" {
                        open_cidr_count += 1;
                        let has_all = required_excepts
                            .iter()
                            .all(|req| excepts.iter().any(|e| e == req));
                        assert!(
                            has_all,
                            "0.0.0.0/0 egress in {name} must exclude {required_excepts:?}, got {excepts:?}"
                        );
                        imds_except_count += 1;
                    }
                }
            }
        }
    }

    assert!(found_default_deny, "missing loadbench-default-deny policy");
    assert!(
        saw_targets_policy,
        "missing loadbench-targets-egress policy"
    );
    assert!(saw_port_50051, "missing gRPC port 50051 rule");
    assert!(saw_port_53, "missing DNS port 53 rule");
    assert!(open_cidr_count > 0);
    assert_eq!(imds_except_count, open_cidr_count);
}

#[test]
fn static_jobs_are_hardened() {
    for f in ["k8s/coordinator-job.yaml", "k8s/worker-job.yaml"] {
        let docs = deploy_yaml(f);
        assert_eq!(docs.len(), 1, "{f} should contain a single Job document");
        let doc = &docs[0];
        assert_eq!(mapping_str(doc, "kind"), Some("Job"), "{f}");

        let pod_spec = mapping_get(doc, "spec")
            .and_then(|s| mapping_get(s, "template"))
            .and_then(|t| mapping_get(t, "spec"))
            .unwrap_or_else(|| panic!("{f}: missing spec.template.spec"));
        assert_eq!(
            mapping_bool(pod_spec, "automountServiceAccountToken"),
            Some(false),
            "{f}"
        );

        let pod_sc = mapping_get(pod_spec, "securityContext")
            .unwrap_or_else(|| panic!("{f}: missing pod securityContext"));
        assert_eq!(mapping_bool(pod_sc, "runAsNonRoot"), Some(true), "{f}");
        assert_eq!(
            mapping_get(pod_sc, "seccompProfile").and_then(|p| mapping_str(p, "type")),
            Some("RuntimeDefault"),
            "{f}"
        );

        let containers = mapping_seq(pod_spec, "containers")
            .unwrap_or_else(|| panic!("{f}: missing containers"));
        assert!(!containers.is_empty(), "{f}");
        for c in containers {
            let sc = mapping_get(c, "securityContext")
                .unwrap_or_else(|| panic!("{f}: missing container securityContext"));
            assert_eq!(
                mapping_bool(sc, "allowPrivilegeEscalation"),
                Some(false),
                "{f}"
            );
            assert_eq!(
                mapping_bool(sc, "readOnlyRootFilesystem"),
                Some(true),
                "{f}"
            );
            assert_eq!(mapping_bool(sc, "runAsNonRoot"), Some(true), "{f}");
            assert_eq!(
                mapping_get(sc, "seccompProfile").and_then(|p| mapping_str(p, "type")),
                Some("RuntimeDefault"),
                "{f}"
            );
            let drop_caps = mapping_get(sc, "capabilities")
                .and_then(|caps| mapping_seq(caps, "drop"))
                .map(seq_strings)
                .unwrap_or_default();
            assert!(
                drop_caps.iter().any(|cap| cap == "ALL"),
                "{f}: container must drop ALL capabilities"
            );
        }
    }
}

#[test]
fn all_shipped_yaml_manifests_parse_with_saphyr() {
    for rel in [
        "operator/rbac.yaml",
        "operator/deployment.yaml",
        "operator/policy-configmap.yaml",
        "k8s/ca-pin-configmap.yaml",
        "k8s/coordinator-job.yaml",
        "k8s/coordinator-service.yaml",
        "k8s/networkpolicy.yaml",
        "k8s/worker-job.yaml",
    ] {
        let docs = deploy_yaml(rel);
        assert!(!docs.is_empty(), "{rel} must contain at least one document");
        for doc in &docs {
            assert!(
                mapping_str(doc, "apiVersion").is_some_and(|v| !v.is_empty()),
                "{rel}: missing apiVersion"
            );
            assert!(
                mapping_str(doc, "kind").is_some_and(|v| !v.is_empty()),
                "{rel}: missing kind"
            );
            assert!(
                mapping_get(doc, "metadata")
                    .and_then(|m| mapping_str(m, "name"))
                    .is_some_and(|v| !v.is_empty()),
                "{rel}: missing metadata.name"
            );
        }
    }
}

#[test]
fn readme_uses_worker_pool_identity() {
    let r = deploy("k8s/README.md");
    assert!(r.contains("--workers loadbench-worker-pool"));
}

#[test]
fn canonical_install_docs_apply_networkpolicy_before_workloads() {
    let apply = "kubectl apply -f deploy/k8s/networkpolicy.yaml";

    let dist = repo_file("docs/distributed-cluster.md");
    let install_start = dist.find("### Install").expect("operator Install section");
    let install_end = dist[install_start + 1..]
        .find("\n### ")
        .map(|i| install_start + 1 + i)
        .unwrap_or(dist.len());
    let install = &dist[install_start..install_end];
    assert!(
        install.contains(apply),
        "docs/distributed-cluster.md canonical install omits {apply}"
    );
    let rbac_pos = install
        .find("kubectl apply -f deploy/operator/rbac.yaml")
        .expect("RBAC install step");
    let network_pos = install.find(apply).expect("NetworkPolicy install step");
    let deployment_pos = install
        .find("kubectl apply -f deploy/operator/deployment.yaml")
        .expect("operator Deployment install step");
    assert!(
        rbac_pos < network_pos && network_pos < deployment_pos,
        "canonical operator install must apply NetworkPolicy between RBAC and the operator Deployment"
    );

    let readme = deploy("k8s/README.md");
    assert!(readme.contains(apply), "deploy/k8s/README.md omits {apply}");
    let network_pos = readme.find(apply).expect("NetworkPolicy apply step");
    let workload_pos = readme
        .find("kubectl apply -f deploy/k8s/coordinator-service.yaml")
        .expect("workload apply step");
    assert!(
        network_pos < workload_pos,
        "deploy/k8s/README.md must apply NetworkPolicy before coordinator and worker workloads"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../");
    let mut files = vec![root.join("README.md")];
    collect_markup_files(&root.join("docs"), &mut files);
    let mut install_doc_count = 0;
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("docs/audits/") || rel.starts_with("docs/adr/") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let documents_operator_install = text.contains("kubectl apply")
            && text.contains("deploy/operator/rbac.yaml")
            && text.contains("deploy/operator/deployment.yaml");
        if documents_operator_install {
            install_doc_count += 1;
            assert!(
                text.contains("deploy/k8s/networkpolicy.yaml"),
                "{rel} documents operator installation without deploy/k8s/networkpolicy.yaml"
            );
        }
    }
    assert!(
        install_doc_count >= 3,
        "expected operator install coverage in distributed-cluster, getting-started, and site docs"
    );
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
fn crd_schema_constrains_image_override_digest_shape() {
    let v: serde_json::Value = serde_json::from_str(&crd_manifest_json()).unwrap();
    for item in v["items"].as_array().unwrap() {
        let image = &item["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
            ["properties"]["image"];
        assert_eq!(
            image["pattern"].as_str(),
            Some("^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$"),
            "{} image schema",
            item["spec"]["names"]["kind"]
        );
        assert_eq!(
            image["maxLength"].as_u64(),
            Some(256),
            "{} image schema length bound",
            item["spec"]["names"]["kind"]
        );
    }
}

#[test]
fn policy_configmap_is_immutable_and_parses() {
    let docs = deploy_yaml("operator/policy-configmap.yaml");
    assert_eq!(docs.len(), 1);
    let cm = &docs[0];
    assert_eq!(mapping_str(cm, "kind"), Some("ConfigMap"));
    assert_eq!(mapping_bool(cm, "immutable"), Some(true));
    let body = mapping_get(cm, "data")
        .and_then(|d| mapping_str(d, "policy.yaml"))
        .expect("ConfigMap data.policy.yaml");
    let p = OperatorPolicy::from_yaml_str(body).unwrap();
    assert!(p.max_rps.is_some());
    assert!(!p.cidrs.allow_metadata);
}

#[test]
fn operator_deployment_uses_policy_configmap() {
    let docs = deploy_yaml("operator/deployment.yaml");
    assert_eq!(docs.len(), 1);
    let dep = &docs[0];
    assert_eq!(mapping_str(dep, "kind"), Some("Deployment"));
    let pod_spec = mapping_get(dep, "spec")
        .and_then(|s| mapping_get(s, "template"))
        .and_then(|t| mapping_get(t, "spec"))
        .expect("Deployment spec.template.spec");
    assert_eq!(
        mapping_str(pod_spec, "serviceAccountName"),
        Some("loadbench-operator")
    );
    let containers = mapping_seq(pod_spec, "containers").expect("Deployment containers");
    let op = containers
        .iter()
        .find(|c| mapping_str(c, "name") == Some("operator"))
        .expect("operator container");
    let args = seq_strings(mapping_seq(op, "args").expect("operator args"));
    let flag_pos = args
        .iter()
        .position(|a| a == "--operator-policy-configmap")
        .expect("missing --operator-policy-configmap flag");
    assert_eq!(
        args.get(flag_pos + 1).map(String::as_str),
        Some("loadbench-operator-policy")
    );
    let sc = mapping_get(op, "securityContext").expect("operator securityContext");
    assert_eq!(mapping_bool(sc, "readOnlyRootFilesystem"), Some(true));
}

// ---------------------------------------------------------------------------
// Deterministic CLI flag parity contract for `loadbench coordinator` / `worker`
// (mirrors `crates/loadbench-cli/src/commands/cluster/`, specifically
// `coordinator.rs` and `worker.rs`, without requiring a `loadbench_cli`
// `[lib]` crate dependency).
// ---------------------------------------------------------------------------

#[derive(Debug, Parser)]
#[command(name = "loadbench")]
struct LoadbenchCliContract {
    #[command(subcommand)]
    command: LoadbenchSubcommandContract,
}

#[derive(Debug, Subcommand)]
enum LoadbenchSubcommandContract {
    Coordinator(Box<CoordinatorCliContract>),
    Worker(Box<WorkerCliContract>),
}

#[derive(Debug, Args)]
#[allow(dead_code)]
struct CoordinatorCliContract {
    #[arg(long, default_value = "127.0.0.1:50051")]
    listen: SocketAddr,
    #[arg(long)]
    ca: Option<PathBuf>,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long, default_value = "5s")]
    heartbeat_interval: String,
    #[arg(long, alias = "insecure-plaintext")]
    allow_insecure_http: bool,
    #[arg(long)]
    run_id: Option<String>,
    #[arg(long, default_value = "abort")]
    on_worker_drop: String,
    #[arg(long)]
    max_bundle_bytes: Option<u64>,
    #[arg(long)]
    operator_strict_assets: bool,
    #[arg(long)]
    operator_asset_root: Option<PathBuf>,
    #[arg(long = "operator-asset-ref")]
    operator_asset_ref: Vec<String>,
    #[arg(long)]
    spec: Option<PathBuf>,
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_delimiter = ',')]
    allow_hosts: Option<Vec<String>>,
    #[arg(long)]
    allow_loopback: bool,
    #[arg(long)]
    allow_private_cidrs: bool,
    #[arg(long)]
    allow_non_loopback_metrics: bool,
    #[arg(long, default_value_t = 1)]
    min_workers: usize,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    connections: Option<u64>,
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    #[arg(long = "max-cost-usd", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    max_cost_usd: Option<u64>,
    #[arg(long)]
    ui_bind: Option<SocketAddr>,
    #[arg(long, requires = "ui_bind")]
    ui_bearer_token: Option<String>,
    #[arg(long, value_delimiter = ',', requires = "ui_bind")]
    ui_allow_hosts: Vec<String>,
    #[arg(long, value_delimiter = ',', requires = "ui_bind")]
    ui_allow_origins: Vec<String>,
    #[arg(long, requires = "ui_bind")]
    ui_runs_dir: Option<PathBuf>,
    #[arg(long, requires = "ui_bind")]
    ui_tls_cert: Option<PathBuf>,
    #[arg(long, requires = "ui_bind")]
    ui_tls_key: Option<PathBuf>,
    #[arg(long, requires = "ui_bind")]
    ui_allow_insecure_http: bool,
    #[arg(long)]
    oidc_issuer: Option<String>,
    #[arg(long)]
    jwks_url: Option<String>,
    #[arg(long)]
    oidc_audience: Option<String>,
    #[arg(long)]
    oidc_role_claim: Option<String>,
    #[arg(long)]
    tui: bool,
}

#[derive(Debug, Args)]
#[allow(dead_code)]
struct WorkerCliContract {
    #[arg(long)]
    connect: String,
    #[arg(long)]
    ca: Option<PathBuf>,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    ca_pin: Option<String>,
    #[arg(long)]
    max_runs: Option<u64>,
    #[arg(long)]
    worker_id: Option<String>,
    #[arg(long, alias = "insecure-plaintext")]
    allow_insecure_http: bool,
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long)]
    max_rps: Option<u64>,
    #[arg(long)]
    max_in_flight: Option<u64>,
    #[arg(long, value_delimiter = ',')]
    allow_hosts: Option<Vec<String>>,
    #[arg(long)]
    allow_loopback: bool,
    #[arg(long)]
    allow_private_cidrs: bool,
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    #[arg(long)]
    operator_strict_assets: bool,
    #[arg(long)]
    max_bundle_bytes: Option<u64>,
}

fn parse_cli_contract(args: &[String]) -> Result<LoadbenchSubcommandContract, clap::Error> {
    let argv = std::iter::once("loadbench").chain(args.iter().map(String::as_str));
    LoadbenchCliContract::try_parse_from(argv).map(|cli| cli.command)
}

fn test_context() -> (Context, watch::Sender<bool>) {
    let (svc, _handle) = tower_test::mock::pair::<Request<Body>, Response<Body>>();
    let (tx, rx) = watch::channel(true);
    let ctx = Context {
        client: kube::Client::new(svc, "default"),
        namespace: "default".to_string(),
        operator_policy: Arc::new(OperatorPolicy::default()),
        config: OperatorConfig {
            default_image: "ghcr.io/rkl1975/loadbench:v1.0.0".to_string(),
            allowed_image_digests: Default::default(),
            policy_configmap: "loadbench-operator-policy".to_string(),
            lease_name: "loadbench-operator-leader".to_string(),
            identity: "test-operator".to_string(),
            requeue_interval: Duration::from_secs(30),
            job_ttl_seconds: 3600,
            observe_interval: Duration::from_millis(500),
            max_bundle_bytes: loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES,
        },
        is_leader: rx,
        status_tasks: tokio::sync::Mutex::new(HashMap::new()),
    };
    (ctx, tx)
}

#[tokio::test]
async fn cli_arg_parity_for_operator_builders_and_k8s_manifests() {
    let (ctx, _tx) = test_context();

    let lt: LoadTest = serde_json::from_value(serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": { "name": "parity-lt", "namespace": "default", "uid": "uid-parity", "generation": 1 },
        "spec": { "specConfigMapRef": { "name": "my-spec" }, "workers": 3 }
    }))
    .unwrap();
    let policy = OperatorPolicy {
        max_rps: Some(500),
        max_in_flight: Some(100),
        ..OperatorPolicy::default()
    };

    // 1. Operator `build_coordinator_job`
    let coord_job = build_coordinator_job(&lt, &ctx, &policy).expect("build_coordinator_job");
    let coord_args = coord_job
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .containers
        .into_iter()
        .next()
        .unwrap()
        .args
        .expect("coordinator args");
    match parse_cli_contract(&coord_args).expect("build_coordinator_job args match CLI contract") {
        LoadbenchSubcommandContract::Coordinator(c) => {
            assert!(!c.allow_insecure_http);
            assert_eq!(c.min_workers, 3);
            assert!(c.ca.is_some() && c.cert.is_some() && c.key.is_some());
            assert!(c.spec.is_some() && c.policy.is_some() && c.run_id.is_some());
            assert!(c.operator_strict_assets);
            assert_eq!(
                c.operator_asset_root.as_deref(),
                Some(Path::new("/etc/loadbench/assets"))
            );
            assert_eq!(
                c.max_bundle_bytes,
                Some(loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES)
            );
            assert!(c.operator_asset_ref.is_empty());
        }
        other => panic!("expected Coordinator subcommand, got {other:?}"),
    }

    // 1b. Operator `build_coordinator_job` with explicit assetRefs
    let lt_assets: LoadTest = serde_json::from_value(serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTest",
        "metadata": { "name": "parity-assets", "namespace": "default", "uid": "uid-assets", "generation": 1 },
        "spec": {
            "specConfigMapRef": { "name": "my-spec" },
            "workers": 2,
            "assetRefs": [
                {
                    "name": "data",
                    "configMap": {
                        "name": "cm-assets",
                        "items": [{ "key": "users.csv", "path": "users.csv" }]
                    }
                },
                {
                    "name": "creds",
                    "secret": {
                        "name": "sec-assets",
                        "items": [{ "key": "key.pem", "path": "key.pem" }]
                    }
                }
            ]
        }
    }))
    .unwrap();
    let coord_assets_job =
        build_coordinator_job(&lt_assets, &ctx, &policy).expect("build_coordinator_job assetRefs");
    let coord_assets_args = coord_assets_job
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .containers
        .into_iter()
        .next()
        .unwrap()
        .args
        .expect("coordinator assetRefs args");
    match parse_cli_contract(&coord_assets_args)
        .expect("build_coordinator_job assetRefs args match CLI contract")
    {
        LoadbenchSubcommandContract::Coordinator(c) => {
            assert!(c.operator_strict_assets);
            assert_eq!(
                c.operator_asset_root.as_deref(),
                Some(Path::new("/etc/loadbench/assets"))
            );
            assert_eq!(
                c.max_bundle_bytes,
                Some(loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES)
            );
            assert_eq!(c.operator_asset_ref, vec!["creds=secret", "data=configmap"]);
        }
        other => panic!("expected Coordinator subcommand, got {other:?}"),
    }

    // 2. Operator `build_worker_job` (with max_rps & max_in_flight ceilings)
    let worker_job = build_worker_job(&lt, &ctx, &policy).expect("build_worker_job");
    let worker_args = worker_job
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .containers
        .into_iter()
        .next()
        .unwrap()
        .args
        .expect("worker job args");
    match parse_cli_contract(&worker_args).expect("build_worker_job args match CLI contract") {
        LoadbenchSubcommandContract::Worker(w) => {
            assert!(!w.allow_insecure_http);
            assert!(w.connect.starts_with("https://"));
            assert!(w.ca.is_some() && w.cert.is_some() && w.key.is_some() && w.ca_pin.is_some());
            assert!(w.policy.is_some());
            assert_eq!(w.max_rps, Some(500));
            assert_eq!(w.max_in_flight, Some(100));
            assert!(w.operator_strict_assets);
            assert_eq!(
                w.max_bundle_bytes,
                Some(loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES)
            );
        }
        other => panic!("expected Worker subcommand, got {other:?}"),
    }

    // 3. Operator `build_worker_deployment` (warm pool)
    let ltc: LoadTestCluster = serde_json::from_value(serde_json::json!({
        "apiVersion": "loadbench.dev/v1alpha1",
        "kind": "LoadTestCluster",
        "metadata": { "name": "parity-pool", "namespace": "default", "uid": "uid-pool" },
        "spec": { "poolSize": 2 }
    }))
    .unwrap();
    let pool_dep = build_worker_deployment(&ltc, &ctx).expect("build_worker_deployment");
    let pool_args = pool_dep
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .containers
        .into_iter()
        .next()
        .unwrap()
        .args
        .expect("warm pool worker args");
    match parse_cli_contract(&pool_args).expect("build_worker_deployment args match CLI contract") {
        LoadbenchSubcommandContract::Worker(w) => {
            assert!(!w.allow_insecure_http);
            assert!(w.connect.starts_with("https://"));
            assert!(w.ca.is_some() && w.cert.is_some() && w.key.is_some() && w.ca_pin.is_some());
            assert!(w.policy.is_some());
            assert_eq!(w.worker_id.as_deref(), Some("$(POD_NAME)"));
            assert!(w.operator_strict_assets);
            assert_eq!(
                w.max_bundle_bytes,
                Some(loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES)
            );
        }
        other => panic!("expected Worker subcommand, got {other:?}"),
    }

    // 4. Static `deploy/k8s/*.yaml` Job manifests
    for (rel, expected_subcmd) in [
        ("k8s/coordinator-job.yaml", "coordinator"),
        ("k8s/worker-job.yaml", "worker"),
    ] {
        let docs = deploy_yaml(rel);
        let containers = mapping_get(&docs[0], "spec")
            .and_then(|s| mapping_get(s, "template"))
            .and_then(|t| mapping_get(t, "spec"))
            .and_then(|ps| mapping_seq(ps, "containers"))
            .unwrap_or_else(|| panic!("{rel}: missing containers"));
        for container in containers {
            let args = seq_strings(
                mapping_seq(container, "args").unwrap_or_else(|| panic!("{rel}: missing args")),
            );
            let parsed = parse_cli_contract(&args)
                .unwrap_or_else(|e| panic!("{rel}: args {args:?} violate CLI contract: {e}"));
            match (expected_subcmd, parsed) {
                ("coordinator", LoadbenchSubcommandContract::Coordinator(c)) => {
                    assert!(!c.allow_insecure_http, "{rel}");
                    assert!(
                        c.ca.is_some() && c.cert.is_some() && c.key.is_some(),
                        "{rel}"
                    );
                }
                ("worker", LoadbenchSubcommandContract::Worker(w)) => {
                    assert!(!w.allow_insecure_http, "{rel}");
                    assert!(!w.connect.is_empty(), "{rel}");
                    assert!(
                        w.ca.is_some() && w.cert.is_some() && w.key.is_some() && w.ca_pin.is_some(),
                        "{rel}"
                    );
                }
                (want, got) => panic!("{rel}: expected {want}, got {got:?}"),
            }
        }
    }

    // 5. Negative sanity checks: unknown flags and missing required flags fail parsing.
    assert!(
        parse_cli_contract(&["coordinator".to_string(), "--bogus-flag".to_string()]).is_err(),
        "unknown coordinator flag must be rejected"
    );
    assert!(
        parse_cli_contract(&["worker".to_string()]).is_err(),
        "worker without required --connect must be rejected"
    );
}

#[test]
fn shipped_k8s_manifests_pin_explicit_release_tag_not_latest() {
    let version = env!("CARGO_PKG_VERSION");
    let expected_cli = format!("ghcr.io/rkl1975/loadbench:v{version}");
    let expected_op = format!("ghcr.io/rkl1975/loadbench-operator:v{version}");
    let is_digest_for = |image: &str, repo: &str| -> bool {
        let prefix = format!("{repo}@sha256:");
        image.strip_prefix(&prefix).is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    };

    for (rel, repo, expected_tag) in [
        (
            "k8s/coordinator-job.yaml",
            "ghcr.io/rkl1975/loadbench",
            expected_cli.as_str(),
        ),
        (
            "k8s/worker-job.yaml",
            "ghcr.io/rkl1975/loadbench",
            expected_cli.as_str(),
        ),
        (
            "operator/deployment.yaml",
            "ghcr.io/rkl1975/loadbench-operator",
            expected_op.as_str(),
        ),
    ] {
        let docs = deploy_yaml(rel);
        assert_eq!(docs.len(), 1, "{rel} should contain a single document");
        let containers = mapping_get(&docs[0], "spec")
            .and_then(|s| mapping_get(s, "template"))
            .and_then(|t| mapping_get(t, "spec"))
            .and_then(|ps| mapping_seq(ps, "containers"))
            .unwrap_or_else(|| panic!("{rel}: missing containers"));
        assert!(
            !containers.is_empty(),
            "{rel}: expected at least one container"
        );
        for container in containers {
            let image = mapping_str(container, "image")
                .unwrap_or_else(|| panic!("{rel}: container missing image"));
            assert!(
                !image.ends_with(":latest"),
                "{rel}: mutable ':latest' image tag is forbidden (got {image})"
            );
            assert!(
                image == expected_tag || is_digest_for(image, repo),
                "{rel}: expected {expected_tag} or {repo}@sha256:<64 hex>, got {image}"
            );
        }
    }
}
