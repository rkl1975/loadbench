//! `LoadTest` and `LoadTestCluster` custom resource definitions (`loadbench.dev/v1alpha1`).

use k8s_openapi::api::core::v1::ResourceRequirements;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::{CustomResource, CustomResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Desired state of a single distributed load test run.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "loadbench.dev",
    version = "v1alpha1",
    kind = "LoadTest",
    plural = "loadtests",
    shortname = "lt",
    namespaced,
    status = "LoadTestStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct LoadTestSpec {
    /// ConfigMap holding the loadbench spec YAML (inline specs are not supported).
    pub spec_config_map_ref: SpecRef,
    /// Number of worker pods (1..=1000).
    #[schemars(range(min = 1, max = 1000))]
    pub workers: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(max = 256),
        regex(pattern = r"^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$")
    )]
    pub image: Option<String>,
    /// Optional `LoadTestCluster` warm pool to run on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_ref: Option<String>,
    /// Optional ConfigMap with a narrowing policy (never widens the operator policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_config_map_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub heartbeat_interval_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0))]
    pub ttl_seconds_after_finished: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceRequirements>,
}

/// Reference to a ConfigMap key holding the spec YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SpecRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Lifecycle phase of a `LoadTest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum LoadTestPhase {
    #[default]
    Pending,
    Provisioning,
    Running,
    Paused,
    Succeeded,
    Failed,
    Stopped,
}

impl LoadTestPhase {
    /// Whether the run has reached a terminal lifecycle state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Stopped)
    }
}

/// Observed state of a `LoadTest`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoadTestStatus {
    #[serde(default)]
    pub phase: LoadTestPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub ready_workers: u32,
    #[serde(default)]
    pub http_reqs_total: u64,
    #[serde(default)]
    pub http_req_failed: u64,
    #[serde(default)]
    pub error_rate: f64,
    #[serde(default)]
    pub rps: f64,
    #[serde(default)]
    pub p95_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_time: Option<String>,
    #[serde(default)]
    pub last_observed_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

/// Desired state of a warm worker pool reused across `LoadTest` runs.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "loadbench.dev",
    version = "v1alpha1",
    kind = "LoadTestCluster",
    plural = "loadtestclusters",
    shortname = "ltc",
    namespaced,
    status = "LoadTestClusterStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct LoadTestClusterSpec {
    #[schemars(range(min = 1, max = 1000))]
    pub pool_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(max = 256),
        regex(pattern = r"^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$")
    )]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceRequirements>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runs_per_worker: Option<u64>,
}

/// Lifecycle phase of a `LoadTestCluster`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum ClusterPhase {
    #[default]
    Pending,
    Ready,
    Busy,
    Degraded,
}

/// Observed state of a `LoadTestCluster`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoadTestClusterStatus {
    #[serde(default)]
    pub phase: ClusterPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub ready_replicas: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_load_test: Option<String>,
    #[serde(default)]
    pub runs_completed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Both CRDs as a pretty-printed JSON `v1/List` (accepted by `kubectl apply -f`).
#[must_use]
pub fn crd_manifest_json() -> String {
    let list = serde_json::json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [LoadTest::crd(), LoadTestCluster::crd()],
    });
    serde_json::to_string_pretty(&list).expect("CRD manifests serialize to JSON")
}

#[cfg(test)]
mod tests {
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
}
