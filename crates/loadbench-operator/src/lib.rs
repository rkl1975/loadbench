//! `loadbench-operator`: Kubernetes operator reconciling `LoadTest` and `LoadTestCluster`
//! custom resources into coordinator / worker Jobs, Services, mTLS Secrets, and warm worker
//! pools (M8, ADR-0014).

pub mod assets;
pub mod context;
pub mod crd;
pub mod error;
pub mod image_policy;
pub mod leader;
pub mod naming;
pub mod podsec;
pub mod policy;
pub mod reconcile_loadtest;
pub mod secrets;
pub mod status;
pub mod warm_pool;

pub use context::{Context, OperatorConfig, patch_loadtest_status};
pub use crd::{
    AssetKeyPath, AssetObjectRef, AssetRef, ClusterPhase, LoadTest, LoadTestCluster,
    LoadTestClusterSpec, LoadTestClusterStatus, LoadTestPhase, LoadTestSpec, LoadTestStatus,
    SpecRef, crd_manifest_json,
};
pub use error::{OperatorError, Result};
