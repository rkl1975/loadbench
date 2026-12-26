//! Coordinator secret sets, feeder/proto/WASM bundles, and unique feeder batch leasers.

use super::state::CoordinatorState;
use crate::data_sync::{FeederBundle, ProtoBundleData, SecretSet, UniqueBatchLeaser, WasmBundle};
use crate::pb::control_command;

impl CoordinatorState {
    /// Set coordinator-resolved `${ENV_VAR}` taint secrets (filtered to `worker_spec`)
    /// and broadcast the merged [`SecretSet`] to connected workers.
    pub async fn set_env_taint_secrets(&self, secrets: Vec<String>) -> u32 {
        let mut deduped = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for secret in secrets {
            if secret.chars().count() >= loadbench_core::safety::MIN_TAINT_LEN
                && seen.insert(secret.clone())
            {
                deduped.push(secret);
            }
        }
        for secret in &deduped {
            self.redactor.add_global_secret(secret);
        }
        {
            let mut base_guard = self.base_taint_secrets.write().await;
            *base_guard = deduped.clone();
        }
        let merged = {
            let mut guard = self.secret_set.write().await;
            guard.taint_secrets = deduped;
            guard.clone()
        };
        let proto = merged.to_proto();
        self.broadcast_control(control_command::Payload::SecretSet(proto))
            .await
    }

    /// Store and broadcast a [`SecretSet`] update to all connected workers,
    /// preserving any coordinator-configured `base_taint_secrets`.
    pub async fn broadcast_secret_set(&self, mut secret_set: SecretSet) -> u32 {
        let base_taints = self.base_taint_secrets.read().await.clone();
        if !base_taints.is_empty() {
            let mut seen: std::collections::BTreeSet<String> =
                secret_set.taint_secrets.iter().cloned().collect();
            for s in base_taints {
                if seen.insert(s.clone()) {
                    secret_set.taint_secrets.push(s);
                }
            }
        }
        let proto = {
            let mut guard = self.secret_set.write().await;
            if secret_set.version < guard.version {
                return 0;
            }
            for s in &secret_set.taint_secrets {
                self.redactor.add_global_secret(s);
            }
            for entry in &secret_set.entries {
                if entry.is_secret {
                    self.redactor.add_global_secret(&entry.value);
                }
            }
            let proto = secret_set.to_proto();
            *guard = secret_set;
            proto
        };
        self.broadcast_control(control_command::Payload::SecretSet(proto))
            .await
    }

    /// Register a chunked [`FeederBundle`] for worker download via `StreamFeederBundle`.
    // allow-public-api: called by loadbench-cluster integration tests (data_sync_tests.rs)
    pub async fn register_feeder_bundle(&self, bundle: FeederBundle) {
        self.feeder_bundles
            .write()
            .await
            .insert(bundle.feeder_name.clone(), bundle);
    }

    /// Register the run's content-addressed WASM hook modules (from
    /// [`prepare_worker_spec_with_wasm`](crate::data_sync::prepare_worker_spec_with_wasm)) for
    /// worker download via `StreamWasmBundle`. Replaces any previously registered bundle.
    pub async fn register_wasm_bundle(&self, bundle: WasmBundle) {
        *self.wasm_bundle.write().await = bundle;
    }

    /// Register a chunked [`ProtoBundleData`] for worker download via `StreamProtoBundle`.
    pub async fn register_proto_bundle(&self, bundle: ProtoBundleData) {
        self.proto_bundles
            .write()
            .await
            .insert(bundle.bundle_id.clone(), bundle);
    }

    /// Register a [`UniqueBatchLeaser`] for dynamic `unique` feeder batch leasing.
    // allow-public-api: called by loadbench-cluster integration tests (data_sync_tests.rs)
    pub async fn register_unique_leaser(&self, leaser: UniqueBatchLeaser, name: impl Into<String>) {
        self.unique_leasers.lock().await.insert(name.into(), leaser);
    }

    /// Enable or disable strict operator asset enforcement (`strict_feeder_bundles` parity).
    #[must_use]
    pub fn with_strict_operator_assets(self, enabled: bool) -> Self {
        self.strict_operator_assets
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        self
    }

    /// Store precomputed shard sources captured before socket bind so dispatch never rereads files.
    pub async fn set_precomputed_feeder_shards(
        &self,
        sources: Vec<crate::feeder_shard::FeederShardSource>,
    ) {
        *self.precomputed_feeder_shards.write().await = Some(sources);
    }

    /// Register all bundles, precomputed shard sources, and tainted feeder secrets from a
    /// strict [`PreparedAssetSet`](crate::operator_assets::PreparedAssetSet).
    pub async fn register_prepared_assets(
        &self,
        prepared: &crate::operator_assets::PreparedAssetSet,
    ) {
        self.strict_operator_assets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for entry in &prepared.feeder_secrets {
            if entry.is_secret && !entry.value.is_empty() {
                self.redactor.add_global_secret(&entry.value);
            }
        }
        self.register_wasm_bundle(prepared.wasm_bundle.clone())
            .await;
        #[cfg(feature = "protocols")]
        if let Some(proto) = &prepared.proto_bundle {
            self.register_proto_bundle(proto.clone()).await;
        }
        for bundle in &prepared.feeder_bundles {
            self.register_feeder_bundle(bundle.clone()).await;
        }
        self.set_precomputed_feeder_shards(prepared.local_feeder_shard_sources.clone())
            .await;
    }
}
