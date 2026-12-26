//! Worker lifecycle tracking, feature parity checks, drop handling, and lease reaping.

use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_core::config::{CompiledFeatures, Spec};
use loadbench_core::safety::EffectivePolicy;
use tokio::sync::mpsc;

use super::state::CoordinatorState;
use crate::ClusterError;
use crate::coordinator::WorkerDropAction;
use crate::grpc::unix_ms_now;

impl CoordinatorState {
    /// Number of currently registered workers.
    pub async fn worker_count(&self) -> usize {
        self.workers.read().await.len()
    }

    /// Number of registered workers with an active `ControlStream` subscription.
    pub async fn connected_control_count(&self) -> usize {
        self.workers
            .read()
            .await
            .values()
            .filter(|w| w.control_tx.as_ref().is_some_and(|tx| !tx.is_closed()))
            .count()
    }

    /// Verify both coordinator compiled features (`check_spec_features`) and every registered
    /// worker's compiled features against all optional capabilities required by `spec`
    /// (`protocols`, `http3`, `telemetry`, `scripting`, `llm`, `m5-spec`).
    // allow-public-api: called by loadbench-cluster integration tests
    pub async fn check_worker_feature_parity(&self, spec: &Spec) -> Result<(), ClusterError> {
        self.check_worker_feature_parity_with_policy(spec, &EffectivePolicy::default())
            .await
    }

    /// Verify coordinator and every registered worker's compiled features against all optional
    /// capabilities required by `spec` and `effective` policy (including LLM cost caps and
    /// pricing floors).
    pub async fn check_worker_feature_parity_with_policy(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
    ) -> Result<(), ClusterError> {
        let require_ceiling_presence =
            effective.max_rps.is_some() || effective.max_in_flight.is_some();
        self.check_worker_feature_parity_with_workload(spec, effective, require_ceiling_presence)
            .await
    }

    /// Verify coordinator and every registered worker's compiled features against all optional
    /// capabilities required by `spec`, `effective` policy, and optional workload-derived
    /// `ceiling-presence`.
    pub async fn check_worker_feature_parity_with_workload(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
        require_ceiling_presence: bool,
    ) -> Result<(), ClusterError> {
        loadbench_core::config::check_spec_features(spec)?;
        loadbench_core::config::check_policy_features(effective)?;
        let mut required = loadbench_core::config::required_run_features(spec, effective);
        if require_ceiling_presence
            && !required
                .iter()
                .any(|(feature, _, _)| *feature == "ceiling-presence")
        {
            required.push((
                "ceiling-presence",
                "max_rps/max_in_flight ceiling presence",
                "/safety".to_string(),
            ));
        }
        if self.strict_operator_assets.load(Ordering::SeqCst) {
            let mut lacking: Vec<String> = {
                let guard = self.workers.read().await;
                guard
                    .iter()
                    .filter(|(_, w)| !w.strict_feeder_bundles)
                    .map(|(id, _)| id.clone())
                    .collect()
            };
            lacking.sort();
            if let Some(worker_id) = lacking.into_iter().next() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id,
                    feature: "strict-feeder-bundles".to_string(),
                    capability: "strict operator asset boundary / feeder_bundles".to_string(),
                });
            }
        }
        if required.is_empty() {
            return Ok(());
        }

        let coordinator_features = CompiledFeatures::current();
        for (feature, capability, path) in &required {
            if !coordinator_features.supports(feature) {
                return Err(ClusterError::Config(
                    loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature,
                        capability,
                        path: path.clone(),
                    },
                ));
            }
        }

        let mut registered: Vec<(String, CompiledFeatures)> = {
            let guard = self.workers.read().await;
            guard
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect()
        };
        registered.sort_by(|a, b| a.0.cmp(&b.0));

        for (worker_id, features) in registered {
            for (feature, capability, _) in &required {
                if !features.supports(feature) {
                    return Err(ClusterError::FeatureParityMismatch {
                        worker_id,
                        feature: (*feature).to_string(),
                        capability: (*capability).to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Atomically verify worker feature parity against `spec` and bind `required_spec_features`
    /// so subsequent late-joining workers missing required features are rejected at `register_worker`
    /// and `control_stream` (closing the pre-flight -> `broadcast_start_run_scheduled` TOCTOU window).
    // allow-public-api: called by loadbench-cli cluster tests and loadbench-cluster integration tests
    pub async fn check_and_bind_feature_parity(&self, spec: &Spec) -> Result<(), ClusterError> {
        self.check_and_bind_feature_parity_with_policy(spec, &EffectivePolicy::default())
            .await
    }

    /// Atomically verify worker feature parity against `spec` and `effective` policy and bind
    /// `required_run_features` so subsequent late-joining workers missing required features are
    /// rejected at `register_worker` and `control_stream`.
    pub async fn check_and_bind_feature_parity_with_policy(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
    ) -> Result<(), ClusterError> {
        let require_ceiling_presence =
            effective.max_rps.is_some() || effective.max_in_flight.is_some();
        self.check_and_bind_feature_parity_with_workload(spec, effective, require_ceiling_presence)
            .await
    }

    /// Atomically verify worker feature parity against `spec`, `effective` policy, and optional
    /// workload-derived `ceiling-presence`, then bind the required features so late-joining
    /// workers missing any required feature are rejected at `register_worker` and `control_stream`.
    pub async fn check_and_bind_feature_parity_with_workload(
        &self,
        spec: &Spec,
        effective: &EffectivePolicy,
        require_ceiling_presence: bool,
    ) -> Result<(), ClusterError> {
        loadbench_core::config::check_spec_features(spec)?;
        loadbench_core::config::check_policy_features(effective)?;
        let mut required = loadbench_core::config::required_run_features(spec, effective);
        if require_ceiling_presence
            && !required
                .iter()
                .any(|(feature, _, _)| *feature == "ceiling-presence")
        {
            required.push((
                "ceiling-presence",
                "max_rps/max_in_flight ceiling presence",
                "/safety".to_string(),
            ));
        }

        let coordinator_features = CompiledFeatures::current();
        for (feature, capability, path) in &required {
            if !coordinator_features.supports(feature) {
                return Err(ClusterError::Config(
                    loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature,
                        capability,
                        path: path.clone(),
                    },
                ));
            }
        }

        let mut bound_guard = self.bound_spec_features.write().await;
        let workers_guard = self.workers.read().await;

        if self.strict_operator_assets.load(Ordering::SeqCst) {
            let mut lacking: Vec<String> = workers_guard
                .iter()
                .filter(|(_, w)| !w.strict_feeder_bundles)
                .map(|(id, _)| id.clone())
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.into_iter().next() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id,
                    feature: "strict-feeder-bundles".to_string(),
                    capability: "strict operator asset boundary / feeder_bundles".to_string(),
                });
            }
        }

        if !required.is_empty() {
            let mut registered: Vec<(String, CompiledFeatures)> = workers_guard
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect();
            registered.sort_by(|a, b| a.0.cmp(&b.0));

            for (worker_id, features) in registered {
                for (feature, capability, _) in &required {
                    if !features.supports(feature) {
                        return Err(ClusterError::FeatureParityMismatch {
                            worker_id,
                            feature: (*feature).to_string(),
                            capability: (*capability).to_string(),
                        });
                    }
                }
            }
        }

        let pairs: Vec<(&'static str, &'static str)> =
            required.into_iter().map(|(f, c, _)| (f, c)).collect();
        *bound_guard = Some(pairs);
        Ok(())
    }

    /// Wait briefly for connected `ControlStream` receivers to drain/disconnect after `broadcast_stop`.
    pub async fn wait_for_control_drain(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let any_open = {
                let guard = self.workers.read().await;
                guard
                    .values()
                    .filter_map(|w| w.control_tx.as_ref())
                    .any(|tx| !tx.is_closed())
            };
            if !any_open || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Number of workers that have emitted their final `is_final = true` metrics delta.
    pub async fn finished_worker_count(&self) -> usize {
        self.merger.lock().await.finished_worker_count()
    }

    /// Whether `StartRun` has been prepared and dispatched to participating workers.
    #[must_use]
    pub fn is_run_dispatched(&self) -> bool {
        self.run_dispatched.load(Ordering::SeqCst)
    }

    /// Returns `true` when at least one active/dispatched worker is tracked and all such
    /// workers have emitted `is_final = true`.
    pub async fn all_workers_finished(&self) -> bool {
        let (worker_ids, merger) = if self.run_dispatched.load(Ordering::SeqCst) {
            let merger = self.merger.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let ids: Vec<String> = dispatched.iter().cloned().collect();
            (ids, merger)
        } else {
            let workers = self.workers.read().await;
            let merger = self.merger.lock().await;
            let ids: Vec<String> = workers.keys().cloned().collect();
            (ids, merger)
        };
        if worker_ids.is_empty() {
            return false;
        }
        worker_ids.iter().all(|id| merger.is_worker_finished(id))
    }

    /// Number of tracked active/dispatched workers that have not yet emitted `is_final = true`.
    pub async fn missing_final_frame_count(&self) -> usize {
        let (worker_ids, merger) = if self.run_dispatched.load(Ordering::SeqCst) {
            let merger = self.merger.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let ids: Vec<String> = dispatched.iter().cloned().collect();
            (ids, merger)
        } else {
            let workers = self.workers.read().await;
            let merger = self.merger.lock().await;
            let ids: Vec<String> = workers.keys().cloned().collect();
            (ids, merger)
        };
        worker_ids
            .iter()
            .filter(|id| !merger.is_worker_finished(id))
            .count()
    }

    /// Record an RTT probe sample for `worker_id` during `READY`.
    // allow-public-api: called by loadbench-cluster integration tests (sharding_rebalance.rs)
    pub async fn record_worker_rtt_probe(&self, worker_id: &str, rtt: Duration) {
        self.planner.lock().await.record_rtt_probe(worker_id, rtt);
    }

    /// Handle a dropped worker according to `--on-worker-drop abort|continue|rebalance`.
    pub async fn handle_worker_drop(&self, worker_id: &str) -> WorkerDropAction {
        let action = {
            let mut workers = self.workers.write().await;
            let mut merger = self.merger.lock().await;
            let mut leasers = self.unique_leasers.lock().await;
            let mut planner = self.planner.lock().await;
            let mut dispatched = self.dispatched_workers.write().await;

            workers.remove(worker_id);
            self.remove_session_binding(worker_id);
            merger.remove_worker(worker_id);
            for leaser in leasers.values_mut() {
                leaser.expire_worker_leases(worker_id, "worker dropped");
            }
            dispatched.remove(worker_id);
            planner.handle_worker_drop(worker_id)
        };
        match &action {
            WorkerDropAction::Abort { reason } => {
                let _ = self.broadcast_stop(&self.run_id, reason).await;
            }
            WorkerDropAction::Continue { .. } => {}
            WorkerDropAction::Rebalance { updated_slices } => {
                let has_arrival_rate = {
                    let planner = self.planner.lock().await;
                    planner.workload().rate_per_sec > 0
                };
                if has_arrival_rate {
                    let _ = self
                        .send_sharded_scale_rate(&self.run_id, updated_slices)
                        .await;
                }
            }
        }
        action
    }

    /// Inspect registered workers for expired `3x` heartbeat leases or closed control streams,
    /// skipping workers that have already emitted their final `is_final = true` metrics delta.
    /// Invokes [`Self::handle_worker_drop`] for each dropped worker and returns the resulting actions.
    pub async fn reap_dropped_workers(&self) -> Vec<(String, WorkerDropAction)> {
        let now_ms = unix_ms_now();
        let hb_ms = u64::try_from(self.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3).max(1);

        let (candidates, non_dispatched_expired): (Vec<String>, Vec<String>) = {
            let workers = self.workers.read().await;
            let planner = self.planner.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let run_dispatched = self.run_dispatched.load(Ordering::SeqCst);
            let mut active_candidates = Vec::new();
            let mut non_dispatched = Vec::new();
            for (id, w) in workers.iter() {
                let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                let lease_expired = now_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                if ctrl_closed || lease_expired {
                    let is_participant = if run_dispatched {
                        dispatched.contains(id)
                    } else {
                        w.control_tx.is_some() || planner.is_active_worker(id)
                    };
                    if is_participant {
                        active_candidates.push(id.clone());
                    } else {
                        non_dispatched.push(id.clone());
                    }
                }
            }
            (active_candidates, non_dispatched)
        };

        if !non_dispatched_expired.is_empty() {
            let mut workers = self.workers.write().await;
            let mut merger = self.merger.lock().await;
            let mut leasers = self.unique_leasers.lock().await;
            let mut planner = self.planner.lock().await;
            let dispatched = self.dispatched_workers.read().await;
            let dispatched_now = self.run_dispatched.load(Ordering::SeqCst);
            for id in &non_dispatched_expired {
                let still_non_dispatched = workers.get(id).is_some_and(|w| {
                    if dispatched_now {
                        !dispatched.contains(id)
                    } else {
                        w.control_tx.is_none() && !planner.is_active_worker(id)
                    }
                });
                if still_non_dispatched {
                    workers.remove(id);
                    self.remove_session_binding(id);
                    planner.remove_prerun_worker(id);
                    merger.remove_worker(id);
                    for leaser in leasers.values_mut() {
                        leaser.expire_worker_leases(id, "expired non-dispatched worker pruned");
                    }
                }
            }
        }

        if candidates.is_empty() {
            return Vec::new();
        }

        let mut dropped_ids: Vec<String> = {
            let merger = self.merger.lock().await;
            candidates
                .into_iter()
                .filter(|id| !merger.is_worker_finished(id))
                .collect()
        };
        dropped_ids.sort();

        let mut actions = Vec::with_capacity(dropped_ids.len());
        for worker_id in dropped_ids {
            let action = self.handle_worker_drop(&worker_id).await;
            actions.push((worker_id, action));
        }
        actions
    }

    /// Prune workers whose `control_tx` is already closed or whose `3x` heartbeat lease has
    /// expired prior to `StartRun`, removing them from `workers`, `planner`, `merger`, and
    /// `unique_leasers` **without** triggering `OnWorkerDrop::Abort` or `broadcast_stop`.
    pub async fn prune_prerun_dropped_workers(&self) -> Vec<String> {
        let now_ms = unix_ms_now();
        let hb_ms = u64::try_from(self.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3).max(1);

        let mut candidates: Vec<String> = {
            let workers = self.workers.read().await;
            workers
                .iter()
                .filter_map(|(id, w)| {
                    let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                    let lease_expired = now_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                    (ctrl_closed || lease_expired).then(|| id.clone())
                })
                .collect()
        };
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort();

        let mut pruned = Vec::new();
        {
            let mut workers = self.workers.write().await;
            let mut planner = self.planner.lock().await;
            let verify_ms = unix_ms_now();
            for id in candidates {
                let still_dropped = workers.get(&id).is_some_and(|w| {
                    let ctrl_closed = w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed);
                    let lease_expired =
                        verify_ms.saturating_sub(w.last_heartbeat_unix_ms) > lease_ms;
                    ctrl_closed || lease_expired
                });
                if still_dropped {
                    workers.remove(&id);
                    planner.remove_prerun_worker(&id);
                    pruned.push(id);
                }
            }
        }
        if !pruned.is_empty() {
            for id in &pruned {
                self.remove_session_binding(id);
            }
            {
                let mut merger = self.merger.lock().await;
                for id in &pruned {
                    merger.remove_worker(id);
                }
            }
            {
                let mut leasers = self.unique_leasers.lock().await;
                for leaser in leasers.values_mut() {
                    for id in &pruned {
                        leaser.expire_worker_leases(id, "pre-run worker pruned");
                    }
                }
            }
        }
        pruned
    }
}
