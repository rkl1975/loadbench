//! Coordinator run dispatch, feeder sharding preparation, live scaling, and worker drop reaping.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use loadbench_core::config::{CompiledFeatures, Spec};
use loadbench_core::safety::ssrf_policy_from_effective;
use tokio::sync::mpsc;
use tonic::Status;

use super::coordinator_state::CoordinatorState;
use super::unix_ms_now;
use super::worker_exec::{start_run_max_in_flight, start_run_max_rps};
use crate::ClusterError;
use crate::coordinator::{ClusterWorkload, StartSchedule, WorkerDropAction, WorkerSlice};
use crate::data_sync::{DataSyncError, assign_global_vu_offsets, shard_cost_cap_nano};
use crate::pb::{ControlCommand, ScaleRateCommand, StartRunCommand, StopCommand, control_command};

impl CoordinatorState {
    fn required_features_for_start_cmd(
        template: &StartRunCommand,
    ) -> Result<Vec<(&'static str, &'static str, String)>, ClusterError> {
        let mut required = if template.spec_yaml.trim().is_empty() {
            Vec::new()
        } else {
            let spec: Spec = serde_json::from_str(&template.spec_yaml).map_err(|e| {
                ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                    "invalid serialized worker spec: {e}"
                )))
            })?;
            loadbench_core::config::required_spec_features(&spec)
        };

        if template.max_estimated_cost_nano_usd.is_some()
            || template.llm_operator_managed
            || !template.llm_operator_pricing.is_empty()
        {
            let (capability, path) = if template.max_estimated_cost_nano_usd.is_some() {
                ("llm_cost_cap", "/safety/max_estimated_cost_usd")
            } else if !template.llm_operator_pricing.is_empty() {
                ("llm_pricing", "/pricing")
            } else {
                ("llm", "/safety/max_estimated_cost_usd")
            };
            if !required.iter().any(|(feature, _, _)| *feature == "llm") {
                required.push(("llm", capability, path.to_string()));
            }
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

        Ok(required)
    }

    pub(super) async fn prepare_start_run_slices_checked(
        &self,
        template: &StartRunCommand,
        workload: ClusterWorkload,
        now_ms: u64,
        require_feeder_sharding: bool,
    ) -> Result<
        (
            Vec<(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)>,
            Vec<WorkerSlice>,
            StartSchedule,
        ),
        ClusterError,
    > {
        let required = Self::required_features_for_start_cmd(template)?;
        let parsed_spec: Option<Spec> = if template.spec_yaml.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<Spec>(&template.spec_yaml).ok()
        };

        let mut workers = self.workers.write().await;
        let mut merger = self.merger.lock().await;
        let mut leasers = self.unique_leasers.lock().await;
        let mut planner = self.planner.lock().await;

        let stale_ids: Vec<String> = workers
            .iter()
            .filter_map(|(id, w)| {
                let open = w.control_tx.as_ref().is_some_and(|tx| !tx.is_closed());
                (!open).then(|| id.clone())
            })
            .collect();
        for id in &stale_ids {
            workers.remove(id);
            self.remove_session_binding(id);
            planner.remove_prerun_worker(id);
            merger.remove_worker(id);
            for leaser in leasers.values_mut() {
                leaser.expire_worker_leases(id, "pre-run unsubscribed/disconnected worker pruned");
            }
        }

        // Validate every participating worker's features before mutating `planner`,
        // `dispatched_workers`, `run_dispatched`, or `llm_cost_cap_nano_usd`.
        if !required.is_empty() {
            let mut active_workers: Vec<(String, CompiledFeatures)> = workers
                .iter()
                .map(|(id, w)| (id.clone(), w.features))
                .collect();
            active_workers.sort_by(|a, b| a.0.cmp(&b.0));
            for (worker_id, features) in active_workers {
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

        if require_feeder_sharding {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.feeder_sharding)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "feeder-sharding".to_string(),
                    capability: "feeder_shards".to_string(),
                });
            }
        }

        if workload.max_rps.is_some() || workload.max_in_flight.is_some() {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.features.ceiling_presence)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "ceiling-presence".to_string(),
                    capability: "max_rps/max_in_flight ceiling presence".to_string(),
                });
            }
        }

        if let Some(spec) = parsed_spec.as_ref()
            && spec.phases.len() > 1
        {
            let mut lacking: Vec<&String> = workers
                .iter()
                .filter(|(_, w)| !w.per_phase_sharding)
                .map(|(id, _)| id)
                .collect();
            lacking.sort();
            if let Some(worker_id) = lacking.first() {
                return Err(ClusterError::FeatureParityMismatch {
                    worker_id: (*worker_id).clone(),
                    feature: "per-phase-sharding".to_string(),
                    capability: "deterministic per-phase sharding".to_string(),
                });
            }
        }

        planner.set_workload(workload);
        let slices = planner.compute_slices();
        let schedule = planner.compute_start_schedule(now_ms);
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)> = slices
            .iter()
            .filter_map(|slice| {
                workers
                    .get(&slice.worker_id)
                    .and_then(|w| w.control_tx.clone())
                    .map(|tx| (tx, slice.clone()))
            })
            .collect();
        {
            let mut dispatched = self.dispatched_workers.write().await;
            *dispatched = targets.iter().map(|(_, s)| s.worker_id.clone()).collect();
            self.run_dispatched.store(true, Ordering::SeqCst);
        }
        Ok((targets, slices, schedule))
    }

    /// Validate coordinator and every target worker's capabilities against `cmd`, then shard and
    /// broadcast a `StartRunCommand` across active workers.
    ///
    /// Fails closed before mutating `run_dispatched` or `llm_cost_cap_nano_usd` or sending any
    /// command when the coordinator or any worker lacks required capabilities.
    pub async fn try_broadcast_start_run(
        &self,
        mut cmd: StartRunCommand,
    ) -> Result<u32, ClusterError> {
        let sources = self.prepare_feeder_sharding(&mut cmd).await?;
        let require_sharding = !sources.is_empty() || !cmd.feeder_secrets.is_empty();
        let (targets, slices, _) = self
            .prepare_start_run_slices_checked(
                &cmd,
                ClusterWorkload {
                    rate_per_sec: cmd.rate_per_sec,
                    vus: cmd.vus,
                    max_in_flight: start_run_max_in_flight(&cmd),
                    max_rps: start_run_max_rps(&cmd),
                    connections: cmd.connections,
                },
                unix_ms_now(),
                require_sharding,
            )
            .await?;
        let shards = crate::feeder_shard::plan_feeder_shards(
            &sources,
            &slices,
            crate::feeder_shard::feeder_base_seed(&cmd.run_id),
        )?;
        Ok(self
            .send_sharded_start_targets(&cmd, &targets, &slices, cmd.start_at_unix_ms, &shards)
            .await)
    }

    /// M9 #151: strip feeder `object_store` credentials out of `cmd.spec_yaml` into
    /// `cmd.feeder_secrets`, and load the row index of every shardable indexed feeder (using
    /// the credentials before they are stripped, through `operator_policy ∩ spec.safety`).
    ///
    /// Called by the `try_broadcast_start_run*` entry points; public for inspection/tests.
    ///
    /// # Errors
    /// [`ClusterError::DataSync`] when `spec_yaml` is not a valid serialized worker spec, or a
    /// `unique` / `per_vu` feeder cannot be indexed for sharding (fail closed: opening it in full
    /// on every worker would duplicate rows; the message names the feeder, never a credential).
    pub async fn prepare_feeder_sharding(
        &self,
        cmd: &mut StartRunCommand,
    ) -> Result<Vec<crate::feeder_shard::FeederShardSource>, ClusterError> {
        if cmd.spec_yaml.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut spec: Spec = serde_json::from_str(&cmd.spec_yaml).map_err(|e| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                "invalid serialized worker spec: {e}"
            )))
        })?;
        if spec.feeders.is_empty() {
            return Ok(Vec::new());
        }
        let effective = self.operator_policy.intersect(&spec.safety);
        let ssrf = ssrf_policy_from_effective(&effective);
        let redactor = loadbench_core::safety::Redactor::new();
        // M5: preload `object_store.credentials_file` bytes and taint all feeder credentials
        // (all modes) BEFORE `load_feeder_shard_sources` / `load_index`, then strip into
        // `cmd.feeder_secrets` afterward so coordinator uses real paths while workers never do.
        let preloaded_files = crate::feeder_shard::preload_feeder_credentials_files(
            &spec,
            &self.feeder_auth.secret_files,
        )
        .map_err(ClusterError::DataSync)?;
        let coord_auth = loadbench_core::feeders::ObjectStoreAuthOptions {
            secret_files: preloaded_files,
            ..self.feeder_auth.clone()
        };
        crate::feeder_shard::taint_all_feeder_credentials(
            &spec,
            &coord_auth.secret_files,
            &redactor,
        );
        crate::feeder_shard::taint_all_feeder_credentials(
            &spec,
            &coord_auth.secret_files,
            &self.redactor,
        );
        let sources =
            crate::feeder_shard::load_feeder_shard_sources(&spec, &ssrf, &redactor, &coord_auth)
                .await
                .map_err(ClusterError::DataSync)?;
        let mut secrets = crate::feeder_shard::strip_feeder_object_store_secrets(&mut spec);
        let stripped_files = crate::feeder_shard::strip_feeder_credentials_files(
            &mut spec,
            &coord_auth.secret_files,
        )
        .map_err(|e| {
            ClusterError::DataSync(DataSyncError::InvalidConfig(
                redactor.scrub_str(&e.to_string()),
            ))
        })?;
        secrets.extend(stripped_files);
        if !secrets.is_empty() {
            for entry in &secrets {
                if entry.is_secret {
                    self.redactor.add_global_secret(&entry.value);
                }
            }
            cmd.spec_yaml = serde_json::to_string(&spec).map_err(|e| {
                ClusterError::DataSync(DataSyncError::InvalidConfig(format!(
                    "failed to serialize worker spec: {e}"
                )))
            })?;
            cmd.feeder_secrets.extend(secrets);
        }
        Ok(sources)
    }

    /// Validate coordinator and every target worker's capabilities against `cmd`, then shard and
    /// schedule a synchronized RTT-compensated start (`T_lead = max(500ms, max_rtt / 2 + 100ms)`).
    ///
    /// Fails closed before mutating `run_dispatched` or `llm_cost_cap_nano_usd` or sending any
    /// command when the coordinator or any worker lacks required capabilities.
    pub async fn try_broadcast_start_run_scheduled(
        &self,
        mut cmd: StartRunCommand,
    ) -> Result<(u32, StartSchedule), ClusterError> {
        let sources = self.prepare_feeder_sharding(&mut cmd).await?;
        let require_sharding = !sources.is_empty() || !cmd.feeder_secrets.is_empty();
        let now_ms = unix_ms_now();
        let (targets, slices, schedule) = self
            .prepare_start_run_slices_checked(
                &cmd,
                ClusterWorkload {
                    rate_per_sec: cmd.rate_per_sec,
                    vus: cmd.vus,
                    max_in_flight: start_run_max_in_flight(&cmd),
                    max_rps: start_run_max_rps(&cmd),
                    connections: cmd.connections,
                },
                now_ms,
                require_sharding,
            )
            .await?;
        let shards = crate::feeder_shard::plan_feeder_shards(
            &sources,
            &slices,
            crate::feeder_shard::feeder_base_seed(&cmd.run_id),
        )?;
        let delivered = self
            .send_sharded_start_targets(&cmd, &targets, &slices, schedule.start_at_unix_ms, &shards)
            .await;
        Ok((delivered, schedule))
    }

    /// Broadcast a `StartRunCommand` sharded (`N / W` + remainder) across active workers.
    ///
    /// Fails closed (returns `0` without dispatching any commands) if the coordinator or any
    /// worker lacks required capabilities. If `cmd.start_at_unix_ms == 0`, starts immediately;
    /// otherwise preserves the provided `start_at_unix_ms`. Use
    /// [`Self::broadcast_start_run_scheduled`] to compute RTT-compensated
    /// `T_lead = max(500ms, max_rtt / 2 + 100ms)`.
    // allow-public-api: called by loadbench-cluster integration tests
    pub async fn broadcast_start_run(&self, cmd: StartRunCommand) -> u32 {
        match self.try_broadcast_start_run(cmd).await {
            Ok(delivered) => delivered,
            Err(err) => {
                eprintln!("error: refusing StartRunCommand broadcast: {err}");
                0
            }
        }
    }

    /// Shard `rate`, `vus`, `max_in_flight`, `max_rps`, and `connections` across active workers and
    /// schedule a synchronized RTT-compensated start (`T_lead = max(500ms, max_rtt / 2 + 100ms)`).
    ///
    /// Fails closed (returns `(0, StartSchedule::default())` without dispatching any commands) if
    /// the coordinator or any worker lacks required capabilities.
    // allow-public-api: called by loadbench-cli cluster tests and loadbench-cluster integration tests
    pub async fn broadcast_start_run_scheduled(
        &self,
        cmd: StartRunCommand,
    ) -> (u32, StartSchedule) {
        match self.try_broadcast_start_run_scheduled(cmd).await {
            Ok(res) => res,
            Err(err) => {
                eprintln!("error: refusing scheduled StartRunCommand broadcast: {err}");
                (0, StartSchedule::default())
            }
        }
    }

    async fn send_sharded_start_targets(
        &self,
        template: &StartRunCommand,
        targets: &[(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)],
        slices: &[WorkerSlice],
        start_at_unix_ms: u64,
        feeder_shards: &HashMap<String, Vec<crate::pb::FeederShardMsg>>,
    ) -> u32 {
        let vu_offsets = assign_global_vu_offsets(slices);
        // #181: shard the global nano-USD LLM budget deterministically as `floor(cap / W)` so the
        // sum of every worker's local ledger can never exceed the operator's cap.
        if let Ok(mut guard) = self.llm_cost_cap_nano_usd.lock() {
            *guard = template.max_estimated_cost_nano_usd;
        }
        let worker_cost_cap =
            shard_cost_cap_nano(template.max_estimated_cost_nano_usd, slices.len());
        let phase_allocs_by_worker: HashMap<String, Vec<crate::pb::PhaseAllocation>> =
            if !template.spec_yaml.trim().is_empty()
                && let Ok(spec) = serde_json::from_str::<Spec>(&template.spec_yaml)
            {
                crate::coordinator::compute_worker_phase_allocations(&spec, slices)
                    .into_iter()
                    .map(|(wid, allocs)| {
                        let pb_allocs = allocs
                            .into_iter()
                            .map(|a| crate::pb::PhaseAllocation {
                                vus: a.vus,
                                start_vus: a.start_vus,
                                end_vus: a.end_vus,
                                rate: a.rate,
                                start_rate: a.start_rate,
                                end_rate: a.end_rate,
                                max_in_flight: a.max_in_flight,
                            })
                            .collect();
                        (wid, pb_allocs)
                    })
                    .collect()
            } else {
                HashMap::new()
            };
        let mut delivered = 0u32;
        for (tx, slice) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let global_vu_offset = vu_offsets.get(&slice.worker_id).copied().unwrap_or(0);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::StartRun(StartRunCommand {
                    run_id: template.run_id.clone(),
                    target_url: template.target_url.clone(),
                    rate_per_sec: slice.rate_per_sec,
                    vus: slice.vus,
                    max_in_flight: slice.max_in_flight.unwrap_or(0),
                    max_rps: slice.max_rps.unwrap_or(0),
                    max_in_flight_limit: slice.max_in_flight,
                    max_rps_limit: slice.max_rps,
                    duration_ms: template.duration_ms,
                    start_at_unix_ms,
                    global_vu_offset,
                    spec_yaml: template.spec_yaml.clone(),
                    proto_bundle: template.proto_bundle.clone(),
                    connections: slice.connections,
                    max_estimated_cost_nano_usd: worker_cost_cap,
                    llm_operator_managed: template.llm_operator_managed,
                    llm_operator_pricing: template.llm_operator_pricing.clone(),
                    feeder_shards: feeder_shards
                        .get(&slice.worker_id)
                        .cloned()
                        .unwrap_or_default(),
                    feeder_secrets: template.feeder_secrets.clone(),
                    phase_allocations: phase_allocs_by_worker
                        .get(&slice.worker_id)
                        .cloned()
                        .unwrap_or_default(),
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Recompute `N / W` + remainder rate slices for `new_rate_per_sec` and push
    /// per-worker `ScaleRateCommand`s over `ControlStream`.
    pub async fn broadcast_scale_rate(&self, run_id: &str, new_rate_per_sec: u64) -> u32 {
        let slices = {
            let mut planner = self.planner.lock().await;
            planner.scale_rate(new_rate_per_sec)
        };
        self.send_sharded_scale_rate(run_id, &slices).await
    }

    async fn send_sharded_scale_rate(&self, run_id: &str, slices: &[WorkerSlice]) -> u32 {
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, u64)> = {
            let guard = self.workers.read().await;
            slices
                .iter()
                .filter_map(|slice| {
                    guard
                        .get(&slice.worker_id)
                        .and_then(|w| w.control_tx.clone())
                        .map(|tx| (tx, slice.rate_per_sec))
                })
                .collect()
        };
        let mut delivered = 0u32;
        for (tx, worker_rate) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::ScaleRate(ScaleRateCommand {
                    run_id: run_id.to_string(),
                    new_rate_per_sec: worker_rate,
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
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

    /// Broadcast a `StopCommand` (`force: false`) to all connected workers over `ControlStream`.
    pub async fn broadcast_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: false,
        }))
        .await
    }

    /// Broadcast a hard `StopCommand` (`force: true`) to all connected workers over `ControlStream`.
    pub async fn broadcast_force_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: true,
        }))
        .await
    }

    pub(super) async fn broadcast_control(&self, payload: control_command::Payload) -> u32 {
        let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
        let cmd = ControlCommand {
            command_seq: seq,
            payload: Some(payload),
        };
        let senders: Vec<mpsc::Sender<Result<ControlCommand, Status>>> = {
            let guard = self.workers.read().await;
            guard
                .values()
                .filter_map(|w| w.control_tx.clone())
                .collect()
        };
        let mut delivered = 0u32;
        for tx in senders {
            if tx.send(Ok(cmd.clone())).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }
}
