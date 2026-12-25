//! Live worker runtime state, run generation tracking, and mTLS client cert reload state.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use loadbench_core::engine::ScenarioRunner;

use crate::data_sync::{
    SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretSet, WasmBundle,
    WorkerSecretStore,
};

/// Serialized worker-side mTLS client certificate reload state (`H1`).
#[derive(Debug, Default)]
pub struct ClientCertReloadState {
    pub reloader: Option<Arc<loadbench_core::transport::RotatingClientCert>>,
    pub last_applied_version: u64,
}

/// Live worker runtime state observable by callers and tests.
pub struct WorkerRuntimeState {
    pub worker_id: String,
    pub effective_rate_per_sec: AtomicU64,
    pub effective_vus: AtomicU64,
    pub effective_max_in_flight: AtomicU64,
    pub effective_max_rps: AtomicU64,
    pub effective_connections: AtomicU64,
    pub global_vu_offset: AtomicU64,
    pub scheduled_start_at_unix_ms: AtomicU64,
    pub partitioned: AtomicBool,
    pub local_abort_tripped: AtomicBool,
    pub aborted: AtomicBool,
    pub lease_expired: AtomicBool,
    pub run_completed: AtomicBool,
    pub stop_reason: std::sync::Mutex<Option<String>>,
    pub run_error: std::sync::Mutex<Option<String>>,
    pub active_runner: std::sync::Mutex<Option<Arc<ScenarioRunner>>>,
    /// Active rotating mTLS client certificate resolver and applied `SecretSet.version` (`H1`).
    pub active_client_cert: std::sync::Mutex<ClientCertReloadState>,
    pub secret_store: WorkerSecretStore,
    /// Pooled-credential session token returned by `RegisterWorker` (M8 #135).
    pub session_token: std::sync::Mutex<Option<String>>,
    /// `true` while the coordinator has paused the run; applied to a runner that starts late.
    /// Written only while holding [`Self::active_runner`] so pause / resume and runner
    /// installation are serialized.
    pub pause_requested: AtomicBool,
    /// `true` once a `ScaleRate` command has overridden the run's arrival rate; applied on late
    /// runner installation under [`Self::active_runner`].
    pub rate_override_requested: AtomicBool,
    /// Baseline `effective_policy.max_rps` of the installed runner (restored when scaling from
    /// `0` to `> 0`). Lock ordering: always acquire [`Self::active_runner`] BEFORE this mutex.
    pub(crate) baseline_max_rps: std::sync::Mutex<Option<u64>>,
    /// Verified WASM hook modules for the current run (fetched via `StreamWasmBundle`);
    /// cleared by [`Self::reset`].
    pub wasm_bundle: std::sync::Mutex<WasmBundle>,
    /// Generation id of the current run task. Bumped when a run task is spawned and by
    /// [`Self::reset`], so a stale (orphaned) run task can never touch a newer run's state.
    /// Read and written under [`Self::active_runner`].
    pub run_generation: AtomicU64,
}

impl std::fmt::Debug for WorkerRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerRuntimeState")
            .field("worker_id", &self.worker_id)
            .field(
                "effective_rate_per_sec",
                &self.effective_rate_per_sec.load(Ordering::Relaxed),
            )
            .field("effective_vus", &self.effective_vus.load(Ordering::Relaxed))
            .field(
                "effective_max_in_flight",
                &self.effective_max_in_flight.load(Ordering::Relaxed),
            )
            .field(
                "effective_max_rps",
                &self.effective_max_rps.load(Ordering::Relaxed),
            )
            .field(
                "effective_connections",
                &self.effective_connections.load(Ordering::Relaxed),
            )
            .field(
                "global_vu_offset",
                &self.global_vu_offset.load(Ordering::Relaxed),
            )
            .field(
                "scheduled_start_at_unix_ms",
                &self.scheduled_start_at_unix_ms.load(Ordering::Relaxed),
            )
            .field("partitioned", &self.partitioned.load(Ordering::Relaxed))
            .field(
                "local_abort_tripped",
                &self.local_abort_tripped.load(Ordering::Relaxed),
            )
            .field("aborted", &self.aborted.load(Ordering::Relaxed))
            .field("lease_expired", &self.lease_expired.load(Ordering::Relaxed))
            .field("run_completed", &self.run_completed.load(Ordering::Relaxed))
            .finish()
    }
}

impl WorkerRuntimeState {
    #[must_use]
    pub fn new(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            effective_rate_per_sec: AtomicU64::new(0),
            effective_vus: AtomicU64::new(0),
            effective_max_in_flight: AtomicU64::new(0),
            effective_max_rps: AtomicU64::new(0),
            effective_connections: AtomicU64::new(0),
            global_vu_offset: AtomicU64::new(0),
            scheduled_start_at_unix_ms: AtomicU64::new(0),
            partitioned: AtomicBool::new(false),
            local_abort_tripped: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            lease_expired: AtomicBool::new(false),
            run_completed: AtomicBool::new(false),
            stop_reason: std::sync::Mutex::new(None),
            run_error: std::sync::Mutex::new(None),
            active_runner: std::sync::Mutex::new(None),
            active_client_cert: std::sync::Mutex::new(ClientCertReloadState::default()),
            secret_store: WorkerSecretStore::default(),
            session_token: std::sync::Mutex::new(None),
            pause_requested: AtomicBool::new(false),
            rate_override_requested: AtomicBool::new(false),
            baseline_max_rps: std::sync::Mutex::new(None),
            run_generation: AtomicU64::new(0),
            wasm_bundle: std::sync::Mutex::new(WasmBundle::default()),
        }
    }

    pub(super) fn lock_runner(&self) -> std::sync::MutexGuard<'_, Option<Arc<ScenarioRunner>>> {
        self.active_runner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn apply_rate_to_runner(runner: &ScenarioRunner, rate: u64, baseline_max_rps: Option<u64>) {
        if rate == 0 {
            runner.set_max_rps(Some(0));
            runner.set_rate_override(Some(loadbench_core::engine::pacer::MIN_RATE_OVERRIDE_RPS));
        } else {
            runner.set_max_rps(baseline_max_rps);
            runner.set_rate_override(Some(rate as f64));
        }
    }

    /// Start a new run generation (invalidating every older run task) and return its id.
    pub fn begin_run_generation(&self) -> u64 {
        let _guard = self.lock_runner();
        self.run_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Whether `generation` is still the current run generation.
    #[must_use]
    pub fn is_current_run(&self, generation: u64) -> bool {
        self.run_generation.load(Ordering::SeqCst) == generation
    }

    /// Install (or clear) the active runner for run `generation`. A pending pause or rate
    /// override is applied to a newly installed runner under the same lock that `Pause` /
    /// `Resume` / `ScaleRate` use, so a concurrent command can never be lost. Returns `false`
    /// (no change) for a stale generation.
    pub fn install_runner(&self, generation: u64, runner: Option<Arc<ScenarioRunner>>) -> bool {
        let mut guard = self.lock_runner();
        if !self.is_current_run(generation) {
            return false;
        }
        if let Some(r) = runner.as_ref() {
            let baseline = r.live_metrics().max_rps;
            *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = baseline;
            if self.pause_requested.load(Ordering::SeqCst) {
                r.pause();
            }
            if self.rate_override_requested.load(Ordering::SeqCst) {
                let rate = self.effective_rate_per_sec.load(Ordering::SeqCst);
                Self::apply_rate_to_runner(r, rate, baseline);
            }
        } else {
            *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        *guard = runner;
        true
    }

    /// Mark run `generation` finished: clears the active runner and sets `run_completed`.
    /// No-op (returns `false`) for a stale generation.
    pub fn complete_run(&self, generation: u64) -> bool {
        let mut guard = self.lock_runner();
        if !self.is_current_run(generation) {
            return false;
        }
        *guard = None;
        self.run_completed.store(true, Ordering::SeqCst);
        true
    }

    /// Record a run error for run `generation` (ignored for a stale generation).
    pub fn record_run_error(&self, generation: u64, err: String) {
        let _guard = self.lock_runner();
        if self.is_current_run(generation)
            && let Ok(mut g) = self.run_error.lock()
        {
            *g = Some(err);
        }
    }

    /// Apply a coordinator `PauseRun` (`true`) / `ResumeRun` (`false`): records the request
    /// and forwards it to the active runner, serialized with [`Self::install_runner`].
    pub fn set_paused(&self, paused: bool) {
        let guard = self.lock_runner();
        self.pause_requested.store(paused, Ordering::SeqCst);
        if let Some(runner) = guard.as_ref() {
            if paused {
                runner.pause();
            } else {
                runner.resume();
            }
        }
    }

    /// Apply a coordinator `ScaleRate` (already clamped to worker policy ceiling): records the
    /// rate override and forwards it to the active runner, serialized with [`Self::install_runner`].
    pub fn set_rate_override(&self, clamped_rate: u64) {
        let guard = self.lock_runner();
        self.effective_rate_per_sec
            .store(clamped_rate, Ordering::SeqCst);
        self.rate_override_requested.store(true, Ordering::SeqCst);
        if let Some(runner) = guard.as_ref() {
            let baseline = *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::apply_rate_to_runner(runner, clamped_rate, baseline);
        }
    }

    /// Current pooled session token, if any.
    #[must_use]
    pub fn session_token(&self) -> Option<String> {
        self.session_token.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_stopped(&self, reason: impl Into<String>, expired: bool) {
        self.aborted.store(true, Ordering::SeqCst);
        if expired {
            self.lease_expired.store(true, Ordering::SeqCst);
        }
        if let Ok(mut guard) = self.stop_reason.lock() {
            *guard = Some(reason.into());
        }
    }

    /// Install the active `RotatingClientCert` for `generation` with the `initial_version`
    /// already loaded into `RunnerOptions`, then immediately reconcile against any newer
    /// `SecretSet` that arrived while `ScenarioRunner` was initializing (`H1`).
    pub fn install_client_cert_reloader(
        &self,
        generation: u64,
        reloader: Arc<loadbench_core::transport::RotatingClientCert>,
        initial_version: u64,
    ) {
        let mut state = self
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.is_current_run(generation) {
            return;
        }
        state.reloader = Some(reloader);
        state.last_applied_version = initial_version;
        let latest = self.secret_store.current_secret_set();
        Self::apply_client_cert_locked(&mut state, &latest, self.secret_store.redactor());
    }

    /// Apply mTLS PEMs from `secret_set` to the active `RotatingClientCert` if and only if
    /// `secret_set.version > last_applied_version`, serialized under [`Self::active_client_cert`] (`H1`).
    pub fn sync_client_cert_from_secret_set(&self, secret_set: &SecretSet) {
        let mut state = self
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::apply_client_cert_locked(&mut state, secret_set, self.secret_store.redactor());
    }

    fn apply_client_cert_locked(
        state: &mut ClientCertReloadState,
        secret_set: &SecretSet,
        redactor: &loadbench_core::safety::Redactor,
    ) {
        let Some(reloader) = state.reloader.as_ref() else {
            return;
        };
        if secret_set.version <= state.last_applied_version {
            return;
        }
        let cert_pem = secret_set
            .entries
            .iter()
            .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_CERT_PEM)
            .map(|e| e.value.as_str());
        let key_pem = secret_set
            .entries
            .iter()
            .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_KEY_PEM)
            .map(|e| e.value.as_str());
        let (Some(cert_pem), Some(key_pem)) = (cert_pem, key_pem) else {
            return;
        };
        redactor.add_global_secret(key_pem);
        let unchanged = reloader.current_pem().is_some_and(|(cur_cert, cur_key)| {
            cur_cert == cert_pem.as_bytes() && cur_key.as_slice() == key_pem.as_bytes()
        });
        if unchanged {
            state.last_applied_version = secret_set.version;
            return;
        }
        match reloader.reload_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()) {
            Ok(()) => {
                state.last_applied_version = secret_set.version;
            }
            Err(err) => {
                let scrubbed = redactor.scrub_str(&err.to_string());
                eprintln!(
                    "warning: worker failed to reload rotated mTLS client certificate: {scrubbed}"
                );
            }
        }
    }
}
