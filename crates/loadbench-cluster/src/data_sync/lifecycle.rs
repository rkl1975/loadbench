//! Coordinator-side `setup`, `teardown`, `auth.refresh_interval`, and mTLS rotation orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use loadbench_core::config::{AuthConfig, StepConfig};
use loadbench_core::engine::lifecycle::{
    AuthRefresher, SharedVars, ShutdownSignal, TeardownReport, new_shared_vars, run_setup,
    run_teardown, start_auth_refresh,
};
use loadbench_core::feeders::TemplateContext;
use loadbench_core::safety::{Redactor, SsrfPolicy};
use loadbench_core::transport::TransportPool;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use super::{
    DataSyncError, SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretEntry,
    SecretSet, collect_aws_sigv4_secret_entries,
};

/// Handle to the coordinator's background `auth.refresh_interval` and mTLS rotation propagation tasks.
pub struct CoordinatorAuthHandle {
    refresher: AuthRefresher,
    stop_tx: watch::Sender<bool>,
    watcher_handle: JoinHandle<()>,
    cert_watcher_handle: Option<JoinHandle<()>>,
}

impl CoordinatorAuthHandle {
    /// Stop the underlying `auth.refresh_interval` refresher, cert watcher, and propagation task.
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.watcher_handle.await;
        if let Some(h) = self.cert_watcher_handle {
            let _ = h.await;
        }
        self.refresher.stop().await;
    }
}

/// Coordinator-side `setup` / `teardown` / `auth.refresh_interval` orchestrator.
///
/// Executes lifecycle steps once on the coordinator and produces versioned [`SecretSet`]
/// snapshots for propagation to workers.
pub struct CoordinatorLifecycleOrchestrator {
    target_base: String,
    pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    shared_vars: SharedVars,
    redactor: Redactor,
    secret_keys: Arc<Mutex<BTreeSet<String>>>,
    internal_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    version: Arc<AtomicU64>,
    secret_files: loadbench_core::engine::secret_files::SecretFileSource,
    mtls_secret_files: Option<loadbench_core::engine::secret_files::SecretFileSource>,
}

impl CoordinatorLifecycleOrchestrator {
    /// Create a new coordinator lifecycle orchestrator.
    #[must_use]
    pub fn new(
        target_base: impl Into<String>,
        pool: Arc<TransportPool>,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
    ) -> Self {
        Self {
            target_base: target_base.into(),
            pool,
            ssrf_policy,
            shared_vars: new_shared_vars(Default::default()),
            redactor,
            secret_keys: Arc::new(Mutex::new(BTreeSet::new())),
            internal_secrets: Arc::new(Mutex::new(BTreeMap::new())),
            version: Arc::new(AtomicU64::new(0)),
            secret_files: loadbench_core::engine::secret_files::SecretFileSource::filesystem(),
            mtls_secret_files: None,
        }
    }

    /// Override secret file sources for strict operator mode: `one_shot` holds captured JWT/AWS
    /// snapshots and `mtls` holds the capability-backed rotating source for target mTLS PEMs.
    #[must_use]
    pub fn with_strict_secret_sources(
        mut self,
        one_shot: loadbench_core::engine::secret_files::SecretFileSource,
        mtls: Option<loadbench_core::engine::secret_files::SecretFileSource>,
    ) -> Self {
        self.secret_files = one_shot;
        self.mtls_secret_files = mtls;
        self
    }

    /// Execute `setup` steps once on the coordinator and return the resulting [`SecretSet`].
    pub async fn run_setup_once(&self, setup: &[StepConfig]) -> Result<SecretSet, DataSyncError> {
        run_setup(
            setup,
            &self.target_base,
            &self.pool,
            self.ssrf_policy.as_ref(),
            &self.shared_vars,
            &self.redactor,
            None,
        )
        .await?;

        self.record_secret_keys_from_steps(setup).await;
        Ok(self.build_next_secret_set().await)
    }

    /// Start coordinator-side `auth.refresh_interval` / `mtls_client_rotation` / `aws_sigv4`
    /// secret preparation and invoke `on_update` immediately after the initial auth step and
    /// whenever `SharedVars` or mTLS client certificates refresh.
    pub async fn start_auth_refresh<F>(
        &self,
        auth: &AuthConfig,
        on_update: F,
    ) -> Result<CoordinatorAuthHandle, DataSyncError>
    where
        F: Fn(SecretSet) + Send + Sync + 'static,
    {
        if let Some(step) = &auth.step {
            self.record_secret_keys_from_steps(std::slice::from_ref(step))
                .await;
        }
        // OAuth2 / JWT access tokens are always secrets and stream to workers via SecretSet.
        {
            let mut keys = self.secret_keys.lock().await;
            if let Some(o) = &auth.oauth2_client_credentials {
                keys.insert(o.token_var().to_string());
            }
            if let Some(j) = &auth.jwt_assertion {
                keys.insert(j.token_var().to_string());
            }
        }

        let one_shot_sources = self.secret_files.clone();
        let mtls_sources = self
            .mtls_secret_files
            .clone()
            .unwrap_or_else(|| one_shot_sources.clone());

        // H4: preload aws_sigv4 static credentials and web_identity_token_file bytes on the
        // coordinator so workers receive them via SecretSet instead of spec_yaml or host files.
        let aws_entries =
            collect_aws_sigv4_secret_entries(auth, &one_shot_sources, &self.redactor)?;
        if !aws_entries.is_empty() {
            let mut internal = self.internal_secrets.lock().await;
            for entry in aws_entries {
                internal.insert(entry.name, entry.value);
            }
        }

        // H1: preload and watch mtls_client_rotation PEMs on the coordinator so workers never
        // touch coordinator certificate paths and receive live updates via SecretSetUpdate.
        let cert_reloader_and_interval = if let Some(mtls_cfg) = &auth.mtls_client_rotation {
            let mtls_interval = mtls_cfg.refresh_interval_duration()?;
            let reloader = Arc::new(
                loadbench_core::transport::RotatingClientCert::from_files(
                    &mtls_cfg.client_cert,
                    &mtls_cfg.client_key,
                    mtls_sources,
                )
                .map_err(|e| {
                    DataSyncError::InvalidConfig(self.redactor.scrub_str(&e.to_string()))
                })?,
            );
            let (cert_pem, key_pem) = reloader.current_pem().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "mtls_client_rotation did not retain initial PEM bytes".to_string(),
                )
            })?;
            let cert_str = std::str::from_utf8(&cert_pem).map_err(|_| {
                DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_cert is not valid UTF-8 PEM".to_string(),
                )
            })?;
            let key_str = std::str::from_utf8(&key_pem).map_err(|_| {
                DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_key is not valid UTF-8 PEM".to_string(),
                )
            })?;
            self.redactor.add_global_secret(key_str);
            let trimmed = key_str.trim();
            if trimmed != key_str && !trimmed.is_empty() {
                self.redactor.add_global_secret(trimmed);
            }
            {
                let mut internal = self.internal_secrets.lock().await;
                internal.insert(
                    SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                    cert_str.to_string(),
                );
                internal.insert(
                    SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                    key_str.to_string(),
                );
            }
            Some((reloader, mtls_interval))
        } else {
            None
        };

        let refresher = start_auth_refresh(
            auth,
            &self.target_base,
            Arc::clone(&self.pool),
            self.ssrf_policy.clone(),
            Arc::clone(&self.shared_vars),
            self.redactor.clone(),
            &one_shot_sources,
        )
        .await?;

        let initial = self.build_next_secret_set().await;
        let on_update = Arc::new(on_update);
        on_update(initial.clone());

        let mut interval = auth
            .refresh_interval_duration()?
            .unwrap_or(Duration::from_secs(1));
        if let Some((_, mtls_interval)) = &cert_reloader_and_interval {
            interval = interval.min(*mtls_interval);
        }
        let poll_interval = (interval / 4)
            .max(Duration::from_millis(10))
            .min(Duration::from_millis(250));

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let cert_watcher_handle =
            cert_reloader_and_interval
                .as_ref()
                .and_then(|(reloader, mtls_interval)| {
                    reloader.spawn_watcher(*mtls_interval, stop_rx.clone())
                });
        let cert_reloader = cert_reloader_and_interval.map(|(r, _)| r);
        let mut last_cert_gen = cert_reloader.as_ref().map_or(0, |r| r.generation());

        let shared_vars = Arc::clone(&self.shared_vars);
        let secret_keys = Arc::clone(&self.secret_keys);
        let internal_secrets = Arc::clone(&self.internal_secrets);
        let redactor = self.redactor.clone();
        let version = Arc::clone(&self.version);
        let mut last_ctx = (*shared_vars.load_full()).clone();

        let watcher_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let current_ctx = (*shared_vars.load_full()).clone();
                        let ctx_changed = current_ctx != last_ctx;
                        let cert_changed = cert_reloader.as_ref().and_then(|r| {
                            let cur_gen = r.generation();
                            (cur_gen != last_cert_gen).then(|| (cur_gen, r.current_pem()))
                        });
                        if ctx_changed || cert_changed.is_some() {
                            if ctx_changed {
                                last_ctx = current_ctx.clone();
                            }
                            if let Some((next_gen, Some((cert_pem, key_pem)))) = cert_changed {
                                last_cert_gen = next_gen;
                                if let (Ok(cert_str), Ok(key_str)) =
                                    (std::str::from_utf8(&cert_pem), std::str::from_utf8(&key_pem))
                                {
                                    redactor.add_global_secret(key_str);
                                    let trimmed = key_str.trim();
                                    if trimmed != key_str && !trimmed.is_empty() {
                                        redactor.add_global_secret(trimmed);
                                    }
                                    let mut internal = internal_secrets.lock().await;
                                    internal.insert(
                                        SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                                        cert_str.to_string(),
                                    );
                                    internal.insert(
                                        SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                                        key_str.to_string(),
                                    );
                                }
                            } else if let Some((next_gen, None)) = cert_changed {
                                last_cert_gen = next_gen;
                            }
                            let keys = secret_keys.lock().await;
                            let internal = internal_secrets.lock().await;
                            let next_ver = version.fetch_add(1, Ordering::SeqCst) + 1;
                            let set = Self::build_secret_set_from_parts(
                                next_ver,
                                &current_ctx,
                                &keys,
                                &internal,
                            );
                            on_update(set);
                        }
                    }
                }
            }
        });

        Ok(CoordinatorAuthHandle {
            refresher,
            stop_tx,
            watcher_handle,
            cert_watcher_handle,
        })
    }

    /// Execute `teardown` steps once on the coordinator, bounded by `graceful_stop`.
    pub async fn run_teardown_once(
        &self,
        teardown: &[StepConfig],
        graceful_stop: Duration,
        signal: &ShutdownSignal,
    ) -> TeardownReport {
        run_teardown(
            teardown,
            &self.target_base,
            &self.pool,
            self.ssrf_policy.as_ref(),
            &self.shared_vars,
            &self.redactor,
            graceful_stop,
            signal,
        )
        .await
    }

    /// Snapshot the current [`SecretSet`] without incrementing the version.
    pub async fn current_secret_set(&self) -> SecretSet {
        let keys = self.secret_keys.lock().await;
        let internal = self.internal_secrets.lock().await;
        let ctx = self.shared_vars.load_full();
        Self::build_secret_set_from_parts(
            self.version.load(Ordering::SeqCst),
            &ctx,
            &keys,
            &internal,
        )
    }

    async fn record_secret_keys_from_steps(&self, steps: &[StepConfig]) {
        let mut keys = self.secret_keys.lock().await;
        for step in steps {
            for (var_name, extract) in &step.extract {
                if extract.is_secret(var_name) {
                    keys.insert(var_name.clone());
                }
            }
        }
    }

    async fn build_next_secret_set(&self) -> SecretSet {
        let keys = self.secret_keys.lock().await;
        let internal = self.internal_secrets.lock().await;
        let ctx = self.shared_vars.load_full();
        let next_ver = self.version.fetch_add(1, Ordering::SeqCst) + 1;
        Self::build_secret_set_from_parts(next_ver, &ctx, &keys, &internal)
    }

    fn build_secret_set_from_parts(
        version: u64,
        ctx: &TemplateContext,
        keys: &BTreeSet<String>,
        internal: &BTreeMap<String, String>,
    ) -> SecretSet {
        let mut set = SecretSet::from_template_context(version, ctx, keys);
        for (name, value) in internal {
            set.entries.push(SecretEntry {
                name: name.clone(),
                value: value.clone(),
                is_secret: true,
            });
        }
        set
    }
}
