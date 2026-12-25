//! Zero-sized no-op telemetry stubs when the `telemetry` feature is disabled.

use std::sync::Arc;
use std::time::Duration;

use crate::config::Spec;
use crate::safety::{EffectivePolicy, Redactor};

use super::super::runtime::RunnerRuntime;
use super::super::types::{RunnerError, RunnerOptions};

pub(in super::super) struct TelemetryRuntime;

impl TelemetryRuntime {
    #[inline]
    pub(in super::super) fn validate_dry_run(&self) -> Result<(), RunnerError> {
        Ok(())
    }
}

#[inline]
pub(in super::super) fn compile_telemetry_runtime(
    _spec: &Spec,
    _effective_policy: &EffectivePolicy,
    _options: &RunnerOptions,
    _redactor: &Redactor,
    _dns: &crate::transport::SharedDnsResolver,
    _tls: &crate::transport::TlsOptions,
) -> Result<TelemetryRuntime, RunnerError> {
    Ok(TelemetryRuntime)
}

pub(in super::super) struct TelemetryRunHandle;

#[inline]
pub(in super::super) async fn start_telemetry_run(
    _rt: &Arc<RunnerRuntime>,
) -> Result<TelemetryRunHandle, RunnerError> {
    Ok(TelemetryRunHandle)
}

impl TelemetryRunHandle {
    #[inline]
    pub(in super::super) async fn finish(self, _rt: &Arc<RunnerRuntime>, _graceful_stop: Duration) {
    }
}
