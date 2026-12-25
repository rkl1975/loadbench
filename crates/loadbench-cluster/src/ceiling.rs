use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use url::Url;

use crate::ClusterError;

/// Worker-side safety policy ceiling that clamps coordinator-assigned slices.
#[derive(Debug, Clone, Default)]
pub struct WorkerPolicyCeiling {
    pub policy: OperatorPolicy,
}

impl WorkerPolicyCeiling {
    /// Build from an optional `--policy` YAML file and CLI overrides.
    pub fn from_file_and_overrides(
        policy_path: Option<&std::path::Path>,
        overrides: &OperatorCliOverrides,
    ) -> Result<Self, ClusterError> {
        let policy = match policy_path {
            Some(path) => OperatorPolicy::from_file(path)?.intersect_cli(overrides),
            None => OperatorPolicy::from_cli(overrides),
        };
        Ok(Self { policy })
    }

    /// Clamp a coordinator-assigned `rate_per_sec` to `policy.max_rps`.
    #[must_use]
    pub fn clamp_rate(&self, requested_rate: u64) -> u64 {
        match self.policy.max_rps {
            Some(cap) => requested_rate.min(cap),
            None => requested_rate,
        }
    }

    /// Clamp a coordinator-assigned `max_in_flight` to `policy.max_in_flight`.
    #[must_use]
    pub fn clamp_in_flight(&self, requested_in_flight: u64) -> u64 {
        match self.policy.max_in_flight {
            Some(cap) => requested_in_flight.min(cap),
            None => requested_in_flight,
        }
    }

    /// Validate whether `target_url` host is permitted by worker `allow_hosts` (if configured).
    pub fn check_target_url(&self, target_url: &str) -> Result<(), ClusterError> {
        let url = Url::parse(target_url)
            .map_err(|_| ClusterError::PolicyViolation(target_url.to_string()))?;
        let host = url
            .host_str()
            .ok_or_else(|| ClusterError::PolicyViolation(target_url.to_string()))?;
        if self.policy.is_host_allowed(host) {
            Ok(())
        } else {
            Err(ClusterError::PolicyViolation(target_url.to_string()))
        }
    }
}
