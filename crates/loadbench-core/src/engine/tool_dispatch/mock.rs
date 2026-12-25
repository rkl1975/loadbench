//! Mock `agentic_loop` tool handler with per-VU seeded latency sampling.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::json;

use super::super::agentic::ToolOutput;
use super::super::runner::ThinkTime;
use super::dispatch::result_text;
use crate::config::{ConfigError, MockToolHandlerConfig};
use crate::util::prng::splitmix64;

/// Seed of the latency `StdRng` of VU `vu_id` for a mock handler seeded with `seed`.
#[must_use]
pub const fn mock_vu_seed(seed: u64, vu_id: u64) -> u64 {
    splitmix64(seed ^ splitmix64(vu_id.wrapping_add(1)))
}

#[derive(Debug)]
pub(super) struct MockHandler {
    latency: Option<ThinkTime>,
    content: String,
    is_error: bool,
    seed: u64,
    /// One latency RNG per VU, so each VU's sample sequence is deterministic for a seed.
    rngs: Mutex<HashMap<u64, StdRng>>,
}

impl MockHandler {
    pub(super) fn compile(
        name: &str,
        cfg: &MockToolHandlerConfig,
        path: &str,
    ) -> Result<Self, ConfigError> {
        let latency = cfg
            .latency
            .as_deref()
            .map(|raw| ThinkTime::parse(raw, &format!("{path}/latency")))
            .transpose()?;
        let content = cfg.result.as_ref().map_or_else(
            || json!({ "tool": name, "status": "ok" }).to_string(),
            result_text,
        );
        Ok(Self {
            latency,
            content,
            is_error: cfg.is_error,
            seed: cfg.seed.unwrap_or(0),
            rngs: Mutex::new(HashMap::new()),
        })
    }

    /// Next latency sample of `vu_id`'s seeded `StdRng`.
    pub(super) fn sample_latency(&self, vu_id: u64) -> Duration {
        let Some(latency) = &self.latency else {
            return Duration::ZERO;
        };
        if let ThinkTime::Fixed(d) = latency {
            return *d;
        }
        let mut rngs = self.rngs.lock().unwrap_or_else(|p| p.into_inner());
        let rng = rngs
            .entry(vu_id)
            .or_insert_with(|| StdRng::seed_from_u64(mock_vu_seed(self.seed, vu_id)));
        latency.sample(rng)
    }

    pub(super) async fn call(&self, vu_id: u64) -> ToolOutput {
        let delay = self.sample_latency(vu_id);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        ToolOutput {
            content: self.content.clone(),
            is_error: self.is_error,
        }
    }
}
