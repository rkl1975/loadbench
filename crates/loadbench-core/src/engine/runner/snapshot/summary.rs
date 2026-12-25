//! LLM/agentic summaries, histogram-derived latency statistics, per-scenario stats, and threshold evaluation.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use hdrhistogram::Histogram;

use super::super::ScenarioRunner;
use super::super::thresholds::evaluate_thresholds_with_stats;
use super::super::types::{LatencyStatsMs, RunSummary, RunThresholdOutcome, ScenarioRunStats};

impl ScenarioRunner {
    /// LLM telemetry summary (TTFT/ITL/TPOT, tokens/sec, `finish_reason`s, tool-call validity),
    /// or `None` when no LLM call was made (always `None` without the `llm` feature).
    #[must_use]
    pub fn llm_summary(&self) -> Option<crate::metrics::LlmTelemetrySummary> {
        #[cfg(feature = "llm")]
        {
            let s = self.runtime.llm_stats.summary();
            (s.calls > 0).then_some(s)
        }
        #[cfg(not(feature = "llm"))]
        None
    }

    /// Totals over every LLM call made so far (requires the `llm` feature).
    #[cfg(feature = "llm")]
    #[must_use]
    // allow-public-api: used by llm_* integration tests
    pub fn llm_totals(&self) -> crate::engine::llm_exec::LlmRunTotals {
        self.runtime.llm_stats.snapshot()
    }

    /// Totals over every `agentic_loop` task run so far (requires the `llm` feature).
    #[cfg(feature = "llm")]
    #[must_use]
    // allow-public-api: used by llm_agentic_integration
    pub fn agentic_totals(&self) -> crate::engine::agentic::AgenticRunTotals {
        self.runtime.agentic_stats.snapshot()
    }

    /// Report-ready `agentic_loop` summary (`None` without agent tasks or the `llm` feature).
    #[must_use]
    pub fn agentic_summary(&self) -> Option<crate::metrics::AgenticSummary> {
        #[cfg(feature = "llm")]
        {
            self.runtime.agentic_stats.summary()
        }
        #[cfg(not(feature = "llm"))]
        None
    }

    /// Estimated LLM spend so far (`None` when the run has no LLM steps and no cost cap).
    #[must_use]
    pub fn llm_cost(&self) -> Option<crate::safety::LlmCostSummary> {
        #[cfg(feature = "llm")]
        {
            (self.runtime.has_llm_steps || self.runtime.cost_ledger.cap().is_some())
                .then(|| self.runtime.cost_ledger.snapshot())
        }
        #[cfg(not(feature = "llm"))]
        None
    }

    /// Compute genuine histogram-derived service latency statistics in milliseconds.
    #[must_use]
    pub fn service_latency_stats(&self) -> LatencyStatsMs {
        let h = self
            .runtime
            .service_hist
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        latency_stats_from_hist(&h)
    }

    /// Compute genuine histogram-derived coordination-omission-corrected latency statistics in milliseconds.
    #[must_use]
    pub fn co_latency_stats(&self) -> LatencyStatsMs {
        let h = self
            .runtime
            .co_hist
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        latency_stats_from_hist(&h)
    }

    /// Compute per-scenario request counters and histogram-derived latency statistics.
    #[must_use]
    pub fn scenario_stats(&self) -> BTreeMap<String, ScenarioRunStats> {
        let mut out = BTreeMap::new();
        for (sc, metrics) in self
            .runtime
            .scenarios
            .iter()
            .zip(self.runtime.scenario_metrics.iter())
        {
            let total = metrics.http_reqs_total.load(Ordering::Relaxed);
            let failed = metrics.http_req_failed.load(Ordering::Relaxed);
            let error_rate = if total > 0 {
                failed as f64 / total as f64
            } else {
                0.0
            };
            let service_latency = {
                let h = metrics
                    .service_hist
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                latency_stats_from_hist(&h)
            };
            let co_latency = {
                let h = metrics.co_hist.lock().unwrap_or_else(|p| p.into_inner());
                latency_stats_from_hist(&h)
            };
            out.insert(
                sc.name.clone(),
                ScenarioRunStats {
                    http_reqs_total: total,
                    http_req_failed: failed,
                    error_rate,
                    service_latency,
                    co_latency,
                },
            );
        }
        out
    }

    /// Evaluate `&self.spec.thresholds` against `summary` and this runner's genuine
    /// global + per-scenario latency histograms.
    #[must_use]
    pub fn evaluate_thresholds(&self, summary: &RunSummary) -> (bool, Vec<RunThresholdOutcome>) {
        let service = self.service_latency_stats();
        let co = self.co_latency_stats();
        let scenarios = self.scenario_stats();
        evaluate_thresholds_with_stats(
            &self.spec.thresholds,
            summary,
            &service,
            Some(&co),
            Some(&scenarios),
        )
    }
}

pub fn latency_stats_from_hist(hist: &Histogram<u64>) -> LatencyStatsMs {
    if hist.is_empty() {
        return LatencyStatsMs::default();
    }
    LatencyStatsMs {
        samples: hist.len(),
        min_ms: hist.min() as f64 / 1000.0,
        mean_ms: hist.mean() / 1000.0,
        p50_ms: hist.value_at_quantile(0.50) as f64 / 1000.0,
        p90_ms: hist.value_at_quantile(0.90) as f64 / 1000.0,
        p95_ms: hist.value_at_quantile(0.95) as f64 / 1000.0,
        p99_ms: hist.value_at_quantile(0.99) as f64 / 1000.0,
        p999_ms: hist.value_at_quantile(0.999) as f64 / 1000.0,
        max_ms: hist.max() as f64 / 1000.0,
    }
}
