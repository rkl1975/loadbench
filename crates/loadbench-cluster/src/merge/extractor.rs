use std::collections::HashMap;

use hdrhistogram::Histogram;
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::metrics::MetricKey;

use super::codec::{MergeError, encode_histogram_v2_deflate, truncate_error_message};
use crate::pb::{ErrorTailEntry, MetricsDeltaMsg, SeriesMetricsDelta};

/// Worker-side incremental delta extractor reading non-destructively from
/// [`ScenarioRunner::histogram_aggregator`] via `Histogram::subtract`.
#[derive(Debug)]
pub struct WorkerMetricsDeltaExtractor {
    prev_by_key: HashMap<MetricKey, Histogram<u64>>,
    prev_http_reqs: u64,
    prev_http_req_failed: u64,
    prev_retries: u64,
    prev_policy_throttled: u64,
    prev_overflow: u64,
    prev_interrupted: u64,
    prev_llm_cost_nano_usd: u64,
    llm_budget_exhausted_sent: bool,
    prev_errors_recorded: u64,
    last_gauges: (u64, u64),
    next_bucket_seq: u64,
}

impl Default for WorkerMetricsDeltaExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerMetricsDeltaExtractor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_by_key: HashMap::new(),
            prev_http_reqs: 0,
            prev_http_req_failed: 0,
            prev_retries: 0,
            prev_policy_throttled: 0,
            prev_overflow: 0,
            prev_interrupted: 0,
            prev_llm_cost_nano_usd: 0,
            llm_budget_exhausted_sent: false,
            prev_errors_recorded: 0,
            last_gauges: (0, 0),
            next_bucket_seq: 1,
        }
    }

    /// Extract incremental series and counter deltas from `runner` without mutating
    /// `runner`'s internal `HistogramAggregator`.
    ///
    /// Returns `Ok(None)` when `!is_final` and nothing has changed since the last extraction.
    pub fn extract_from_runner(
        &mut self,
        runner: &ScenarioRunner,
        worker_id: &str,
        run_id: &str,
        elapsed_ms: u64,
        is_final: bool,
    ) -> Result<Option<MetricsDeltaMsg>, MergeError> {
        let live = runner.live_metrics();
        let active_vus = if is_final { 0 } else { runner.active_vus() };
        let in_flight_requests = if is_final { 0 } else { live.in_flight_requests };
        let interrupted_total = runner.interrupted_iterations_total();
        // #181: settled LLM spend of this worker's local (sharded) cost ledger.
        let (llm_cost_total, llm_budget_exhausted) = runner.llm_cost().map_or((0, false), |c| {
            (c.estimated_cost_nano_usd, c.budget_exhausted)
        });

        let (recorded, overflow_total, series_deltas) = {
            let agg = runner
                .histogram_aggregator()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let recorded = agg.recorded_counters();
            let overflow_total = agg.overflow_count();

            let mut series_deltas = Vec::new();
            for (key, current) in agg.iter_by_key() {
                if let Some(prev) = self.prev_by_key.get_mut(key) {
                    if current.len() > prev.len() {
                        let mut delta = current.clone();
                        delta
                            .subtract(&*prev)
                            .map_err(|e| MergeError::Subtraction(format!("{e:?}")))?;
                        let encoded = encode_histogram_v2_deflate(&delta)?;
                        prev.add(&delta)?;
                        series_deltas.push(SeriesMetricsDelta {
                            scenario: key.scenario.clone(),
                            step: key.step.clone(),
                            status_class: key.status_class.as_str().to_string(),
                            hdr_histogram_v2_deflate: encoded,
                            overflow_count: 0,
                        });
                    }
                } else if !current.is_empty() {
                    let encoded = encode_histogram_v2_deflate(current)?;
                    self.prev_by_key.insert(key.clone(), current.clone());
                    series_deltas.push(SeriesMetricsDelta {
                        scenario: key.scenario.clone(),
                        step: key.step.clone(),
                        status_class: key.status_class.as_str().to_string(),
                        hdr_histogram_v2_deflate: encoded,
                        overflow_count: 0,
                    });
                }
            }
            (recorded, overflow_total, series_deltas)
        };

        let delta_reqs = recorded.http_reqs_total.saturating_sub(self.prev_http_reqs);
        let delta_failed = recorded
            .http_req_failed
            .saturating_sub(self.prev_http_req_failed);
        let delta_retries = recorded.retries_total.saturating_sub(self.prev_retries);
        let delta_throttled = recorded
            .policy_throttled_total
            .saturating_sub(self.prev_policy_throttled);
        let delta_overflow = overflow_total.saturating_sub(self.prev_overflow);
        let delta_interrupted = interrupted_total.saturating_sub(self.prev_interrupted);
        let delta_llm_cost = llm_cost_total.saturating_sub(self.prev_llm_cost_nano_usd);
        let report_exhausted = llm_budget_exhausted && !self.llm_budget_exhausted_sent;

        let (total_errors_recorded, error_tail) =
            runner.error_tail_since(self.prev_errors_recorded);
        let runner_redactor = runner.redactor();
        let recent_errors: Vec<ErrorTailEntry> = error_tail
            .into_iter()
            .map(|e| ErrorTailEntry {
                timestamp_unix_ms: e.timestamp_ms,
                scenario: runner_redactor.scrub_str(&e.scenario),
                step: runner_redactor.scrub_url(&e.step),
                status: e.status.map(u32::from),
                error: truncate_error_message(&runner_redactor.scrub_str(&e.error)),
                worker_id: worker_id.to_string(),
            })
            .collect();

        let gauges = (active_vus, in_flight_requests);
        let has_changes = delta_reqs > 0
            || delta_failed > 0
            || delta_retries > 0
            || delta_throttled > 0
            || delta_overflow > 0
            || delta_interrupted > 0
            || delta_llm_cost > 0
            || report_exhausted
            || !series_deltas.is_empty()
            || !recent_errors.is_empty()
            || gauges != self.last_gauges;

        if !is_final && !has_changes {
            return Ok(None);
        }

        self.prev_http_reqs = recorded.http_reqs_total;
        self.prev_http_req_failed = recorded.http_req_failed;
        self.prev_retries = recorded.retries_total;
        self.prev_policy_throttled = recorded.policy_throttled_total;
        self.prev_overflow = overflow_total;
        self.prev_interrupted = interrupted_total;
        self.prev_llm_cost_nano_usd = llm_cost_total;
        self.llm_budget_exhausted_sent |= llm_budget_exhausted;
        self.prev_errors_recorded = total_errors_recorded;
        self.last_gauges = gauges;

        let bucket_seq = self.next_bucket_seq;
        self.next_bucket_seq = self.next_bucket_seq.saturating_add(1);

        Ok(Some(MetricsDeltaMsg {
            worker_id: worker_id.to_string(),
            run_id: run_id.to_string(),
            bucket_seq,
            elapsed_ms,
            http_reqs: delta_reqs,
            http_req_failed: delta_failed,
            policy_throttled_total: delta_throttled,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: Vec::new(),
            series_deltas,
            active_vus,
            in_flight_requests,
            retries_total: delta_retries,
            histogram_overflow_total: delta_overflow,
            interrupted_iterations_total: delta_interrupted,
            is_final,
            llm_cost_nano_usd: delta_llm_cost,
            llm_budget_exhausted,
            recent_errors,
        }))
    }
}
