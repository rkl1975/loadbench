//! Prometheus text exposition format (0.0.4) rendering.

use std::fmt::Write as _;

use super::types::{DEFAULT_LATENCY_BUCKETS_SECS, TelemetrySnapshot};

impl TelemetrySnapshot {
    /// Render this snapshot in Prometheus text exposition format (0.0.4).
    #[must_use]
    pub fn render_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(2048);
        let region_esc = escape_prom_label(&self.region);

        // 1. loadbench_http_requests_total
        let _ = writeln!(
            out,
            "# HELP loadbench_http_requests_total Total HTTP/protocol requests by scenario, step, status_class, and region."
        );
        let _ = writeln!(out, "# TYPE loadbench_http_requests_total counter");
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let _ = writeln!(
                out,
                "loadbench_http_requests_total{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{}\",region=\"{region_esc}\"}} {}",
                s.status_class.as_str(),
                s.requests_total
            );
        }

        // 2. loadbench_http_request_errors_total
        let _ = writeln!(
            out,
            "# HELP loadbench_http_request_errors_total Total failed requests (4xx, 5xx, transport error)."
        );
        let _ = writeln!(out, "# TYPE loadbench_http_request_errors_total counter");
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let _ = writeln!(
                out,
                "loadbench_http_request_errors_total{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{}\",region=\"{region_esc}\"}} {}",
                s.status_class.as_str(),
                s.errors_total
            );
        }

        // 3. loadbench_http_request_duration_seconds
        let _ = writeln!(
            out,
            "# HELP loadbench_http_request_duration_seconds Request latency distribution in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_http_request_duration_seconds histogram"
        );
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let status_str = s.status_class.as_str();
            for (idx, &bound) in DEFAULT_LATENCY_BUCKETS_SECS.iter().enumerate() {
                let count = s.cumulative_buckets.get(idx).copied().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "loadbench_http_request_duration_seconds_bucket{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\",le=\"{bound}\"}} {count}"
                );
            }
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_bucket{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\",le=\"+Inf\"}} {}",
                s.requests_total
            );
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_sum{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\"}} {:.6}",
                s.duration_sum_secs
            );
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_count{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\"}} {}",
                s.requests_total
            );
        }

        // 4. Generator health metrics
        let _ = writeln!(
            out,
            "# HELP loadbench_generator_active_vus Current number of active virtual users."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_active_vus gauge");
        let _ = writeln!(
            out,
            "loadbench_generator_active_vus{{region=\"{region_esc}\"}} {}",
            self.health.active_vus
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_in_flight_requests Current number of in-flight requests."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_in_flight_requests gauge");
        let _ = writeln!(
            out,
            "loadbench_generator_in_flight_requests{{region=\"{region_esc}\"}} {}",
            self.health.in_flight_requests
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_retries_total Total request retries performed by the generator."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_retries_total counter");
        let _ = writeln!(
            out,
            "loadbench_generator_retries_total{{region=\"{region_esc}\"}} {}",
            self.health.retries_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_policy_throttled_total Total requests throttled by operator safety policy."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_policy_throttled_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_policy_throttled_total{{region=\"{region_esc}\"}} {}",
            self.health.policy_throttled_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_histogram_overflow_total Total latency samples clamped due to histogram bounds."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_histogram_overflow_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_histogram_overflow_total{{region=\"{region_esc}\"}} {}",
            self.health.histogram_overflow_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_interrupted_iterations_total Total iterations interrupted by graceful shutdown."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_interrupted_iterations_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_interrupted_iterations_total{{region=\"{region_esc}\"}} {}",
            self.health.interrupted_iterations_total
        );

        out
    }
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}
