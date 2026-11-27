//! NDJSON time-series bucket writer with mandatory [`Redactor`] scrubbing.

use std::io::Write;

use loadbench_core::safety::Redactor;

use crate::ReportError;
use crate::json::TimeSeriesBucket;

/// Streaming NDJSON writer for per-interval [`TimeSeriesBucket`] records.
pub struct NdjsonWriter<W: Write> {
    writer: W,
    redactor: Redactor,
}

impl<W: Write> NdjsonWriter<W> {
    /// Create a new NDJSON writer that scrubs all error snippets with `redactor`.
    pub fn new(writer: W, redactor: Redactor) -> Self {
        Self { writer, redactor }
    }

    /// Scrub and append a single [`TimeSeriesBucket`] as one compact JSON line.
    pub fn write_bucket(&mut self, bucket: &TimeSeriesBucket) -> Result<(), ReportError> {
        let mut scrubbed = bucket.clone();
        scrubbed.error_snippet = scrubbed
            .error_snippet
            .as_deref()
            .map(|s| self.redactor.scrub_str(s));
        let line = serde_json::to_string(&scrubbed)?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        Ok(())
    }

    /// Write all buckets in order.
    pub fn write_all(&mut self, buckets: &[TimeSeriesBucket]) -> Result<(), ReportError> {
        for bucket in buckets {
            self.write_bucket(bucket)?;
        }
        Ok(())
    }

    /// Flush the underlying writer.
    pub fn flush(&mut self) -> Result<(), ReportError> {
        self.writer.flush()?;
        Ok(())
    }

    /// Consume the writer and return the inner sink.
    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Convenience helper to write a slice of [`TimeSeriesBucket`]s as NDJSON.
pub fn write_ndjson_buckets<W: Write>(
    writer: W,
    buckets: &[TimeSeriesBucket],
    redactor: &Redactor,
) -> Result<(), ReportError> {
    let mut ndjson = NdjsonWriter::new(writer, redactor.clone());
    ndjson.write_all(buckets)?;
    ndjson.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndjson_writer_emits_one_scrubbed_json_line_per_bucket() {
        let redactor = Redactor::new();
        redactor.add_global_secret("secret_bearer_token_42");

        let buckets = vec![
            TimeSeriesBucket {
                timestamp_ms: 1000,
                timestamp: "2026-11-27T23:00:01Z".to_string(),
                http_reqs: 50,
                http_req_failed: 0,
                rps: 50.0,
                p50_ms: 10.0,
                p95_ms: 22.0,
                p99_ms: 35.0,
                active_vus: 10,
                dropped_iterations: 0,
                worker_cpu_pct: Some(32.5),
                error_snippet: None,
            },
            TimeSeriesBucket {
                timestamp_ms: 2000,
                timestamp: "2026-11-27T23:00:02Z".to_string(),
                http_reqs: 48,
                http_req_failed: 2,
                rps: 48.0,
                p50_ms: 12.0,
                p95_ms: 28.0,
                p99_ms: 41.0,
                active_vus: 10,
                dropped_iterations: 1,
                worker_cpu_pct: Some(88.0),
                error_snippet: Some("auth failed: secret_bearer_token_42".to_string()),
            },
        ];

        let mut buf = Vec::new();
        write_ndjson_buckets(&mut buf, &buckets, &redactor).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(!text.contains("secret_bearer_token_42"));
        assert!(lines[1].contains("[REDACTED]"));

        let b0: TimeSeriesBucket = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(b0.timestamp_ms, 1000);
        let b1: TimeSeriesBucket = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(b1.dropped_iterations, 1);
    }
}
