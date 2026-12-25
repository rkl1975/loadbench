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
// allow-public-api: re-exported at loadbench_report::write_ndjson_buckets and tested in v1_contract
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
#[path = "ndjson_tests.rs"]
mod tests;
