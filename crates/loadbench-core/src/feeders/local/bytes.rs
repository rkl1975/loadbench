//! In-memory sequential feeder for `shared` and unsharded `unique` modes backed by `Arc<[u8]>`.
//!
//! Spawns no OS reader thread so dropping the `Feeder` releases the shared byte buffer immediately
//! (ADR-0022 runner-scoped ownership).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::config::{FeederMode, OnExhausted};

use super::parse::{build_feeder_row, parse_csv_row_bytes, parse_jsonl_line_bytes};
use super::stream::STREAM_OPEN;
use super::types::{FeederError, FeederFormat, FeederOutcome, exhausted_outcome};

const IN_MEM_EXHAUSTED_STOP: u8 = 1;
const IN_MEM_EXHAUSTED_ERROR: u8 = 2;

pub(in crate::feeders) struct InMemoryStreamFeeder {
    label: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    headers: Vec<String>,
    sensitive_columns: Vec<String>,
    bytes: Arc<[u8]>,
    offsets: Vec<u64>,
    cursor: AtomicU64,
    exhausted_state: AtomicU8,
}

impl InMemoryStreamFeeder {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        label: PathBuf,
        format: FeederFormat,
        mode: FeederMode,
        on_exhausted: OnExhausted,
        headers: Vec<String>,
        sensitive_columns: Vec<String>,
        bytes: Arc<[u8]>,
        offsets: Vec<u64>,
    ) -> Self {
        Self {
            label,
            format,
            mode,
            on_exhausted,
            headers,
            sensitive_columns,
            bytes,
            offsets,
            cursor: AtomicU64::new(0),
            exhausted_state: AtomicU8::new(STREAM_OPEN),
        }
    }

    pub(super) fn next_row(&self) -> Result<FeederOutcome, FeederError> {
        match self.exhausted_state.load(Ordering::Acquire) {
            IN_MEM_EXHAUSTED_STOP => return Ok(FeederOutcome::ExhaustedStop),
            IN_MEM_EXHAUSTED_ERROR => return Ok(FeederOutcome::ExhaustedError),
            _ => {}
        }

        if self.offsets.is_empty() {
            return Ok(self.mark_exhausted());
        }

        // `shared` always wraps regardless of `on_exhausted`, matching `StreamFeeder`.
        let should_wrap = matches!(self.mode, FeederMode::Shared)
            || matches!(self.on_exhausted, OnExhausted::Wrap);
        let row_index = self.cursor.fetch_add(1, Ordering::Relaxed);
        let len = self.offsets.len() as u64;
        let physical_idx = if should_wrap {
            (row_index % len) as usize
        } else if row_index < len {
            row_index as usize
        } else {
            return Ok(self.mark_exhausted());
        };

        let start = self.offsets[physical_idx] as usize;
        let end = self
            .offsets
            .get(physical_idx + 1)
            .map(|&v| v as usize)
            .unwrap_or(self.bytes.len());
        let slice = self.bytes.get(start..end).ok_or_else(|| FeederError::Io {
            path: self.label.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading in-memory stream feeder",
            ),
        })?;

        let values = match self.format {
            FeederFormat::Csv => parse_csv_row_bytes(&self.label, &self.headers, slice),
            FeederFormat::Jsonl => {
                let line = slice.split(|&b| b == b'\n').next().unwrap_or(slice);
                parse_jsonl_line_bytes(&self.label, physical_idx + 1, line)
            }
        };
        let values = match values {
            Ok(v) => v,
            Err(err) => {
                // Mirror `StreamFeeder` reader-thread exit on runtime parse error.
                self.exhausted_state
                    .store(IN_MEM_EXHAUSTED_ERROR, Ordering::Release);
                return Err(err);
            }
        };
        Ok(FeederOutcome::Row(build_feeder_row(
            row_index,
            values,
            &self.sensitive_columns,
        )))
    }

    fn mark_exhausted(&self) -> FeederOutcome {
        let outcome = exhausted_outcome(self.on_exhausted);
        let state = match outcome {
            FeederOutcome::ExhaustedError => IN_MEM_EXHAUSTED_ERROR,
            _ => IN_MEM_EXHAUSTED_STOP,
        };
        self.exhausted_state.store(state, Ordering::Release);
        outcome
    }
}
