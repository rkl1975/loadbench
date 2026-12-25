//! Streaming reader thread and bounded-channel receiver for sequential local feeders.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use tokio::sync::{Mutex, mpsc};

use crate::config::{FeederMode, OnExhausted};

use super::parse::{build_feeder_row, parse_jsonl_line_bytes, record_to_map};
use super::types::{FeederError, FeederFormat, FeederOutcome, exhausted_outcome};

pub(in crate::feeders) const STREAM_OPEN: u8 = 0;
const STREAM_EXHAUSTED_STOP: u8 = 1;
const STREAM_EXHAUSTED_ERROR: u8 = 2;

pub(in crate::feeders) struct StreamFeeder {
    pub(in crate::feeders) rx: Arc<Mutex<mpsc::Receiver<Result<FeederOutcome, FeederError>>>>,
    pub(in crate::feeders) exhausted_state: AtomicU8,
    pub(in crate::feeders) _reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl StreamFeeder {
    pub(super) async fn next_row(
        &self,
        on_exhausted: OnExhausted,
    ) -> Result<FeederOutcome, FeederError> {
        match self.exhausted_state.load(Ordering::Acquire) {
            STREAM_EXHAUSTED_STOP => return Ok(FeederOutcome::ExhaustedStop),
            STREAM_EXHAUSTED_ERROR => return Ok(FeederOutcome::ExhaustedError),
            _ => {}
        }

        let mut rx = self.rx.lock().await;
        match self.exhausted_state.load(Ordering::Acquire) {
            STREAM_EXHAUSTED_STOP => return Ok(FeederOutcome::ExhaustedStop),
            STREAM_EXHAUSTED_ERROR => return Ok(FeederOutcome::ExhaustedError),
            _ => {}
        }

        match rx.recv().await {
            Some(Ok(FeederOutcome::ExhaustedStop)) => {
                self.exhausted_state
                    .store(STREAM_EXHAUSTED_STOP, Ordering::Release);
                Ok(FeederOutcome::ExhaustedStop)
            }
            Some(Ok(FeederOutcome::ExhaustedError)) => {
                self.exhausted_state
                    .store(STREAM_EXHAUSTED_ERROR, Ordering::Release);
                Ok(FeederOutcome::ExhaustedError)
            }
            Some(other) => other,
            None => match on_exhausted {
                OnExhausted::Error => {
                    self.exhausted_state
                        .store(STREAM_EXHAUSTED_ERROR, Ordering::Release);
                    Ok(FeederOutcome::ExhaustedError)
                }
                OnExhausted::Stop | OnExhausted::Wrap => {
                    self.exhausted_state
                        .store(STREAM_EXHAUSTED_STOP, Ordering::Release);
                    Ok(FeederOutcome::ExhaustedStop)
                }
            },
        }
    }
}

pub(super) fn read_initial_headers(
    path: &Path,
    format: FeederFormat,
    preopened: Option<File>,
) -> Result<Vec<String>, FeederError> {
    let mut file = match preopened {
        Some(f) => f,
        None => File::open(path).map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?,
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    match format {
        FeederFormat::Csv => {
            let mut rdr = csv::Reader::from_reader(BufReader::new(file));
            let headers = rdr.headers().map_err(|source| FeederError::Csv {
                path: path.to_path_buf(),
                source,
            })?;
            if headers.is_empty() {
                return Err(FeederError::InvalidHeader {
                    path: path.to_path_buf(),
                    detail: "CSV header row is empty".to_string(),
                });
            }
            Ok(headers.iter().map(str::to_string).collect())
        }
        FeederFormat::Jsonl => Ok(Vec::new()),
    }
}

pub(super) fn run_stream_reader(
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    tx: mpsc::Sender<Result<FeederOutcome, FeederError>>,
    preopened: Option<File>,
) {
    let should_wrap =
        matches!(mode, FeederMode::Shared) || matches!(on_exhausted, OnExhausted::Wrap);
    let mut row_index: u64 = 0;

    loop {
        let file = match &preopened {
            Some(f) => match f.try_clone().and_then(|mut cloned| {
                cloned.seek(SeekFrom::Start(0))?;
                Ok(cloned)
            }) {
                Ok(cloned) => cloned,
                Err(source) => {
                    let _ = tx.blocking_send(Err(FeederError::Io { path, source }));
                    return;
                }
            },
            None => match File::open(&path) {
                Ok(f) => f,
                Err(source) => {
                    let _ = tx.blocking_send(Err(FeederError::Io { path, source }));
                    return;
                }
            },
        };

        let delivered_in_pass = match format {
            FeederFormat::Csv => {
                stream_csv_pass(&path, file, &sensitive_columns, &mut row_index, &tx)
            }
            FeederFormat::Jsonl => {
                stream_jsonl_pass(&path, file, &sensitive_columns, &mut row_index, &tx)
            }
        };

        let delivered = match delivered_in_pass {
            Ok(Some(count)) => count,
            Ok(None) => return, // Receiver dropped.
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };

        if !should_wrap || delivered == 0 {
            let _ = tx.blocking_send(Ok(exhausted_outcome(on_exhausted)));
            return;
        }
    }
}

fn stream_csv_pass(
    path: &Path,
    file: File,
    sensitive_columns: &[String],
    row_index: &mut u64,
    tx: &mpsc::Sender<Result<FeederOutcome, FeederError>>,
) -> Result<Option<usize>, FeederError> {
    let mut rdr = csv::Reader::from_reader(BufReader::new(file));
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
        .iter()
        .map(str::to_string)
        .collect();

    let mut count = 0usize;
    let mut record = csv::StringRecord::new();
    while rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        let values = record_to_map(&headers, &record);
        let row = build_feeder_row(*row_index, values, sensitive_columns);
        *row_index += 1;
        count += 1;
        if tx.blocking_send(Ok(FeederOutcome::Row(row))).is_err() {
            return Ok(None);
        }
    }

    Ok(Some(count))
}

fn stream_jsonl_pass(
    path: &Path,
    file: File,
    sensitive_columns: &[String],
    row_index: &mut u64,
    tx: &mpsc::Sender<Result<FeederOutcome, FeederError>>,
) -> Result<Option<usize>, FeederError> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut line_no = 0usize;
    let mut count = 0usize;

    loop {
        buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|source| FeederError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        line_no += 1;
        if buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let values = parse_jsonl_line_bytes(path, line_no, &buf)?;
        let row = build_feeder_row(*row_index, values, sensitive_columns);
        *row_index += 1;
        count += 1;
        if tx.blocking_send(Ok(FeederOutcome::Row(row))).is_err() {
            return Ok(None);
        }
    }

    Ok(Some(count))
}
