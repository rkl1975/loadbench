//! Streaming HTTP Range GET reader task for sequential remote feeders.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use tokio::sync::{Mutex, mpsc};

use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::feeders::object_store::range_store::HttpRangeStore;
use crate::feeders::object_store::sidecar::parse_csv_header_line;
use crate::feeders::{
    Feeder, FeederBackend, FeederError, FeederFormat, FeederOutcome, STREAM_OPEN, StreamFeeder,
    build_feeder_row, exhausted_outcome, parse_csv_row_bytes, parse_jsonl_line_bytes,
};

pub(super) async fn open_remote_stream(
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    store: HttpRangeStore,
    channel_capacity: usize,
    chunk_size: usize,
) -> Result<Feeder, FeederError> {
    let file_len = store.head_len().await?;
    let path_buf = PathBuf::from(&config.path);

    let (headers, data_start) = if format == FeederFormat::Csv && file_len > 0 {
        let mut cursor = 0u64;
        let mut buf = Vec::new();
        loop {
            let end = (cursor + chunk_size as u64).min(file_len);
            let chunk = store.get_range(cursor, end).await?;
            if chunk.is_empty() {
                break;
            }
            buf.extend_from_slice(&chunk);
            cursor = end;
            if buf.contains(&b'\n') || cursor >= file_len {
                break;
            }
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let header_end = nl.map_or(buf.len(), |p| p + 1);
        let headers = parse_csv_header_line(&path_buf, &buf[..header_end])?;
        (headers, header_end as u64)
    } else {
        (Vec::new(), 0)
    };

    let (tx, rx) = mpsc::channel(channel_capacity);
    let mode = config.mode;
    let on_exhausted = config.on_exhausted;
    let sensitive_columns = config.sensitive_columns.clone();

    let headers_for_task = headers.clone();
    tokio::spawn(async move {
        stream_remote_range_loop(
            path_buf,
            store,
            format,
            headers_for_task,
            data_start,
            file_len,
            chunk_size,
            mode,
            on_exhausted,
            sensitive_columns,
            tx,
        )
        .await;
    });

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::Stream(StreamFeeder {
            rx: Arc::new(Mutex::new(rx)),
            exhausted_state: AtomicU8::new(STREAM_OPEN),
            _reader_thread: None,
        }),
    })
}

#[allow(clippy::too_many_arguments)]
async fn stream_remote_range_loop(
    path: PathBuf,
    store: HttpRangeStore,
    format: FeederFormat,
    headers: Vec<String>,
    data_start: u64,
    file_len: u64,
    chunk_size: usize,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    tx: mpsc::Sender<Result<FeederOutcome, FeederError>>,
) {
    let should_wrap =
        matches!(mode, FeederMode::Shared) || matches!(on_exhausted, OnExhausted::Wrap);
    let mut row_index: u64 = 0;

    loop {
        let mut cursor = data_start;
        let mut carry: Vec<u8> = Vec::new();
        let mut delivered_in_pass = 0usize;

        while cursor < file_len {
            let end = (cursor + chunk_size as u64).min(file_len);
            let bytes = match store.get_range(cursor, end).await {
                Ok(b) => b,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            };
            if bytes.is_empty() {
                break;
            }
            carry.extend_from_slice(&bytes);
            cursor = end;

            // Split only at `\n` unless we reached EOF, guaranteeing UTF-8 lines are never split.
            let split_at = if cursor >= file_len {
                carry.len()
            } else if let Some(last_nl) = carry.iter().rposition(|&b| b == b'\n') {
                last_nl + 1
            } else {
                continue;
            };

            let mut pos = 0usize;
            while pos < split_at {
                let line_end = carry[pos..split_at]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(split_at, |rel| pos + rel + 1);
                let line = &carry[pos..line_end];
                pos = line_end;

                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }

                let parsed = match format {
                    FeederFormat::Csv => parse_csv_row_bytes(&path, &headers, line),
                    FeederFormat::Jsonl => {
                        parse_jsonl_line_bytes(&path, row_index as usize + 1, line)
                    }
                };
                match parsed {
                    Ok(values) => {
                        let row = build_feeder_row(row_index, values, &sensitive_columns);
                        row_index += 1;
                        delivered_in_pass += 1;
                        if tx.send(Ok(FeederOutcome::Row(row))).await.is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
            carry.drain(..split_at);
        }

        if !should_wrap || delivered_in_pass == 0 {
            let _ = tx.send(Ok(exhausted_outcome(on_exhausted))).await;
            return;
        }
    }
}
