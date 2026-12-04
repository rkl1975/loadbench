//! Fuzz the `.idx` sidecar codec and CSV / JSONL feeder parsing (M10 #161).
//!
//! * `SidecarIndex::decode` on raw bytes (never panics; decoded indexes round-trip through
//!   `encode`).
//! * `csv::ReaderBuilder` over the raw bytes (the same reader the feeders use).
//! * The public local-feeder path: `build_local_sidecar_index` (what `loadbench index` runs) and
//!   `Feeder::open_std_file_with_options` + `next_row` for indexed and streaming modes. The input
//!   is written to a per-process scratch file under the OS temp dir (created once), never
//!   anywhere else; no network is touched (local paths only).
#![no_main]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use loadbench_core::config::{FeederConfig, FeederMode, OnExhausted};
use loadbench_core::feeders::object_store::{SidecarIndex, build_local_sidecar_index};
use loadbench_core::feeders::{Feeder, FeederFormat, FeederOptions, FeederOutcome};

const MAX_ROWS_PULLED: usize = 64;
const MAX_CSV_RECORDS: usize = 1024;

fn scratch_file() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("loadbench-fuzz-feeder-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create fuzz scratch dir");
        dir.join("input.data")
    })
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(2)
            .build()
            .expect("tokio runtime")
    })
}

fn check_sidecar_roundtrip(index: &SidecarIndex, path: &Path) {
    let encoded = index.encode().expect("encode a decodable index");
    let decoded = SidecarIndex::decode(&encoded, path).expect("decode an encoded index");
    assert_eq!(&decoded, index, ".idx encode/decode round-trip mismatch");
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let idx_path = Path::new("fuzz.idx");

    // 1. Raw `.idx` decoding.
    if let Ok(index) = SidecarIndex::decode(body, idx_path) {
        check_sidecar_roundtrip(&index, idx_path);
    }

    let format = if selector & 0x01 == 0 {
        FeederFormat::Csv
    } else {
        FeederFormat::Jsonl
    };

    // 2. Raw CSV reader over the bytes.
    if format == FeederFormat::Csv {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .flexible(selector & 0x02 != 0)
            .from_reader(body);
        let _ = reader.byte_headers();
        for record in reader.byte_records().take(MAX_CSV_RECORDS) {
            if record.is_err() {
                break;
            }
        }
    }

    // 3. Local sidecar index builder + public feeder API over a scratch file.
    let path = scratch_file();
    if std::fs::write(path, body).is_err() {
        return;
    }
    if let Ok(index) = build_local_sidecar_index(path, Some(format)) {
        assert_eq!(index.file_len, body.len() as u64, "file_len mismatch");
        assert_eq!(index.format, format);
        assert!(
            index.offsets.windows(2).all(|w| w[0] < w[1]),
            "row offsets are not strictly increasing"
        );
        assert!(
            index.offsets.iter().all(|&o| o < index.file_len),
            "row offset beyond EOF"
        );
        check_sidecar_roundtrip(&index, path);
    }

    let mode = match (selector >> 2) & 0x03 {
        0 => FeederMode::PerVu,
        1 => FeederMode::Random,
        2 => FeederMode::Zipf,
        _ => FeederMode::Shared,
    };
    let config = FeederConfig {
        path: path.to_string_lossy().into_owned(),
        mode,
        on_exhausted: if selector & 0x10 == 0 {
            OnExhausted::Stop
        } else {
            OnExhausted::Wrap
        },
        sensitive_columns: vec!["password".to_string()],
        object_store: None,
    };
    let options = FeederOptions {
        format: Some(format),
        channel_capacity: 8,
        ..FeederOptions::default()
    };
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    runtime().block_on(async move {
        let Ok(feeder) = Feeder::open_std_file_with_options("fuzz", config, file, options).await
        else {
            return;
        };
        for vu in 0..MAX_ROWS_PULLED {
            match feeder.next_row(vu % 4).await {
                Ok(FeederOutcome::Row(row)) => {
                    for value in row.sensitive_values() {
                        assert!(!value.is_empty(), "empty sensitive value registered");
                    }
                }
                Ok(_) | Err(_) => break,
            }
        }
    });
});
