//! Binary `.idx` sidecar index format, builders, and remote sidecar loader.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use super::range_store::HttpRangeStore;
use crate::feeders::{FeederError, FeederFormat, is_remote_uri};
use crate::safety::SsrfPolicy;

pub(super) const SIDE_CAR_MAGIC: &[u8; 8] = b"LBIDX01\0";

/// Build the default `<uri>.idx` sidecar URI by inserting `.idx` before any `?query` or `#fragment`.
#[must_use]
pub fn default_remote_sidecar_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    let split_at = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let (base, suffix) = trimmed.split_at(split_at);
    format!("{base}.idx{suffix}")
}

/// Validate that a remote object URI is not compressed (`.gz`/`.zst`) and has a
/// supported feeder format (`.csv`, `.jsonl`, `.ndjson`).
pub fn validate_remote_format(
    uri: &str,
    explicit_format: Option<FeederFormat>,
) -> Result<FeederFormat, FeederError> {
    let clean = uri.split(['?', '#']).next().unwrap_or(uri).trim();
    let lower = clean.to_ascii_lowercase();
    if lower.ends_with(".gz")
        || lower.ends_with(".gzip")
        || lower.ends_with(".zst")
        || lower.ends_with(".zstd")
    {
        return Err(FeederError::UnsupportedCompressedRange {
            path: PathBuf::from(uri),
        });
    }
    match explicit_format {
        Some(fmt) => Ok(fmt),
        None => FeederFormat::from_path(Path::new(clean)),
    }
}

/// Binary `.idx` sidecar index for `per_vu`, `random`, and `zipf` remote/local feeders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarIndex {
    pub format: FeederFormat,
    pub file_len: u64,
    pub headers: Vec<String>,
    pub offsets: Vec<u64>,
}

/// Maximum byte length of a single buffered line while indexing a remote feeder object.
pub(crate) const MAX_REMOTE_SIDECAR_LINE_BYTES: usize = 1024 * 1024;

impl SidecarIndex {
    /// Serialize the `.idx` sidecar into its compact binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, FeederError> {
        let header_json = serde_json::to_vec(&self.headers).map_err(|e| {
            FeederError::InvalidConfig(format!("failed to serialize index headers: {e}"))
        })?;
        let header_len = u32::try_from(header_json.len()).map_err(|_| {
            FeederError::InvalidConfig("index headers exceed 4 GiB limit".to_string())
        })?;

        let total_bytes =
            8 + 1 + 8 + 8 + 4 + header_json.len() + self.offsets.len().saturating_mul(8);
        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(SIDE_CAR_MAGIC);
        out.push(match self.format {
            FeederFormat::Csv => 0,
            FeederFormat::Jsonl => 1,
        });
        out.extend_from_slice(&self.file_len.to_le_bytes());
        out.extend_from_slice(&(self.offsets.len() as u64).to_le_bytes());
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&header_json);
        for &offset in &self.offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        Ok(out)
    }

    /// Parse a `.idx` sidecar from raw bytes.
    pub fn decode(bytes: &[u8], path: &Path) -> Result<Self, FeederError> {
        const MIN_LEN: usize = 8 + 1 + 8 + 8 + 4;
        if bytes.len() < MIN_LEN {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "sidecar file is truncated".to_string(),
            });
        }
        if &bytes[..8] != SIDE_CAR_MAGIC {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "invalid .idx magic header".to_string(),
            });
        }
        let format = match bytes[8] {
            0 => FeederFormat::Csv,
            1 => FeederFormat::Jsonl,
            other => {
                return Err(FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: format!("unknown format tag {other}"),
                });
            }
        };
        let file_len = u64::from_le_bytes(bytes[9..17].try_into().expect("8 bytes"));
        let row_count = usize::try_from(u64::from_le_bytes(
            bytes[17..25].try_into().expect("8 bytes"),
        ))
        .map_err(|_| FeederError::InvalidIndex {
            path: path.to_path_buf(),
            detail: "row count overflow".to_string(),
        })?;
        let header_len = u32::from_le_bytes(bytes[25..29].try_into().expect("4 bytes")) as usize;

        let header_end =
            MIN_LEN
                .checked_add(header_len)
                .ok_or_else(|| FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: "header length overflow".to_string(),
                })?;
        if bytes.len() < header_end {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "truncated header metadata".to_string(),
            });
        }

        let headers: Vec<String> =
            serde_json::from_slice(&bytes[MIN_LEN..header_end]).map_err(|e| {
                FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: format!("invalid header JSON: {e}"),
                }
            })?;

        let expected_offsets_bytes =
            row_count
                .checked_mul(8)
                .ok_or_else(|| FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: "row count overflow".to_string(),
                })?;
        let Some(expected_total) = header_end.checked_add(expected_offsets_bytes) else {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "index size overflow".to_string(),
            });
        };
        if bytes.len() != expected_total {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: format!(
                    "expected {} offset bytes, found {}",
                    expected_offsets_bytes,
                    bytes.len().saturating_sub(header_end)
                ),
            });
        }

        let mut offsets = Vec::with_capacity(row_count);
        let (offset_chunks, _) = bytes[header_end..].as_chunks::<8>();
        for &chunk in offset_chunks {
            offsets.push(u64::from_le_bytes(chunk));
        }
        crate::feeders::shard::check_offsets(&offsets, file_len).map_err(|detail| {
            FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail,
            }
        })?;

        Ok(Self {
            format,
            file_len,
            headers,
            offsets,
        })
    }
}

/// Build a [`SidecarIndex`] from a local `.csv` / `.jsonl` / `.ndjson` file.
pub fn build_local_sidecar_index(
    path: &Path,
    explicit_format: Option<FeederFormat>,
) -> Result<SidecarIndex, FeederError> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".gz")
        || lower.ends_with(".gzip")
        || lower.ends_with(".zst")
        || lower.ends_with(".zstd")
    {
        return Err(FeederError::UnsupportedCompressedRange {
            path: path.to_path_buf(),
        });
    }

    let format = match explicit_format {
        Some(f) => f,
        None => FeederFormat::from_path(path)?,
    };

    let file = File::open(path).map_err(|source| FeederError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();

    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut cursor: u64 = 0;
    let mut headers = Vec::new();
    let mut offsets = Vec::new();
    let mut is_first_line = true;

    loop {
        line_buf.clear();
        let n = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|source| FeederError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        let line_start = cursor;
        cursor += n as u64;

        let is_blank = line_buf.iter().all(|b| b.is_ascii_whitespace());
        if is_blank {
            continue;
        }

        if is_first_line && format == FeederFormat::Csv {
            is_first_line = false;
            headers = parse_csv_header_line(path, &line_buf)?;
            continue;
        }
        is_first_line = false;
        offsets.push(line_start);
    }

    if format == FeederFormat::Csv && headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }

    Ok(SidecarIndex {
        format,
        file_len,
        headers,
        offsets,
    })
}

/// Build a [`SidecarIndex`] by streaming `\n`-aligned HTTP Range GETs from a remote URI
/// through `loadbench-core`'s SSRF-pinned [`crate::transport::TransportPool`].
pub async fn build_remote_sidecar_index(
    uri: &str,
    explicit_format: Option<FeederFormat>,
    ssrf_policy: SsrfPolicy,
    chunk_size: usize,
) -> Result<SidecarIndex, FeederError> {
    let store = HttpRangeStore::new(uri, ssrf_policy)?;
    build_remote_sidecar_index_with_store(&store, explicit_format, chunk_size).await
}

/// Like [`build_remote_sidecar_index`], but reuses an existing (possibly authenticated)
/// [`HttpRangeStore`].
pub async fn build_remote_sidecar_index_with_store(
    store: &HttpRangeStore,
    explicit_format: Option<FeederFormat>,
    chunk_size: usize,
) -> Result<SidecarIndex, FeederError> {
    let uri = store.raw_uri.as_str();
    let format = validate_remote_format(uri, explicit_format)?;
    let file_len = store.head_len().await?;
    let chunk = chunk_size.max(64) as u64;
    let path_buf = PathBuf::from(uri);

    let mut cursor: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_start_offset: u64 = 0;
    let mut headers = Vec::new();
    let mut offsets = Vec::new();
    let mut need_csv_header = format == FeederFormat::Csv;

    while cursor < file_len {
        let end = cursor.saturating_add(chunk).min(file_len);
        let bytes = store.get_range(cursor, end).await?;
        if bytes.is_empty() {
            break;
        }
        let first_seg = bytes
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(bytes.len());
        if carry.len().saturating_add(first_seg) > MAX_REMOTE_SIDECAR_LINE_BYTES {
            return Err(FeederError::InvalidIndex {
                path: path_buf,
                detail: format!(
                    "remote feeder line exceeds maximum length ({MAX_REMOTE_SIDECAR_LINE_BYTES} bytes)"
                ),
            });
        }
        carry.extend_from_slice(&bytes);
        cursor = end;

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
            if line.len() > MAX_REMOTE_SIDECAR_LINE_BYTES {
                return Err(FeederError::InvalidIndex {
                    path: path_buf,
                    detail: format!(
                        "remote feeder line exceeds maximum length ({MAX_REMOTE_SIDECAR_LINE_BYTES} bytes)"
                    ),
                });
            }
            let line_offset = carry_start_offset.saturating_add(pos as u64);
            pos = line_end;

            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if need_csv_header {
                need_csv_header = false;
                headers = parse_csv_header_line(&path_buf, line)?;
                continue;
            }
            offsets.push(line_offset);
        }

        carry.drain(..split_at);
        if carry.len() > MAX_REMOTE_SIDECAR_LINE_BYTES {
            return Err(FeederError::InvalidIndex {
                path: path_buf,
                detail: format!(
                    "remote feeder line exceeds maximum length ({MAX_REMOTE_SIDECAR_LINE_BYTES} bytes)"
                ),
            });
        }
        carry_start_offset = carry_start_offset.saturating_add(split_at as u64);
    }

    if format == FeederFormat::Csv && headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path_buf,
            detail: "CSV header row is empty".to_string(),
        });
    }

    Ok(SidecarIndex {
        format,
        file_len,
        headers,
        offsets,
    })
}

pub(super) fn parse_csv_header_line(path: &Path, line: &[u8]) -> Result<Vec<String>, FeederError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(line);
    let mut record = csv::StringRecord::new();
    if !rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
        || record.is_empty()
    {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }
    Ok(record.iter().map(str::to_string).collect())
}

/// Load the `.idx` sidecar: `idx_path` (local or remote) when given, else probe `<uri>.idx`.
/// Returns `Ok(None)` only when no explicit path was given and the probe returned HTTP 404.
pub(super) async fn load_remote_sidecar(
    uri: &str,
    store: &HttpRangeStore,
    idx_path: Option<PathBuf>,
) -> Result<Option<SidecarIndex>, FeederError> {
    if let Some(idx_p) = idx_path {
        let idx_str = idx_p.to_string_lossy();
        let raw = if is_remote_uri(&idx_str) {
            store.sibling(idx_str.as_ref())?.get_all().await?.to_vec()
        } else {
            std::fs::read(&idx_p).map_err(|source| FeederError::Io {
                path: idx_p.clone(),
                source,
            })?
        };
        return SidecarIndex::decode(&raw, &idx_p).map(Some);
    }
    let sidecar_uri = default_remote_sidecar_uri(uri);
    let idx_store = store.sibling(&sidecar_uri)?;
    let Some(raw) = idx_store.get_all_if_found().await? else {
        return Ok(None);
    };
    SidecarIndex::decode(&raw, Path::new(&sidecar_uri)).map(Some)
}
