//! Byte-offset indexed `pread` feeder, startup CSV/JSONL offset indexing, range sharding,
//! and Zipf rank sampling.

use std::fs::File;
#[cfg(not(unix))]
use std::io::Read;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use rand::{Rng, RngExt};

use crate::config::{FeederMode, OnExhausted};

use super::local::{
    FeederError, FeederFormat, FeederOutcome, FeederRow, build_feeder_row, exhausted_outcome,
    parse_csv_row_bytes, parse_jsonl_line_bytes,
};
use super::shard::{self, FeederShard};

pub(crate) const MAX_EXACT_ZIPF_CDF: usize = 100_000;

pub(super) struct IndexedFeeder {
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    pub(super) headers: Vec<String>,
    sensitive_columns: Vec<String>,
    pub(super) offsets: Vec<u64>,
    file_len: u64,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: std::sync::Mutex<File>,
    zipf_cdf: Option<Vec<f64>>,
    zipf_exponent: f64,
    /// Global row index of `offsets[0]` (non-zero only for shards).
    row_base: u64,
    /// Worker shard state when opened via [`super::Feeder::open_shard`].
    pub(super) shard: Option<shard::ShardRuntime>,
}

impl IndexedFeeder {
    /// Restrict this feeder to `shard` (validated against the full index), rebasing offsets.
    pub(super) fn apply_shard(&mut self, shard: FeederShard) -> Result<(), FeederError> {
        shard.validate_against(&self.offsets, self.file_len)?;
        let start = shard.row_start as usize;
        let end = shard.row_end as usize;
        self.offsets = self.offsets[start..end].to_vec();
        self.file_len = shard.byte_end;
        self.row_base = shard.row_start;
        self.zipf_cdf = if self.mode == FeederMode::Zipf
            && self.offsets.len() > 1
            && self.offsets.len() <= MAX_EXACT_ZIPF_CDF
        {
            Some(build_zipf_cdf(self.offsets.len(), self.zipf_exponent))
        } else {
            None
        };
        self.shard = Some(shard::ShardRuntime::new(shard));
        Ok(())
    }

    pub(super) fn peek_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.shard {
            Some(shard) => match shard.peek(vu_id, self.on_exhausted)? {
                shard::ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.read_row_at(idx)?)),
                shard::ShardPick::Outcome(outcome) => Ok(outcome),
            },
            // Unsharded indexed modes (`per_vu` / `random` / `zipf`) keep no cursor.
            None => self.next_row(vu_id),
        }
    }

    pub(super) fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        if let Some(shard) = &self.shard {
            return match shard.pick(
                vu_id,
                self.on_exhausted,
                self.zipf_exponent,
                self.zipf_cdf.as_deref(),
            )? {
                shard::ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.read_row_at(idx)?)),
                shard::ShardPick::Outcome(outcome) => Ok(outcome),
            };
        }
        if self.offsets.is_empty() {
            return Ok(exhausted_outcome(self.on_exhausted));
        }

        let idx = match self.mode {
            FeederMode::PerVu => {
                if vu_id < self.offsets.len() {
                    vu_id
                } else {
                    match self.on_exhausted {
                        OnExhausted::Wrap => vu_id % self.offsets.len(),
                        OnExhausted::Stop => return Ok(FeederOutcome::ExhaustedStop),
                        OnExhausted::Error => return Ok(FeederOutcome::ExhaustedError),
                    }
                }
            }
            FeederMode::Random => {
                let mut rng = rand::rng();
                rng.random_range(0..self.offsets.len())
            }
            FeederMode::Zipf => {
                let mut rng = rand::rng();
                sample_zipf(
                    self.offsets.len(),
                    self.zipf_exponent,
                    self.zipf_cdf.as_deref(),
                    &mut rng,
                )
            }
            FeederMode::Shared | FeederMode::Unique => unreachable!(),
        };

        let row = self.read_row_at(idx)?;
        Ok(FeederOutcome::Row(row))
    }

    fn read_row_at(&self, idx: usize) -> Result<FeederRow, FeederError> {
        let start = self.offsets[idx];
        let end = self.offsets.get(idx + 1).copied().unwrap_or(self.file_len);
        let len =
            usize::try_from(end.saturating_sub(start)).map_err(|_| FeederError::InvalidRow {
                path: self.path.clone(),
                detail: format!("row {idx} exceeds addressable memory"),
            })?;

        let mut buf = vec![0u8; len];
        self.pread_exact(start, &mut buf)?;

        let values = match self.format {
            FeederFormat::Csv => parse_csv_row_bytes(&self.path, &self.headers, &buf)?,
            FeederFormat::Jsonl => {
                let line = buf.split(|&b| b == b'\n').next().unwrap_or(&buf);
                parse_jsonl_line_bytes(&self.path, self.row_base as usize + idx + 1, line)?
            }
        };

        Ok(build_feeder_row(
            self.row_base + idx as u64,
            values,
            &self.sensitive_columns,
        ))
    }

    #[cfg(unix)]
    fn pread_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), FeederError> {
        while !buf.is_empty() {
            match self.file.read_at(buf, offset) {
                Ok(0) => {
                    return Err(FeederError::Io {
                        path: self.path.clone(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF during pread",
                        ),
                    });
                }
                Ok(n) => {
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(FeederError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn pread_exact(&self, offset: u64, buf: &mut [u8]) -> Result<(), FeederError> {
        let mut file = self.file.lock().expect("feeder file mutex poisoned");
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| FeederError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.read_exact(buf).map_err(|source| FeederError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

pub(super) fn build_indexed_feeder(
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    zipf_exponent: f64,
    preopened: Option<File>,
) -> Result<IndexedFeeder, FeederError> {
    let mut index_file = match &preopened {
        Some(f) => f.try_clone().map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
        None => File::open(&path).map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
    };
    index_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?;
    let file_len = index_file
        .metadata()
        .map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?
        .len();

    let (headers, offsets) = match format {
        FeederFormat::Csv => index_csv_offsets(&path, index_file)?,
        FeederFormat::Jsonl => (Vec::new(), index_jsonl_offsets(&path, index_file)?),
    };

    let zipf_cdf = if matches!(mode, FeederMode::Zipf)
        && offsets.len() > 1
        && offsets.len() <= MAX_EXACT_ZIPF_CDF
    {
        Some(build_zipf_cdf(offsets.len(), zipf_exponent))
    } else {
        None
    };

    let read_file = match preopened {
        Some(f) => f,
        None => File::open(&path).map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
    };

    Ok(IndexedFeeder {
        path,
        format,
        mode,
        on_exhausted,
        headers,
        sensitive_columns,
        offsets,
        file_len,
        #[cfg(unix)]
        file: read_file,
        #[cfg(not(unix))]
        file: std::sync::Mutex::new(read_file),
        zipf_cdf,
        zipf_exponent,
        row_base: 0,
        shard: None,
    })
}

fn index_csv_offsets(path: &Path, file: File) -> Result<(Vec<String>, Vec<u64>), FeederError> {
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

    if headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }

    let mut offsets = Vec::new();
    let mut record = csv::ByteRecord::new();
    while rdr
        .read_byte_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        if let Some(pos) = record.position() {
            offsets.push(pos.byte());
        }
    }

    Ok((headers, offsets))
}

fn index_jsonl_offsets(path: &Path, file: File) -> Result<Vec<u64>, FeederError> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut offsets = Vec::new();
    let mut cursor: u64 = 0;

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
        if !buf.iter().all(|b| b.is_ascii_whitespace()) {
            offsets.push(cursor);
        }
        cursor += bytes_read as u64;
    }

    Ok(offsets)
}

pub(crate) fn build_zipf_cdf(n: usize, exponent: f64) -> Vec<f64> {
    let mut cdf = Vec::with_capacity(n);
    let mut sum = 0.0_f64;
    for rank in 1..=n {
        sum += 1.0 / (rank as f64).powf(exponent);
        cdf.push(sum);
    }
    for v in &mut cdf {
        *v /= sum;
    }
    if let Some(last) = cdf.last_mut() {
        *last = 1.0;
    }
    cdf
}

pub(crate) fn sample_zipf<R: Rng + ?Sized>(
    n: usize,
    exponent: f64,
    cdf: Option<&[f64]>,
    rng: &mut R,
) -> usize {
    if n <= 1 {
        return 0;
    }
    let u: f64 = rng.random_range(0.0..1.0);
    if let Some(cdf) = cdf {
        let idx = cdf.partition_point(|&p| p <= u);
        return idx.min(n - 1);
    }
    // O(1) continuous inverse-CDF fallback for huge N (> 100k).
    let upper = n as f64 + 1.0;
    let rank = if (exponent - 1.0).abs() < 1e-9 {
        upper.powf(u)
    } else {
        let one_minus_s = 1.0 - exponent;
        ((upper.powf(one_minus_s) - 1.0) * u + 1.0).powf(1.0 / one_minus_s)
    };
    let idx = (rank.floor() as usize).saturating_sub(1);
    idx.min(n - 1)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    struct MaxRng;

    impl rand::TryRng for MaxRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::MAX)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::MAX)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(u8::MAX);
            Ok(())
        }
    }

    #[test]
    fn zipf_inverse_cdf_fallback_can_select_final_row() {
        let n = MAX_EXACT_ZIPF_CDF + 1;
        for exponent in [0.5, 1.0, 1.5] {
            let mut rng = MaxRng;
            assert_eq!(
                sample_zipf(n, exponent, None, &mut rng),
                n - 1,
                "exponent {exponent}"
            );
        }
    }
}
