//! Newline-aligned remote byte-range slicing helper.

use super::store::HttpRangeStore;
use crate::feeders::FeederError;

/// Align an arbitrary `[slice_start, slice_end)` byte range in a remote object to `\n`
/// boundaries so that no UTF-8 character or line is ever split across worker slices.
// allow-public-api: re-exported at loadbench_core::feeders::object_store::align_slice_to_newlines
pub async fn align_slice_to_newlines(
    store: &HttpRangeStore,
    total_len: u64,
    data_start: u64,
    slice_start: u64,
    slice_end: u64,
    probe_chunk_size: usize,
) -> Result<(u64, u64), FeederError> {
    let chunk = probe_chunk_size.max(64) as u64;
    let clamped_start = slice_start.max(data_start).min(total_len);
    let clamped_end = slice_end.max(clamped_start).min(total_len);

    let aligned_start = if clamped_start <= data_start {
        data_start
    } else {
        // Check whether byte `clamped_start - 1` is already `\n`.
        let prev = store.get_range(clamped_start - 1, clamped_start).await?;
        if prev.first() == Some(&b'\n') {
            clamped_start
        } else {
            find_next_newline_after(store, total_len, clamped_start, chunk).await?
        }
    };

    let aligned_end = if clamped_end >= total_len || aligned_start >= clamped_end {
        total_len.min(clamped_end.max(aligned_start))
    } else {
        let prev = store.get_range(clamped_end - 1, clamped_end).await?;
        if prev.first() == Some(&b'\n') {
            clamped_end
        } else {
            find_next_newline_after(store, total_len, clamped_end, chunk).await?
        }
    };

    Ok((aligned_start, aligned_end.max(aligned_start)))
}

async fn find_next_newline_after(
    store: &HttpRangeStore,
    total_len: u64,
    from: u64,
    chunk: u64,
) -> Result<u64, FeederError> {
    let mut cursor = from;
    while cursor < total_len {
        let end = (cursor + chunk).min(total_len);
        let bytes = store.get_range(cursor, end).await?;
        if bytes.is_empty() {
            return Ok(total_len);
        }
        if let Some(pos) = bytes.iter().position(|&b| b == b'\n') {
            return Ok(cursor + pos as u64 + 1);
        }
        cursor = end;
    }
    Ok(total_len)
}
