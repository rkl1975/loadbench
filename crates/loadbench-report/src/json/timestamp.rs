use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static RUN_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Format UTC Unix seconds as an ISO-8601 / RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`),
/// saturating at `9999-12-31T23:59:59Z` for timestamps beyond year `9999`.
#[must_use]
pub fn format_unix_secs_iso8601(unix_secs: u64) -> String {
    loadbench_core::util::datetime::format_unix_secs_iso8601_sat(unix_secs)
}

/// Format a [`SystemTime`] as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_utc_timestamp(time: SystemTime) -> String {
    let unix_secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_iso8601(unix_secs)
}

/// Return the current UTC wall-clock time formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn current_utc_timestamp() -> String {
    format_utc_timestamp(SystemTime::now())
}

/// Generate a collision-free, filesystem-safe run identifier valid under
/// [`RunHistoryStore`](crate::RunHistoryStore) without requiring `uuid`.
#[must_use]
pub fn generate_run_id() -> String {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_bits = rand::random::<u32>();
    format!("run-{unix_secs}-{pid}-{seq}-{rand_bits:08x}")
}
