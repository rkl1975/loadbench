//! AWS SigV4 date formatting and RFC 3339 timestamp parsing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::signer::SigV4Error;
use crate::util::datetime::{UtcDateTime, parse_rfc3339_nanos};

/// `(x-amz-date "YYYYMMDDTHHMMSSZ", scope date "YYYYMMDD")`.
pub(super) fn amz_dates(now: SystemTime) -> Result<(String, String), SigV4Error> {
    let t = UtcDateTime::from_system_time(now).ok_or(SigV4Error::TimeOutOfRange)?;
    let date = format!("{:04}{:02}{:02}", t.year, t.month, t.day);
    let full = format!("{date}T{:02}{:02}{:02}Z", t.hour, t.minute, t.second);
    Ok((full, date))
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into a
/// [`SystemTime`]. Fractional seconds are truncated to nanoseconds.
///
/// # Errors
/// [`SigV4Error::InvalidTimestamp`] on any syntax error or a pre-epoch result.
pub fn parse_rfc3339(input: &str) -> Result<SystemTime, SigV4Error> {
    let nanos = parse_rfc3339_nanos(input, true).ok_or(SigV4Error::InvalidTimestamp)?;
    let secs =
        u64::try_from(nanos.div_euclid(1_000_000_000)).map_err(|_| SigV4Error::InvalidTimestamp)?;
    let subsec =
        u32::try_from(nanos.rem_euclid(1_000_000_000)).map_err(|_| SigV4Error::InvalidTimestamp)?;
    UNIX_EPOCH
        .checked_add(Duration::new(secs, subsec))
        .ok_or(SigV4Error::InvalidTimestamp)
}
