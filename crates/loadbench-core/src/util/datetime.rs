//! UTC calendar math, RFC 3339 / ISO 8601 parsing & formatting, and RFC 1123 HTTP dates.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Maximum Unix timestamp representable in year `9999` (`9999-12-31T23:59:59Z`).
// allow-public-api: consumed by #478-#480 migrations
pub const MAX_UNIX_SECS_YEAR_9999: u64 = 253_402_300_799;

/// Saturated RFC 3339 string returned for second-precision timestamps beyond year `9999`.
const SATURATED_YEAR_9999_SECS: &str = "9999-12-31T23:59:59Z";

/// Saturated RFC 3339 string returned for nanosecond-precision timestamps beyond year `9999`.
const SATURATED_YEAR_9999_NANOS: &str = "9999-12-31T23:59:59.999999999Z";

/// Broken-down UTC calendar timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// Day of week where `0` = Sunday and `6` = Saturday.
    pub weekday: u32,
}

impl UtcDateTime {
    /// Decompose `unix_secs` into a UTC calendar timestamp.
    ///
    /// Returns `None` when `unix_secs` exceeds year `9999` ([`MAX_UNIX_SECS_YEAR_9999`]).
    // allow-public-api: consumed by #478-#480 migrations
    #[must_use]
    pub fn from_unix_secs(unix_secs: u64) -> Option<Self> {
        if unix_secs > MAX_UNIX_SECS_YEAR_9999 {
            return None;
        }
        let secs = i64::try_from(unix_secs).ok()?;
        let dt = OffsetDateTime::from_unix_timestamp(secs).ok()?;
        Some(Self {
            year: i64::from(dt.year()),
            month: u32::from(u8::from(dt.month())),
            day: u32::from(dt.day()),
            hour: u32::from(dt.hour()),
            minute: u32::from(dt.minute()),
            second: u32::from(dt.second()),
            weekday: u32::from(dt.weekday().number_days_from_sunday()),
        })
    }

    /// Decompose a [`SystemTime`] into a UTC calendar timestamp.
    ///
    /// Returns `None` for pre-epoch times or times beyond year `9999`.
    // allow-public-api: consumed by #478-#480 migrations
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
        Self::from_unix_secs(secs)
    }
}

/// Format UTC Unix seconds as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`), saturating at
/// `9999-12-31T23:59:59Z` for timestamps beyond year `9999`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn format_unix_secs_iso8601_sat(unix_secs: u64) -> String {
    if unix_secs > MAX_UNIX_SECS_YEAR_9999 {
        return SATURATED_YEAR_9999_SECS.to_string();
    }
    let Ok(secs) = i64::try_from(unix_secs) else {
        return SATURATED_YEAR_9999_SECS.to_string();
    };
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(secs) else {
        return SATURATED_YEAR_9999_SECS.to_string();
    };
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| SATURATED_YEAR_9999_SECS.to_string())
}

/// Format UTC Unix seconds as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`), saturating at
/// `9999-12-31T23:59:59Z` for timestamps beyond year `9999`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn format_rfc3339_secs(unix_secs: u64) -> String {
    format_unix_secs_iso8601_sat(unix_secs)
}

/// Format UTC Unix seconds + nanoseconds as RFC 3339, carrying `nanos >= 1_000_000_000` into
/// seconds and saturating at `9999-12-31T23:59:59.999999999Z` beyond year `9999`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn format_rfc3339_nanos(unix_secs: u64, nanos: u32) -> String {
    let carry_secs = u64::from(nanos / 1_000_000_000);
    let subsec = nanos % 1_000_000_000;
    let Some(total_secs) = unix_secs.checked_add(carry_secs) else {
        return SATURATED_YEAR_9999_NANOS.to_string();
    };
    if total_secs > MAX_UNIX_SECS_YEAR_9999 {
        return SATURATED_YEAR_9999_NANOS.to_string();
    }
    let total_nanos = i128::from(total_secs) * 1_000_000_000 + i128::from(subsec);
    let Ok(dt) = OffsetDateTime::from_unix_timestamp_nanos(total_nanos) else {
        return SATURATED_YEAR_9999_NANOS.to_string();
    };
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| SATURATED_YEAR_9999_NANOS.to_string())
}

/// Format a [`SystemTime`] as an RFC 1123 HTTP date (`Tue, 14 Nov 2023 22:13:20 GMT`).
///
/// Returns `None` for pre-epoch timestamps or timestamps beyond year `9999`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn format_http_date_rfc1123(time: SystemTime) -> Option<String> {
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    if secs > MAX_UNIX_SECS_YEAR_9999 {
        return None;
    }
    let truncated = UNIX_EPOCH.checked_add(Duration::from_secs(secs))?;
    Some(httpdate::fmt_http_date(truncated))
}

/// Days since `1970-01-01` for a proleptic Gregorian date (Howard Hinnant's algorithm).
///
/// Returns `None` when `m` is outside `1..=12` or when arithmetic overflows `i64`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) {
        return None;
    }
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Number of days in Gregorian `(year, month)`, or `0` if `month` is outside `1..=12`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub const fn days_in_month(year: i64, month: u32) -> u32 {
    let is_leap =
        (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) || year.rem_euclid(400) == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Parse a strict RFC 3339 timestamp (`YYYY-MM-DD[T|t| ]HH:MM:SS[.frac](Z|z|±HH:MM)`) into
/// nanoseconds since the Unix epoch.
///
/// Accepts leap second `60`, truncates fractional seconds beyond 9 digits, and rejects pre-epoch
/// timestamps when `reject_pre_epoch` is `true`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn parse_rfc3339_nanos(input: &str, reject_pre_epoch: bool) -> Option<i128> {
    let (base_nanos, rest) = parse_date_time_prefix(input.trim())?;
    let offset_secs = parse_strict_rfc3339_offset(rest)?;
    let total = base_nanos.checked_sub(offset_secs.checked_mul(1_000_000_000)?)?;
    if reject_pre_epoch && total < 0 {
        return None;
    }
    Some(total)
}

/// Parse a relaxed ISO 8601 timestamp (`T`/`t`/` ` separator, optional fraction, optional
/// `z`/`Z`/`±HH`/`±HHMM`/`±HH:MM` offset defaulting to UTC) into signed nanoseconds since the
/// Unix epoch.
///
/// Accepts leap second `60` and truncates fractional seconds beyond 9 digits.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn parse_iso8601_nanos(input: &str) -> Option<i128> {
    let (base_nanos, rest) = parse_date_time_prefix(input.trim())?;
    let offset_secs = parse_relaxed_iso8601_offset(rest)?;
    base_nanos.checked_sub(offset_secs.checked_mul(1_000_000_000)?)
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    bytes.iter().try_fold(0u32, |acc, &b| {
        acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))
    })
}

fn parse_date_time_prefix(s: &str) -> Option<(i128, &str)> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_ascii_u32(b.get(0..4)?)?);
    let month = parse_ascii_u32(b.get(5..7)?)?;
    let day = parse_ascii_u32(b.get(8..10)?)?;
    let hour = parse_ascii_u32(b.get(11..13)?)?;
    let minute = parse_ascii_u32(b.get(14..16)?)?;
    let second = parse_ascii_u32(b.get(17..19)?)?;

    let max_day = days_in_month(year, month);
    if max_day == 0 || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut idx = 19;
    let mut frac_nanos = 0u32;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            if idx - start < 9 {
                frac_nanos = frac_nanos * 10 + u32::from(b[idx] - b'0');
            }
            idx += 1;
        }
        if idx == start {
            return None;
        }
        for _ in (idx - start)..9 {
            frac_nanos *= 10;
        }
    }

    let days = i128::from(days_from_civil(year, month, day)?);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i128::from(hour) * 3_600 + i128::from(minute) * 60 + i128::from(second))?;
    let base_nanos = secs
        .checked_mul(1_000_000_000)?
        .checked_add(i128::from(frac_nanos))?;
    Some((base_nanos, &s[idx..]))
}

fn parse_strict_rfc3339_offset(rest: &str) -> Option<i128> {
    let b = rest.as_bytes();
    match b {
        [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = parse_ascii_u32(&[*h1, *h2])?;
            let om = parse_ascii_u32(&[*m1, *m2])?;
            if oh > 23 || om > 59 {
                return None;
            }
            let mag = i128::from(oh) * 3_600 + i128::from(om) * 60;
            Some(if *sign == b'+' { mag } else { -mag })
        }
        _ => None,
    }
}

fn parse_relaxed_iso8601_offset(rest: &str) -> Option<i128> {
    let b = rest.trim().as_bytes();
    match b {
        [] | [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), h1, h2] => {
            let oh = parse_ascii_u32(&[*h1, *h2])?;
            if oh > 23 {
                return None;
            }
            let mag = i128::from(oh) * 3_600;
            Some(if *sign == b'+' { mag } else { -mag })
        }
        [sign @ (b'+' | b'-'), h1, h2, m1, m2] | [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = parse_ascii_u32(&[*h1, *h2])?;
            let om = parse_ascii_u32(&[*m1, *m2])?;
            if oh > 23 || om > 59 {
                return None;
            }
            let mag = i128::from(oh) * 3_600 + i128::from(om) * 60;
            Some(if *sign == b'+' { mag } else { -mag })
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "datetime_tests.rs"]
mod tests;
