//! Timestamp parsing helpers shared across streaming replay parsers.

use serde_json::Value;

use loadbench_core::util::datetime;

fn civil_to_nanos(
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    frac_nanos: u32,
) -> Option<i128> {
    let max_day = datetime::days_in_month(y, mo);
    if max_day == 0 || !(1..=max_day).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = i128::from(datetime::days_from_civil(y, mo, d)?);
    let secs = days * 86_400 + i128::from(h) * 3600 + i128::from(mi) * 60 + i128::from(s);
    Some(secs * 1_000_000_000 + i128::from(frac_nanos))
}

fn parse_offset_secs(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign: i128 = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 2 || digits.len() > 4 {
        return None;
    }
    let hours: i128 = digits[..2].parse().ok()?;
    let mins: i128 = if digits.len() == 4 {
        digits[2..].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + mins * 60))
}

/// Parse Nginx `$time_local` (`10/Oct/2000:13:55:36 -0700`).
pub(in crate::replay) fn parse_nginx_local_nanos(s: &str) -> Option<i128> {
    let s = s.trim();
    let (date, zone) = s.split_once(' ').unwrap_or((s, "+0000"));
    let mut parts = date.splitn(4, [':', '/']);
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    if !(1900..=9999).contains(&year) {
        return None;
    }
    let mut clock = parts.next()?.split(':');
    let h: u32 = clock.next()?.parse().ok()?;
    let mi: u32 = clock.next()?.parse().ok()?;
    let sec: u32 = clock.next()?.parse().ok()?;
    let offset = parse_offset_secs(zone)?;
    Some(civil_to_nanos(year, month, day, h, mi, sec, 0)? - offset * 1_000_000_000)
}

/// Convert a bare epoch number to nanoseconds, choosing seconds / ms / us / ns by magnitude.
fn epoch_number_to_nanos(value: f64) -> Option<i128> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let scale: i128 = if value < 1e11 {
        1_000_000_000
    } else if value < 1e14 {
        1_000_000
    } else if value < 1e17 {
        1_000
    } else {
        1
    };
    // Split integer and fractional parts: `value * 1e9` would lose sub-microsecond precision.
    let whole = value.trunc();
    let frac = value - whole;
    Some(whole as i128 * scale + (frac * scale as f64).round() as i128)
}

pub(in crate::replay) fn parse_timestamp_str(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let Some(n) = datetime::parse_iso8601_nanos(s) {
        return Some(n);
    }
    if let Ok(int) = s.parse::<i128>() {
        return epoch_number_to_nanos(int as f64).map(|approx| {
            // Keep exact integer precision for nanosecond epochs.
            if int >= 100_000_000_000_000_000 {
                int
            } else {
                approx
            }
        });
    }
    if let Ok(f) = s.parse::<f64>() {
        return epoch_number_to_nanos(f);
    }
    parse_nginx_local_nanos(s)
}

pub(super) fn parse_timestamp_value(value: &Value) -> Option<i128> {
    match value {
        Value::String(s) => parse_timestamp_str(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= 100_000_000_000_000_000 {
                    return Some(i128::from(i));
                }
                return epoch_number_to_nanos(i as f64);
            }
            epoch_number_to_nanos(n.as_f64()?)
        }
        _ => None,
    }
}
