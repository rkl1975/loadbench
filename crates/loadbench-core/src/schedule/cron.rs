//! 5-field UTC cron expression parser and next-run scheduler.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::ScheduleError;
use super::utc::UtcDateTime;

/// Parsed 5-field cron expression (`minute hour dom month dow`) evaluated in UTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    doms: BTreeSet<u32>,
    dom_wildcard: bool,
    months: BTreeSet<u32>,
    dows: BTreeSet<u32>,
    dow_wildcard: bool,
}

impl CronExpr {
    /// Parse a standard 5-field cron expression: `minute hour dom month dow`.
    ///
    /// Supports `*`, `*/n`, single values, `a-b` ranges, `a-b/n` stepped ranges,
    /// `a/n` stepped values, and comma-separated lists.
    /// Day-of-week accepts `0..=7` where both `0` and `7` denote Sunday.
    pub fn parse(expr: &str) -> Result<Self, ScheduleError> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("expected 5 fields, got {}", fields.len()),
            });
        }

        let (minutes, _) = parse_field(expr, fields[0], 0, 59, false)?;
        let (hours, _) = parse_field(expr, fields[1], 0, 23, false)?;
        let (doms, dom_wildcard) = parse_field(expr, fields[2], 1, 31, false)?;
        let (months, _) = parse_field(expr, fields[3], 1, 12, false)?;
        let (dows, dow_wildcard) = parse_field(expr, fields[4], 0, 7, true)?;

        Ok(Self {
            raw: expr.trim().to_string(),
            minutes,
            hours,
            doms,
            dom_wildcard,
            months,
            dows,
            dow_wildcard,
        })
    }

    /// Return the original trimmed cron expression string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return `true` if the given UTC Unix timestamp (seconds) matches this cron expression.
    /// Seconds are ignored (minute granularity).
    #[cfg(test)]
    pub(crate) fn matches_utc(&self, unix_secs: u64) -> bool {
        let Some(dt) = UtcDateTime::from_unix_secs(unix_secs) else {
            return false;
        };
        self.matches_date(dt.year, dt.month, dt.day, dt.weekday)
            && self.hours.contains(&dt.hour)
            && self.minutes.contains(&dt.minute)
    }

    fn matches_date(&self, _year: i64, month: u32, day: u32, dow: u32) -> bool {
        if !self.months.contains(&month) {
            return false;
        }
        let dom_match = self.doms.contains(&day);
        let dow_match = self.dows.contains(&dow);
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (true, false) => dow_match,
            (false, true) => dom_match,
            // Standard Vixie cron semantics: when both dom and dow are restricted, either matches.
            (false, false) => dom_match || dow_match,
        }
    }

    /// Compute the next UTC Unix timestamp strictly after `now_unix_secs` (aligned to `:00` seconds).
    pub fn next_timestamp_after(&self, now_unix_secs: u64) -> Result<u64, ScheduleError> {
        let mut candidate = (now_unix_secs / 60 + 1) * 60;
        // Search up to 8 years ahead (covers leap-year cycles including century boundaries).
        let max_ts = now_unix_secs.saturating_add(8 * 366 * 86_400);

        while candidate <= max_ts {
            let Some(dt) = UtcDateTime::from_unix_secs(candidate) else {
                break;
            };

            if !self.matches_date(dt.year, dt.month, dt.day, dt.weekday) {
                // Skip to 00:00 of the next UTC day.
                let day_start = candidate - (dt.hour as u64 * 3600 + dt.minute as u64 * 60);
                candidate = day_start + 86_400;
                continue;
            }

            if !self.hours.contains(&dt.hour) {
                // Skip to the start of the next UTC hour.
                let hour_start = candidate - (dt.minute as u64 * 60);
                candidate = hour_start + 3_600;
                continue;
            }

            if !self.minutes.contains(&dt.minute) {
                candidate += 60;
                continue;
            }

            return Ok(candidate);
        }

        Err(ScheduleError::NoNextRun {
            expr: self.raw.clone(),
        })
    }

    /// Compute the [`Duration`] to wait from `now` until the next scheduled run.
    pub fn next_duration_after(&self, now: SystemTime) -> Result<Duration, ScheduleError> {
        let elapsed = now
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ScheduleError::Clock(e.to_string()))?;
        let now_secs = elapsed.as_secs();
        let next_secs = self.next_timestamp_after(now_secs)?;
        let next_time = UNIX_EPOCH + Duration::from_secs(next_secs);
        next_time
            .duration_since(now)
            .map_err(|e| ScheduleError::Clock(e.to_string()))
    }
}

fn parse_field(
    expr: &str,
    field: &str,
    min: u32,
    max: u32,
    is_dow: bool,
) -> Result<(BTreeSet<u32>, bool), ScheduleError> {
    if field.is_empty() {
        return Err(ScheduleError::InvalidCron {
            expr: expr.to_string(),
            reason: "empty cron field".to_string(),
        });
    }

    let is_wildcard = field == "*";
    let mut values = BTreeSet::new();

    for part in field.split(',') {
        if part.is_empty() {
            return Err(ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("empty list item in field '{field}'"),
            });
        }

        let (range_part, step) = if let Some((lhs, rhs)) = part.split_once('/') {
            let step: u32 = rhs.parse().map_err(|_| ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("invalid step '{rhs}' in '{part}'"),
            })?;
            if step == 0 {
                return Err(ScheduleError::InvalidCron {
                    expr: expr.to_string(),
                    reason: format!("step must be >= 1 in '{part}'"),
                });
            }
            (lhs, step)
        } else {
            (part, 1)
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = parse_bound(expr, a_str, min, max)?;
            let b = parse_bound(expr, b_str, min, max)?;
            if a > b {
                return Err(ScheduleError::InvalidCron {
                    expr: expr.to_string(),
                    reason: format!("range start {a} > end {b} in '{part}'"),
                });
            }
            (a, b)
        } else {
            let v = parse_bound(expr, range_part, min, max)?;
            let end = if part.contains('/') { max } else { v };
            (v, end)
        };

        let mut cur = start;
        while cur <= end {
            let normalized = if is_dow && cur == 7 { 0 } else { cur };
            values.insert(normalized);
            cur += step;
        }
    }

    Ok((values, is_wildcard))
}

fn parse_bound(expr: &str, raw: &str, min: u32, max: u32) -> Result<u32, ScheduleError> {
    let val: u32 = raw.parse().map_err(|_| ScheduleError::InvalidCron {
        expr: expr.to_string(),
        reason: format!("invalid integer '{raw}'"),
    })?;
    if val < min || val > max {
        return Err(ScheduleError::InvalidCron {
            expr: expr.to_string(),
            reason: format!("value {val} out of range [{min}, {max}]"),
        });
    }
    Ok(val)
}
