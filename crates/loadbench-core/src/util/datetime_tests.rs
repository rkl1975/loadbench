use std::time::{Duration, UNIX_EPOCH};

use super::*;

#[test]
fn utc_datetime_epoch_leap_and_bounds() {
    let epoch = UtcDateTime::from_unix_secs(0).expect("epoch");
    assert_eq!(
        epoch,
        UtcDateTime {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 4,
        }
    );

    let sample = UtcDateTime::from_unix_secs(1_700_000_000).expect("2023-11-14");
    assert_eq!(
        sample,
        UtcDateTime {
            year: 2023,
            month: 11,
            day: 14,
            hour: 22,
            minute: 13,
            second: 20,
            weekday: 2,
        }
    );

    let max = UtcDateTime::from_unix_secs(MAX_UNIX_SECS_YEAR_9999).expect("year 9999");
    assert_eq!(max.year, 9999);
    assert_eq!(max.month, 12);
    assert_eq!(max.day, 31);
    assert_eq!(max.hour, 23);
    assert_eq!(max.minute, 59);
    assert_eq!(max.second, 59);

    assert_eq!(
        UtcDateTime::from_unix_secs(MAX_UNIX_SECS_YEAR_9999 + 1),
        None
    );
    assert_eq!(UtcDateTime::from_unix_secs(u64::MAX), None);

    assert_eq!(
        UtcDateTime::from_system_time(UNIX_EPOCH - Duration::from_secs(1)),
        None
    );
    assert_eq!(
        UtcDateTime::from_system_time(UNIX_EPOCH + Duration::from_secs(MAX_UNIX_SECS_YEAR_9999)),
        Some(max)
    );
    assert_eq!(
        UtcDateTime::from_system_time(
            UNIX_EPOCH + Duration::from_secs(MAX_UNIX_SECS_YEAR_9999 + 1)
        ),
        None
    );
}

#[test]
fn format_rfc3339_and_saturation() {
    assert_eq!(format_unix_secs_iso8601_sat(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_rfc3339_secs(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_unix_secs_iso8601_sat(1_700_000_000),
        "2023-11-14T22:13:20Z"
    );
    assert_eq!(
        format_rfc3339_secs(MAX_UNIX_SECS_YEAR_9999),
        "9999-12-31T23:59:59Z"
    );
    assert_eq!(
        format_rfc3339_secs(MAX_UNIX_SECS_YEAR_9999 + 1),
        "9999-12-31T23:59:59Z"
    );
    assert_eq!(
        format_unix_secs_iso8601_sat(u64::MAX),
        "9999-12-31T23:59:59Z"
    );

    assert_eq!(format_rfc3339_nanos(0, 0), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_rfc3339_nanos(1, 1_250_000_000),
        "1970-01-01T00:00:02.25Z"
    );
    assert_eq!(
        format_rfc3339_nanos(MAX_UNIX_SECS_YEAR_9999, 1_000_000_000),
        "9999-12-31T23:59:59.999999999Z"
    );
    assert_eq!(
        format_rfc3339_nanos(u64::MAX, 1_000_000_000),
        "9999-12-31T23:59:59.999999999Z"
    );
}

#[test]
fn format_http_date_rfc1123_bounds_and_output() {
    assert_eq!(
        format_http_date_rfc1123(UNIX_EPOCH + Duration::from_secs(1_700_000_000)).as_deref(),
        Some("Tue, 14 Nov 2023 22:13:20 GMT")
    );
    assert_eq!(
        format_http_date_rfc1123(UNIX_EPOCH).as_deref(),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    assert_eq!(
        format_http_date_rfc1123(UNIX_EPOCH + Duration::from_secs(MAX_UNIX_SECS_YEAR_9999))
            .as_deref(),
        Some("Fri, 31 Dec 9999 23:59:59 GMT")
    );
    assert_eq!(
        format_http_date_rfc1123(UNIX_EPOCH + Duration::from_secs(MAX_UNIX_SECS_YEAR_9999 + 1)),
        None
    );
    assert_eq!(
        format_http_date_rfc1123(UNIX_EPOCH - Duration::from_secs(1)),
        None
    );
}

#[test]
fn calendar_helpers_handle_leaps_and_overflow() {
    assert_eq!(days_from_civil(1970, 1, 1), Some(0));
    assert_eq!(days_from_civil(1969, 12, 31), Some(-1));
    assert_eq!(days_from_civil(2024, 2, 29), Some(19_782));
    assert_eq!(days_from_civil(i64::MAX, 1, 1), None);
    assert_eq!(days_from_civil(i64::MIN, 1, 1), None);
    assert_eq!(days_from_civil(2024, 0, 1), None);
    assert_eq!(days_from_civil(2024, 13, 1), None);

    assert_eq!(days_in_month(2024, 2), 29);
    assert_eq!(days_in_month(2023, 2), 28);
    assert_eq!(days_in_month(1900, 2), 28);
    assert_eq!(days_in_month(2000, 2), 29);
    assert_eq!(days_in_month(2024, 4), 30);
    assert_eq!(days_in_month(2024, 12), 31);
    assert_eq!(days_in_month(2024, 0), 0);
    assert_eq!(days_in_month(2024, 13), 0);
    assert_eq!(days_in_month(0, 2), 29);
}

#[test]
fn parse_rfc3339_nanos_strict_rules() {
    assert_eq!(parse_rfc3339_nanos("1970-01-01T00:00:00Z", true), Some(0));
    assert_eq!(parse_rfc3339_nanos("1970-01-01t00:00:00z", true), Some(0));
    assert_eq!(parse_rfc3339_nanos("1970-01-01 00:00:00Z", true), Some(0));
    assert_eq!(
        parse_rfc3339_nanos("1970-01-01T01:00:00+01:00", true),
        Some(0)
    );
    assert_eq!(
        parse_rfc3339_nanos("1969-12-31T23:00:00-01:00", true),
        Some(0)
    );
    // Truncates beyond 9 fractional digits and pads fewer than 9 digits.
    assert_eq!(
        parse_rfc3339_nanos("1970-01-01T00:00:00.123456789987Z", true),
        Some(123_456_789)
    );
    assert_eq!(
        parse_rfc3339_nanos("1970-01-01T00:00:00.5Z", true),
        Some(500_000_000)
    );
    // Leap second accepted.
    assert_eq!(
        parse_rfc3339_nanos("2016-12-31T23:59:60Z", true),
        Some((1_483_228_799 + 1) * 1_000_000_000)
    );
    // Pre-epoch gated by flag.
    assert_eq!(parse_rfc3339_nanos("1969-12-31T23:59:59Z", true), None);
    assert_eq!(
        parse_rfc3339_nanos("1969-12-31T23:59:59Z", false),
        Some(-1_000_000_000)
    );
    // Rejects relaxed offsets, trailing dot, and invalid calendar dates.
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:00:00", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:00:00+02", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:00:00+0200", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:00:00.Z", false), None);
    assert_eq!(parse_rfc3339_nanos("2023-02-29T00:00:00Z", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T24:00:00Z", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:60:00Z", false), None);
    assert_eq!(parse_rfc3339_nanos("2024-01-01T00:00:61Z", false), None);
    assert_eq!(
        parse_rfc3339_nanos("2024-01-01T00:00:00+24:00", false),
        None
    );
}

#[test]
fn parse_iso8601_nanos_relaxed_rules() {
    assert_eq!(parse_iso8601_nanos("1970-01-01T00:00:00"), Some(0));
    assert_eq!(parse_iso8601_nanos("1970-01-01 00:00:00z"), Some(0));
    assert_eq!(parse_iso8601_nanos("1970-01-01t02:00:00+02"), Some(0));
    assert_eq!(parse_iso8601_nanos("1970-01-01T02:30:00+0230"), Some(0));
    assert_eq!(parse_iso8601_nanos("1969-12-31T21:30:00-02:30"), Some(0));
    assert_eq!(
        parse_iso8601_nanos("1969-12-31T23:59:59Z"),
        Some(-1_000_000_000)
    );
    assert_eq!(
        parse_iso8601_nanos("2016-12-31T23:59:60Z"),
        Some((1_483_228_799 + 1) * 1_000_000_000)
    );
    assert_eq!(
        parse_iso8601_nanos("1970-01-01T00:00:01.000000001999"),
        Some(1_000_000_001)
    );
    assert_eq!(parse_iso8601_nanos("1970-01-01T00:00:00+25"), None);
    assert_eq!(parse_iso8601_nanos("1970-01-01T00:00:00+0299"), None);
    assert_eq!(parse_iso8601_nanos("1970-01-01T00:00:00junk"), None);
    assert_eq!(parse_iso8601_nanos("1970-01-01T00:00:00."), None);
}
