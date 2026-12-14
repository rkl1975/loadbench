use std::time::Duration;

use super::super::ConfigError;
use super::*;

fn replay_cfg(source: &str, speed: f64) -> ReplayConfig {
    ReplayConfig {
        source: source.to_string(),
        format: ReplayFormat::Auto,
        speed,
        allow_mutations: false,
        preserve_auth: false,
        replay_recorded_hosts: false,
    }
}

#[test]
fn replay_config_validate_enforces_speed_bounds_and_non_empty_source() {
    assert!(
        replay_cfg("./trace.har", MIN_REPLAY_SPEED)
            .validate()
            .is_ok()
    );
    assert!(replay_cfg("./trace.har", 1.0).validate().is_ok());
    assert!(
        replay_cfg("./trace.har", MAX_REPLAY_SPEED)
            .validate()
            .is_ok()
    );

    for bad_speed in [0.0005, 1000.1, 0.0, -1.0, f64::NAN, f64::INFINITY] {
        let err = replay_cfg("./trace.har", bad_speed)
            .validate()
            .expect_err("out-of-range or non-finite replay.speed must fail");
        assert!(
            matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/speed"
            ),
            "unexpected error for {bad_speed}: {err:?}"
        );
    }

    let err = replay_cfg("   ", 1.0)
        .validate()
        .expect_err("whitespace-only replay.source must fail");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
    ));
}

#[test]
fn timeouts_to_transport_timeouts_valid_and_invalid_fields() {
    let valid = Timeouts {
        connect: "2s".to_string(),
        tls: "3s".to_string(),
        request: "15s".to_string(),
        graceful_stop: "7s".to_string(),
    };
    let converted = crate::transport::TransportTimeouts::try_from(&valid)
        .expect("valid timeouts should convert");
    assert_eq!(converted.connect, Duration::from_secs(2));
    assert_eq!(converted.tls, Duration::from_secs(3));
    assert_eq!(converted.request, Duration::from_secs(15));
    assert_eq!(converted.graceful_stop, Duration::from_secs(7));
    assert_eq!(valid.to_transport_timeouts().unwrap(), converted);

    let cases = [
        (
            Timeouts {
                connect: "not-a-duration".to_string(),
                ..Timeouts::default()
            },
            "/timeouts/connect",
        ),
        (
            Timeouts {
                tls: "invalid-tls".to_string(),
                ..Timeouts::default()
            },
            "/timeouts/tls",
        ),
        (
            Timeouts {
                request: "-5s".to_string(),
                ..Timeouts::default()
            },
            "/timeouts/request",
        ),
        (
            Timeouts {
                graceful_stop: "abc".to_string(),
                ..Timeouts::default()
            },
            "/timeouts/graceful_stop",
        ),
    ];

    for (bad, expected_path) in cases {
        let err = crate::transport::TransportTimeouts::try_from(&bad)
            .expect_err("invalid timeout field must fail");
        assert!(
            matches!(
                err,
                ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == expected_path
            ),
            "expected {expected_path}, got {err:?}"
        );
    }
}
