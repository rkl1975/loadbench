use std::net::{Ipv4Addr, SocketAddr};

use super::*;

#[test]
fn time_wait_check_warns_by_default_and_exits_3_under_strict_preflight() {
    // 600 conn/s * 60s = 36,000 > 28,232 * 1 * 1
    let mut cfg = PreflightConfig {
        conn_churn_rate: 600.0,
        target_ips: 1,
        local_ips: Vec::new(),
        ephemeral_port_span: DEFAULT_EPHEMERAL_PORT_SPAN,
        required_open_fds: 512,
        strict_preflight: false,
    };

    let report = run_preflight_with_nofile(&cfg, Some(4096)).unwrap();
    assert_eq!(report.warnings.len(), 1);
    let msg = report.warnings[0].message();
    assert!(msg.contains("--local-ips"));
    assert!(msg.contains("connection reuse"));

    // Adding a second --local-ips doubles capacity (56,464 >= 36,000) -> no warning!
    let mut cfg_with_ips = cfg.clone();
    cfg_with_ips.local_ips = vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let ok_report = run_preflight_with_nofile(&cfg_with_ips, Some(4096)).unwrap();
    assert!(ok_report.warnings.is_empty());

    // Strict preflight promotes warning to exit code 3.
    cfg.strict_preflight = true;
    let err = run_preflight_with_nofile(&cfg, Some(4096)).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::ConfigOrPolicyError);
    assert_eq!(err.exit_code().as_u8(), 3);
}

#[test]
fn ulimit_nofile_warns_below_required_and_fails_strict() {
    let mut cfg = PreflightConfig {
        required_open_fds: 2048,
        strict_preflight: false,
        ..Default::default()
    };
    let report = run_preflight_with_nofile(&cfg, Some(1024)).unwrap();
    assert_eq!(report.warnings.len(), 1);
    assert!(matches!(
        report.warnings[0],
        PreflightWarning::LowNofileLimit {
            current_limit: 1024,
            recommended_min: 2048,
            ..
        }
    ));

    cfg.strict_preflight = true;
    let err = run_preflight_with_nofile(&cfg, Some(1024)).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::ConfigOrPolicyError);
}

#[test]
fn eaddrnotavail_is_classified_distinctly_from_target_network_errors() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let eaddr = TransportError::Connect {
        addr,
        source: io::Error::new(io::ErrorKind::AddrNotAvailable, "EADDRNOTAVAIL"),
    };
    let conn_refused = TransportError::Connect {
        addr,
        source: io::Error::new(io::ErrorKind::ConnectionRefused, "ECONNREFUSED"),
    };

    assert_eq!(
        classify_transport_error(&eaddr),
        TransportErrorClass::GeneratorSaturationEaddrNotAvail
    );
    assert_eq!(
        classify_transport_error(&conn_refused),
        TransportErrorClass::TargetNetworkOrHttp
    );
}
