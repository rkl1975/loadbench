//! Pre-flight OS `ulimit -n` and `TIME_WAIT` ephemeral port exhaustion checks
//! (`--strict-preflight`, `--local-ips`), plus `EADDRNOTAVAIL` error classification.

use std::io;
use std::net::IpAddr;
use std::process::Command;

use thiserror::Error;

use crate::thresholds::ExitCode;
use crate::transport::TransportError;

/// Default Linux/IANA ephemeral port span (`32768..=60999` ≈ 28,232 ports).
pub const DEFAULT_EPHEMERAL_PORT_SPAN: u32 = 28_232;

/// `TIME_WAIT` duration in seconds (60s).
pub const TIME_WAIT_SECONDS: f64 = 60.0;

/// Default headroom added to estimated concurrent sockets when checking `ulimit -n`.
pub const NOFILE_HEADROOM: u64 = 256;

/// Warning emitted by pre-flight checks when `strict_preflight` is `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightWarning {
    LowNofileLimit {
        current_limit: u64,
        recommended_min: u64,
        message: String,
    },
    TimeWaitPortExhaustion {
        projected_time_wait: u64,
        available_ports: u64,
        message: String,
    },
}

impl PreflightWarning {
    /// Human-readable actionable warning message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::LowNofileLimit { message, .. } | Self::TimeWaitPortExhaustion { message, .. } => {
                message
            }
        }
    }
}

/// Errors returned when `--strict-preflight` promotes a warning to exit code `3`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PreflightError {
    #[error("strict pre-flight check failed: {0}")]
    ConfigOrPolicyError(String),
}

impl PreflightError {
    /// Deterministic exit code (`3`) for strict pre-flight failures.
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        ExitCode::ConfigOrPolicyError
    }
}

/// Parameters for running pre-flight OS & `TIME_WAIT` capacity checks.
#[derive(Debug, Clone, PartialEq)]
pub struct PreflightConfig {
    /// Estimated new TCP connections per second (`conn_churn_rate`).
    pub conn_churn_rate: f64,
    /// Number of resolved target IPs.
    pub target_ips: usize,
    /// Configured `--local-ips` source addresses (empty means 1 default OS source IP).
    pub local_ips: Vec<IpAddr>,
    /// Ephemeral port span on the load generator host.
    pub ephemeral_port_span: u32,
    /// Estimated concurrent open file descriptors needed (e.g., `max_in_flight + headroom`).
    pub required_open_fds: u64,
    /// When `true`, any pre-flight warning fails immediately with [`ExitCode::ConfigOrPolicyError`].
    pub strict_preflight: bool,
}

impl Default for PreflightConfig {
    fn default() -> Self {
        Self {
            conn_churn_rate: 0.0,
            target_ips: 1,
            local_ips: Vec::new(),
            ephemeral_port_span: DEFAULT_EPHEMERAL_PORT_SPAN,
            required_open_fds: 1024,
            strict_preflight: false,
        }
    }
}

/// Result of running [`run_preflight_with_nofile`] / [`run_preflight`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreflightReport {
    pub nofile_limit: Option<u64>,
    pub warnings: Vec<PreflightWarning>,
}

/// Query the current OS `ulimit -n` (soft open-file limit), returning `None` if unavailable
/// or `Some(u64::MAX)` when `unlimited`.
#[must_use]
pub fn query_ulimit_nofile() -> Option<u64> {
    #[cfg(unix)]
    {
        let output = Command::new("sh").args(["-c", "ulimit -n"]).output().ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_ulimit_output(&text)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn parse_ulimit_output(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("unlimited") {
        Some(u64::MAX)
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Run OS `ulimit -n` and `TIME_WAIT` pre-flight checks using the live OS `ulimit -n`.
pub fn run_preflight(cfg: &PreflightConfig) -> Result<PreflightReport, PreflightError> {
    run_preflight_with_nofile(cfg, query_ulimit_nofile())
}

/// Run pre-flight checks with an explicit `nofile_limit` (deterministic for tests).
///
/// Checks:
/// 1. `ulimit -n` against `cfg.required_open_fds`
/// 2. `conn_churn_rate * 60s > ephemeral_port_span * target_ips * local_ips.len()`
///
/// Under `cfg.strict_preflight == true`, any warning is promoted to
/// [`PreflightError::ConfigOrPolicyError`] (exit code `3`).
pub fn run_preflight_with_nofile(
    cfg: &PreflightConfig,
    nofile_limit: Option<u64>,
) -> Result<PreflightReport, PreflightError> {
    let mut warnings = Vec::new();

    if let Some(limit) = nofile_limit
        && limit < cfg.required_open_fds
    {
        let message = format!(
            "OS ulimit -n ({limit}) is below recommended {} file descriptors; \
             increase ulimit -n or reduce max_in_flight/VUs",
            cfg.required_open_fds
        );
        warnings.push(PreflightWarning::LowNofileLimit {
            current_limit: limit,
            recommended_min: cfg.required_open_fds,
            message,
        });
    }

    let local_ip_count = cfg.local_ips.len().max(1);
    let target_ip_count = cfg.target_ips.max(1);
    let available_ports_f64 =
        f64::from(cfg.ephemeral_port_span) * (target_ip_count as f64) * (local_ip_count as f64);
    let projected_time_wait_f64 = cfg.conn_churn_rate.max(0.0) * TIME_WAIT_SECONDS;

    if projected_time_wait_f64 > available_ports_f64 {
        let projected_time_wait = projected_time_wait_f64.ceil() as u64;
        let available_ports = available_ports_f64.floor() as u64;
        let message = format!(
            "TIME_WAIT ephemeral port exhaustion risk: projected {projected_time_wait} sockets \
             (conn_churn_rate={:.1}/s * 60s) exceeds available tuple capacity {available_ports} \
             (ephemeral_port_span={} * target_ips={target_ip_count} * local_ips={local_ip_count}); \
             enable HTTP keep-alive/connection reuse or pass multiple source addresses via --local-ips",
            cfg.conn_churn_rate, cfg.ephemeral_port_span
        );
        warnings.push(PreflightWarning::TimeWaitPortExhaustion {
            projected_time_wait,
            available_ports,
            message,
        });
    }

    if cfg.strict_preflight && !warnings.is_empty() {
        let combined = warnings
            .iter()
            .map(PreflightWarning::message)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(PreflightError::ConfigOrPolicyError(combined));
    }

    Ok(PreflightReport {
        nofile_limit,
        warnings,
    })
}

/// Distinct classification for transport/network failures so generator-side
/// ephemeral port exhaustion (`EADDRNOTAVAIL`) is never conflated with target errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportErrorClass {
    /// Local generator ephemeral port exhaustion (`EADDRNOTAVAIL`).
    GeneratorSaturationEaddrNotAvail,
    /// Request timed out (`connect`, `tls`, `request`, or `graceful_stop`).
    Timeout,
    /// Blocked by SSRF policy.
    SsrfBlocked,
    /// Interrupted by shutdown.
    Interrupted,
    /// Target TCP/TLS/HTTP/DNS network error.
    TargetNetworkOrHttp,
}

/// Returns `true` when an `io::Error` represents `EADDRNOTAVAIL` (`AddrNotAvailable`).
#[must_use]
pub fn is_eaddrnotavail(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AddrNotAvailable
}

/// Classify a [`TransportError`], separating `EADDRNOTAVAIL` generator saturation
/// from target HTTP/network errors.
#[must_use]
pub fn classify_transport_error(err: &TransportError) -> TransportErrorClass {
    match err {
        TransportError::Connect { source, .. } if is_eaddrnotavail(source) => {
            TransportErrorClass::GeneratorSaturationEaddrNotAvail
        }
        TransportError::Timeout { .. } => TransportErrorClass::Timeout,
        TransportError::Ssrf(_) => TransportErrorClass::SsrfBlocked,
        TransportError::Interrupted => TransportErrorClass::Interrupted,
        _ => TransportErrorClass::TargetNetworkOrHttp,
    }
}

#[cfg(test)]
mod tests {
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
}
