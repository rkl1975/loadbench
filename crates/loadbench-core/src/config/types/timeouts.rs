//! Transport timeout configuration and duration string parsing.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::super::ConfigError;

/// Mandatory transport and shutdown timeouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    #[serde(default = "default_connect_timeout")]
    pub connect: String,
    #[serde(default = "default_tls_timeout")]
    pub tls: String,
    #[serde(default = "default_request_timeout")]
    pub request: String,
    #[serde(default = "default_graceful_stop_timeout")]
    pub graceful_stop: String,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: default_connect_timeout(),
            tls: default_tls_timeout(),
            request: default_request_timeout(),
            graceful_stop: default_graceful_stop_timeout(),
        }
    }
}

impl Timeouts {
    /// Parse `connect` timeout as [`Duration`].
    pub fn connect_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.connect, "/timeouts/connect")
    }

    /// Parse `tls` timeout as [`Duration`].
    pub fn tls_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.tls, "/timeouts/tls")
    }

    /// Parse `request` timeout as [`Duration`].
    pub fn request_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.request, "/timeouts/request")
    }

    /// Parse `graceful_stop` timeout as [`Duration`].
    pub fn graceful_stop_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.graceful_stop, "/timeouts/graceful_stop")
    }

    /// Convert all four timeout fields into [`crate::transport::TransportTimeouts`].
    pub fn to_transport_timeouts(
        &self,
    ) -> Result<crate::transport::TransportTimeouts, ConfigError> {
        Ok(crate::transport::TransportTimeouts {
            connect: self.connect_duration()?,
            tls: self.tls_duration()?,
            request: self.request_duration()?,
            graceful_stop: self.graceful_stop_duration()?,
        })
    }
}

impl TryFrom<&Timeouts> for crate::transport::TransportTimeouts {
    type Error = ConfigError;

    fn try_from(timeouts: &Timeouts) -> Result<Self, Self::Error> {
        timeouts.to_transport_timeouts()
    }
}

fn default_connect_timeout() -> String {
    "5s".to_string()
}

fn default_tls_timeout() -> String {
    "5s".to_string()
}

fn default_request_timeout() -> String {
    "30s".to_string()
}

fn default_graceful_stop_timeout() -> String {
    "10s".to_string()
}

/// Parse a `loadbench` duration string (`<digits>(ms|s|m|h)`) into a [`Duration`].
pub fn parse_duration(raw: &str, instance_path: &str) -> Result<Duration, ConfigError> {
    let (digits, multiplier_ms) = if let Some(v) = raw.strip_suffix("ms") {
        (v, 1u64)
    } else if let Some(v) = raw.strip_suffix('s') {
        (v, 1_000u64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60_000u64)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3_600_000u64)
    } else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    };

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    }

    let count: u64 = digits
        .parse()
        .map_err(|_| ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("duration '{raw}' overflows 64-bit integer"),
        })?;
    let total_ms =
        count
            .checked_mul(multiplier_ms)
            .ok_or_else(|| ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: format!("duration '{raw}' overflows milliseconds"),
            })?;

    Ok(Duration::from_millis(total_ms))
}
