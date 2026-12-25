//! Core metric label, status-class, phase-stamp, and counter-delta types.

/// Number of HTTP/transport status classes used in label cardinality estimation.
pub const STATUS_CLASS_COUNT: usize = 6;

/// Phase attribution stamped onto a request/iteration at **dispatch** time.
///
/// Stamping at dispatch guarantees that warmup requests (`record_metrics: false`)
/// finishing after a phase boundary never pollute subsequent measurement phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PhaseStamp {
    pub phase_id: u32,
    pub record_metrics: bool,
}

/// Bounded HTTP/transport outcome class for metric labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusClass {
    Info1xx,
    Success2xx,
    Redirect3xx,
    ClientError4xx,
    ServerError5xx,
    TransportError,
}

impl StatusClass {
    /// Classify an optional HTTP status code into a bounded status class.
    #[must_use]
    pub const fn from_status(status: Option<u16>) -> Self {
        match status {
            Some(100..=199) => Self::Info1xx,
            Some(200..=299) => Self::Success2xx,
            Some(300..=399) => Self::Redirect3xx,
            Some(400..=499) => Self::ClientError4xx,
            Some(500..=599) => Self::ServerError5xx,
            _ => Self::TransportError,
        }
    }

    /// Return the canonical label value for this status class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info1xx => "1xx",
            Self::Success2xx => "2xx",
            Self::Redirect3xx => "3xx",
            Self::ClientError4xx => "4xx",
            Self::ServerError5xx => "5xx",
            Self::TransportError => "error",
        }
    }

    /// Parse a canonical status class label (`"1xx"`, `"2xx"`, `"3xx"`, `"4xx"`, `"5xx"`, `"error"`).
    #[must_use]
    pub fn from_label(s: &str) -> Option<Self> {
        match s.trim() {
            "1xx" => Some(Self::Info1xx),
            "2xx" => Some(Self::Success2xx),
            "3xx" => Some(Self::Redirect3xx),
            "4xx" => Some(Self::ClientError4xx),
            "5xx" => Some(Self::ServerError5xx),
            "error" => Some(Self::TransportError),
            _ => None,
        }
    }
}

/// Bounded metric series key (`scenario × step × status_class`, plus optional `phase_id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MetricKey {
    pub scenario: String,
    pub step: String,
    pub status_class: StatusClass,
    /// Populated only when `--phase-timings` is enabled.
    pub phase_id: Option<u32>,
}

/// Per-flush counter deltas attributed to a dispatch-time [`PhaseStamp`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CounterDelta {
    pub http_reqs_total: u64,
    pub retries_total: u64,
    pub http_req_failed: u64,
    pub policy_throttled_total: u64,
}

impl CounterDelta {
    /// Accumulate another delta into `self`.
    pub fn add_assign(&mut self, other: Self) {
        self.http_reqs_total = self.http_reqs_total.saturating_add(other.http_reqs_total);
        self.retries_total = self.retries_total.saturating_add(other.retries_total);
        self.http_req_failed = self.http_req_failed.saturating_add(other.http_req_failed);
        self.policy_throttled_total = self
            .policy_throttled_total
            .saturating_add(other.policy_throttled_total);
    }
}

/// Derive a step's metric label.
///
/// Named steps use their explicit non-empty name; unnamed steps derive labels
/// strictly from `(step_idx, method, raw_template_path)` so dynamic path
/// parameters never cause label cardinality explosions.
#[must_use]
pub fn derive_step_label(
    explicit_name: Option<&str>,
    step_idx: usize,
    method: &str,
    raw_template_path: &str,
) -> String {
    if let Some(name) = explicit_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    format!(
        "{step_idx}:{}:{raw_template_path}",
        method.to_ascii_uppercase()
    )
}
