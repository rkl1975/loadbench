//! Immutable operator safety policy (`operator_policy ∩ spec`) and non-blocking
//! `governor::RateLimiter::check()` `max_rps` ceiling enforcement.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::config::{AbortOnConfig, MAX_YAML_BYTES, MAX_YAML_DEPTH, SafetyConfig};
use crate::metrics::CounterDelta;
use crate::safety::{PricingTable, SsrfPolicy};

/// Errors raised when loading, intersecting, or evaluating operator safety policies.
#[derive(Debug, Error)]
pub enum SafetyPolicyError {
    #[error("failed to read operator policy file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "operator policy YAML exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)"
    )]
    InputTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    #[error("operator policy YAML parse error: {0}")]
    YamlParse(String),
    #[error("operator policy YAML must contain exactly one document (found {0})")]
    DocumentCount(usize),
    #[error("operator policy YAML nesting depth exceeded maximum of {max_depth}")]
    MaxDepthExceeded { max_depth: usize },
    #[error("unsupported operator policy YAML construct: {0}")]
    UnsupportedYaml(&'static str),
    #[error("failed to deserialize operator policy: {0}")]
    Deserialize(String),
    #[error("invalid policy threshold expression '{0}'")]
    InvalidThreshold(String),
}

/// Granular CIDR / network opt-in permissions.
///
/// By default every sensitive network class is denied (`false`).
/// Spec YAML can never enable any permission that the operator policy denies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidrPermissions {
    #[serde(default)]
    pub allow_loopback: bool,
    /// Optional port allowlist when `allow_loopback` is `true` (empty = all ports allowed).
    #[serde(default)]
    pub allow_loopback_ports: Vec<u16>,
    #[serde(default)]
    pub allow_private_cidrs: bool,
    #[serde(default)]
    pub allow_metadata: bool,
    #[serde(default)]
    pub allow_proxy_env: bool,
}

impl CidrPermissions {
    /// Intersect two [`CidrPermissions`] values so neither can widen the other.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let (allow_loopback, allow_loopback_ports) = if self.allow_loopback && other.allow_loopback
        {
            match intersect_u16_lists(&self.allow_loopback_ports, &other.allow_loopback_ports) {
                Some(ports) => (true, ports),
                None => (false, Vec::new()),
            }
        } else {
            (false, Vec::new())
        };

        Self {
            allow_loopback,
            allow_loopback_ports,
            allow_private_cidrs: self.allow_private_cidrs && other.allow_private_cidrs,
            allow_metadata: self.allow_metadata && other.allow_metadata,
            allow_proxy_env: self.allow_proxy_env && other.allow_proxy_env,
        }
    }
}

/// CLI safety flags provided at invocation time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperatorCliOverrides {
    pub allow_hosts: Option<Vec<String>>,
    pub max_rps: Option<u64>,
    pub max_in_flight: Option<u64>,
    /// Operator wall-clock ceiling (whole seconds) for long-running workflows such as
    /// `find-limit` probe sequences and `run --repeat` (ADR-0013).
    pub max_duration: Option<u64>,
    pub allow_loopback: Option<bool>,
    pub allow_loopback_ports: Option<Vec<u16>>,
    pub allow_private_cidrs: Option<bool>,
    pub allow_metadata: Option<bool>,
    pub allow_proxy_env: Option<bool>,
    /// `--max-cost-usd` LLM spend cap, exact nano-USD (parsed with
    /// [`parse_max_cost_usd`](crate::safety::parse_max_cost_usd), rejecting `NaN`/`Inf`/`<= 0`).
    pub max_estimated_cost_usd: Option<u64>,
}

/// Immutable operator safety policy loaded from a read-only `--policy` YAML file
/// and/or CLI flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPolicy {
    #[serde(default)]
    pub allow_hosts: Option<Vec<String>>,
    /// Extra identity-provider hosts (exact or `*.domain`) that OIDC/JWKS fetches may reach in
    /// addition to the `--oidc-issuer` and `--jwks-url` hosts (see [`ssrf_policy_for_idp`]).
    /// Independent of target `allow_hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_idp_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub max_rps: Option<u64>,
    #[serde(default)]
    pub max_in_flight: Option<u64>,
    #[serde(default)]
    pub max_hook_operations: Option<u64>,
    /// Maximum total wall-clock duration in whole seconds for multi-run workflows
    /// (`find-limit --max-total-duration`, `run --repeat`). `0` is rejected.
    #[serde(default)]
    pub max_duration: Option<u64>,
    #[serde(default)]
    pub cidrs: CidrPermissions,
    /// LLM spend cap, exact nano-USD (YAML value is USD). Spec YAML and `--max-cost-usd` can only
    /// lower it (`min`).
    #[serde(
        default,
        with = "crate::safety::cost::serde_budget_usd",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_estimated_cost_usd: Option<u64>,
    /// Operator LLM pricing floors by model (`"*"` = any model), USD per 1M tokens in YAML.
    /// Spec `pricing` can never price tokens below these rates under an operator policy.
    #[serde(default, skip_serializing_if = "PricingTable::is_empty")]
    pub pricing: PricingTable,
    /// `true` when this policy was loaded from an operator `--policy` file (or is enforced by the
    /// MCP sandbox). Strict LLM budget rules apply: a missing `max_tokens` under an active cost
    /// cap fails pre-flight with exit `3` instead of reserving the standalone default.
    #[serde(skip)]
    pub operator_managed: bool,
}

impl OperatorPolicy {
    /// Parse an [`OperatorPolicy`] from a YAML 1.2 string using `saphyr`.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, SafetyPolicyError> {
        if yaml.len() > MAX_YAML_BYTES {
            return Err(SafetyPolicyError::InputTooLarge {
                max_bytes: MAX_YAML_BYTES,
                actual_bytes: yaml.len(),
            });
        }

        let docs = MarkedYaml::load_from_str(yaml)
            .map_err(|e| SafetyPolicyError::YamlParse(e.to_string()))?;
        if docs.len() != 1 {
            return Err(SafetyPolicyError::DocumentCount(docs.len()));
        }

        let json = marked_to_json(&docs[0], 0)?;
        let mut policy: Self = serde_json::from_value(json)
            .map_err(|e| SafetyPolicyError::Deserialize(e.to_string()))?;
        if policy.max_hook_operations == Some(0) {
            return Err(SafetyPolicyError::Deserialize(
                "max_hook_operations must be greater than 0".to_string(),
            ));
        }
        if policy.max_duration == Some(0) {
            return Err(SafetyPolicyError::Deserialize(
                "max_duration must be greater than 0".to_string(),
            ));
        }
        if let Some(hosts) = &mut policy.allow_hosts {
            *hosts = normalize_host_list(hosts);
        }
        if let Some(hosts) = &mut policy.allow_idp_hosts {
            *hosts = normalize_host_list(hosts);
        }
        if policy.pricing.keys().any(|k| k.trim().is_empty()) {
            return Err(SafetyPolicyError::Deserialize(
                "pricing model names must not be empty".to_string(),
            ));
        }
        policy.operator_managed = true;
        Ok(policy)
    }

    /// Read and parse an [`OperatorPolicy`] from a read-only `--policy` YAML file.
    pub fn from_file(path: &Path) -> Result<Self, SafetyPolicyError> {
        let raw = std::fs::read_to_string(path).map_err(|source| SafetyPolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_yaml_str(&raw)
    }

    /// Construct an [`OperatorPolicy`] purely from CLI flags (default-deny CIDRs).
    #[must_use]
    pub fn from_cli(cli: &OperatorCliOverrides) -> Self {
        Self {
            allow_hosts: cli.allow_hosts.as_deref().map(normalize_host_list),
            allow_idp_hosts: None,
            max_rps: cli.max_rps,
            max_in_flight: cli.max_in_flight,
            max_hook_operations: None,
            max_duration: cli.max_duration.filter(|secs| *secs > 0),
            cidrs: CidrPermissions {
                allow_loopback: cli.allow_loopback.unwrap_or(false),
                allow_loopback_ports: cli
                    .allow_loopback_ports
                    .clone()
                    .filter(|_| cli.allow_loopback.unwrap_or(false))
                    .unwrap_or_default(),
                allow_private_cidrs: cli.allow_private_cidrs.unwrap_or(false),
                allow_metadata: cli.allow_metadata.unwrap_or(false),
                allow_proxy_env: cli.allow_proxy_env.unwrap_or(false),
            },
            max_estimated_cost_usd: cli.max_estimated_cost_usd.filter(|n| *n > 0),
            pricing: PricingTable::new(),
            operator_managed: false,
        }
    }

    /// Narrow an existing `--policy` file policy with CLI flags.
    ///
    /// CLI flags can further restrict the policy file, but can never widen
    /// `allow_hosts`, `max_rps`, `max_in_flight`, or CIDR permissions already
    /// denied by the policy file.
    #[must_use]
    pub fn intersect_cli(&self, cli: &OperatorCliOverrides) -> Self {
        let allow_hosts = match (&self.allow_hosts, &cli.allow_hosts) {
            (Some(file_hosts), Some(cli_hosts)) => {
                Some(intersect_host_lists(file_hosts, cli_hosts))
            }
            (Some(file_hosts), None) => Some(normalize_host_list(file_hosts)),
            (None, Some(cli_hosts)) => Some(normalize_host_list(cli_hosts)),
            (None, None) => None,
        };

        let cli_cidrs = CidrPermissions {
            allow_loopback: cli.allow_loopback.unwrap_or(self.cidrs.allow_loopback),
            allow_loopback_ports: cli
                .allow_loopback_ports
                .clone()
                .unwrap_or_else(|| self.cidrs.allow_loopback_ports.clone()),
            allow_private_cidrs: cli
                .allow_private_cidrs
                .unwrap_or(self.cidrs.allow_private_cidrs),
            allow_metadata: cli.allow_metadata.unwrap_or(self.cidrs.allow_metadata),
            allow_proxy_env: cli.allow_proxy_env.unwrap_or(self.cidrs.allow_proxy_env),
        };

        Self {
            allow_hosts,
            allow_idp_hosts: self.allow_idp_hosts.clone(),
            max_rps: min_option(self.max_rps, cli.max_rps),
            max_in_flight: min_option(self.max_in_flight, cli.max_in_flight),
            max_hook_operations: self.max_hook_operations,
            max_duration: min_option(self.max_duration, cli.max_duration.filter(|secs| *secs > 0)),
            cidrs: self.cidrs.intersect(&cli_cidrs),
            max_estimated_cost_usd: min_option(
                self.max_estimated_cost_usd,
                cli.max_estimated_cost_usd.filter(|n| *n > 0),
            ),
            pricing: self.pricing.clone(),
            operator_managed: self.operator_managed,
        }
    }

    /// Compute `effective = operator_policy ∩ spec`.
    ///
    /// Spec YAML can narrow `allow_hosts`, `max_rps`, and `max_in_flight`,
    /// but can never widen any bound or CIDR permission set by the operator.
    #[must_use]
    pub fn intersect(&self, spec: &SafetyConfig) -> EffectivePolicy {
        let (allow_hosts, deny_all_hosts) =
            intersect_operator_and_spec_hosts(self.allow_hosts.as_deref(), &spec.allow_hosts);

        EffectivePolicy {
            allow_hosts,
            deny_all_hosts,
            max_rps: min_option(self.max_rps, spec.max_rps),
            max_in_flight: min_option(self.max_in_flight, spec.max_in_flight),
            max_hook_operations: self.max_hook_operations,
            max_duration: self.max_duration,
            cidrs: self.cidrs.clone(),
            abort_on: spec.abort_on.clone(),
            max_estimated_cost_usd: min_option(
                self.max_estimated_cost_usd,
                spec.max_estimated_cost_usd.filter(|n| *n > 0),
            ),
            pricing: self.pricing.clone(),
            operator_managed: self.operator_managed,
        }
    }

    /// Returns `true` if `host` is permitted by `self.allow_hosts`, matching
    /// [`EffectivePolicy::is_host_allowed`] and [`SsrfPolicy::validate_host`] semantics.
    #[must_use]
    pub fn is_host_allowed(&self, host: &str) -> bool {
        match &self.allow_hosts {
            None => crate::safety::ssrf::is_host_allowed_by(host, &[], false),
            Some(allowed_hosts) => {
                let deny_all = allowed_hosts
                    .iter()
                    .all(|h| crate::safety::ssrf::normalize_host(h).is_empty());
                crate::safety::ssrf::is_host_allowed_by(host, allowed_hosts, deny_all)
            }
        }
    }
}

/// Build an [`SsrfPolicy`] from an [`EffectivePolicy`] (`operator_policy ∩ spec`).
#[must_use]
pub fn ssrf_policy_from_effective(policy: &EffectivePolicy) -> SsrfPolicy {
    SsrfPolicy {
        allow_hosts: policy.allow_hosts.clone(),
        deny_all_hosts: policy.deny_all_hosts,
        allow_loopback: if policy.cidrs.allow_loopback {
            Some(policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: policy.cidrs.allow_private_cidrs,
        allow_metadata: policy.cidrs.allow_metadata,
        respect_proxy_env: policy.cidrs.allow_proxy_env,
        max_redirects: 10,
    }
}

/// Build an [`SsrfPolicy`] for telemetry collector sinks and alert webhooks strictly from
/// [`OperatorPolicy`] (`allow_hosts` + `cidrs`), never from `spec.safety.allow_hosts` (Swarm Note N1).
#[must_use]
pub fn ssrf_policy_for_telemetry(op_policy: &OperatorPolicy) -> SsrfPolicy {
    let (allow_hosts, deny_all_hosts) = match &op_policy.allow_hosts {
        None => (Vec::new(), false),
        Some(hosts) => {
            let norm = normalize_host_list(hosts);
            let deny = norm.is_empty();
            (norm, deny)
        }
    };
    SsrfPolicy {
        allow_hosts,
        deny_all_hosts,
        allow_loopback: if op_policy.cidrs.allow_loopback {
            Some(op_policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: op_policy.cidrs.allow_private_cidrs,
        allow_metadata: op_policy.cidrs.allow_metadata,
        respect_proxy_env: op_policy.cidrs.allow_proxy_env,
        ..SsrfPolicy::default()
    }
}

/// Host placed in an IdP allow-list that would otherwise be empty. `.invalid` is reserved
/// (RFC 6761) and never resolves, so an empty IdP host set fails closed instead of degrading to
/// [`SsrfPolicy`]'s "empty allow-list permits every host" semantics.
pub const IDP_DENY_ALL_SENTINEL_HOST: &str = "no-idp-hosts-configured.invalid";

/// Build the [`SsrfPolicy`] for OIDC issuer / JWKS fetches (ADR-0015 Driver 1).
///
/// - `allow_hosts` = `idp_hosts` (the `--oidc-issuer` and `--jwks-url` hosts, supplied by the
///   caller) ∪ `OperatorPolicy.allow_idp_hosts`, normalized; never the target `allow_hosts`.
///   An empty union fails closed ([`IDP_DENY_ALL_SENTINEL_HOST`]).
/// - `max_redirects: 0` (redirects are never followed).
/// - Loopback / private / metadata CIDR permissions come from `OperatorPolicy.cidrs` only.
/// - Proxy environment variables are never honored.
#[must_use]
pub fn ssrf_policy_for_idp(op_policy: &OperatorPolicy, idp_hosts: &[String]) -> SsrfPolicy {
    let mut hosts: Vec<String> = idp_hosts.to_vec();
    if let Some(extra) = &op_policy.allow_idp_hosts {
        hosts.extend(extra.iter().cloned());
    }
    let mut allow_hosts = normalize_host_list(&hosts);
    let was_empty = allow_hosts.is_empty();
    if was_empty {
        allow_hosts.push(IDP_DENY_ALL_SENTINEL_HOST.to_string());
    }
    SsrfPolicy {
        allow_hosts,
        deny_all_hosts: was_empty,
        allow_loopback: if op_policy.cidrs.allow_loopback {
            Some(op_policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: op_policy.cidrs.allow_private_cidrs,
        allow_metadata: op_policy.cidrs.allow_metadata,
        respect_proxy_env: false,
        max_redirects: 0,
    }
}

/// Effective safety policy computed as `operator_policy ∩ spec`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EffectivePolicy {
    pub allow_hosts: Vec<String>,
    /// When `true`, every host is denied even though `allow_hosts` is empty
    /// (for example, when intersecting disjoint host allowlists).
    pub deny_all_hosts: bool,
    pub max_rps: Option<u64>,
    pub max_in_flight: Option<u64>,
    pub max_hook_operations: Option<u64>,
    /// Operator wall-clock ceiling in whole seconds (spec YAML cannot set or widen it).
    pub max_duration: Option<u64>,
    pub cidrs: CidrPermissions,
    pub abort_on: Option<AbortOnConfig>,
    /// Effective LLM spend cap in exact nano-USD: `min(operator, --max-cost-usd, spec)`.
    pub max_estimated_cost_usd: Option<u64>,
    /// Operator LLM pricing floors (see [`OperatorPolicy::pricing`]).
    pub pricing: PricingTable,
    /// Operator-managed run (`--policy` file or MCP sandbox); see [`OperatorPolicy::operator_managed`].
    pub operator_managed: bool,
}

impl EffectivePolicy {
    /// Returns `true` when hostnames are restricted (`deny_all_hosts` or non-empty `allow_hosts`).
    #[must_use]
    pub fn has_host_restrictions(&self) -> bool {
        self.deny_all_hosts || !self.allow_hosts.is_empty()
    }

    /// Returns `true` if `host` is allowed by `(self.allow_hosts, self.deny_all_hosts)`,
    /// matching [`SsrfPolicy::validate_host`] semantics.
    #[must_use]
    pub fn is_host_allowed(&self, host: &str) -> bool {
        crate::safety::ssrf::is_host_allowed_by(host, &self.allow_hosts, self.deny_all_hosts)
    }

    /// Build a non-blocking `governor` `max_rps` ceiling guard for this effective policy.
    #[must_use]
    pub fn limiter(&self) -> MaxRpsLimiter {
        MaxRpsLimiter::new(self.max_rps)
    }
}

/// Error returned when a request is shed immediately by [`MaxRpsLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("request shed immediately by non-blocking max_rps safety ceiling")]
pub struct PolicyThrottled;

/// Non-blocking `governor::RateLimiter::check()` guard for `effective.max_rps`.
///
/// Over-ceiling requests are shed immediately, increment `policy_throttled_total`,
/// and never sleep or queue.
pub struct MaxRpsLimiter {
    max_rps: Option<u64>,
    zero_ceiling: bool,
    limiter: Option<DefaultDirectRateLimiter>,
    throttled_total: AtomicU64,
}

impl MaxRpsLimiter {
    /// Construct a non-blocking `max_rps` ceiling guard.
    #[must_use]
    pub fn new(max_rps: Option<u64>) -> Self {
        match max_rps {
            None => Self {
                max_rps: None,
                zero_ceiling: false,
                limiter: None,
                throttled_total: AtomicU64::new(0),
            },
            Some(0) => Self {
                max_rps: Some(0),
                zero_ceiling: true,
                limiter: None,
                throttled_total: AtomicU64::new(0),
            },
            Some(rps) => {
                let capped = u32::try_from(rps).unwrap_or(u32::MAX);
                // `capped >= 1` is guaranteed because `0` is handled above.
                let nz = NonZeroU32::new(capped).unwrap_or(NonZeroU32::MIN);
                let quota = Quota::per_second(nz);
                Self {
                    max_rps: Some(rps),
                    zero_ceiling: false,
                    limiter: Some(RateLimiter::direct(quota)),
                    throttled_total: AtomicU64::new(0),
                }
            }
        }
    }

    /// Configured `max_rps` ceiling (`None` = unlimited).
    #[must_use]
    pub const fn max_rps(&self) -> Option<u64> {
        self.max_rps
    }

    /// Total number of requests shed by this limiter.
    #[must_use]
    pub fn policy_throttled_total(&self) -> u64 {
        self.throttled_total.load(Ordering::Relaxed)
    }

    /// Perform a non-blocking `governor::RateLimiter::check()`.
    ///
    /// Returns `Ok(())` when within ceiling, or `Err(PolicyThrottled)` immediately
    /// without sleeping/queueing while incrementing `policy_throttled_total`.
    pub fn check(&self) -> Result<(), PolicyThrottled> {
        if self.zero_ceiling {
            self.throttled_total.fetch_add(1, Ordering::Relaxed);
            return Err(PolicyThrottled);
        }

        let Some(limiter) = &self.limiter else {
            return Ok(());
        };

        match limiter.check() {
            Ok(()) => Ok(()),
            Err(_) => {
                self.throttled_total.fetch_add(1, Ordering::Relaxed);
                Err(PolicyThrottled)
            }
        }
    }

    /// Perform [`Self::check`] and record any shed request into `delta.policy_throttled_total`
    /// without touching `delta.http_req_failed`.
    pub fn check_with_delta(&self, delta: &mut CounterDelta) -> Result<(), PolicyThrottled> {
        match self.check() {
            Ok(()) => Ok(()),
            Err(err) => {
                delta.policy_throttled_total = delta.policy_throttled_total.saturating_add(1);
                Err(err)
            }
        }
    }
}

/// Evaluate a CI gate threshold expression on `policy_throttled_total`
/// (for example `"policy_throttled_total == 0"` or `"policy_throttled_total <= 5"`).
pub fn evaluate_policy_throttled_threshold(
    expr: &str,
    counters: &CounterDelta,
) -> Result<bool, SafetyPolicyError> {
    let trimmed = expr.trim();
    let Some(rest) = trimmed.strip_prefix("policy_throttled_total") else {
        return Err(SafetyPolicyError::InvalidThreshold(expr.to_string()));
    };
    let rest = rest.trim();

    let (op, rhs_str) = if let Some(v) = rest.strip_prefix("==") {
        ("==", v)
    } else if let Some(v) = rest.strip_prefix("!=") {
        ("!=", v)
    } else if let Some(v) = rest.strip_prefix("<=") {
        ("<=", v)
    } else if let Some(v) = rest.strip_prefix(">=") {
        (">=", v)
    } else if let Some(v) = rest.strip_prefix('<') {
        ("<", v)
    } else if let Some(v) = rest.strip_prefix('>') {
        (">", v)
    } else {
        return Err(SafetyPolicyError::InvalidThreshold(expr.to_string()));
    };

    let rhs: u64 = rhs_str
        .trim()
        .parse()
        .map_err(|_| SafetyPolicyError::InvalidThreshold(expr.to_string()))?;
    let lhs = counters.policy_throttled_total;

    Ok(match op {
        "==" => lhs == rhs,
        "!=" => lhs != rhs,
        "<=" => lhs <= rhs,
        ">=" => lhs >= rhs,
        "<" => lhs < rhs,
        ">" => lhs > rhs,
        _ => unreachable!(),
    })
}

fn min_option(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn normalize_host_list(hosts: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        let norm = crate::safety::ssrf::normalize_host(host);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn intersect_operator_and_spec_hosts(
    operator: Option<&[String]>,
    spec: &[String],
) -> (Vec<String>, bool) {
    match operator {
        Some(op_raw) => {
            let op_norm = normalize_host_list(op_raw);
            if op_norm.is_empty() {
                return (Vec::new(), true);
            }
            if spec.is_empty() {
                return (op_norm, false);
            }
            let spec_norm = normalize_host_list(spec);
            if spec_norm.is_empty() {
                return (Vec::new(), true);
            }
            let inter = intersect_host_lists(&op_norm, &spec_norm);
            if inter.is_empty() {
                (Vec::new(), true)
            } else {
                (inter, false)
            }
        }
        None => {
            if spec.is_empty() {
                return (Vec::new(), false);
            }
            let spec_norm = normalize_host_list(spec);
            if spec_norm.is_empty() {
                (Vec::new(), true)
            } else {
                (spec_norm, false)
            }
        }
    }
}

fn intersect_host_lists(a: &[String], b: &[String]) -> Vec<String> {
    let a_norm = normalize_host_list(a);
    let b_norm = normalize_host_list(b);
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for cand in &b_norm {
        if a_norm.iter().any(|allowed| pattern_covers(allowed, cand)) && seen.insert(cand.clone()) {
            out.push(cand.clone());
        }
    }
    for cand in &a_norm {
        if b_norm.iter().any(|allowed| pattern_covers(allowed, cand)) && seen.insert(cand.clone()) {
            out.push(cand.clone());
        }
    }
    out
}

fn pattern_covers(general: &str, specific: &str) -> bool {
    if general == specific {
        return true;
    }
    crate::safety::ssrf::host_matches_pattern(specific, general)
}

fn dedup_u16(ports: &[u16]) -> Vec<u16> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(ports.len());
    for &p in ports {
        if seen.insert(p) {
            out.push(p);
        }
    }
    out
}

fn intersect_u16_lists(a: &[u16], b: &[u16]) -> Option<Vec<u16>> {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Some(Vec::new()),
        (true, false) => Some(dedup_u16(b)),
        (false, true) => Some(dedup_u16(a)),
        (false, false) => {
            let set: HashSet<u16> = b.iter().copied().collect();
            let mut seen = HashSet::new();
            let inter: Vec<u16> = a
                .iter()
                .copied()
                .filter(|p| set.contains(p) && seen.insert(*p))
                .collect();
            if inter.is_empty() { None } else { Some(inter) }
        }
    }
}

fn marked_to_json(node: &MarkedYaml<'_>, depth: usize) -> Result<Value, SafetyPolicyError> {
    if depth > MAX_YAML_DEPTH {
        return Err(SafetyPolicyError::MaxDepthExceeded {
            max_depth: MAX_YAML_DEPTH,
        });
    }

    match &node.data {
        YamlData::Value(scalar) => scalar_to_json(scalar),
        YamlData::Sequence(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(marked_to_json(item, depth + 1)?);
            }
            Ok(Value::Array(arr))
        }
        YamlData::Mapping(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                let key = match &k.data {
                    YamlData::Value(Scalar::String(s)) => s.to_string(),
                    _ => return Err(SafetyPolicyError::UnsupportedYaml("non-string mapping key")),
                };
                map.insert(key, marked_to_json(v, depth + 1)?);
            }
            Ok(Value::Object(map))
        }
        YamlData::Alias(_) => Err(SafetyPolicyError::UnsupportedYaml("YAML aliases")),
        YamlData::BadValue => Err(SafetyPolicyError::UnsupportedYaml("invalid YAML value")),
        YamlData::Representation(_, _, _) => Err(SafetyPolicyError::UnsupportedYaml(
            "raw YAML representation",
        )),
        YamlData::Tagged(_, inner) => marked_to_json(inner, depth + 1),
    }
}

fn scalar_to_json(scalar: &Scalar<'_>) -> Result<Value, SafetyPolicyError> {
    match scalar {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(Value::Bool(*b)),
        Scalar::Integer(i) => Ok(Value::Number(Number::from(*i))),
        Scalar::FloatingPoint(f) => Number::from_f64(f.into_inner())
            .map(Value::Number)
            .ok_or(SafetyPolicyError::UnsupportedYaml("non-finite float")),
        Scalar::String(s) => Ok(Value::String(s.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn ac1_operator_policy_intersection_clamps_max_rps_and_allow_hosts() {
        let op_yaml = r#"
allow_hosts:
  - "a.example.com"
max_rps: 100
"#;
        let op = OperatorPolicy::from_yaml_str(op_yaml).expect("parse operator policy");

        let spec_safety = SafetyConfig {
            allow_hosts: vec!["a.example.com".to_string(), "b.example.com".to_string()],
            max_rps: Some(5000),
            max_in_flight: Some(200),
            abort_on: None,
            ..Default::default()
        };

        let effective = op.intersect(&spec_safety);
        assert_eq!(effective.max_rps, Some(100));
        assert_eq!(effective.allow_hosts, vec!["a.example.com".to_string()]);
        assert_eq!(effective.max_in_flight, Some(200));
        assert!(effective.is_host_allowed("a.example.com"));
        assert!(!effective.is_host_allowed("b.example.com"));
    }

    #[test]
    fn spec_cannot_widen_operator_max_in_flight_or_cidrs() {
        let op = OperatorPolicy {
            allow_hosts: Some(vec!["*.staging.example.com".to_string()]),
            max_rps: Some(500),
            max_in_flight: Some(50),
            max_hook_operations: None,
            cidrs: CidrPermissions {
                allow_loopback: false,
                allow_loopback_ports: vec![],
                allow_private_cidrs: false,
                allow_metadata: false,
                allow_proxy_env: false,
            },
            max_duration: None,
            ..Default::default()
        };

        let spec_safety = SafetyConfig {
            allow_hosts: vec![
                "api.staging.example.com".to_string(),
                "prod.example.com".to_string(),
            ],
            max_rps: Some(2000),
            max_in_flight: Some(1000),
            abort_on: None,
            ..Default::default()
        };

        let effective = op.intersect(&spec_safety);
        assert_eq!(effective.max_rps, Some(500));
        assert_eq!(effective.max_in_flight, Some(50));
        assert_eq!(
            effective.allow_hosts,
            vec!["api.staging.example.com".to_string()]
        );
        assert!(!effective.cidrs.allow_loopback);
        assert!(!effective.cidrs.allow_private_cidrs);
        assert!(!effective.cidrs.allow_metadata);
        assert!(!effective.cidrs.allow_proxy_env);
    }

    #[test]
    fn cli_overrides_can_narrow_policy_file_but_never_widen() {
        let op_file = OperatorPolicy::from_yaml_str(
            r#"
allow_hosts: ["a.example.com", "b.example.com"]
max_rps: 200
max_in_flight: 100
cidrs:
  allow_loopback: false
  allow_private_cidrs: true
"#,
        )
        .expect("parse");

        let cli = OperatorCliOverrides {
            allow_hosts: Some(vec![
                "a.example.com".to_string(),
                "c.example.com".to_string(),
            ]),
            max_rps: Some(500),               // Attempted widen -> must stay 200
            max_in_flight: Some(40),          // Narrow -> becomes 40
            allow_loopback: Some(true),       // Attempted widen -> must stay false
            allow_private_cidrs: Some(false), // Narrow -> becomes false
            ..Default::default()
        };

        let combined = op_file.intersect_cli(&cli);
        assert_eq!(combined.max_rps, Some(200));
        assert_eq!(combined.max_in_flight, Some(40));
        assert_eq!(
            combined.allow_hosts,
            Some(vec!["a.example.com".to_string()])
        );
        assert!(!combined.cidrs.allow_loopback);
        assert!(!combined.cidrs.allow_private_cidrs);
    }

    #[test]
    fn ac2_non_blocking_governor_sheds_burst_immediately_and_fails_ci_threshold() {
        let effective = EffectivePolicy {
            allow_hosts: vec!["a.example.com".to_string()],
            max_rps: Some(10),
            max_in_flight: None,
            max_hook_operations: None,
            cidrs: CidrPermissions::default(),
            abort_on: None,
            max_duration: None,
            ..Default::default()
        };

        let limiter = effective.limiter();
        let mut delta = CounterDelta::default();
        let mut allowed = 0u64;

        let started = Instant::now();
        for _ in 0..25 {
            if limiter.check_with_delta(&mut delta).is_ok() {
                allowed += 1;
                delta.http_reqs_total += 1;
            }
        }
        let elapsed = started.elapsed();

        // Must never sleep or queue.
        assert!(
            elapsed < Duration::from_millis(50),
            "non-blocking check took too long: {elapsed:?}"
        );
        assert_eq!(allowed, 10);
        assert_eq!(delta.http_reqs_total, 10);
        assert_eq!(delta.policy_throttled_total, 15);
        assert_eq!(limiter.policy_throttled_total(), 15);
        assert_eq!(delta.http_req_failed, 0);

        // First-class CI gate threshold on `policy_throttled_total`.
        assert!(
            !evaluate_policy_throttled_threshold("policy_throttled_total == 0", &delta)
                .expect("valid threshold")
        );
        assert!(
            evaluate_policy_throttled_threshold("policy_throttled_total <= 15", &delta)
                .expect("valid threshold")
        );
    }

    #[test]
    fn zero_max_rps_sheds_all_and_none_allows_all() {
        let zero_limiter = MaxRpsLimiter::new(Some(0));
        let mut delta = CounterDelta::default();
        for _ in 0..5 {
            assert!(zero_limiter.check_with_delta(&mut delta).is_err());
        }
        assert_eq!(delta.policy_throttled_total, 5);
        assert_eq!(delta.http_req_failed, 0);

        let unlimited = MaxRpsLimiter::new(None);
        for _ in 0..50 {
            assert!(unlimited.check().is_ok());
        }
        assert_eq!(unlimited.policy_throttled_total(), 0);
    }

    #[test]
    fn rejects_unknown_fields_in_operator_policy_yaml() {
        let err = OperatorPolicy::from_yaml_str("unknown_field: 123\n")
            .expect_err("unknown field must fail");
        assert!(matches!(err, SafetyPolicyError::Deserialize(_)));
    }

    #[test]
    fn ssrf_policy_for_telemetry_uses_operator_policy_not_spec_allow_hosts() {
        let op = OperatorPolicy {
            allow_hosts: Some(vec!["otel.internal.example.com".to_string()]),
            max_rps: Some(100),
            max_in_flight: Some(10),
            max_hook_operations: None,
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![4318],
                allow_private_cidrs: true,
                allow_metadata: false,
                allow_proxy_env: true,
            },
            max_duration: None,
            ..Default::default()
        };
        let tel_policy = ssrf_policy_for_telemetry(&op);
        assert_eq!(
            tel_policy.allow_hosts,
            vec!["otel.internal.example.com".to_string()]
        );
        assert_eq!(tel_policy.allow_loopback, Some(vec![4318]));
        assert!(tel_policy.allow_private_cidrs);
        assert!(!tel_policy.allow_metadata);
        assert!(tel_policy.respect_proxy_env);

        let op_no_hosts = OperatorPolicy {
            allow_hosts: None,
            ..op
        };
        let tel_no_hosts = ssrf_policy_for_telemetry(&op_no_hosts);
        assert!(tel_no_hosts.allow_hosts.is_empty());
        assert!(
            tel_no_hosts
                .validate_host("any.collector.example.com")
                .is_ok()
        );
    }

    #[test]
    fn allow_idp_hosts_parses_normalizes_and_survives_cli_intersection() {
        let op = OperatorPolicy::from_yaml_str(
            "allow_hosts: [\"api.example.com\"]\nallow_idp_hosts:\n  - \" Login.Example.COM \"\n  - \"*.okta.example\"\n  - \"login.example.com\"\n",
        )
        .expect("valid allow_idp_hosts");
        assert_eq!(
            op.allow_idp_hosts,
            Some(vec![
                "login.example.com".to_string(),
                "*.okta.example".to_string()
            ])
        );
        let narrowed = op.intersect_cli(&OperatorCliOverrides {
            allow_hosts: Some(vec!["api.example.com".to_string()]),
            ..Default::default()
        });
        assert_eq!(narrowed.allow_idp_hosts, op.allow_idp_hosts);
        assert_eq!(
            OperatorPolicy::from_cli(&OperatorCliOverrides::default()).allow_idp_hosts,
            None
        );
        assert!(OperatorPolicy::from_yaml_str("allow_idp_hosts: 5\n").is_err());
        assert!(OperatorPolicy::from_yaml_str("allow_idp_host: [\"x\"]\n").is_err());
    }

    #[test]
    fn ssrf_policy_for_idp_pins_hosts_disables_redirects_and_proxy() {
        let op = OperatorPolicy {
            allow_hosts: Some(vec!["target.example.com".to_string()]),
            allow_idp_hosts: Some(vec!["*.okta.example".to_string()]),
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![8443],
                allow_private_cidrs: true,
                allow_metadata: false,
                allow_proxy_env: true,
            },
            ..Default::default()
        };
        let idp = ssrf_policy_for_idp(
            &op,
            &[
                "IdP.Example.com".to_string(),
                "keys.example.com".to_string(),
                "idp.example.com".to_string(),
            ],
        );
        assert_eq!(
            idp.allow_hosts,
            vec![
                "idp.example.com".to_string(),
                "keys.example.com".to_string(),
                "*.okta.example".to_string(),
            ]
        );
        assert_eq!(idp.max_redirects, 0);
        assert!(!idp.respect_proxy_env);
        assert_eq!(idp.allow_loopback, Some(vec![8443]));
        assert!(idp.allow_private_cidrs);
        assert!(!idp.allow_metadata);
        assert!(idp.validate_host("idp.example.com").is_ok());
        assert!(idp.validate_host("tenant.okta.example").is_ok());
        // Target allow_hosts never leak into the IdP policy.
        assert!(idp.validate_host("target.example.com").is_err());
        assert!(idp.validate_host("evil.example.net").is_err());
        assert!(
            idp.validate_ip("169.254.169.254".parse().unwrap(), 80)
                .is_err()
        );

        // Default policy: CIDRs default-deny, metadata never widened.
        let strict =
            ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".to_string()]);
        assert_eq!(strict.allow_loopback, None);
        assert!(!strict.allow_private_cidrs);
        assert!(!strict.allow_metadata);
        assert!(
            strict
                .validate_ip("127.0.0.1".parse().unwrap(), 443)
                .is_err()
        );

        // Empty union fails closed rather than allowing every host.
        let empty = ssrf_policy_for_idp(&OperatorPolicy::default(), &[]);
        assert_eq!(
            empty.allow_hosts,
            vec![IDP_DENY_ALL_SENTINEL_HOST.to_string()]
        );
        assert!(empty.validate_host("idp.example.com").is_err());
        assert!(empty.validate_host("anything.example").is_err());
    }

    #[test]
    fn operator_policy_parses_and_intersects_max_hook_operations_and_rejects_zero() {
        let op = OperatorPolicy::from_yaml_str("max_hook_operations: 2000\n")
            .expect("valid max_hook_operations");
        assert_eq!(op.max_hook_operations, Some(2000));

        let effective = op.intersect(&SafetyConfig::default());
        assert_eq!(effective.max_hook_operations, Some(2000));

        let err = OperatorPolicy::from_yaml_str("max_hook_operations: 0\n")
            .expect_err("max_hook_operations: 0 must be rejected");
        assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

        let cli = OperatorCliOverrides::default();
        let intersected_cli = op.intersect_cli(&cli);
        assert_eq!(intersected_cli.max_hook_operations, Some(2000));
    }

    #[test]
    fn operator_policy_max_duration_parses_narrows_and_rejects_zero() {
        let op = OperatorPolicy::from_yaml_str("max_duration: 600\n").expect("valid max_duration");
        assert_eq!(op.max_duration, Some(600));
        assert_eq!(
            op.intersect(&SafetyConfig::default()).max_duration,
            Some(600)
        );

        let err = OperatorPolicy::from_yaml_str("max_duration: 0\n")
            .expect_err("max_duration: 0 must be rejected");
        assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

        let err = OperatorPolicy::from_yaml_str("max_duration: \"5m\"\n")
            .expect_err("max_duration accepts whole seconds only");
        assert!(matches!(err, SafetyPolicyError::Deserialize(_)));

        // CLI can narrow but never widen the policy-file ceiling.
        let narrower = OperatorCliOverrides {
            max_duration: Some(120),
            ..OperatorCliOverrides::default()
        };
        assert_eq!(op.intersect_cli(&narrower).max_duration, Some(120));
        let wider = OperatorCliOverrides {
            max_duration: Some(3600),
            ..OperatorCliOverrides::default()
        };
        assert_eq!(op.intersect_cli(&wider).max_duration, Some(600));
        assert_eq!(OperatorPolicy::from_cli(&narrower).max_duration, Some(120));
    }

    #[test]
    fn ssrf_policy_from_effective_maps_allow_hosts_and_cidrs_strictly() {
        let default_eff = OperatorPolicy::default().intersect(&SafetyConfig {
            allow_hosts: vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()],
            ..SafetyConfig::default()
        });
        let default_ssrf = ssrf_policy_from_effective(&default_eff);
        assert_eq!(
            default_ssrf.allow_hosts,
            vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()]
        );
        assert_eq!(default_ssrf.allow_loopback, None);
        assert!(!default_ssrf.allow_private_cidrs);
        assert!(!default_ssrf.allow_metadata);
        assert!(!default_ssrf.respect_proxy_env);
        assert_eq!(default_ssrf.max_redirects, 10);

        let permissive_op = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            allow_loopback_ports: Some(vec![8080, 8443]),
            allow_private_cidrs: Some(true),
            allow_metadata: Some(true),
            allow_proxy_env: Some(true),
            ..Default::default()
        });
        let permissive_eff = permissive_op.intersect(&SafetyConfig {
            allow_hosts: vec!["api.internal.example".to_string()],
            ..SafetyConfig::default()
        });
        let permissive_ssrf = ssrf_policy_from_effective(&permissive_eff);
        assert_eq!(
            permissive_ssrf.allow_hosts,
            vec!["api.internal.example".to_string()]
        );
        assert_eq!(permissive_ssrf.allow_loopback, Some(vec![8080, 8443]));
        assert!(permissive_ssrf.allow_private_cidrs);
        assert!(permissive_ssrf.allow_metadata);
        assert!(permissive_ssrf.respect_proxy_env);
        assert_eq!(permissive_ssrf.max_redirects, 10);
    }

    #[test]
    fn max_estimated_cost_usd_parses_to_nano_usd_and_rejects_invalid_values() {
        let op = OperatorPolicy::from_yaml_str(
            "max_estimated_cost_usd: 2.5\npricing:\n  m1:\n    input_per_1m: 3\n    output_per_1m: 15\n    reasoning_per_1m: 20\n",
        )
        .unwrap();
        assert_eq!(op.max_estimated_cost_usd, Some(2_500_000_000));
        assert!(op.operator_managed, "policy files are operator-managed");
        let m1 = op.pricing.get("m1").unwrap();
        assert_eq!(m1.input_per_1m, 3_000_000_000);
        assert_eq!(m1.output_per_1m, 15_000_000_000);
        assert_eq!(m1.reasoning_per_1m, Some(20_000_000_000));
        assert_eq!(m1.cached_per_1m, None);

        for bad in [
            "max_estimated_cost_usd: 0\n",
            "max_estimated_cost_usd: -1\n",
            "max_estimated_cost_usd: .nan\n",
            "max_estimated_cost_usd: .inf\n",
            "max_estimated_cost_usd: \"five\"\n",
            "pricing:\n  m1:\n    input_per_1m: -1\n    output_per_1m: 1\n",
            "pricing:\n  m1:\n    input_per_1m: 1\n",
            "pricing:\n  \"\":\n    input_per_1m: 1\n    output_per_1m: 1\n",
        ] {
            assert!(
                OperatorPolicy::from_yaml_str(bad).is_err(),
                "must reject: {bad}"
            );
        }
        assert!(!OperatorPolicy::from_cli(&OperatorCliOverrides::default()).operator_managed);
    }

    #[test]
    fn max_estimated_cost_usd_intersects_via_min_across_policy_cli_and_spec() {
        let file = OperatorPolicy {
            max_estimated_cost_usd: Some(10),
            operator_managed: true,
            ..Default::default()
        };
        let narrower_cli = OperatorCliOverrides {
            max_estimated_cost_usd: Some(4),
            ..Default::default()
        };
        let wider_cli = OperatorCliOverrides {
            max_estimated_cost_usd: Some(40),
            ..Default::default()
        };
        assert_eq!(
            file.intersect_cli(&narrower_cli).max_estimated_cost_usd,
            Some(4)
        );
        assert_eq!(
            file.intersect_cli(&wider_cli).max_estimated_cost_usd,
            Some(10),
            "CLI can never widen the policy cap"
        );
        assert!(file.intersect_cli(&wider_cli).operator_managed);
        assert_eq!(
            OperatorPolicy::default()
                .intersect_cli(&narrower_cli)
                .max_estimated_cost_usd,
            Some(4)
        );

        let spec_low = SafetyConfig {
            max_estimated_cost_usd: Some(2),
            ..Default::default()
        };
        let spec_high = SafetyConfig {
            max_estimated_cost_usd: Some(99),
            ..Default::default()
        };
        assert_eq!(file.intersect(&spec_low).max_estimated_cost_usd, Some(2));
        assert_eq!(
            file.intersect(&spec_high).max_estimated_cost_usd,
            Some(10),
            "spec YAML can never widen the operator cap"
        );
        assert_eq!(
            OperatorPolicy::default()
                .intersect(&spec_high)
                .max_estimated_cost_usd,
            Some(99)
        );
        assert_eq!(
            OperatorPolicy::default()
                .intersect(&SafetyConfig::default())
                .max_estimated_cost_usd,
            None
        );
        let eff = file.intersect(&spec_low);
        assert!(eff.operator_managed);
        assert_eq!(EffectivePolicy::default().max_estimated_cost_usd, None);
        assert!(!EffectivePolicy::default().operator_managed);
    }

    #[test]
    fn disjoint_host_allowlists_fail_closed_across_cli_spec_and_telemetry() {
        // operator intersect cli -> Some(vec![]) -> deny_all_hosts
        let op = OperatorPolicy::from_yaml_str("allow_hosts:\n  - \"a.example.com\"\n").unwrap();
        let cli_disjoint = OperatorCliOverrides {
            allow_hosts: Some(vec!["b.example.com".to_string()]),
            ..Default::default()
        };
        let narrowed = op.intersect_cli(&cli_disjoint);
        assert_eq!(narrowed.allow_hosts, Some(Vec::new()));

        // Subsequent narrowing preserves deny-all even when spec omits allow_hosts or names hosts.
        let eff_omitted = narrowed.intersect(&SafetyConfig::default());
        assert!(eff_omitted.deny_all_hosts);
        assert!(eff_omitted.allow_hosts.is_empty());
        assert!(eff_omitted.has_host_restrictions());
        assert!(!eff_omitted.is_host_allowed("a.example.com"));
        assert!(!eff_omitted.is_host_allowed("b.example.com"));

        let eff_with_spec = narrowed.intersect(&SafetyConfig {
            allow_hosts: vec!["a.example.com".to_string()],
            ..Default::default()
        });
        assert!(eff_with_spec.deny_all_hosts);
        assert!(!eff_with_spec.is_host_allowed("a.example.com"));

        // operator intersect spec (disjoint) -> deny_all_hosts: true
        let eff_disjoint_spec = op.intersect(&SafetyConfig {
            allow_hosts: vec!["c.example.com".to_string()],
            ..Default::default()
        });
        assert!(eff_disjoint_spec.deny_all_hosts);
        assert!(eff_disjoint_spec.allow_hosts.is_empty());
        assert!(!eff_disjoint_spec.is_host_allowed("a.example.com"));
        assert!(!eff_disjoint_spec.is_host_allowed("c.example.com"));
        let ssrf = ssrf_policy_from_effective(&eff_disjoint_spec);
        assert!(ssrf.deny_all_hosts);
        assert!(ssrf.has_host_restrictions());
        assert!(ssrf.validate_host("a.example.com").is_err());

        // Subsequent CLI narrowing after Some(vec![]) stays Some(vec![]).
        let narrowed_again = narrowed.intersect_cli(&OperatorCliOverrides {
            allow_hosts: Some(vec!["a.example.com".to_string()]),
            ..Default::default()
        });
        assert_eq!(narrowed_again.allow_hosts, Some(Vec::new()));
        let narrowed_none = narrowed.intersect_cli(&OperatorCliOverrides::default());
        assert_eq!(narrowed_none.allow_hosts, Some(Vec::new()));

        // Telemetry fails closed when OperatorPolicy has Some(vec![]).
        let tel_deny = ssrf_policy_for_telemetry(&narrowed);
        assert!(tel_deny.deny_all_hosts);
        assert!(tel_deny.has_host_restrictions());
        assert!(tel_deny.validate_host("otel.internal.example.com").is_err());
    }

    #[test]
    fn wildcard_host_allowlist_overlaps_and_ipv6_normalization() {
        let op = OperatorPolicy {
            allow_hosts: Some(vec!["*.example.com".to_string()]),
            ..Default::default()
        };
        let sub_wild = op.intersect(&SafetyConfig {
            allow_hosts: vec!["*.staging.example.com".to_string()],
            ..Default::default()
        });
        assert!(!sub_wild.deny_all_hosts);
        assert_eq!(
            sub_wild.allow_hosts,
            vec!["*.staging.example.com".to_string()]
        );

        let op_staging = OperatorPolicy {
            allow_hosts: Some(vec!["*.staging.example.com".to_string()]),
            ..Default::default()
        };
        let exact_sub = op_staging.intersect(&SafetyConfig {
            allow_hosts: vec!["api.staging.example.com".to_string()],
            ..Default::default()
        });
        assert!(!exact_sub.deny_all_hosts);
        assert_eq!(
            exact_sub.allow_hosts,
            vec!["api.staging.example.com".to_string()]
        );

        let op_a = OperatorPolicy {
            allow_hosts: Some(vec!["*.a.example".to_string()]),
            ..Default::default()
        };
        let disjoint_wild = op_a.intersect(&SafetyConfig {
            allow_hosts: vec!["*.b.example".to_string()],
            ..Default::default()
        });
        assert!(disjoint_wild.deny_all_hosts);
        assert!(disjoint_wild.allow_hosts.is_empty());

        // Bracketed IPv6 literal normalization matches ssrf.rs.
        let op_v6 = OperatorPolicy::from_yaml_str("allow_hosts: [\"[2001:DB8::1]\"]\n").unwrap();
        assert_eq!(op_v6.allow_hosts, Some(vec!["2001:db8::1".to_string()]));
        let eff_v6 = op_v6.intersect(&SafetyConfig {
            allow_hosts: vec!["2001:db8::1".to_string()],
            ..Default::default()
        });
        assert!(!eff_v6.deny_all_hosts);
        assert!(eff_v6.is_host_allowed("[2001:db8::1]"));
        assert!(eff_v6.is_host_allowed("2001:DB8::1"));
    }

    #[test]
    fn operator_policy_yaml_and_json_roundtrip_preserves_none_vs_empty_allow_hosts() {
        let omitted = OperatorPolicy::from_yaml_str("{}\n").unwrap();
        assert_eq!(omitted.allow_hosts, None);
        let omitted_json = serde_json::to_string_pretty(&omitted).unwrap();
        let omitted_rt = OperatorPolicy::from_yaml_str(&omitted_json).unwrap();
        assert_eq!(omitted_rt.allow_hosts, None);
        assert!(
            !omitted_rt
                .intersect(&SafetyConfig::default())
                .deny_all_hosts
        );

        let null_hosts = OperatorPolicy::from_yaml_str("allow_hosts: null\n").unwrap();
        assert_eq!(null_hosts.allow_hosts, None);

        let explicit_empty = OperatorPolicy::from_yaml_str("allow_hosts: []\n").unwrap();
        assert_eq!(explicit_empty.allow_hosts, Some(Vec::new()));
        let empty_json = serde_json::to_string_pretty(&explicit_empty).unwrap();
        let empty_rt = OperatorPolicy::from_yaml_str(&empty_json).unwrap();
        assert_eq!(empty_rt.allow_hosts, Some(Vec::new()));
        let eff_empty = empty_rt.intersect(&SafetyConfig::default());
        assert!(eff_empty.deny_all_hosts);
        assert!(!eff_empty.is_host_allowed("api.example.com"));

        let whitespace_only = OperatorPolicy::from_yaml_str("allow_hosts: [\"   \"]\n").unwrap();
        assert_eq!(whitespace_only.allow_hosts, Some(Vec::new()));
        assert!(
            whitespace_only
                .intersect(&SafetyConfig::default())
                .deny_all_hosts
        );
    }

    #[test]
    fn disjoint_loopback_ports_close_loopback_and_stay_closed() {
        let op = CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8080],
            ..Default::default()
        };
        let disjoint = CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![9090],
            ..Default::default()
        };
        let closed = op.intersect(&disjoint);
        assert!(!closed.allow_loopback);
        assert!(closed.allow_loopback_ports.is_empty());

        // Subsequent narrowing cannot reopen loopback.
        let still_closed = closed.intersect(&op);
        assert!(!still_closed.allow_loopback);
        assert!(still_closed.allow_loopback_ports.is_empty());

        // Overlapping port lists keep intersection (deduped, ordered).
        let a = CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8080, 8443, 8080],
            ..Default::default()
        };
        let b = CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![8443, 9090],
            ..Default::default()
        };
        let inter = a.intersect(&b);
        assert!(inter.allow_loopback);
        assert_eq!(inter.allow_loopback_ports, vec![8443]);

        // Unrestricted loopback intersected with specific ports narrows to specific ports.
        let any_port = CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: Vec::new(),
            ..Default::default()
        };
        assert_eq!(
            any_port.intersect(&b).allow_loopback_ports,
            vec![8443, 9090]
        );
        assert!(any_port.intersect(&any_port).allow_loopback);
        assert!(
            any_port
                .intersect(&any_port)
                .allow_loopback_ports
                .is_empty()
        );
    }

    #[test]
    fn effective_is_host_allowed_matches_ssrf_validate_host() {
        let op_cases = [
            OperatorPolicy::default(),
            OperatorPolicy {
                allow_hosts: Some(Vec::new()),
                ..Default::default()
            },
            OperatorPolicy {
                allow_hosts: Some(vec!["   ".to_string()]),
                ..Default::default()
            },
            OperatorPolicy {
                allow_hosts: Some(vec![
                    "api.example.com".to_string(),
                    "*.staging.example.com".to_string(),
                    "[2001:DB8::1]".to_string(),
                ]),
                ..Default::default()
            },
        ];

        let mut cases: Vec<EffectivePolicy> = op_cases
            .iter()
            .map(|op| op.intersect(&SafetyConfig::default()))
            .collect();
        cases.push(
            OperatorPolicy {
                allow_hosts: Some(vec!["a.example.com".to_string()]),
                ..Default::default()
            }
            .intersect(&SafetyConfig {
                allow_hosts: vec!["b.example.com".to_string()],
                ..Default::default()
            }),
        );

        let probe_hosts = [
            "api.example.com",
            "API.EXAMPLE.COM",
            "v1.staging.example.com",
            "staging.example.com",
            "2001:db8::1",
            "[2001:db8::1]",
            "a.example.com",
            "b.example.com",
            "",
            "   ",
        ];

        for (op, eff) in op_cases.iter().zip(cases.iter()) {
            for host in probe_hosts {
                assert_eq!(
                    op.is_host_allowed(host),
                    eff.is_host_allowed(host),
                    "OperatorPolicy vs EffectivePolicy mismatch for host '{host}' under {op:?}"
                );
            }
        }

        for eff in &cases {
            let ssrf = ssrf_policy_from_effective(eff);
            for host in probe_hosts {
                assert_eq!(
                    eff.is_host_allowed(host),
                    ssrf.validate_host(host).is_ok(),
                    "mismatch for host '{host}' under {eff:?}"
                );
            }
        }
    }
}
