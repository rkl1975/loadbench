//! Operator policy, CLI overrides, CIDR permissions, and effective policy types.

use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{AbortOnConfig, MAX_YAML_BYTES, MAX_YAML_DEPTH, SafetyConfig};
use crate::safety::PricingTable;
use crate::util::yaml::{YamlJsonError, YamlJsonOptions, marked_to_json};

use super::intersect::{
    intersect_host_lists, intersect_operator_and_spec_hosts, intersect_u16_lists, min_option,
    normalize_host_list,
};
use super::limiter::MaxRpsLimiter;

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
    /// addition to the `--oidc-issuer` and `--jwks-url` hosts (see [`crate::safety::ssrf_policy_for_idp`]).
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

        let opts = YamlJsonOptions {
            max_depth: MAX_YAML_DEPTH,
            ..YamlJsonOptions::default()
        };
        let json = marked_to_json(&docs[0], &opts, None).map_err(|err| match err {
            YamlJsonError::Parse(msg) => SafetyPolicyError::YamlParse(msg),
            YamlJsonError::DocumentCount(n) => SafetyPolicyError::DocumentCount(n),
            YamlJsonError::MaxDepthExceeded => SafetyPolicyError::MaxDepthExceeded {
                max_depth: MAX_YAML_DEPTH,
            },
            YamlJsonError::MaxNodesExceeded => {
                SafetyPolicyError::UnsupportedYaml("YAML node count exceeded maximum")
            }
            YamlJsonError::Unsupported { detail, .. } => SafetyPolicyError::UnsupportedYaml(detail),
        })?;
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
    /// [`EffectivePolicy::is_host_allowed`] and [`crate::safety::SsrfPolicy::validate_host`] semantics.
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
    /// matching [`crate::safety::SsrfPolicy::validate_host`] semantics.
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
