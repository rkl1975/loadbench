//! DNS resolution with `hickory-resolver` and `cache | round-robin | per-vu` modes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::ResolverConfig;
use thiserror::Error;
use tokio::sync::RwLock;

/// Strategy for selecting among resolved IP addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    /// Resolve once per host and reuse the cached IP across all VUs.
    #[default]
    Cache,
    /// Rotate across resolved IPs on each cold dial.
    RoundRobin,
    /// Pin one resolved IP per `(vu_id, host)` pair.
    PerVu,
}

/// Errors returned by DNS resolution.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("failed to initialize hickory-resolver: {0}")]
    Init(String),
    #[error("DNS lookup failed for host '{host}': {reason}")]
    Lookup { host: String, reason: String },
    #[error("DNS lookup for host '{host}' returned no IP addresses")]
    EmptyResult { host: String },
}

/// Result of a DNS resolution step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedAddress {
    pub ip: IpAddr,
    pub duration: std::time::Duration,
}

enum ResolverBackend {
    Hickory(Box<TokioResolver>),
    Static(HashMap<String, Vec<IpAddr>>),
}

/// Async DNS resolver supporting `cache`, `round-robin`, and `per-vu` modes.
pub struct DnsResolver {
    mode: DnsMode,
    backend: ResolverBackend,
    host_cache: RwLock<HashMap<String, Vec<IpAddr>>>,
    vu_cache: RwLock<HashMap<(u64, String), IpAddr>>,
    rr_counter: AtomicUsize,
}

impl DnsResolver {
    /// Create a new `hickory-resolver`-backed DNS resolver using system/default config.
    pub fn new(mode: DnsMode) -> Result<Self, DnsError> {
        let resolver = match TokioResolver::builder_tokio() {
            Ok(builder) => builder.build().map_err(|e| DnsError::Init(e.to_string()))?,
            Err(_) => {
                TokioResolver::builder_with_config(ResolverConfig::default(), Default::default())
                    .build()
                    .map_err(|e| DnsError::Init(e.to_string()))?
            }
        };
        Ok(Self {
            mode,
            backend: ResolverBackend::Hickory(Box::new(resolver)),
            host_cache: RwLock::new(HashMap::new()),
            vu_cache: RwLock::new(HashMap::new()),
            rr_counter: AtomicUsize::new(0),
        })
    }

    /// Create a deterministic static-record resolver (primarily for offline unit/integration tests).
    pub fn with_static_records(mode: DnsMode, records: HashMap<String, Vec<IpAddr>>) -> Self {
        Self {
            mode,
            backend: ResolverBackend::Static(records),
            host_cache: RwLock::new(HashMap::new()),
            vu_cache: RwLock::new(HashMap::new()),
            rr_counter: AtomicUsize::new(0),
        }
    }

    /// Return the configured DNS mode.
    pub fn mode(&self) -> DnsMode {
        self.mode
    }

    /// Resolve `host` for `vu_id`, returning the selected IP and the `Instant` delta.
    pub async fn resolve(&self, host: &str, vu_id: u64) -> Result<ResolvedAddress, DnsError> {
        let start = Instant::now();

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ResolvedAddress {
                ip,
                duration: start.elapsed(),
            });
        }

        if self.mode == DnsMode::PerVu {
            let guard = self.vu_cache.read().await;
            if let Some(&ip) = guard.get(&(vu_id, host.to_owned())) {
                return Ok(ResolvedAddress {
                    ip,
                    duration: start.elapsed(),
                });
            }
        }

        let ips = self.lookup_ips(host).await?;
        let ip = match self.mode {
            DnsMode::Cache => ips[0],
            DnsMode::RoundRobin => {
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                ips[idx % ips.len()]
            }
            DnsMode::PerVu => {
                let idx = usize::try_from(vu_id).unwrap_or(0) % ips.len();
                let selected = ips[idx];
                let mut guard = self.vu_cache.write().await;
                guard.insert((vu_id, host.to_owned()), selected);
                selected
            }
        };

        Ok(ResolvedAddress {
            ip,
            duration: start.elapsed(),
        })
    }

    async fn lookup_ips(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        {
            let guard = self.host_cache.read().await;
            if let Some(ips) = guard.get(host) {
                return Ok(ips.clone());
            }
        }

        let ips: Vec<IpAddr> = match &self.backend {
            ResolverBackend::Static(map) => {
                map.get(host).cloned().ok_or_else(|| DnsError::Lookup {
                    host: host.to_owned(),
                    reason: "host not present in static DNS table".to_owned(),
                })?
            }
            ResolverBackend::Hickory(resolver) => {
                let lookup = resolver
                    .lookup_ip(host)
                    .await
                    .map_err(|e| DnsError::Lookup {
                        host: host.to_owned(),
                        reason: e.to_string(),
                    })?;
                lookup.iter().collect()
            }
        };

        if ips.is_empty() {
            return Err(DnsError::EmptyResult {
                host: host.to_owned(),
            });
        }

        let mut guard = self.host_cache.write().await;
        guard.insert(host.to_owned(), ips.clone());
        Ok(ips)
    }
}

/// Shared handle to a [`DnsResolver`].
pub type SharedDnsResolver = Arc<DnsResolver>;
