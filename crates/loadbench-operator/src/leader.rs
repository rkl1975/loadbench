//! `coordination.k8s.io/v1` Lease-based leader election.

use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::api::PostParams;
use kube::{Api, Client};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Leader election timings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderConfig {
    pub lease_duration: Duration,
    pub renew_interval: Duration,
    pub retry_interval: Duration,
}

impl Default for LeaderConfig {
    fn default() -> Self {
        Self {
            lease_duration: Duration::from_secs(15),
            renew_interval: Duration::from_secs(5),
            retry_interval: Duration::from_secs(2),
        }
    }
}

/// Outcome of one acquire/renew attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// We hold the lease after this attempt.
    Held,
    /// Someone else holds a fresh lease, or we lost an optimistic-concurrency race.
    NotHeld,
}

fn lease_spec(
    identity: &str,
    cfg: &LeaderConfig,
    prev: Option<&LeaseSpec>,
    takeover: bool,
) -> LeaseSpec {
    let now = MicroTime(Timestamp::now());
    let secs = i32::try_from(cfg.lease_duration.as_secs().max(1)).unwrap_or(i32::MAX);
    let prev_transitions = prev.and_then(|p| p.lease_transitions).unwrap_or(0);
    let same_holder = prev.and_then(|p| p.holder_identity.as_deref()) == Some(identity);
    LeaseSpec {
        holder_identity: Some(identity.to_string()),
        lease_duration_seconds: Some(secs),
        acquire_time: if same_holder {
            prev.and_then(|p| p.acquire_time.clone())
                .or(Some(now.clone()))
        } else {
            Some(now.clone())
        },
        renew_time: Some(now),
        lease_transitions: Some(if takeover {
            prev_transitions + 1
        } else {
            prev_transitions
        }),
        ..Default::default()
    }
}

fn is_expired(spec: &LeaseSpec, fallback: Duration) -> bool {
    let dur = spec.lease_duration_seconds.map_or(fallback, |s| {
        Duration::from_secs(u64::try_from(s).unwrap_or(0))
    });
    match spec.renew_time.as_ref().or(spec.acquire_time.as_ref()) {
        Some(t) => t.0.checked_add(dur).is_ok_and(|exp| Timestamp::now() > exp),
        None => true,
    }
}

fn api_code(e: &kube::Error) -> Option<u16> {
    match e {
        kube::Error::Api(r) => Some(r.code),
        _ => None,
    }
}

/// One acquire-or-renew attempt. `Err` means a transport/API failure (not a lost race).
async fn try_acquire_or_renew(
    api: &Api<Lease>,
    lease: &str,
    identity: &str,
    cfg: &LeaderConfig,
) -> Result<Attempt, kube::Error> {
    let fallback = cfg.lease_duration;
    let existing = match api.get(lease).await {
        Ok(l) => l,
        Err(e) if api_code(&e) == Some(404) => {
            let new = Lease {
                metadata: ObjectMeta {
                    name: Some(lease.to_string()),
                    ..Default::default()
                },
                spec: Some(lease_spec(identity, cfg, None, false)),
            };
            return match api.create(&PostParams::default(), &new).await {
                Ok(_) => Ok(Attempt::Held),
                Err(e) if matches!(api_code(&e), Some(409)) => Ok(Attempt::NotHeld),
                Err(e) => Err(e),
            };
        }
        Err(e) => return Err(e),
    };
    let prev = existing.spec.clone().unwrap_or_default();
    let mine = prev.holder_identity.as_deref() == Some(identity);
    let takeover = !mine;
    if !mine && !is_expired(&prev, fallback) {
        return Ok(Attempt::NotHeld);
    }
    let mut updated = existing.clone();
    updated.spec = Some(lease_spec(identity, cfg, Some(&prev), takeover));
    // `replace` carries metadata.resourceVersion -> optimistic concurrency (409 on conflict).
    match api.replace(lease, &PostParams::default(), &updated).await {
        Ok(_) => Ok(Attempt::Held),
        Err(e) if matches!(api_code(&e), Some(409 | 404)) => Ok(Attempt::NotHeld),
        Err(e) => Err(e),
    }
}

/// Spawn the leader election loop. The receiver is `true` while this replica leads.
pub fn spawn_leader_election(
    client: Client,
    ns: String,
    lease: String,
    identity: String,
    cfg: LeaderConfig,
) -> (watch::Receiver<bool>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let api: Api<Lease> = Api::namespaced(client, &ns);
        let mut last_renew: Option<tokio::time::Instant> = None;
        loop {
            let leading = *tx.borrow();
            let attempt = if leading {
                if let Some(t) = last_renew {
                    let deadline = t + cfg.lease_duration;
                    tokio::select! {
                        biased;
                        () = tx.closed() => return,
                        () = tokio::time::sleep_until(deadline) => {
                            last_renew = None;
                            let _ = tx.send_replace(false);
                            None
                        }
                        res = try_acquire_or_renew(&api, &lease, &identity, &cfg) => Some(res),
                    }
                } else {
                    tokio::select! {
                        biased;
                        () = tx.closed() => return,
                        res = try_acquire_or_renew(&api, &lease, &identity, &cfg) => Some(res),
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    () = tx.closed() => return,
                    res = try_acquire_or_renew(&api, &lease, &identity, &cfg) => Some(res),
                }
            };

            if let Some(res) = attempt {
                match res {
                    Ok(Attempt::Held) => {
                        last_renew = Some(tokio::time::Instant::now());
                        let _ = tx.send_replace(true);
                    }
                    Ok(Attempt::NotHeld) => {
                        last_renew = None;
                        let _ = tx.send_replace(false);
                    }
                    Err(_) => {
                        // Transient API error: keep leading only until our lease would expire.
                        let now = tokio::time::Instant::now();
                        let fresh = last_renew.is_some_and(|t| now < t + cfg.lease_duration);
                        if !fresh {
                            last_renew = None;
                            let _ = tx.send_replace(false);
                        }
                    }
                }
            }

            let delay = if *tx.borrow() {
                let remaining = last_renew.map_or(Duration::ZERO, |t| {
                    (t + cfg.lease_duration).saturating_duration_since(tokio::time::Instant::now())
                });
                if remaining.is_zero() {
                    last_renew = None;
                    let _ = tx.send_replace(false);
                    cfg.retry_interval
                } else {
                    cfg.renew_interval.min(remaining)
                }
            } else {
                cfg.retry_interval
            };
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = tx.closed() => return,
            }
            if *tx.borrow()
                && last_renew.is_none_or(|t| tokio::time::Instant::now() >= t + cfg.lease_duration)
            {
                last_renew = None;
                let _ = tx.send_replace(false);
            }
        }
    });
    (rx, handle)
}
