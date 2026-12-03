//! `coordination.k8s.io/v1` Lease-based leader election.

use std::time::Duration;

use kube::Client;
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

/// Spawn the leader election loop. The receiver is `true` while this replica leads.
pub fn spawn_leader_election(
    client: Client,
    ns: String,
    lease: String,
    identity: String,
    cfg: LeaderConfig,
) -> (watch::Receiver<bool>, JoinHandle<()>) {
    let _ = (client, ns, lease, identity, cfg);
    todo!("M8 B5: spawn_leader_election")
}
