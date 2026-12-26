//! Cluster feeder sharding and feeder credential distribution (M9 #151 phase 2).
//!
//! The coordinator loads the row-offset index of every indexed `unique` / `per_vu` / `zipf`
//! feeder once (the `<uri>.idx` sidecar for object-store feeders, or the startup offset index of
//! a local file), plans one [`FeederShard`](loadbench_core::feeders::FeederShard) per worker with
//! [`FeederShardPlan`](loadbench_core::feeders::FeederShardPlan), and ships each worker its slice
//! inside `StartRunCommand.feeder_shards`. `shared` / `random` feeders and feeders without an
//! index keep today's behaviour (opened in full by every worker).
//!
//! Feeder `object_store.credentials` values never travel inside `spec_yaml`: the coordinator
//! strips them ([`strip_feeder_object_store_secrets`]) and sends them as
//! `StartRunCommand.feeder_secrets` [`pb::SecretEntry`](crate::pb::SecretEntry) values; the
//! worker re-injects them ([`inject_feeder_object_store_secrets`]) and taints them in its
//! `Redactor` before opening feeders.

mod plan_proto;
mod probe;
mod secrets;

pub use plan_proto::{plan_feeder_shards, shard_to_msg, shards_from_msgs};
pub use probe::{
    FeederShardSource, feeder_base_seed, load_feeder_shard_sources,
    load_remote_feeder_shard_sources,
};
pub use secrets::{
    FEEDER_SECRET_PREFIX, feeder_credentials_file_key, feeder_secret_name,
    inject_feeder_object_store_secrets, preload_feeder_credentials_files,
    strip_feeder_credentials_files, strip_feeder_object_store_secrets,
    taint_all_feeder_credentials,
};

#[cfg(test)]
#[path = "feeder_shard_tests.rs"]
mod tests;
