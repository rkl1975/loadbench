tonic::include_proto!("loadbench.cluster.v1");

impl std::fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let should_redact =
            self.is_secret || loadbench_core::safety::is_sensitive_field_name(&self.name);
        let value: &dyn std::fmt::Debug = if should_redact {
            &"[REDACTED]"
        } else {
            &self.value
        };
        f.debug_struct("SecretEntry")
            .field("name", &self.name)
            .field("value", value)
            .field("is_secret", &self.is_secret)
            .finish()
    }
}

impl std::fmt::Debug for StartRunCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_spec = format!("[REDACTED; {} bytes]", self.spec_yaml.len());
        f.debug_struct("StartRunCommand")
            .field("run_id", &self.run_id)
            .field("target_url", &self.target_url)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("vus", &self.vus)
            .field("max_in_flight", &self.max_in_flight)
            .field("max_rps", &self.max_rps)
            .field("max_in_flight_limit", &self.max_in_flight_limit)
            .field("max_rps_limit", &self.max_rps_limit)
            .field("duration_ms", &self.duration_ms)
            .field("start_at_unix_ms", &self.start_at_unix_ms)
            .field("global_vu_offset", &self.global_vu_offset)
            .field("spec_yaml", &redacted_spec)
            .field("proto_bundle", &self.proto_bundle)
            .field("connections", &self.connections)
            .field(
                "max_estimated_cost_nano_usd",
                &self.max_estimated_cost_nano_usd,
            )
            .field("llm_operator_managed", &self.llm_operator_managed)
            .field("llm_operator_pricing", &self.llm_operator_pricing)
            .field("feeder_shards", &self.feeder_shards)
            .field("feeder_secrets", &self.feeder_secrets)
            .field("phase_allocations", &self.phase_allocations)
            .field("feeder_bundles", &self.feeder_bundles)
            .finish()
    }
}

impl std::fmt::Debug for RegisterWorkerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterWorkerRequest")
            .field("worker_id", &self.worker_id)
            .field("join_token", &"<redacted>")
            .field("max_rps_cap", &self.max_rps_cap)
            .field("max_in_flight_cap", &self.max_in_flight_cap)
            .field("client_time_unix_ms", &self.client_time_unix_ms)
            .field("features", &self.features)
            .finish()
    }
}

impl std::fmt::Debug for RegisterWorkerResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterWorkerResponse")
            .field("accepted", &self.accepted)
            .field("reason", &self.reason)
            .field("run_id", &self.run_id)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("lease_timeout_ms", &self.lease_timeout_ms)
            .field("server_time_unix_ms", &self.server_time_unix_ms)
            .field("worker_session_token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for ControlSubscribeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlSubscribeRequest")
            .field("worker_id", &self.worker_id)
            .field("join_token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for SecretSetUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSetUpdate")
            .field("version", &self.version)
            .field("entries", &self.entries)
            .field("taint_secrets", &"<redacted>")
            .finish()
    }
}

impl From<loadbench_core::config::CompiledFeatures> for CompiledFeatures {
    fn from(features: loadbench_core::config::CompiledFeatures) -> Self {
        Self {
            protocols: features.protocols,
            http3: features.http3,
            telemetry: features.telemetry,
            scripting: features.scripting,
            llm: features.llm,
            m5_spec: features.m5_spec,
            wasm_hooks: features.wasm_hooks,
            feeder_sharding: true,
            object_store: features.object_store,
            ceiling_presence: features.ceiling_presence,
            per_phase_sharding: true,
            strict_feeder_bundles: true,
        }
    }
}

impl From<&CompiledFeatures> for loadbench_core::config::CompiledFeatures {
    fn from(features: &CompiledFeatures) -> Self {
        Self {
            protocols: features.protocols,
            http3: features.http3,
            telemetry: features.telemetry,
            scripting: features.scripting,
            llm: features.llm,
            m5_spec: features.m5_spec,
            wasm_hooks: features.wasm_hooks,
            object_store: features.object_store,
            ceiling_presence: features.ceiling_presence,
        }
    }
}

#[cfg(test)]
#[path = "pb/pb_tests.rs"]
mod tests;
