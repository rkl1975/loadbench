//! Per-worker VU offset sharding and coordinator/worker LLM cost-cap policy synchronization.

use std::collections::HashMap;

use crate::coordinator::WorkerSlice;
use crate::pb;

/// Compute `per_vu` `global_vu_offset` for each worker from its sharded [`WorkerSlice`].
///
/// Workers are ordered deterministically by `worker_id`, so worker `i` receives
/// `sum_{j < i} slices[j].vus`, ensuring disjoint global VU indices across the cluster.
#[must_use]
pub fn assign_global_vu_offsets(slices: &[WorkerSlice]) -> HashMap<String, u64> {
    let mut ordered = slices.to_vec();
    ordered.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

    let mut offsets = HashMap::with_capacity(ordered.len());
    let mut running = 0u64;
    for slice in ordered {
        offsets.insert(slice.worker_id, running);
        running = running.saturating_add(slice.vus);
    }
    offsets
}

/// Deterministic per-worker LLM cost-cap shard (M6 #181): `floor(cap / W)` nano-USD.
///
/// Flooring guarantees `W * shard <= cap`, so the sum of every worker's local cost ledger can
/// never exceed the operator's global `max_estimated_cost_usd` budget. Returns `None` when no
/// cap is active or there are no workers to shard across. A cap smaller than `W` nano-USD yields
/// `Some(0)`: every priced LLM reservation is refused (loopback/$0 calls still run).
#[must_use]
pub fn shard_cost_cap_nano(cap_nano_usd: Option<u64>, workers: usize) -> Option<u64> {
    let cap = cap_nano_usd?;
    let w = u64::try_from(workers).ok().filter(|w| *w > 0)?;
    Some(cap / w)
}

/// Coordinator-side LLM cost pre-flight (review round 1, #120 AC3 / #181).
///
/// Runs [`loadbench_core::safety::plan_llm_costs`] against the coordinator's effective policy
/// before anything is dispatched, so an unpriced non-loopback model, a missing `max_tokens` under
/// an operator-policy cap, or a model without an operator price under an operator cap fails the
/// whole run with exit `3` instead of each worker silently using its own (weaker) local policy.
/// Returns the operator-managed flag and operator pricing table to forward to workers in
/// `StartRunCommand.llm_operator_managed` / `llm_operator_pricing`.
pub fn coordinator_llm_preflight(
    spec: &loadbench_core::config::Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
) -> Result<(bool, Vec<pb::LlmModelPricing>), loadbench_core::config::ConfigError> {
    let plan = loadbench_core::safety::plan_llm_costs(spec, effective)?;
    let llm_relevant = !plan.is_empty()
        || effective.max_estimated_cost_usd.is_some()
        || !effective.pricing.is_empty();
    Ok((
        effective.operator_managed && llm_relevant,
        llm_pricing_to_proto(&effective.pricing),
    ))
}

/// Operator pricing table as exact nano-USD protobuf entries (sorted by model).
#[must_use]
pub fn llm_pricing_to_proto(
    table: &loadbench_core::safety::PricingTable,
) -> Vec<pb::LlmModelPricing> {
    table
        .iter()
        .map(|(model, p)| pb::LlmModelPricing {
            model: model.clone(),
            input_per_1m: p.input_per_1m,
            output_per_1m: p.output_per_1m,
            cached_per_1m: p.cached_per_1m,
            reasoning_per_1m: p.reasoning_per_1m,
        })
        .collect()
}

/// Worker side of [`coordinator_llm_preflight`]: mark the worker's effective policy
/// operator-managed when the coordinator's is, and merge the coordinator's operator pricing into
/// the worker's local price floors (field-wise max per model lookup).
pub fn apply_coordinator_llm_policy(
    effective: &mut loadbench_core::safety::EffectivePolicy,
    start: &pb::StartRunCommand,
) {
    effective.operator_managed |= start.llm_operator_managed;
    if start.llm_operator_pricing.is_empty() {
        return;
    }
    let coordinator: loadbench_core::safety::PricingTable = start
        .llm_operator_pricing
        .iter()
        .map(|p| {
            (
                p.model.clone(),
                loadbench_core::safety::ModelPricing {
                    input_per_1m: p.input_per_1m,
                    output_per_1m: p.output_per_1m,
                    cached_per_1m: p.cached_per_1m,
                    reasoning_per_1m: p.reasoning_per_1m,
                },
            )
        })
        .collect();
    effective.pricing =
        loadbench_core::safety::merge_pricing_floors(&effective.pricing, &coordinator);
}

/// Worker-side LLM policy for one received `StartRunCommand` shard: the coordinator `--policy`
/// rules ([`apply_coordinator_llm_policy`]) plus this worker's `floor(cap / W)` nano-USD shard of
/// the global LLM budget (`min` keeps any tighter local worker `--policy` cap). Called by the
/// worker before building its runner (review round 2: extracted so the wire path is testable).
pub fn apply_worker_llm_policy(
    effective: &mut loadbench_core::safety::EffectivePolicy,
    start: &pb::StartRunCommand,
) {
    apply_coordinator_llm_policy(effective, start);
    if let Some(shard) = start.max_estimated_cost_nano_usd {
        effective.max_estimated_cost_usd = Some(
            effective
                .max_estimated_cost_usd
                .map_or(shard, |local| local.min(shard)),
        );
    }
}
