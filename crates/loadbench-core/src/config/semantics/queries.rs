//! Read-only iterators and protocol/target queries over a [`Spec`].

use super::super::types::{Spec, SpecKind, StepConfig};

/// Iterate over every scenario step with its JSON pointer.
pub(in crate::config) fn scenario_steps(
    spec: &Spec,
) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.scenarios.iter().enumerate().flat_map(|(s_idx, sc)| {
        sc.steps
            .iter()
            .enumerate()
            .map(move |(st_idx, step)| (format!("/scenarios/{s_idx}/steps/{st_idx}"), step))
    })
}

/// Returns `true` if any scenario step defines a `grpc` block.
#[must_use]
pub fn spec_has_grpc_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.grpc.is_some())
}

/// Returns `true` if any scenario step's `sse.agentic_loop` has a gRPC tool handler (these reuse
/// the spec-level `grpc` descriptor configuration).
#[must_use]
pub fn spec_has_grpc_tool_handlers(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| {
        step.sse
            .as_ref()
            .and_then(|s| s.agentic_loop.as_ref())
            .is_some_and(|a| a.tool_handlers.values().any(|h| h.grpc.is_some()))
    })
}

/// Returns `true` if any scenario step defines a `ws` block.
#[must_use]
pub fn spec_has_ws_steps(spec: &Spec) -> bool {
    scenario_steps(spec).any(|(_, step)| step.ws.is_some())
}

/// Returns `true` when executing `spec` requires gRPC descriptors (`kind: grpc`, or `kind: mixed`
/// with at least one `grpc` step).
#[must_use]
pub fn spec_requires_grpc(spec: &Spec) -> bool {
    spec.kind == SpecKind::Grpc || (spec.kind == SpecKind::Mixed && spec_has_grpc_steps(spec))
}

/// Returns `true` when executing `spec` opens WebSockets (`kind: ws`, or `kind: mixed` with at
/// least one `ws` step).
#[must_use]
pub fn spec_requires_ws(spec: &Spec) -> bool {
    spec.kind == SpecKind::Ws || (spec.kind == SpecKind::Mixed && spec_has_ws_steps(spec))
}

/// Distinct base URLs dialed by gRPC steps, in first-use order.
#[must_use]
pub fn grpc_step_targets(spec: &Spec) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, step) in scenario_steps(spec).filter(|(_, step)| step.grpc.is_some()) {
        let target = step.effective_target(spec.kind, SpecKind::Grpc, &spec.target);
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// Distinct base URLs dialed by scenario steps, in first-use order.
#[must_use]
pub fn scenario_targets(spec: &Spec) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (path, step) in scenario_steps(spec) {
        let Ok(kind) = step.resolve_kind(spec.kind, &path) else {
            continue;
        };
        let target = step.effective_target(spec.kind, kind, &spec.target);
        if !out.iter().any(|(_, t)| *t == target) {
            let pointer = if step.target.is_some() {
                format!("{path}/target")
            } else {
                "/target".to_string()
            };
            out.push((pointer, target));
        }
    }
    out
}

/// Iterate over `setup`, `teardown`, `auth`, and scenario steps with their JSON pointers.
pub(crate) fn all_spec_steps(spec: &Spec) -> impl Iterator<Item = (String, &StepConfig)> {
    spec.setup
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("/setup/{i}"), s))
        .chain(
            spec.teardown
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("/teardown/{i}"), s)),
        )
        .chain(
            spec.auth
                .iter()
                .filter_map(|a| a.step.as_ref())
                .map(|st| ("/auth/step".to_string(), st)),
        )
        .chain(scenario_steps(spec))
}

pub(super) fn spec_kind_name(kind: SpecKind) -> &'static str {
    match kind {
        SpecKind::Http => "http",
        SpecKind::Grpc => "grpc",
        SpecKind::Ws => "ws",
        SpecKind::Sse => "sse",
        SpecKind::Http3 => "http3",
        SpecKind::Mixed => "mixed",
        SpecKind::Replay => "replay",
        SpecKind::Llm => "llm",
    }
}
