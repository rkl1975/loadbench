use loadbench_core::config::ConfigError;
#[cfg(doc)]
use loadbench_core::config::Spec;
use loadbench_core::safety::cost::request_max_tokens;
#[cfg(doc)]
use loadbench_core::safety::llm_dial_targets;
use loadbench_core::safety::{LlmDialTarget, is_loopback_url};

use super::config::McpSandbox;
use crate::sandbox::SandboxError;

impl McpSandbox {
    /// M6 #121 `allow_external_llm` guardrail. Every LLM request site that dials a non-loopback
    /// host (anything but `canonicalize_ip(ip).is_loopback()` / `localhost`; templated or
    /// unparseable URLs fail closed) requires, in order:
    ///
    /// 1. `allow_external_llm` (`loadbench mcp --allow-external-llm`);
    /// 2. an operator `max_estimated_cost_usd` cap (`--max-cost-usd` or `--policy`): the cap
    ///    must come from the operator, not from the (untrusted) MCP caller's spec;
    /// 3. a literal `max_tokens` (or provider equivalent) so the worst case can be reserved.
    ///
    /// Violations are [`ConfigError::SemanticValidation`] (exit `3` semantics). Loopback targets
    /// (local Ollama / vLLM) are unaffected.
    pub(super) fn enforce_external_llm(
        &self,
        targets: &[LlmDialTarget],
    ) -> Result<(), SandboxError> {
        for target in targets.iter().filter(|t| !t.loopback) {
            let host = url::Url::parse(&target.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "<templated or unparseable URL>".to_string());
            if !self.config.allow_external_llm {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.instance_path.clone(),
                    message: format!(
                        "LLM request targets non-loopback host '{host}': external LLM endpoints \
                         are disabled in MCP mode; the operator must start `loadbench mcp` with \
                         --allow-external-llm and --max-cost-usd (only loopback LLM servers are \
                         allowed by default)"
                    ),
                }
                .into());
            }
            if self.config.operator_policy.max_estimated_cost_usd.is_none() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.instance_path.clone(),
                    message: format!(
                        "LLM request targets non-loopback host '{host}': --allow-external-llm \
                         requires an operator max_estimated_cost_usd cap (--max-cost-usd or \
                         --policy); a spec-level safety.max_estimated_cost_usd is not enough"
                    ),
                }
                .into());
            }
            if target.max_tokens.is_none() {
                return Err(ConfigError::SemanticValidation {
                    instance_path: target.max_tokens_path.clone(),
                    message: format!(
                        "LLM request to non-loopback host '{host}' must set a literal \
                         `max_tokens` (or the provider equivalent) in MCP mode so its worst-case \
                         cost can be reserved before dialing"
                    ),
                }
                .into());
            }
        }
        Ok(())
    }
}

/// JSON-document form of [`llm_dial_targets`], used when `validate_spec` runs with
/// `allow_unresolved_env` and no typed [`Spec`] is available. Unresolved `${VAR}` URLs are not
/// loopback, so the guardrail fails closed on them.
pub(super) fn document_llm_dial_targets(doc: &serde_json::Value) -> Vec<LlmDialTarget> {
    use serde_json::Value;
    let kind_llm = doc.get("kind").and_then(Value::as_str) == Some("llm");
    let spec_target = doc.get("target").and_then(Value::as_str).unwrap_or("");
    let mut steps: Vec<(String, &Value)> = Vec::new();
    for key in ["setup", "teardown"] {
        for (idx, step) in doc
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            steps.push((format!("/{key}/{idx}"), step));
        }
    }
    if let Some(step) = doc.get("auth").and_then(|a| a.get("step")) {
        steps.push(("/auth/step".to_string(), step));
    }
    for (sc_idx, sc) in doc
        .get("scenarios")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        for (st_idx, step) in sc
            .get("steps")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            steps.push((format!("/scenarios/{sc_idx}/steps/{st_idx}"), step));
        }
    }

    let present = |v: &Value, key: &str| v.get(key).is_some_and(|x| !x.is_null());
    steps
        .into_iter()
        .filter_map(|(path, step)| {
            let sse = step.get("sse").filter(|v| v.is_object())?;
            let is_llm = kind_llm
                || present(sse, "profile")
                || present(sse, "llm")
                || present(sse, "agentic_loop");
            if !is_llm {
                return None;
            }
            let sse_path = sse.get("path").and_then(Value::as_str).unwrap_or("");
            // Mirrors core `step_dial_url` (review round 2, finding 5): a case-insensitive
            // absolute scheme, or a templated path that does not start with '/', is itself the
            // dial URL (templated => never loopback, fail closed).
            let is_absolute = ["http://", "https://"].iter().any(|prefix| {
                sse_path
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            });
            let is_templated = sse_path.contains("{{") || sse_path.contains("${");
            let url = if is_absolute || (is_templated && !sse_path.starts_with('/')) {
                sse_path
            } else {
                step.get("target")
                    .and_then(Value::as_str)
                    .unwrap_or(spec_target)
            };
            let (max_tokens, max_tokens_path) =
                if let Some(llm) = sse.get("llm").filter(|v| !v.is_null()) {
                    (
                        llm.get("max_tokens").and_then(Value::as_u64),
                        format!("{path}/sse/llm/max_tokens"),
                    )
                } else {
                    let body = sse
                        .get("json")
                        .filter(|v| !v.is_null())
                        .cloned()
                        .or_else(|| {
                            sse.get("body")
                                .and_then(Value::as_str)
                                .and_then(|b| serde_json::from_str::<Value>(b).ok())
                        });
                    (
                        body.as_ref().and_then(request_max_tokens),
                        format!("{path}/sse/json"),
                    )
                };
            Some(LlmDialTarget {
                loopback: is_loopback_url(url),
                url: url.to_string(),
                max_tokens,
                max_tokens_path,
                instance_path: path,
            })
        })
        .collect()
}
