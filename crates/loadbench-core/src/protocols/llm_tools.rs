//! Tool-call argument validation for `llm_tool_call_valid_rate` (M6 #113, decision D10).
//!
//! A [`ToolSchemaSet`] maps tool (function) names to compiled JSON Schemas using the existing
//! `jsonschema` crate (no new dependency). It is attached to an
//! [`LlmStreamSpec`](super::llm::LlmStreamSpec) and evaluated inside the single LLM choke point,
//! so every assembled tool call in an [`LlmCallOutcome`](super::llm::LlmCallOutcome) is counted
//! as valid or invalid.
//!
//! Sources of schemas:
//!
//! * [`ToolSchemaSet::from_request_tools`]: the `tools` array of a step's static JSON request body,
//!   in any of the provider shapes (OpenAI Chat `{"type":"function","function":{name,
//!   parameters}}`, OpenAI Responses `{"type":"function",name,parameters}`, Anthropic
//!   `{name,input_schema}`, Gemini `{"functionDeclarations":[{name,parameters|
//!   parametersJsonSchema}]}`).
//! * [`ToolSchemaSet::insert`]: programmatic registration (the YAML `tools[]` block of
//!   `agentic_loop` lands with #116/#117 and registers through this API).
//!
//! A tool call is **valid** when its arguments are not truncated, parse as JSON (an empty string
//! counts as `{}`), and:
//! * the tool has a compiled schema and the arguments validate against it; or
//! * the tool was declared without a usable schema, or no tools were declared at all, and the
//!   arguments are a JSON object.
//!
//! A call naming a tool that is not declared, while some tools are declared, is invalid.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde_json::Value;
use thiserror::Error;

use super::llm::LlmToolCall;

/// Upper bound on the number of tools registered in one set.
pub const MAX_TOOL_SCHEMAS: usize = 256;

/// Error compiling a tool schema.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolSchemaError {
    #[error("tool name must be non-empty")]
    EmptyName,
    #[error("too many tools (max {MAX_TOOL_SCHEMAS})")]
    TooMany,
    #[error("invalid JSON Schema for tool '{name}': {message}")]
    InvalidSchema { name: String, message: String },
}

/// Compiled JSON Schemas keyed by tool name.
#[derive(Clone, Default)]
pub struct ToolSchemaSet {
    validators: BTreeMap<String, Arc<jsonschema::Validator>>,
    /// Tools declared without a (compilable) schema: arguments must merely be a JSON object.
    schemaless: BTreeSet<String>,
}

impl fmt::Debug for ToolSchemaSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolSchemaSet")
            .field("validated", &self.validators.keys().collect::<Vec<_>>())
            .field("schemaless", &self.schemaless)
            .finish()
    }
}

impl ToolSchemaSet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of declared tools (with or without a schema).
    #[must_use]
    pub fn len(&self) -> usize {
        self.validators.len() + self.schemaless.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `name` has a compiled schema.
    #[must_use]
    pub fn has_schema(&self, name: &str) -> bool {
        self.validators.contains_key(name)
    }

    /// Register `name` with JSON Schema `schema`. Fails on an empty name or an invalid schema.
    pub fn insert(&mut self, name: &str, schema: &Value) -> Result<(), ToolSchemaError> {
        if name.is_empty() {
            return Err(ToolSchemaError::EmptyName);
        }
        if !self.validators.contains_key(name) && self.len() >= MAX_TOOL_SCHEMAS {
            return Err(ToolSchemaError::TooMany);
        }
        let validator =
            jsonschema::validator_for(schema).map_err(|e| ToolSchemaError::InvalidSchema {
                name: name.to_string(),
                message: e.to_string(),
            })?;
        self.schemaless.remove(name);
        self.validators
            .insert(name.to_string(), Arc::new(validator));
        Ok(())
    }

    /// Register `name` without a schema (arguments only need to be a JSON object).
    pub fn insert_schemaless(&mut self, name: &str) -> Result<(), ToolSchemaError> {
        if name.is_empty() {
            return Err(ToolSchemaError::EmptyName);
        }
        if self.validators.contains_key(name) {
            return Ok(());
        }
        if !self.schemaless.contains(name) && self.len() >= MAX_TOOL_SCHEMAS {
            return Err(ToolSchemaError::TooMany);
        }
        self.schemaless.insert(name.to_string());
        Ok(())
    }

    /// Extract function declarations from a request body's `tools` array (any provider shape).
    ///
    /// Returns `None` when `body` declares no function tools. Schemas the `jsonschema` crate
    /// cannot compile (e.g. Gemini's upper-case OpenAPI `type` enums) are registered schemaless
    /// rather than failing the spec, since they are provider dialects rather than user errors.
    #[must_use]
    pub fn from_request_tools(body: &Value) -> Option<Self> {
        let tools = body.get("tools")?.as_array()?;
        let mut set = Self::new();
        let mut add = |name: Option<&str>, schema: Option<&Value>| {
            let Some(name) = name.filter(|n| !n.is_empty()) else {
                return;
            };
            let ok = schema.is_some_and(|s| set.insert(name, s).is_ok());
            if !ok {
                let _ = set.insert_schemaless(name);
            }
        };
        for tool in tools {
            if let Some(func) = tool.get("function").filter(|f| f.is_object()) {
                // OpenAI Chat Completions.
                add(
                    func.get("name").and_then(Value::as_str),
                    func.get("parameters"),
                );
            } else if let Some(decls) = tool
                .get("functionDeclarations")
                .or_else(|| tool.get("function_declarations"))
                .and_then(Value::as_array)
            {
                // Gemini.
                for d in decls {
                    add(
                        d.get("name").and_then(Value::as_str),
                        d.get("parametersJsonSchema")
                            .or_else(|| d.get("parameters_json_schema"))
                            .or_else(|| d.get("parameters")),
                    );
                }
            } else if tool.get("input_schema").is_some() {
                // Anthropic Messages.
                add(
                    tool.get("name").and_then(Value::as_str),
                    tool.get("input_schema"),
                );
            } else if tool.get("type").and_then(Value::as_str) == Some("function") {
                // OpenAI Responses.
                add(
                    tool.get("name").and_then(Value::as_str),
                    tool.get("parameters"),
                );
            }
        }
        (!set.is_empty()).then_some(set)
    }

    /// Whether `call`'s arguments are valid for this set (see the module docs).
    #[must_use]
    pub fn validate(&self, call: &LlmToolCall) -> bool {
        let Some(args) = parse_arguments(call) else {
            return false;
        };
        if let Some(v) = self.validators.get(&call.name) {
            return v.is_valid(&args);
        }
        (self.is_empty() || self.schemaless.contains(&call.name)) && args.is_object()
    }
}

fn parse_arguments(call: &LlmToolCall) -> Option<Value> {
    if call.arguments_truncated {
        return None;
    }
    let raw = call.arguments.trim();
    if raw.is_empty() {
        return Some(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(raw).ok()
}

/// Validate `call` against `set`, or (with no set) require JSON-object arguments.
#[must_use]
pub fn tool_call_is_valid(set: Option<&ToolSchemaSet>, call: &LlmToolCall) -> bool {
    match set {
        Some(s) => s.validate(call),
        None => parse_arguments(call).is_some_and(|v| v.is_object()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, args: &str) -> LlmToolCall {
        LlmToolCall {
            index: 0,
            id: None,
            name: name.to_string(),
            arguments: args.to_string(),
            arguments_truncated: false,
        }
    }

    fn weather_schema() -> Value {
        json!({
            "type": "object",
            "properties": { "city": { "type": "string" } },
            "required": ["city"],
            "additionalProperties": false
        })
    }

    #[test]
    fn extracts_every_provider_shape() {
        let openai = json!({"tools": [{"type": "function", "function": {
            "name": "get_weather", "parameters": weather_schema() }}]});
        let responses = json!({"tools": [{"type": "function", "name": "get_weather",
            "parameters": weather_schema()}, {"type": "web_search"}]});
        let anthropic = json!({"tools": [{"name": "get_weather",
            "input_schema": weather_schema()}]});
        let gemini = json!({"tools": [{"functionDeclarations": [{"name": "get_weather",
            "parameters": weather_schema()}]}]});
        for body in [openai, responses, anthropic, gemini] {
            let set = ToolSchemaSet::from_request_tools(&body).expect("tools");
            assert_eq!(set.len(), 1, "{body}");
            assert!(set.has_schema("get_weather"), "{body}");
            assert!(set.validate(&call("get_weather", r#"{"city":"Paris"}"#)));
            assert!(!set.validate(&call("get_weather", r#"{"town":"Paris"}"#)));
            assert!(!set.validate(&call("get_weather", r#"{"city":"Par"#)));
            assert!(!set.validate(&call("other_tool", "{}")));
        }
        assert!(ToolSchemaSet::from_request_tools(&json!({"model": "m"})).is_none());
        assert!(ToolSchemaSet::from_request_tools(&json!({"tools": []})).is_none());
    }

    #[test]
    fn uncompilable_or_missing_schema_falls_back_to_object_check() {
        let body = json!({"tools": [
            {"name": "bad", "input_schema": {"type": "OBJECT"}},
            {"type": "function", "function": {"name": "noschema"}}
        ]});
        let set = ToolSchemaSet::from_request_tools(&body).expect("tools");
        assert_eq!(set.len(), 2);
        assert!(!set.has_schema("bad"));
        assert!(set.validate(&call("bad", r#"{"x":1}"#)));
        assert!(set.validate(&call("noschema", "")));
        assert!(!set.validate(&call("noschema", "[1,2]")));
    }

    #[test]
    fn insert_rejects_bad_input_and_truncated_args_are_invalid() {
        let mut set = ToolSchemaSet::new();
        assert_eq!(
            set.insert("", &weather_schema()),
            Err(ToolSchemaError::EmptyName)
        );
        assert!(matches!(
            set.insert("t", &json!({"type": 12})),
            Err(ToolSchemaError::InvalidSchema { .. })
        ));
        set.insert("get_weather", &weather_schema()).unwrap();
        let mut c = call("get_weather", r#"{"city":"Rome"}"#);
        assert!(set.validate(&c));
        c.arguments_truncated = true;
        assert!(!set.validate(&c));
        assert!(!tool_call_is_valid(None, &c));
        assert!(tool_call_is_valid(None, &call("anything", r#"{"a":1}"#)));
        assert!(tool_call_is_valid(None, &call("anything", "  ")));
        assert!(!tool_call_is_valid(None, &call("anything", "not json")));
        assert!(format!("{set:?}").contains("get_weather"));
    }
}
