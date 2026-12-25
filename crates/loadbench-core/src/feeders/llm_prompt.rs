//! `sse.llm` prompt/corpus presets (M6 #116, `llm` feature).
//!
//! [`CompiledLlmPrompt`] is compiled once per step from [`LlmRequestConfig`] and rendered once
//! per VU iteration against that iteration's [`TemplateContext`] (shared variables, extracted
//! values and one row from every iteration feeder). `prompt_dataset` reuses the existing
//! CSV / JSONL / NDJSON feeders: the row of the named feeder is already bound as
//! `<feeder>.<column>`, so the preset reads `prompt_column` from there.
//!
//! Unlike a hand-written `sse.json` template, the prompt text is inserted as a JSON *value*
//! (via `serde_json`), so dataset rows containing quotes, newlines or backslashes always yield
//! a valid provider request body.

use bytes::Bytes;
use serde_json::{Map, Value};

use super::template::{CompiledTemplate, TemplateContext, TemplateError};
use crate::config::{LlmProfile, LlmRequestConfig, LlmToolConfig};
use crate::protocols::llm_request::{LlmMessage, LlmRequestParts, build_request_body};

/// Where the user prompt of an iteration comes from.
#[derive(Debug, Clone)]
enum PromptSource {
    /// `sse.llm.prompt` template.
    Template(CompiledTemplate),
    /// `sse.llm.prompt_dataset` + `prompt_column`, looked up as `<feeder>.<column>`.
    Dataset {
        feeder: String,
        column: String,
        key: String,
    },
}

/// Compiled `sse.llm` request preset.
#[derive(Debug, Clone)]
pub struct CompiledLlmPrompt {
    profile: LlmProfile,
    model: Option<CompiledTemplate>,
    system: Option<CompiledTemplate>,
    prompt: PromptSource,
    max_tokens: Option<u64>,
    temperature: Option<f64>,
    tools: Vec<LlmToolConfig>,
    extra_body: Option<Map<String, Value>>,
}

/// Field (relative to `sse/llm`) and error of a template that failed to compile.
#[derive(Debug, PartialEq, Eq)]
pub struct LlmPromptCompileError {
    pub field: &'static str,
    pub source: TemplateError,
}

/// One rendered request.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedLlmPrompt {
    /// Provider request body (JSON).
    pub body: Value,
    /// Rendered model, when the profile sends one.
    pub model: Option<String>,
    pub system: Option<String>,
    /// The user prompt of this iteration.
    pub prompt: String,
}

impl RenderedLlmPrompt {
    /// Serialized request body.
    #[must_use]
    pub fn body_bytes(&self) -> Bytes {
        Bytes::from(serde_json::to_vec(&self.body).unwrap_or_default())
    }
}

impl CompiledLlmPrompt {
    /// Compile `cfg` for `profile`. Semantic validation (`config::lifecycle`) has already run.
    pub fn compile(
        profile: LlmProfile,
        cfg: &LlmRequestConfig,
    ) -> Result<Self, LlmPromptCompileError> {
        let tmpl = |field: &'static str, raw: &Option<String>| {
            raw.as_deref()
                .map(CompiledTemplate::compile)
                .transpose()
                .map_err(|source| LlmPromptCompileError { field, source })
        };
        let prompt = match (&cfg.prompt, &cfg.prompt_dataset) {
            (_, Some(feeder)) => {
                let column = cfg.prompt_column().to_string();
                PromptSource::Dataset {
                    key: format!("{feeder}.{column}"),
                    feeder: feeder.clone(),
                    column,
                }
            }
            (Some(p), None) => {
                PromptSource::Template(CompiledTemplate::compile(p).map_err(|source| {
                    LlmPromptCompileError {
                        field: "prompt",
                        source,
                    }
                })?)
            }
            (None, None) => {
                PromptSource::Template(CompiledTemplate::compile("").map_err(|source| {
                    LlmPromptCompileError {
                        field: "prompt",
                        source,
                    }
                })?)
            }
        };
        Ok(Self {
            profile,
            model: tmpl("model", &cfg.model)?,
            system: tmpl("system_prompt", &cfg.system_prompt)?,
            prompt,
            max_tokens: cfg.max_tokens,
            temperature: cfg.temperature,
            tools: cfg.tools.clone(),
            extra_body: cfg.extra_body.clone(),
        })
    }

    #[must_use]
    pub const fn profile(&self) -> LlmProfile {
        self.profile
    }

    /// Configured output cap (`sse.llm.max_tokens`).
    #[must_use]
    pub const fn max_tokens(&self) -> Option<u64> {
        self.max_tokens
    }

    #[must_use]
    pub fn tools(&self) -> &[LlmToolConfig] {
        &self.tools
    }

    /// `(feeder, column)` when the prompt comes from `prompt_dataset`.
    #[must_use]
    pub fn dataset(&self) -> Option<(&str, &str)> {
        match &self.prompt {
            PromptSource::Dataset { feeder, column, .. } => Some((feeder, column)),
            PromptSource::Template(_) => None,
        }
    }

    /// Render the request for one iteration. Fails with [`TemplateError::MissingVariable`] when
    /// a referenced variable or the dataset column is absent from `ctx`.
    pub fn render(&self, ctx: &TemplateContext) -> Result<RenderedLlmPrompt, TemplateError> {
        let render =
            |t: &Option<CompiledTemplate>| t.as_ref().map(|t| t.render(|k| ctx.get(k))).transpose();
        let model = render(&self.model)?;
        let system = render(&self.system)?;
        let prompt = match &self.prompt {
            PromptSource::Template(t) => t.render(|k| ctx.get(k))?,
            PromptSource::Dataset { key, .. } => ctx
                .get(key)
                .ok_or_else(|| TemplateError::MissingVariable { name: key.clone() })?
                .to_string(),
        };
        let messages = [LlmMessage::User(prompt.clone())];
        let body = build_request_body(
            self.profile,
            &LlmRequestParts {
                model: model.as_deref(),
                system: system.as_deref(),
                messages: &messages,
                max_tokens: self.max_tokens,
                temperature: self.temperature,
                tools: &self.tools,
                extra_body: self.extra_body.as_ref(),
            },
        );
        Ok(RenderedLlmPrompt {
            body,
            model,
            system,
            prompt,
        })
    }
}

#[cfg(test)]
#[path = "llm_prompt_tests.rs"]
mod tests;
