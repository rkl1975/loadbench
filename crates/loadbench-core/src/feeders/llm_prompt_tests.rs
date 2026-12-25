use super::*;
use crate::protocols::llm_request::LlmRequestEstimate;
use serde_json::json;
use std::collections::BTreeMap;

fn cfg() -> LlmRequestConfig {
    LlmRequestConfig {
        model: Some("model-{{tier}}".into()),
        system_prompt: Some("You are {{persona}}.".into()),
        prompt_dataset: Some("prompts".into()),
        max_tokens: Some(32),
        temperature: Some(0.0),
        ..LlmRequestConfig::default()
    }
}

fn ctx_with_row(prompt: &str) -> TemplateContext {
    let mut ctx = TemplateContext::new();
    ctx.insert("tier", "small");
    ctx.insert("persona", "terse");
    let mut row = BTreeMap::new();
    row.insert("prompt".to_string(), prompt.to_string());
    ctx.insert_feeder_row("prompts", &row);
    ctx
}

#[test]
fn dataset_prompt_with_json_metacharacters_renders_valid_body() {
    let compiled = CompiledLlmPrompt::compile(LlmProfile::OpenaiChat, &cfg()).unwrap();
    assert_eq!(compiled.dataset(), Some(("prompts", "prompt")));
    let tricky = "say \"hi\"\n\\ {{not_a_var}} \u{1F600}";
    let r = compiled.render(&ctx_with_row(tricky)).unwrap();
    let reparsed: Value = serde_json::from_slice(&r.body_bytes()).unwrap();
    assert_eq!(reparsed, r.body);
    assert_eq!(r.body["model"], "model-small");
    assert_eq!(r.body["messages"][0]["content"], "You are terse.");
    assert_eq!(r.body["messages"][1]["content"], tricky);
    assert_eq!(r.body["max_tokens"], 32);
    assert_eq!(r.body["temperature"], json!(0.0));
    assert_eq!(r.prompt, tricky);
}

#[test]
fn every_built_in_profile_renders_from_the_same_preset() {
    for profile in [
        LlmProfile::OpenaiChat,
        LlmProfile::OpenaiResponses,
        LlmProfile::AnthropicMessages,
        LlmProfile::GeminiSse,
    ] {
        let mut c = cfg();
        if profile == LlmProfile::GeminiSse {
            c.model = None;
        }
        let compiled = CompiledLlmPrompt::compile(profile, &c).unwrap();
        let r = compiled.render(&ctx_with_row("abcd")).unwrap();
        let est = LlmRequestEstimate::from_value(profile, &r.body);
        // "You are terse." (14) + "abcd" (4) = 18 chars -> ceil(18 / 4) = 5 tokens.
        assert_eq!(est.prompt_chars, 18, "{profile:?}");
        assert_eq!(est.estimated_prompt_tokens, 5, "{profile:?}");
        assert_eq!(est.max_tokens, Some(32), "{profile:?}");
    }
}

#[test]
fn missing_dataset_column_or_variable_is_a_template_error() {
    let compiled = CompiledLlmPrompt::compile(LlmProfile::OpenaiChat, &cfg()).unwrap();
    let mut ctx = TemplateContext::new();
    ctx.insert("tier", "x");
    ctx.insert("persona", "y");
    assert_eq!(
        compiled.render(&ctx).unwrap_err(),
        TemplateError::MissingVariable {
            name: "prompts.prompt".into()
        }
    );
    let mut c = cfg();
    c.prompt_dataset = None;
    c.prompt = Some("{{question}}".into());
    let compiled = CompiledLlmPrompt::compile(LlmProfile::OpenaiChat, &c).unwrap();
    assert_eq!(compiled.dataset(), None);
    assert!(matches!(
        compiled.render(&ctx),
        Err(TemplateError::MissingVariable { name }) if name == "question"
    ));
}

#[test]
fn bad_template_reports_its_field() {
    let mut c = cfg();
    c.system_prompt = Some("{{ unclosed".into());
    let err = CompiledLlmPrompt::compile(LlmProfile::OpenaiChat, &c).unwrap_err();
    assert_eq!(err.field, "system_prompt");
}

#[test]
fn custom_prompt_column_is_honoured() {
    let mut c = cfg();
    c.prompt_column = Some("question text".into());
    let compiled = CompiledLlmPrompt::compile(LlmProfile::AnthropicMessages, &c).unwrap();
    let mut ctx = ctx_with_row("unused");
    let mut row = BTreeMap::new();
    row.insert("question text".to_string(), "Why?".to_string());
    ctx.insert_feeder_row("prompts", &row);
    let r = compiled.render(&ctx).unwrap();
    assert_eq!(r.body["messages"][0]["content"], "Why?");
    assert_eq!(r.body["system"], "You are terse.");
}
