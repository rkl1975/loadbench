//! Pre-compiled `{{var}}` template compiler and built-in data generators.

use rand::{Rng, RngExt};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

/// Errors produced while compiling or rendering a `{{...}}` template.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TemplateError {
    #[error("unclosed template placeholder starting at byte offset {offset}")]
    UnclosedPlaceholder { offset: usize },
    #[error("empty template placeholder at byte offset {offset}")]
    EmptyPlaceholder { offset: usize },
    #[error("unknown template generator '{name}'")]
    UnknownGenerator { name: String },
    #[error("invalid arguments for generator '{generator}': {detail}")]
    InvalidGeneratorArgs { generator: String, detail: String },
    #[error("missing template variable '{name}'")]
    MissingVariable { name: String },
}

/// Built-in dynamic generators supported inside `{{...}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Generator {
    /// Random UUID v4 (`uuid()`).
    Uuid,
    /// Random safe email address (`email()`).
    Email,
    /// Uniform random integer in `[min, max]` inclusive (`int(min, max)`).
    Int { min: i64, max: i64 },
    /// Current Unix epoch timestamp in seconds (`timestamp()`).
    Timestamp,
    /// Uniform random selection from a non-empty list (`choice(["a", "b"])`).
    Choice(Vec<String>),
}

/// A single pre-compiled segment of a template string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSegment {
    Literal(String),
    Variable(String),
    Generator(Generator),
}

/// Pre-compiled `{{var}}` / `{{generator(...)}}` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTemplate {
    segments: Vec<TemplateSegment>,
}

impl CompiledTemplate {
    /// Compile a template string once into [`TemplateSegment`]s.
    pub fn compile(input: &str) -> Result<Self, TemplateError> {
        let mut segments = Vec::new();
        let mut cursor = 0;

        while let Some(rel_start) = input[cursor..].find("{{") {
            let start = cursor + rel_start;
            if start > cursor {
                segments.push(TemplateSegment::Literal(input[cursor..start].to_string()));
            }

            let expr_start = start + 2;
            let Some(rel_end) = input[expr_start..].find("}}") else {
                return Err(TemplateError::UnclosedPlaceholder { offset: start });
            };
            let end = expr_start + rel_end;
            let expr = input[expr_start..end].trim();
            if expr.is_empty() {
                return Err(TemplateError::EmptyPlaceholder { offset: start });
            }

            segments.push(parse_placeholder(expr)?);
            cursor = end + 2;
        }

        if cursor < input.len() {
            segments.push(TemplateSegment::Literal(input[cursor..].to_string()));
        }

        Ok(Self { segments })
    }

    /// Returns `true` when the template contains only literal text.
    #[cfg(test)]
    pub(crate) fn is_static(&self) -> bool {
        self.segments
            .iter()
            .all(|seg| matches!(seg, TemplateSegment::Literal(_)))
    }

    /// Returns the pre-compiled segments.
    pub fn segments(&self) -> &[TemplateSegment] {
        &self.segments
    }

    /// Returns all variable names referenced by `{{var}}` segments.
    #[cfg(test)]
    pub(crate) fn referenced_variables(&self) -> Vec<&str> {
        self.segments
            .iter()
            .filter_map(|seg| match seg {
                TemplateSegment::Variable(name) => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Render the template using a variable lookup closure and thread-local RNG.
    pub fn render<'a, F>(&self, lookup: F) -> Result<String, TemplateError>
    where
        F: Fn(&str) -> Option<&'a str>,
    {
        let mut rng = rand::rng();
        self.render_with_rng(lookup, &mut rng)
    }

    /// Render the template using a variable lookup closure and caller-supplied RNG.
    pub fn render_with_rng<'a, F, R>(&self, lookup: F, rng: &mut R) -> Result<String, TemplateError>
    where
        F: Fn(&str) -> Option<&'a str>,
        R: Rng + ?Sized,
    {
        let mut out = String::new();
        for seg in &self.segments {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Variable(name) => {
                    let val = lookup(name)
                        .ok_or_else(|| TemplateError::MissingVariable { name: name.clone() })?;
                    out.push_str(val);
                }
                TemplateSegment::Generator(generator) => match generator {
                    Generator::Uuid => out.push_str(&Uuid::new_v4().to_string()),
                    Generator::Email => out.push_str(&generate_safe_email(rng)),
                    Generator::Int { min, max } => {
                        let val = rng.random_range(*min..=*max);
                        out.push_str(&val.to_string());
                    }
                    Generator::Timestamp => {
                        let secs = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        out.push_str(&secs.to_string());
                    }
                    Generator::Choice(options) => {
                        let idx = rng.random_range(0..options.len());
                        out.push_str(&options[idx]);
                    }
                },
            }
        }
        Ok(out)
    }
}

/// Convenience variable context supporting flat keys (`"token"`) and scoped keys (`"users.email"`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TemplateContext {
    vars: BTreeMap<String, String>,
}

impl TemplateContext {
    /// Create an empty template context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a single variable binding.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(key.into(), value.into());
    }

    /// Insert all columns of a named feeder row as `<feeder>.<column>`.
    pub fn insert_feeder_row(&mut self, feeder_name: &str, row: &BTreeMap<String, String>) {
        for (col, val) in row {
            self.vars
                .insert(format!("{feeder_name}.{col}"), val.clone());
        }
    }

    /// Look up a variable by key.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Iterate over all `(key, value)` bindings in deterministic key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

const SAFE_EMAIL_DOMAINS: [&str; 3] = ["example.com", "example.org", "example.net"];

fn generate_safe_email<R: Rng + ?Sized>(rng: &mut R) -> String {
    let id: u64 = rng.random();
    let domain = SAFE_EMAIL_DOMAINS[rng.random_range(0..SAFE_EMAIL_DOMAINS.len())];
    format!("user-{id:016x}@{domain}")
}

fn parse_placeholder(expr: &str) -> Result<TemplateSegment, TemplateError> {
    let Some(open_paren) = expr.find('(') else {
        return Ok(TemplateSegment::Variable(expr.to_string()));
    };

    if !expr.ends_with(')') {
        return Err(TemplateError::InvalidGeneratorArgs {
            generator: expr.to_string(),
            detail: "expected closing ')'".to_string(),
        });
    }

    let name = expr[..open_paren].trim();
    let args = expr[open_paren + 1..expr.len() - 1].trim();

    match name {
        "uuid" => {
            if !args.is_empty() {
                return Err(TemplateError::InvalidGeneratorArgs {
                    generator: "uuid".to_string(),
                    detail: "uuid() takes no arguments".to_string(),
                });
            }
            Ok(TemplateSegment::Generator(Generator::Uuid))
        }
        "email" => {
            if !args.is_empty() {
                return Err(TemplateError::InvalidGeneratorArgs {
                    generator: "email".to_string(),
                    detail: "email() takes no arguments".to_string(),
                });
            }
            Ok(TemplateSegment::Generator(Generator::Email))
        }
        "timestamp" => {
            if !args.is_empty() {
                return Err(TemplateError::InvalidGeneratorArgs {
                    generator: "timestamp".to_string(),
                    detail: "timestamp() takes no arguments".to_string(),
                });
            }
            Ok(TemplateSegment::Generator(Generator::Timestamp))
        }
        "int" => parse_int_generator(args),
        "choice" => parse_choice_generator(args),
        other => Err(TemplateError::UnknownGenerator {
            name: other.to_string(),
        }),
    }
}

fn parse_int_generator(args: &str) -> Result<TemplateSegment, TemplateError> {
    let parts: Vec<&str> = args.split(',').map(str::trim).collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(TemplateError::InvalidGeneratorArgs {
            generator: "int".to_string(),
            detail: "expected int(min, max)".to_string(),
        });
    }
    let min = parts[0]
        .parse::<i64>()
        .map_err(|e| TemplateError::InvalidGeneratorArgs {
            generator: "int".to_string(),
            detail: format!("invalid min '{}': {e}", parts[0]),
        })?;
    let max = parts[1]
        .parse::<i64>()
        .map_err(|e| TemplateError::InvalidGeneratorArgs {
            generator: "int".to_string(),
            detail: format!("invalid max '{}': {e}", parts[1]),
        })?;
    if min > max {
        return Err(TemplateError::InvalidGeneratorArgs {
            generator: "int".to_string(),
            detail: format!("min ({min}) must be <= max ({max})"),
        });
    }
    Ok(TemplateSegment::Generator(Generator::Int { min, max }))
}

fn parse_choice_generator(args: &str) -> Result<TemplateSegment, TemplateError> {
    let inner = args
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
        .ok_or_else(|| TemplateError::InvalidGeneratorArgs {
            generator: "choice".to_string(),
            detail: "expected choice([...])".to_string(),
        })?;

    if inner.is_empty() {
        return Err(TemplateError::InvalidGeneratorArgs {
            generator: "choice".to_string(),
            detail: "choice([...]) requires at least one item".to_string(),
        });
    }

    let items = split_choice_items(inner)?;
    if items.is_empty() {
        return Err(TemplateError::InvalidGeneratorArgs {
            generator: "choice".to_string(),
            detail: "choice([...]) requires at least one item".to_string(),
        });
    }

    Ok(TemplateSegment::Generator(Generator::Choice(items)))
}

fn split_choice_items(inner: &str) -> Result<Vec<String>, TemplateError> {
    let mut items = Vec::new();
    let mut chars = inner.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() || ch == ',' {
            chars.next();
            continue;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            chars.next();
            let mut val = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(escaped) = chars.next() {
                        val.push(escaped);
                    }
                } else if c == quote {
                    closed = true;
                    break;
                } else {
                    val.push(c);
                }
            }
            if !closed {
                return Err(TemplateError::InvalidGeneratorArgs {
                    generator: "choice".to_string(),
                    detail: "unterminated quoted item in choice([...])".to_string(),
                });
            }
            items.push(val);
        } else {
            let mut val = String::new();
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                val.push(c);
                chars.next();
            }
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                items.push(trimmed.to_string());
            }
        }
    }

    Ok(items)
}
