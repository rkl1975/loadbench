//! Sandboxed scripting and WebAssembly hook configuration types.

use serde::{Deserialize, Deserializer, Serialize};

/// Sandboxed scripting hooks (spec-wide default or per-step override).
///
/// Each hook value is either a Rhai source (`scripting` feature) or a WASM module
/// (`wasm-hooks` feature); see [`RhaiScriptSource`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfig {
    #[serde(default)]
    pub before_request: Option<RhaiScriptSource>,
    #[serde(default)]
    pub after_response: Option<RhaiScriptSource>,
    /// Per-invocation operation cap; clamped to `1..=10_000` (default `10_000`).
    /// For WASM hooks this is the per-invocation fuel budget (1:1).
    #[serde(default)]
    pub max_operations: Option<u64>,
}

impl HooksConfig {
    /// Iterate over the configured hook values as `(field_name, source)`.
    pub fn sources(&self) -> impl Iterator<Item = (&'static str, &RhaiScriptSource)> {
        self.before_request
            .as_ref()
            .map(|s| ("before_request", s))
            .into_iter()
            .chain(self.after_response.as_ref().map(|s| ("after_response", s)))
    }

    /// Whether any hook value is a WASM module (`wasm_path` / `wasm_inline`).
    #[must_use]
    pub fn has_wasm(&self) -> bool {
        self.sources().any(|(_, s)| s.is_wasm())
    }

    /// Whether this block needs the Rhai runtime: any Rhai hook value, or no WASM value at
    /// all (a bare `hooks:` block keeps its historical `scripting` requirement).
    #[must_use]
    pub fn needs_rhai(&self) -> bool {
        self.sources().any(|(_, s)| s.is_rhai()) || !self.has_wasm()
    }
}

/// Runtime selected by a single hook value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookSourceKind {
    /// Rhai script (`script` / `path` / bare string).
    Rhai,
    /// WebAssembly module (`wasm_path` / `wasm_inline`).
    Wasm,
}

/// A single hook value: an inline Rhai script string, an external `.rhai` file, an
/// external `.wasm` module (`wasm_path`), or a base64-encoded inline `.wasm` module
/// (`wasm_inline`, at most 1 MiB decoded). Exactly one of the four fields is set; mixing
/// Rhai and WASM sources in one value is rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RhaiScriptSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Path to a `.wasm` hook module (ABI v1, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_path: Option<String>,
    /// Standard-base64 `.wasm` hook module (<= 1 MiB decoded, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_inline: Option<String>,
}

/// Shorter alias for [`RhaiScriptSource`], which also covers WASM hook values.
pub type HookSource = RhaiScriptSource;

impl RhaiScriptSource {
    /// Inline Rhai script source.
    #[must_use]
    pub fn rhai_script(script: impl Into<String>) -> Self {
        Self {
            script: Some(script.into()),
            ..Self::default()
        }
    }

    /// Whether this value references a WASM module.
    #[must_use]
    pub fn is_wasm(&self) -> bool {
        self.wasm_path.is_some() || self.wasm_inline.is_some()
    }

    /// Whether this value is a Rhai script (`script` / `path`).
    #[must_use]
    pub fn is_rhai(&self) -> bool {
        self.script.is_some() || self.path.is_some()
    }

    /// Classify this value. Hybrids (Rhai + WASM) report [`HookSourceKind::Wasm`] here but are
    /// rejected by [`check_shape`](Self::check_shape).
    #[must_use]
    pub fn kind(&self) -> HookSourceKind {
        if self.is_wasm() {
            HookSourceKind::Wasm
        } else {
            HookSourceKind::Rhai
        }
    }

    /// Validate that exactly one non-empty source field is set. Returns the offending field
    /// suffix (e.g. `"/script"`, or `""` for the whole value) and a message on failure.
    ///
    /// # Errors
    ///
    /// `(suffix, message)` describing the shape violation.
    pub fn check_shape(&self) -> Result<HookSourceKind, (&'static str, &'static str)> {
        if self.is_rhai() && self.is_wasm() {
            return Err((
                "",
                "hook value cannot mix Rhai ('script'/'path') and WASM ('wasm_path'/'wasm_inline') sources",
            ));
        }
        let fields: [(&Option<String>, &'static str, &'static str); 4] = [
            (
                &self.script,
                "/script",
                "rhai script source 'script' cannot be empty",
            ),
            (
                &self.path,
                "/path",
                "rhai script source 'path' cannot be empty",
            ),
            (
                &self.wasm_path,
                "/wasm_path",
                "wasm hook source 'wasm_path' cannot be empty",
            ),
            (
                &self.wasm_inline,
                "/wasm_inline",
                "wasm hook source 'wasm_inline' cannot be empty",
            ),
        ];
        match fields.iter().filter(|(v, _, _)| v.is_some()).count() {
            0 => {
                return Err((
                    "",
                    "hook value must specify one of 'script', 'path', 'wasm_path' or 'wasm_inline'",
                ));
            }
            1 => {}
            _ if self.is_rhai() => {
                return Err((
                    "",
                    "rhai script source cannot specify both 'script' and 'path'",
                ));
            }
            _ => {
                return Err((
                    "",
                    "wasm hook source cannot specify both 'wasm_path' and 'wasm_inline'",
                ));
            }
        }
        for (value, suffix, message) in fields {
            if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return Err((suffix, message));
            }
        }
        Ok(self.kind())
    }
}

impl<'de> Deserialize<'de> for RhaiScriptSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Detailed(DetailedHookSource),
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DetailedHookSource {
            #[serde(default)]
            script: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            wasm_path: Option<String>,
            #[serde(default)]
            wasm_inline: Option<String>,
        }

        let source = match Helper::deserialize(deserializer)? {
            Helper::Shorthand(script) => {
                if script.is_empty() {
                    return Err(serde::de::Error::custom(
                        "rhai script source string cannot be empty",
                    ));
                }
                Self::rhai_script(script)
            }
            Helper::Detailed(DetailedHookSource {
                script,
                path,
                wasm_path,
                wasm_inline,
            }) => Self {
                script,
                path,
                wasm_path,
                wasm_inline,
            },
        };
        // Deserialization rejects only structurally empty strings; whitespace-only values are
        // reported with an instance path by `validate_hooks`.
        let empty = [
            &source.script,
            &source.path,
            &source.wasm_path,
            &source.wasm_inline,
        ]
        .into_iter()
        .any(|v| v.as_deref() == Some(""));
        match source.check_shape() {
            Ok(_) => Ok(source),
            Err((suffix, _)) if !suffix.is_empty() && !empty => Ok(source),
            Err((_, message)) => Err(serde::de::Error::custom(message)),
        }
    }
}
