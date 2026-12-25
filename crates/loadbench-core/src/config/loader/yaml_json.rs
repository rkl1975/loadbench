//! YAML 1.2 file reading and single-pass `saphyr` to JSON + source-span conversion.

use std::collections::HashMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml};
use serde_json::Value;

use super::types::{ConfigError, MAX_YAML_BYTES, MAX_YAML_DEPTH, MAX_YAML_NODES, SourceSpan};
use crate::util::yaml::{YamlJsonError, YamlJsonOptions, marked_to_json};

pub(super) fn read_spec_file(path: &Path) -> Result<String, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_YAML_BYTES as u64 {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
        });
    }
    std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })
}

pub(super) fn parse_yaml_document(
    yaml: &str,
) -> Result<(Value, HashMap<String, SourceSpan>), ConfigError> {
    if yaml.len() > MAX_YAML_BYTES {
        return Err(ConfigError::InputTooLarge {
            max_bytes: MAX_YAML_BYTES,
            actual_bytes: yaml.len(),
        });
    }

    let docs =
        MarkedYaml::load_from_str(yaml).map_err(|e| ConfigError::YamlParse(e.to_string()))?;
    if docs.len() != 1 {
        return Err(ConfigError::DocumentCount(docs.len()));
    }

    let mut spans = HashMap::new();
    const YAML_OPTS: YamlJsonOptions = YamlJsonOptions {
        reject_duplicate_keys: true,
        allow_non_string_keys: true,
        allow_representation: true,
        max_depth: MAX_YAML_DEPTH,
        max_nodes: Some(MAX_YAML_NODES),
    };
    let value = marked_to_json(
        &docs[0],
        &YAML_OPTS,
        Some(&mut |ptr, line, col| {
            spans.insert(ptr.to_string(), SourceSpan { line, col });
        }),
    )
    .map_err(|err| match err {
        YamlJsonError::Parse(msg) => ConfigError::YamlParse(msg),
        YamlJsonError::DocumentCount(n) => ConfigError::DocumentCount(n),
        YamlJsonError::MaxDepthExceeded => ConfigError::MaxDepthExceeded {
            max_depth: MAX_YAML_DEPTH,
        },
        YamlJsonError::MaxNodesExceeded => ConfigError::MaxNodesExceeded {
            max_nodes: MAX_YAML_NODES,
        },
        YamlJsonError::Unsupported { line, col, detail } => ConfigError::UnsupportedYaml {
            span: SourceSpan { line, col },
            detail,
        },
    })?;

    Ok((value, spans))
}
