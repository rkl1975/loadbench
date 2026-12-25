//! Serde deserialization schema for Postman v2.1 collections.

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub(super) struct PostmanCollection {
    #[serde(default)]
    pub(super) info: Option<PostmanInfo>,
    #[serde(default)]
    pub(super) item: Vec<PostmanItem>,
    #[serde(default)]
    pub(super) auth: Option<PostmanAuth>,
    #[serde(default)]
    pub(super) variable: Vec<PostmanVariable>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanInfo {
    #[serde(default)]
    pub(super) name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanVariable {
    #[serde(default)]
    pub(super) key: String,
    #[serde(default)]
    pub(super) value: Option<Value>,
    #[serde(default)]
    pub(super) disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanItem {
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) item: Vec<PostmanItem>,
    #[serde(default)]
    pub(super) request: Option<PostmanRequest>,
    #[serde(default)]
    pub(super) auth: Option<PostmanAuth>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanRequest {
    #[serde(default = "default_method")]
    pub(super) method: String,
    #[serde(default)]
    pub(super) url: Option<PostmanUrl>,
    #[serde(default)]
    pub(super) header: Vec<PostmanHeader>,
    #[serde(default)]
    pub(super) body: Option<PostmanBody>,
    #[serde(default)]
    pub(super) auth: Option<PostmanAuth>,
}

fn default_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum PostmanUrl {
    Raw(String),
    Object(PostmanUrlObject),
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanUrlObject {
    #[serde(default)]
    pub(super) raw: Option<String>,
    #[serde(default)]
    pub(super) protocol: Option<String>,
    #[serde(default)]
    pub(super) host: Option<PostmanStringOrList>,
    #[serde(default)]
    pub(super) port: Option<String>,
    #[serde(default)]
    pub(super) path: Option<PostmanStringOrList>,
    #[serde(default)]
    pub(super) query: Vec<PostmanQueryParam>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum PostmanStringOrList {
    Single(String),
    List(Vec<String>),
}

impl PostmanStringOrList {
    pub(super) fn join_with(&self, sep: &str) -> String {
        match self {
            Self::Single(s) => s.clone(),
            Self::List(parts) => parts.join(sep),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanQueryParam {
    #[serde(default)]
    pub(super) key: String,
    #[serde(default)]
    pub(super) value: Option<String>,
    #[serde(default)]
    pub(super) disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanHeader {
    #[serde(default)]
    pub(super) key: String,
    #[serde(default)]
    pub(super) value: String,
    #[serde(default)]
    pub(super) disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanBody {
    #[serde(default)]
    pub(super) mode: Option<String>,
    #[serde(default)]
    pub(super) raw: Option<String>,
    #[serde(default)]
    pub(super) graphql: Option<PostmanGraphQl>,
    #[serde(default)]
    pub(super) urlencoded: Vec<PostmanKeyValue>,
    #[serde(default)]
    pub(super) options: Option<PostmanBodyOptions>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanBodyOptions {
    #[serde(default)]
    pub(super) raw: Option<PostmanRawOptions>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanRawOptions {
    #[serde(default)]
    pub(super) language: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PostmanGraphQl {
    #[serde(default)]
    pub(super) query: Option<String>,
    #[serde(default)]
    pub(super) variables: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub(super) struct PostmanAuth {
    #[serde(rename = "type")]
    pub(super) auth_type: String,
    #[serde(default)]
    pub(super) apikey: Vec<PostmanKeyValue>,
}

#[derive(Debug, Deserialize, Clone)]
pub(super) struct PostmanKeyValue {
    #[serde(default)]
    pub(super) key: String,
    #[serde(default)]
    pub(super) value: Option<Value>,
    #[serde(default)]
    pub(super) disabled: Option<bool>,
}
