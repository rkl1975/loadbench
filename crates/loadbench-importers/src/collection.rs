//! Request model shared by the Insomnia and Bruno collection importers.

mod builder;
mod types;
mod url_templates;

pub(crate) use builder::build_spec;
pub(crate) use types::{Auth, Body, Request, read_capped};
pub use types::{
    CollectionImportError, CollectionImportResult, MAX_COLLECTION_BYTES, MAX_IMPORTED_STEPS,
};

#[cfg(test)]
use std::collections::BTreeSet;

#[cfg(test)]
use crate::common::ImportedBody;
#[cfg(test)]
use builder::build_body;
#[cfg(test)]
use url_templates::{convert_templates, decode_query_component, encode, split_url};

#[cfg(test)]
#[path = "collection_tests.rs"]
mod tests;
