//! CSV/JSONL byte-slice parsers and `FeederRow` construction.

use std::collections::BTreeMap;
use std::path::Path;

use super::types::{FeederError, FeederRow};

pub(crate) fn parse_csv_row_bytes(
    path: &Path,
    headers: &[String],
    bytes: &[u8],
) -> Result<BTreeMap<String, String>, FeederError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(bytes);
    let mut record = csv::StringRecord::new();
    if !rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        return Err(FeederError::InvalidRow {
            path: path.to_path_buf(),
            detail: "empty CSV record at indexed offset".to_string(),
        });
    }
    Ok(record_to_map(headers, &record))
}

pub(super) fn record_to_map(
    headers: &[String],
    record: &csv::StringRecord,
) -> BTreeMap<String, String> {
    headers
        .iter()
        .enumerate()
        .map(|(i, col)| {
            let val = record.get(i).unwrap_or_default().to_string();
            (col.clone(), val)
        })
        .collect()
}

pub(crate) fn parse_jsonl_line_bytes(
    path: &Path,
    line: usize,
    bytes: &[u8],
) -> Result<BTreeMap<String, String>, FeederError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|source| FeederError::Json {
            path: path.to_path_buf(),
            line,
            source,
        })?;
    let Some(obj) = value.as_object() else {
        return Err(FeederError::InvalidRow {
            path: path.to_path_buf(),
            detail: format!("JSONL line {line} must be a JSON object"),
        });
    };

    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            serde_json::Value::Null => String::new(),
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
        map.insert(k.clone(), s);
    }
    Ok(map)
}

pub(crate) fn build_feeder_row(
    row_index: u64,
    values: BTreeMap<String, String>,
    sensitive_columns: &[String],
) -> FeederRow {
    let mut sensitive_values = Vec::new();
    for col in sensitive_columns {
        if let Some(val) = values.get(col)
            && !val.is_empty()
        {
            sensitive_values.push(val.clone());
        }
    }
    FeederRow {
        row_index,
        values,
        sensitive_values,
    }
}
