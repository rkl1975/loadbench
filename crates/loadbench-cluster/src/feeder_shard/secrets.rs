use std::collections::BTreeMap;

use loadbench_core::config::{FeederConfig, ObjectStoreCredentials, Spec};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::safety::Redactor;

use crate::data_sync::DataSyncError;
use crate::pb;

/// Prefix of every `StartRunCommand.feeder_secrets` entry name.
pub const FEEDER_SECRET_PREFIX: &str = "feeders/";

const FEEDER_SECRET_INFIX: &str = "/object_store/credentials/";

/// Suffix of the entry carrying a feeder's `object_store.credentials_file` contents.
const FEEDER_CREDENTIALS_FILE_SUFFIX: &str = "/object_store/credentials_file";

/// Synthetic `credentials_file` value a worker spec carries instead of the coordinator path;
/// it only resolves inside the worker's pre-loaded feeder secret file source.
#[must_use]
pub fn feeder_credentials_file_key(feeder: &str) -> String {
    format!("loadbench-feeder-secret://{feeder}/credentials_file")
}

/// `feeders/<feeder>/object_store/credentials/<key>`: the name of one stripped credential.
#[must_use]
pub fn feeder_secret_name(feeder: &str, key: &str) -> String {
    format!("{FEEDER_SECRET_PREFIX}{feeder}{FEEDER_SECRET_INFIX}{key}")
}

fn credential_slot<'a>(
    creds: &'a mut ObjectStoreCredentials,
    key: &str,
) -> Option<&'a mut Option<String>> {
    match key {
        "access_key_id" => Some(&mut creds.access_key_id),
        "secret_access_key" => Some(&mut creds.secret_access_key),
        "session_token" => Some(&mut creds.session_token),
        "access_token" => Some(&mut creds.access_token),
        "account_key" => Some(&mut creds.account_key),
        "sas_token" => Some(&mut creds.sas_token),
        _ => None,
    }
}

/// Remove every resolved feeder `object_store.credentials` secret value
/// ([`OBJECT_STORE_SECRET_CREDENTIAL_KEYS`](loadbench_core::config::OBJECT_STORE_SECRET_CREDENTIAL_KEYS))
/// from `spec`, returning them as `is_secret` entries for `StartRunCommand.feeder_secrets`.
#[must_use]
pub fn strip_feeder_object_store_secrets(spec: &mut Spec) -> Vec<pb::SecretEntry> {
    let mut out = Vec::new();
    for (name, feeder) in &mut spec.feeders {
        let Some(creds) = feeder
            .object_store
            .as_mut()
            .and_then(|o| o.credentials.as_mut())
        else {
            continue;
        };
        for key in loadbench_core::config::OBJECT_STORE_SECRET_CREDENTIAL_KEYS {
            let Some(slot) = credential_slot(creds, key) else {
                continue;
            };
            if let Some(value) = slot.take() {
                out.push(pb::SecretEntry {
                    name: feeder_secret_name(name, key),
                    value,
                    is_secret: true,
                });
            }
        }
    }
    out
}

/// Coordinator side (S3-6): read every feeder `object_store.credentials_file` through
/// `secret_files`, replace the path in `spec` with [`feeder_credentials_file_key`], and return
/// the contents as `is_secret` entries for `StartRunCommand.feeder_secrets`, so workers never
/// read their own filesystem and the contents are tainted on every worker.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] naming the feeder when the file cannot be read or is not
/// UTF-8. Messages never contain file contents.
pub fn strip_feeder_credentials_files(
    spec: &mut Spec,
    secret_files: &loadbench_core::engine::secret_files::SecretFileSource,
) -> Result<Vec<pb::SecretEntry>, DataSyncError> {
    let mut out = Vec::new();
    for (name, feeder) in &mut spec.feeders {
        let Some(os) = feeder.object_store.as_mut() else {
            continue;
        };
        let Some(path) = os.credentials_file.as_deref() else {
            continue;
        };
        let bytes = secret_files.read(path).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file could not be read by the coordinator: {e}"
            ))
        })?;
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| {
                DataSyncError::InvalidConfig(format!(
                    "feeder '{name}' object_store.credentials_file is not UTF-8"
                ))
            })?
            .to_string();
        os.credentials_file = Some(feeder_credentials_file_key(name));
        out.push(pb::SecretEntry {
            name: format!("{FEEDER_SECRET_PREFIX}{name}{FEEDER_CREDENTIALS_FILE_SUFFIX}"),
            value,
            is_secret: true,
        });
    }
    Ok(out)
}

/// Worker side: re-inject `StartRunCommand.feeder_secrets` into `spec` and taint every value in
/// `redactor` (so later errors / logs never echo them).
///
/// Returns the pre-loaded `credentials_file` contents keyed by [`feeder_credentials_file_key`],
/// for a feeder-only `SecretFileSource::preloaded` (S3-6).
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] for a malformed entry name, an unknown feeder, a feeder
/// without an `object_store` block, or an unknown credential key. Messages never contain values.
pub fn inject_feeder_object_store_secrets(
    spec: &mut Spec,
    entries: &[pb::SecretEntry],
    redactor: &Redactor,
) -> Result<BTreeMap<String, Vec<u8>>, DataSyncError> {
    for entry in entries {
        if !entry.value.is_empty() {
            redactor.add_global_secret(&entry.value);
            let trimmed = entry.value.trim();
            if !trimmed.is_empty() && trimmed != entry.value {
                redactor.add_global_secret(trimmed);
            }
        }
    }
    let mut files = BTreeMap::new();
    for entry in entries {
        if let Some(feeder) = entry
            .name
            .strip_prefix(FEEDER_SECRET_PREFIX)
            .and_then(|rest| rest.strip_suffix(FEEDER_CREDENTIALS_FILE_SUFFIX))
        {
            let os = spec
                .feeders
                .get_mut(feeder)
                .and_then(|f| f.object_store.as_mut())
                .ok_or_else(|| {
                    DataSyncError::InvalidConfig(format!(
                        "feeder secret targets feeder '{feeder}' without an object_store block"
                    ))
                })?;
            let key = feeder_credentials_file_key(feeder);
            os.credentials_file = Some(key.clone());
            files.insert(key, entry.value.clone().into_bytes());
            continue;
        }
        let (feeder, key) = entry
            .name
            .strip_prefix(FEEDER_SECRET_PREFIX)
            .and_then(|rest| rest.rsplit_once(FEEDER_SECRET_INFIX))
            .ok_or_else(|| {
                DataSyncError::InvalidConfig(format!(
                    "malformed feeder secret name '{}'",
                    entry.name
                ))
            })?;
        let creds = spec
            .feeders
            .get_mut(feeder)
            .and_then(|f| f.object_store.as_mut())
            .ok_or_else(|| {
                DataSyncError::InvalidConfig(format!(
                    "feeder secret targets feeder '{feeder}' without an object_store block"
                ))
            })?
            .credentials
            .get_or_insert_with(ObjectStoreCredentials::default);
        let slot = credential_slot(creds, key).ok_or_else(|| {
            DataSyncError::InvalidConfig(format!(
                "feeder secret for '{feeder}' names unknown credential key '{key}'"
            ))
        })?;
        *slot = Some(entry.value.clone());
    }
    Ok(files)
}

/// Preload every feeder `object_store.credentials_file` from `secret_files` into an atomic
/// in-memory [`SecretFileSource::preloaded`] snapshot (`M5`).
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] naming the feeder if a `credentials_file` cannot be read
/// or is not valid UTF-8.
pub fn preload_feeder_credentials_files(
    spec: &Spec,
    secret_files: &SecretFileSource,
) -> Result<SecretFileSource, DataSyncError> {
    let mut preloaded = BTreeMap::new();
    for (name, cfg) in &spec.feeders {
        let Some(path) = cfg
            .object_store
            .as_ref()
            .and_then(|o| o.credentials_file.as_deref())
        else {
            continue;
        };
        if preloaded.contains_key(path) {
            continue;
        }
        let bytes = secret_files.read(path).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file could not be read by the coordinator: {e}"
            ))
        })?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file is not UTF-8"
            )));
        }
        preloaded.insert(path.to_string(), bytes.to_vec());
    }
    Ok(SecretFileSource::preloaded(preloaded))
}

/// Register inline `object_store.credentials` and `object_store.credentials_file` contents
/// for every feeder in `spec` (all modes) with `redactor` (`M5`).
pub fn taint_all_feeder_credentials(
    spec: &Spec,
    secret_files: &SecretFileSource,
    redactor: &Redactor,
) {
    for cfg in spec.feeders.values() {
        taint_feeder_credentials(cfg, secret_files, redactor);
    }
}

fn taint_feeder_credentials(
    cfg: &FeederConfig,
    secret_files: &SecretFileSource,
    redactor: &Redactor,
) {
    let Some(os) = cfg.object_store.as_ref() else {
        return;
    };
    if let Some(creds) = os.credentials.as_ref() {
        for value in [
            &creds.access_key_id,
            &creds.secret_access_key,
            &creds.session_token,
            &creds.access_token,
            &creds.account_key,
            &creds.sas_token,
        ]
        .into_iter()
        .flatten()
        {
            if !value.is_empty() {
                redactor.add_global_secret(value);
            }
        }
    }
    if let Some(path) = os.credentials_file.as_deref()
        && let Ok(bytes) = secret_files.read(path)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && !text.is_empty()
    {
        redactor.add_global_secret(text);
        let trimmed = text.trim();
        if !trimmed.is_empty() && trimmed != text {
            redactor.add_global_secret(trimmed);
        }
    }
}
