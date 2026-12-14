//! Pure-Rust SSRF-pinned `object_store` / HTTP Range GET feeder, `.idx` sidecar
//! index builder/reader, and bounded hot-row LRU cache.
//!
//! All remote HTTP/HTTPS requests route through [`TransportPool`] with [`SsrfPolicy`]
//! enforcement (`hyper` + `tokio-rustls` `ring`, zero `reqwest` / banned C deps).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, LOCATION, RANGE};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use rand::RngExt;
use tokio::sync::{Mutex, mpsc};
use url::Url;

use super::ObjectStoreAuthOptions;
use super::object_store_auth::{StoreAuth, build_store_auth, resolve_object_store_uri, store_dns};
use super::shard::{FeederShard, ShardPick, ShardRuntime};
use super::{
    Feeder, FeederBackend, FeederError, FeederFormat, FeederOptions, FeederOutcome, FeederRow,
    MAX_EXACT_ZIPF_CDF, STREAM_OPEN, StreamFeeder, build_feeder_row, build_zipf_cdf,
    exhausted_outcome, parse_csv_row_bytes, parse_jsonl_line_bytes, sample_zipf,
};
use crate::config::types::{FeederObjectStoreConfig, ObjectStoreScheme};
use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{
    PoolMode, RedirectHop, RequestBody, ShutdownController, TransportConfig, TransportError,
    TransportPool, TransportRequest, TransportResponse, prepare_redirect_hop,
};

const SIDE_CAR_MAGIC: &[u8; 8] = b"LBIDX01\0";
const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_CACHE_CAPACITY: usize = 4096;

pub use super::is_remote_uri;

/// Build the default `<uri>.idx` sidecar URI by inserting `.idx` before any `?query` or `#fragment`.
#[must_use]
pub fn default_remote_sidecar_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    let split_at = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let (base, suffix) = trimmed.split_at(split_at);
    format!("{base}.idx{suffix}")
}

/// Validate that a remote object URI is not compressed (`.gz`/`.zst`) and has a
/// supported feeder format (`.csv`, `.jsonl`, `.ndjson`).
pub fn validate_remote_format(
    uri: &str,
    explicit_format: Option<FeederFormat>,
) -> Result<FeederFormat, FeederError> {
    let clean = uri.split(['?', '#']).next().unwrap_or(uri).trim();
    let lower = clean.to_ascii_lowercase();
    if lower.ends_with(".gz")
        || lower.ends_with(".gzip")
        || lower.ends_with(".zst")
        || lower.ends_with(".zstd")
    {
        return Err(FeederError::UnsupportedCompressedRange {
            path: PathBuf::from(uri),
        });
    }
    match explicit_format {
        Some(fmt) => Ok(fmt),
        None => FeederFormat::from_path(Path::new(clean)),
    }
}

/// Resolve `http://`, `https://`, `s3://`, `gs://`, or `az://` into an HTTP(S) [`Uri`].
pub fn resolve_object_uri(raw: &str) -> Result<Uri, FeederError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let http_url = if lower.starts_with("http://") || lower.starts_with("https://") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed
        .strip_prefix("s3://")
        .or_else(|| trimmed.strip_prefix("S3://"))
    {
        let (bucket, key) = rest.split_once('/').ok_or_else(|| {
            FeederError::InvalidConfig(format!(
                "invalid s3:// URI '{raw}' (expected s3://bucket/key)"
            ))
        })?;
        if bucket.is_empty() || key.is_empty() {
            return Err(FeederError::InvalidConfig(format!(
                "invalid s3:// URI '{raw}' (expected s3://bucket/key)"
            )));
        }
        format!("https://{bucket}.s3.amazonaws.com/{key}")
    } else if let Some(rest) = trimmed
        .strip_prefix("gs://")
        .or_else(|| trimmed.strip_prefix("GS://"))
    {
        let (bucket, key) = rest.split_once('/').ok_or_else(|| {
            FeederError::InvalidConfig(format!(
                "invalid gs:// URI '{raw}' (expected gs://bucket/key)"
            ))
        })?;
        if bucket.is_empty() || key.is_empty() {
            return Err(FeederError::InvalidConfig(format!(
                "invalid gs:// URI '{raw}' (expected gs://bucket/key)"
            )));
        }
        format!("https://storage.googleapis.com/{bucket}/{key}")
    } else if let Some(rest) = trimmed
        .strip_prefix("az://")
        .or_else(|| trimmed.strip_prefix("AZ://"))
    {
        let parts: Vec<&str> = rest.splitn(3, '/').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(FeederError::InvalidConfig(format!(
                "invalid az:// URI '{raw}' (expected az://account/container/blob)"
            )));
        }
        format!(
            "https://{}.blob.core.windows.net/{}/{}",
            parts[0], parts[1], parts[2]
        )
    } else {
        return Err(FeederError::InvalidConfig(format!(
            "unsupported remote object URI scheme in '{raw}'"
        )));
    };

    http_url
        .parse::<Uri>()
        .map_err(|err| FeederError::InvalidConfig(format!("invalid URI '{raw}': {err}")))
}

/// Pure-Rust HTTP Range client backed by `loadbench-core`'s SSRF-pinned [`TransportPool`].
///
/// With an `object_store` block, requests are authenticated (S3 SigV4, GCS bearer token,
/// Azure Shared Key / SAS); see [`super::object_store_auth`].
#[derive(Clone)]
pub struct HttpRangeStore {
    raw_uri: String,
    uri: Uri,
    pool: Arc<TransportPool>,
    ssrf_policy: SsrfPolicy,
    auth: StoreAuth,
    object_store: Option<Arc<FeederObjectStoreConfig>>,
    redactor: Redactor,
}

impl std::fmt::Debug for HttpRangeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRangeStore")
            .field("raw_uri", &self.raw_uri)
            .field("uri", &self.redactor.scrub_url(&self.uri.to_string()))
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl HttpRangeStore {
    /// Construct a new anonymous [`HttpRangeStore`] for `raw_uri` enforcing `ssrf_policy`.
    pub fn new(raw_uri: impl Into<String>, ssrf_policy: SsrfPolicy) -> Result<Self, FeederError> {
        Self::with_object_store(
            raw_uri,
            ssrf_policy,
            None,
            &ObjectStoreAuthOptions::default(),
        )
    }

    /// Construct a store for `raw_uri`, authenticated per `object_store` when present
    /// (`None` = anonymous, pre-M9 behaviour).
    ///
    /// Static credentials are resolved immediately; network credentials (IMDS, STS, GCP
    /// token endpoint) are fetched lazily on the first request.
    ///
    /// # Errors
    /// [`FeederError::InvalidConfig`] for invalid URIs / `object_store` blocks,
    /// [`FeederError::Ssrf`] when the (endpoint) URL is blocked by `ssrf_policy`, or
    /// [`FeederError::ObjectStore`] when credentials cannot be loaded.
    pub fn with_object_store(
        raw_uri: impl Into<String>,
        ssrf_policy: SsrfPolicy,
        object_store: Option<&FeederObjectStoreConfig>,
        options: &ObjectStoreAuthOptions,
    ) -> Result<Self, FeederError> {
        let raw_uri = raw_uri.into();
        let redactor = options.redactor.clone().unwrap_or_default();
        let dns = store_dns(options)?;
        let mut config = TransportConfig {
            pool_mode: PoolMode::Pooled {
                h2_connections_per_host: 4,
            },
            ..TransportConfig::default()
        };
        config.tls.custom_ca_pem = options.custom_ca_pem.clone();
        let mut pool = TransportPool::new(config, Arc::clone(&dns), ShutdownController::new())?
            .with_ssrf_policy(ssrf_policy.clone());

        let (uri, auth) = match object_store {
            None => (resolve_object_uri(&raw_uri)?, StoreAuth::Anonymous),
            Some(cfg) => {
                cfg.validate_for_path(&raw_uri, false)
                    .map_err(|(field, msg)| {
                        FeederError::InvalidConfig(format!("object_store{field}: {msg}"))
                    })?;
                let scheme = ObjectStoreScheme::from_path(&raw_uri).ok_or_else(|| {
                    FeederError::InvalidConfig(
                        "object_store is only valid for s3://, gs:// and az:// feeder paths"
                            .to_string(),
                    )
                })?;
                let uri = resolve_object_store_uri(&raw_uri, cfg)?;
                let url = Url::parse(&uri.to_string()).map_err(|e| {
                    FeederError::InvalidConfig(format!("invalid object-store URL: {e}"))
                })?;
                ssrf_policy.validate_url_pre_dns(&url)?;
                let auth = build_store_auth(
                    scheme,
                    cfg,
                    &raw_uri,
                    &ssrf_policy,
                    options,
                    &redactor,
                    &dns,
                )?;
                if let StoreAuth::SigV4(signer) = &auth {
                    pool.set_request_signer(Arc::clone(signer));
                }
                (uri, auth)
            }
        };

        Ok(Self {
            raw_uri,
            uri,
            pool: Arc::new(pool),
            ssrf_policy,
            auth,
            object_store: object_store.map(|c| Arc::new(c.clone())),
            redactor,
        })
    }

    /// A store for a sibling object (e.g. the `<path>.idx` sidecar) that shares this store's
    /// pool and credentials when it uses the same scheme (and, for `az://`, the same account);
    /// otherwise an anonymous store with the same SSRF policy.
    ///
    /// # Errors
    /// Same as [`Self::with_object_store`].
    pub fn sibling(&self, raw_uri: &str) -> Result<Self, FeederError> {
        let Some(cfg) = self.object_store.as_deref() else {
            return Self::new(raw_uri, self.ssrf_policy.clone());
        };
        if !same_credential_scope(&self.raw_uri, raw_uri) {
            return Self::new(raw_uri, self.ssrf_policy.clone());
        }
        let uri = resolve_object_store_uri(raw_uri, cfg)?;
        let url = Url::parse(&uri.to_string())
            .map_err(|e| FeederError::InvalidConfig(format!("invalid object-store URL: {e}")))?;
        self.ssrf_policy.validate_url_pre_dns(&url)?;
        Ok(Self {
            raw_uri: raw_uri.to_string(),
            uri,
            ..self.clone()
        })
    }

    /// Return the resolved HTTP/HTTPS URI.
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// `true` when requests carry credentials (an `object_store` block resolved to SigV4,
    /// a bearer token, Shared Key or SAS).
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.auth.is_authenticated()
    }

    fn transport_err(&self, err: TransportError) -> FeederError {
        if self.auth.is_authenticated() {
            FeederError::ObjectStore(self.redactor.scrub_str(&err.to_string()))
        } else {
            FeederError::Transport(err)
        }
    }

    fn ssrf_err(&self, err: crate::safety::SsrfError) -> FeederError {
        if self.auth.is_authenticated() {
            FeederError::ObjectStore(format!(
                "SSRF policy blocked remote feeder: {}",
                self.redactor.scrub_str(&err.to_string())
            ))
        } else {
            FeederError::Ssrf(err)
        }
    }

    /// Execute `method` against the store URI, following 3xx redirects.
    ///
    /// Every hop is SSRF-validated. Credentials are (re-)applied per hop against the hop's
    /// URI while the chain stays on the original origin (SigV4 re-signed by the pool,
    /// Bearer / Shared Key / SAS by [`StoreAuth::authorize`]). On a cross-origin hop,
    /// [`prepare_redirect_hop`] strips every sensitive header and no later hop is signed;
    /// authenticated stores additionally fail closed unless `allow_hosts` is non-empty
    /// (and therefore explicitly permitted the target host).
    async fn execute_following_redirects(
        &self,
        method: Method,
        headers: HeaderMap,
    ) -> Result<TransportResponse, FeederError> {
        let mut current_uri = self.uri.clone();
        let mut current_url = Url::parse(&current_uri.to_string()).map_err(|e| {
            FeederError::InvalidConfig(format!("invalid URL '{}': {e}", self.raw_uri))
        })?;
        let mut base_headers = headers;
        let mut hops = 0usize;
        let mut sign = true;

        loop {
            let mut hop_headers = base_headers.clone();
            let target = if sign {
                self.auth
                    .authorize(&method, &current_uri, &mut hop_headers, &self.redactor)
                    .await?
            } else {
                current_uri.clone()
            };
            let req = TransportRequest {
                method: method.clone(),
                uri: target,
                headers: hop_headers,
                body: RequestBody::Empty,
            };
            let resp = self
                .pool
                .execute_hop(0, 0, req, None, Some(&self.ssrf_policy), sign)
                .await
                .map_err(|e| self.transport_err(e))?;
            if resp.status.is_redirection() {
                let loc = resp
                    .headers
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        FeederError::InvalidConfig(format!(
                            "redirect response {} missing Location header for '{}'",
                            resp.status, self.raw_uri
                        ))
                    })?;
                hops += 1;
                let next_url = self
                    .ssrf_policy
                    .validate_redirect_url(&current_url, loc, hops)
                    .map_err(|e| self.ssrf_err(e))?;
                let hop = prepare_redirect_hop(
                    &mut base_headers,
                    &method,
                    &current_url,
                    &next_url,
                    &[],
                    None,
                )
                .await
                .map_err(|e| self.transport_err(e))?;
                if hop == RedirectHop::CrossOrigin && sign {
                    if self.auth.is_authenticated() && !self.ssrf_policy.has_host_restrictions() {
                        return Err(FeederError::ObjectStore(format!(
                            "cross-origin redirect to host '{}' refused for authenticated feeder '{}' (add it to allow_hosts to permit an unsigned hop)",
                            next_url.host_str().unwrap_or_default(),
                            self.raw_uri
                        )));
                    }
                    sign = false;
                }
                current_uri = next_url.as_str().parse::<Uri>().map_err(|e| {
                    FeederError::InvalidConfig(format!(
                        "invalid redirect URL '{}': {e}",
                        self.redactor.scrub_url(next_url.as_str())
                    ))
                })?;
                current_url = next_url;
                continue;
            }
            return Ok(resp);
        }
    }

    /// Query the remote object's total byte length via `HEAD` (with `Range: bytes=0-0` fallback).
    pub async fn head_len(&self) -> Result<u64, FeederError> {
        let resp = self
            .execute_following_redirects(Method::HEAD, HeaderMap::new())
            .await?;

        if resp.status.is_success()
            && let Some(val) = resp.headers.get(CONTENT_LENGTH)
            && let Ok(s) = val.to_str()
            && let Ok(len) = s.trim().parse::<u64>()
        {
            return Ok(len);
        }

        // Fallback: `GET` with `Range: bytes=0-0` and parse `Content-Range: bytes 0-0/<total>`.
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=0-0"));
        let range_resp = self
            .execute_following_redirects(Method::GET, headers)
            .await?;

        if range_resp.status == StatusCode::PARTIAL_CONTENT
            && let Some(cr) = range_resp.headers.get(CONTENT_RANGE)
            && let Ok(s) = cr.to_str()
            && let Some((_, total_str)) = s.rsplit_once('/')
            && let Ok(total) = total_str.trim().parse::<u64>()
        {
            return Ok(total);
        }

        if range_resp.status.is_success() {
            return Ok(range_resp.body.len() as u64);
        }

        Err(FeederError::Io {
            path: PathBuf::from(&self.raw_uri),
            source: std::io::Error::other(format!(
                "HEAD/Range probe failed for '{}' with status {}",
                self.raw_uri, range_resp.status
            )),
        })
    }

    /// Fetch `[start, end_exclusive)` bytes via HTTP `Range` GET.
    pub async fn get_range(&self, start: u64, end_exclusive: u64) -> Result<Bytes, FeederError> {
        if start >= end_exclusive {
            return Ok(Bytes::new());
        }

        let range_header = format!("bytes={start}-{}", end_exclusive - 1);
        let mut headers = HeaderMap::new();
        let hv = HeaderValue::from_str(&range_header)
            .map_err(|e| FeederError::InvalidConfig(format!("invalid Range header: {e}")))?;
        headers.insert(RANGE, hv);

        let resp = self
            .execute_following_redirects(Method::GET, headers)
            .await?;

        match resp.status {
            StatusCode::PARTIAL_CONTENT => {
                let expected = (end_exclusive - start) as usize;
                if resp.body.len() > expected {
                    Ok(resp.body.slice(..expected))
                } else {
                    Ok(resp.body)
                }
            }
            StatusCode::OK => {
                let s = start as usize;
                let e = (end_exclusive as usize).min(resp.body.len());
                if s >= resp.body.len() {
                    Ok(Bytes::new())
                } else {
                    Ok(resp.body.slice(s..e))
                }
            }
            StatusCode::RANGE_NOT_SATISFIABLE => Ok(Bytes::new()),
            other => Err(FeederError::Io {
                path: PathBuf::from(&self.raw_uri),
                source: std::io::Error::other(format!(
                    "HTTP Range GET '{}' ({range_header}) returned status {other}",
                    self.raw_uri
                )),
            }),
        }
    }

    /// Fetch the entire object at `self.uri` (used for small `.idx` sidecars), returning
    /// `Ok(None)` solely on HTTP 404 (`NOT_FOUND`) and `Err(...)` on `401`/`403`/`5xx` or
    /// transport/TLS/SSRF errors.
    pub async fn get_all_if_found(&self) -> Result<Option<Bytes>, FeederError> {
        let resp = self
            .execute_following_redirects(Method::GET, HeaderMap::new())
            .await?;
        if resp.status.is_success() {
            Ok(Some(resp.body))
        } else if resp.status == StatusCode::NOT_FOUND {
            Ok(None)
        } else {
            let msg = format!(
                "HTTP GET '{}' returned status {}",
                self.redactor.scrub_url(&self.raw_uri),
                resp.status
            );
            if self.auth.is_authenticated() {
                Err(FeederError::ObjectStore(self.redactor.scrub_str(&msg)))
            } else {
                Err(FeederError::Io {
                    path: PathBuf::from(&self.raw_uri),
                    source: std::io::Error::other(msg),
                })
            }
        }
    }

    /// Fetch the entire object at `self.uri` (used for small `.idx` sidecars).
    pub async fn get_all(&self) -> Result<Bytes, FeederError> {
        match self.get_all_if_found().await? {
            Some(body) => Ok(body),
            None => {
                let msg = format!(
                    "HTTP GET '{}' returned status {}",
                    self.redactor.scrub_url(&self.raw_uri),
                    StatusCode::NOT_FOUND
                );
                if self.auth.is_authenticated() {
                    Err(FeederError::ObjectStore(self.redactor.scrub_str(&msg)))
                } else {
                    Err(FeederError::Io {
                        path: PathBuf::from(&self.raw_uri),
                        source: std::io::Error::other(msg),
                    })
                }
            }
        }
    }
}

/// `true` when `a` and `b` share a scheme (and, for `az://`, the storage account), so they can
/// share credentials.
fn same_credential_scope(a: &str, b: &str) -> bool {
    let (Some(sa), Some(sb)) = (
        ObjectStoreScheme::from_path(a),
        ObjectStoreScheme::from_path(b),
    ) else {
        return false;
    };
    if sa != sb {
        return false;
    }
    if sa == ObjectStoreScheme::Az {
        let account = |p: &str| {
            p.trim()[5..]
                .split('/')
                .next()
                .unwrap_or_default()
                .to_string()
        };
        return account(a) == account(b);
    }
    true
}

/// Align an arbitrary `[slice_start, slice_end)` byte range in a remote object to `\n`
/// boundaries so that no UTF-8 character or line is ever split across worker slices.
pub async fn align_slice_to_newlines(
    store: &HttpRangeStore,
    total_len: u64,
    data_start: u64,
    slice_start: u64,
    slice_end: u64,
    probe_chunk_size: usize,
) -> Result<(u64, u64), FeederError> {
    let chunk = probe_chunk_size.max(64) as u64;
    let clamped_start = slice_start.max(data_start).min(total_len);
    let clamped_end = slice_end.max(clamped_start).min(total_len);

    let aligned_start = if clamped_start <= data_start {
        data_start
    } else {
        // Check whether byte `clamped_start - 1` is already `\n`.
        let prev = store.get_range(clamped_start - 1, clamped_start).await?;
        if prev.first() == Some(&b'\n') {
            clamped_start
        } else {
            find_next_newline_after(store, total_len, clamped_start, chunk).await?
        }
    };

    let aligned_end = if clamped_end >= total_len || aligned_start >= clamped_end {
        total_len.min(clamped_end.max(aligned_start))
    } else {
        let prev = store.get_range(clamped_end - 1, clamped_end).await?;
        if prev.first() == Some(&b'\n') {
            clamped_end
        } else {
            find_next_newline_after(store, total_len, clamped_end, chunk).await?
        }
    };

    Ok((aligned_start, aligned_end.max(aligned_start)))
}

async fn find_next_newline_after(
    store: &HttpRangeStore,
    total_len: u64,
    from: u64,
    chunk: u64,
) -> Result<u64, FeederError> {
    let mut cursor = from;
    while cursor < total_len {
        let end = (cursor + chunk).min(total_len);
        let bytes = store.get_range(cursor, end).await?;
        if bytes.is_empty() {
            return Ok(total_len);
        }
        if let Some(pos) = bytes.iter().position(|&b| b == b'\n') {
            return Ok(cursor + pos as u64 + 1);
        }
        cursor = end;
    }
    Ok(total_len)
}

/// Binary `.idx` sidecar index for `per_vu`, `random`, and `zipf` remote/local feeders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarIndex {
    pub format: FeederFormat,
    pub file_len: u64,
    pub headers: Vec<String>,
    pub offsets: Vec<u64>,
}

impl SidecarIndex {
    /// Serialize the `.idx` sidecar into its compact binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, FeederError> {
        let header_json = serde_json::to_vec(&self.headers).map_err(|e| {
            FeederError::InvalidConfig(format!("failed to serialize index headers: {e}"))
        })?;
        let header_len = u32::try_from(header_json.len()).map_err(|_| {
            FeederError::InvalidConfig("index headers exceed 4 GiB limit".to_string())
        })?;

        let total_bytes =
            8 + 1 + 8 + 8 + 4 + header_json.len() + self.offsets.len().saturating_mul(8);
        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(SIDE_CAR_MAGIC);
        out.push(match self.format {
            FeederFormat::Csv => 0,
            FeederFormat::Jsonl => 1,
        });
        out.extend_from_slice(&self.file_len.to_le_bytes());
        out.extend_from_slice(&(self.offsets.len() as u64).to_le_bytes());
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&header_json);
        for &offset in &self.offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        Ok(out)
    }

    /// Parse a `.idx` sidecar from raw bytes.
    pub fn decode(bytes: &[u8], path: &Path) -> Result<Self, FeederError> {
        const MIN_LEN: usize = 8 + 1 + 8 + 8 + 4;
        if bytes.len() < MIN_LEN {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "sidecar file is truncated".to_string(),
            });
        }
        if &bytes[..8] != SIDE_CAR_MAGIC {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "invalid .idx magic header".to_string(),
            });
        }
        let format = match bytes[8] {
            0 => FeederFormat::Csv,
            1 => FeederFormat::Jsonl,
            other => {
                return Err(FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: format!("unknown format tag {other}"),
                });
            }
        };
        let file_len = u64::from_le_bytes(bytes[9..17].try_into().expect("8 bytes"));
        let row_count = u64::from_le_bytes(bytes[17..25].try_into().expect("8 bytes")) as usize;
        let header_len = u32::from_le_bytes(bytes[25..29].try_into().expect("4 bytes")) as usize;

        let header_end =
            MIN_LEN
                .checked_add(header_len)
                .ok_or_else(|| FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: "header length overflow".to_string(),
                })?;
        if bytes.len() < header_end {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "truncated header metadata".to_string(),
            });
        }

        let headers: Vec<String> =
            serde_json::from_slice(&bytes[MIN_LEN..header_end]).map_err(|e| {
                FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: format!("invalid header JSON: {e}"),
                }
            })?;

        let expected_offsets_bytes =
            row_count
                .checked_mul(8)
                .ok_or_else(|| FeederError::InvalidIndex {
                    path: path.to_path_buf(),
                    detail: "row count overflow".to_string(),
                })?;
        let Some(expected_total) = header_end.checked_add(expected_offsets_bytes) else {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: "index size overflow".to_string(),
            });
        };
        if bytes.len() != expected_total {
            return Err(FeederError::InvalidIndex {
                path: path.to_path_buf(),
                detail: format!(
                    "expected {} offset bytes, found {}",
                    expected_offsets_bytes,
                    bytes.len().saturating_sub(header_end)
                ),
            });
        }

        let mut offsets = Vec::with_capacity(row_count);
        let (offset_chunks, _) = bytes[header_end..].as_chunks::<8>();
        for &chunk in offset_chunks {
            offsets.push(u64::from_le_bytes(chunk));
        }

        Ok(Self {
            format,
            file_len,
            headers,
            offsets,
        })
    }
}

/// Build a [`SidecarIndex`] from a local `.csv` / `.jsonl` / `.ndjson` file.
pub fn build_local_sidecar_index(
    path: &Path,
    explicit_format: Option<FeederFormat>,
) -> Result<SidecarIndex, FeederError> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".gz")
        || lower.ends_with(".gzip")
        || lower.ends_with(".zst")
        || lower.ends_with(".zstd")
    {
        return Err(FeederError::UnsupportedCompressedRange {
            path: path.to_path_buf(),
        });
    }

    let format = match explicit_format {
        Some(f) => f,
        None => FeederFormat::from_path(path)?,
    };

    let file = File::open(path).map_err(|source| FeederError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();

    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut cursor: u64 = 0;
    let mut headers = Vec::new();
    let mut offsets = Vec::new();
    let mut is_first_line = true;

    loop {
        line_buf.clear();
        let n = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|source| FeederError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        let line_start = cursor;
        cursor += n as u64;

        let is_blank = line_buf.iter().all(|b| b.is_ascii_whitespace());
        if is_blank {
            continue;
        }

        if is_first_line && format == FeederFormat::Csv {
            is_first_line = false;
            headers = parse_csv_header_line(path, &line_buf)?;
            continue;
        }
        is_first_line = false;
        offsets.push(line_start);
    }

    if format == FeederFormat::Csv && headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }

    Ok(SidecarIndex {
        format,
        file_len,
        headers,
        offsets,
    })
}

/// Build a [`SidecarIndex`] by streaming `\n`-aligned HTTP Range GETs from a remote URI
/// through `loadbench-core`'s SSRF-pinned [`TransportPool`].
pub async fn build_remote_sidecar_index(
    uri: &str,
    explicit_format: Option<FeederFormat>,
    ssrf_policy: SsrfPolicy,
    chunk_size: usize,
) -> Result<SidecarIndex, FeederError> {
    let store = HttpRangeStore::new(uri, ssrf_policy)?;
    build_remote_sidecar_index_with_store(&store, explicit_format, chunk_size).await
}

/// Like [`build_remote_sidecar_index`], but reuses an existing (possibly authenticated)
/// [`HttpRangeStore`].
pub async fn build_remote_sidecar_index_with_store(
    store: &HttpRangeStore,
    explicit_format: Option<FeederFormat>,
    chunk_size: usize,
) -> Result<SidecarIndex, FeederError> {
    let uri = store.raw_uri.as_str();
    let format = validate_remote_format(uri, explicit_format)?;
    let file_len = store.head_len().await?;
    let chunk = chunk_size.max(64) as u64;
    let path_buf = PathBuf::from(uri);

    let mut cursor: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_start_offset: u64 = 0;
    let mut headers = Vec::new();
    let mut offsets = Vec::new();
    let mut need_csv_header = format == FeederFormat::Csv;

    while cursor < file_len {
        let end = (cursor + chunk).min(file_len);
        let bytes = store.get_range(cursor, end).await?;
        if bytes.is_empty() {
            break;
        }
        carry.extend_from_slice(&bytes);
        cursor = end;

        let split_at = if cursor >= file_len {
            carry.len()
        } else if let Some(last_nl) = carry.iter().rposition(|&b| b == b'\n') {
            last_nl + 1
        } else {
            continue;
        };

        let mut pos = 0usize;
        while pos < split_at {
            let line_end = carry[pos..split_at]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(split_at, |rel| pos + rel + 1);
            let line = &carry[pos..line_end];
            let line_offset = carry_start_offset + pos as u64;
            pos = line_end;

            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if need_csv_header {
                need_csv_header = false;
                headers = parse_csv_header_line(&path_buf, line)?;
                continue;
            }
            offsets.push(line_offset);
        }

        carry.drain(..split_at);
        carry_start_offset += split_at as u64;
    }

    if format == FeederFormat::Csv && headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path_buf,
            detail: "CSV header row is empty".to_string(),
        });
    }

    Ok(SidecarIndex {
        format,
        file_len,
        headers,
        offsets,
    })
}

fn parse_csv_header_line(path: &Path, line: &[u8]) -> Result<Vec<String>, FeederError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(line);
    let mut record = csv::StringRecord::new();
    if !rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
        || record.is_empty()
    {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }
    Ok(record.iter().map(str::to_string).collect())
}

/// Runtime statistics for [`HotRowCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HotRowCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
    pub capacity: usize,
}

struct HotRowCacheInner {
    capacity: usize,
    map: HashMap<u64, FeederRow>,
    lru: VecDeque<u64>,
}

/// Bounded LRU cache for hot rows fetched via HTTP Range GETs (`zipf`, `random`, `per_vu`).
pub struct HotRowCache {
    inner: std::sync::Mutex<HotRowCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HotRowCache {
    /// Create a new bounded [`HotRowCache`] holding at most `capacity` rows.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: std::sync::Mutex::new(HotRowCacheInner {
                capacity,
                map: HashMap::with_capacity(capacity.min(1024)),
                lru: VecDeque::with_capacity(capacity.min(1024)),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Look up `row_idx`, promoting it to most-recently-used on hit.
    pub fn get(&self, row_idx: u64) -> Option<FeederRow> {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(row) = guard.map.get(&row_idx).cloned() {
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(row)
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Insert `row` for `row_idx`, evicting the least-recently-used entry if at capacity.
    pub fn insert(&self, row_idx: u64, row: FeederRow) {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut entry) = guard.map.entry(row_idx) {
            entry.insert(row);
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            return;
        }
        while guard.map.len() >= guard.capacity {
            if let Some(evict_key) = guard.lru.pop_front() {
                guard.map.remove(&evict_key);
            } else {
                break;
            }
        }
        guard.lru.push_back(row_idx);
        guard.map.insert(row_idx, row);
    }

    /// Return current hit/miss/occupancy statistics.
    pub fn stats(&self) -> HotRowCacheStats {
        let guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        HotRowCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            len: guard.map.len(),
            capacity: guard.capacity,
        }
    }
}

/// Indexed remote object-store feeder backed by a `.idx` sidecar and bounded [`HotRowCache`].
pub struct ObjectStoreIndexedFeeder {
    path: PathBuf,
    store: HttpRangeStore,
    index: SidecarIndex,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    zipf_cdf: Option<Vec<f64>>,
    zipf_exponent: f64,
    cache: HotRowCache,
    /// Global row index of `index.offsets[0]` (non-zero only for shards).
    row_base: u64,
    /// Exclusive end byte of the readable window (`file_len`, or the shard's `byte_end`).
    end_byte: u64,
    /// Worker shard state when opened via [`Feeder::open_shard`].
    shard: Option<ShardRuntime>,
    /// Read-ahead window (bytes) for sequential `unique` shards.
    readahead_bytes: u64,
}

impl ObjectStoreIndexedFeeder {
    /// The worker shard this feeder was opened with, if any.
    pub fn shard(&self) -> Option<&FeederShard> {
        self.shard.as_ref().map(|s| &s.shard)
    }

    /// Return the row byte offsets from the loaded `.idx` sidecar.
    pub fn offsets(&self) -> &[u64] {
        &self.index.offsets
    }

    /// Return bounded hot-row cache statistics.
    pub fn cache_stats(&self) -> HotRowCacheStats {
        self.cache.stats()
    }

    /// Preview the row [`Self::next_row`] would return without advancing a shard's `unique`
    /// cursor or `zipf` RNG (unsharded indexed modes keep no cursor).
    pub async fn peek_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.shard {
            Some(shard) => match shard.peek(vu_id, self.on_exhausted)? {
                ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.fetch_row(idx).await?)),
                ShardPick::Outcome(outcome) => Ok(outcome),
            },
            None => self.next_row(vu_id).await,
        }
    }

    /// Fetch the next row for `vu_id`, serving from [`HotRowCache`] on hit or issuing a
    /// single HTTP Range GET on miss.
    pub async fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        if let Some(shard) = &self.shard {
            return match shard.pick(
                vu_id,
                self.on_exhausted,
                self.zipf_exponent,
                self.zipf_cdf.as_deref(),
            )? {
                ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.fetch_row(idx).await?)),
                ShardPick::Outcome(outcome) => Ok(outcome),
            };
        }
        if self.index.offsets.is_empty() {
            return Ok(exhausted_outcome(self.on_exhausted));
        }

        let idx = match self.mode {
            FeederMode::PerVu => {
                if vu_id < self.index.offsets.len() {
                    vu_id
                } else {
                    match self.on_exhausted {
                        OnExhausted::Wrap => vu_id % self.index.offsets.len(),
                        OnExhausted::Stop => return Ok(FeederOutcome::ExhaustedStop),
                        OnExhausted::Error => return Ok(FeederOutcome::ExhaustedError),
                    }
                }
            }
            FeederMode::Random => {
                let mut rng = rand::rng();
                rng.random_range(0..self.index.offsets.len())
            }
            FeederMode::Zipf => {
                let mut rng = rand::rng();
                sample_zipf(
                    self.index.offsets.len(),
                    self.zipf_exponent,
                    self.zipf_cdf.as_deref(),
                    &mut rng,
                )
            }
            FeederMode::Shared | FeederMode::Unique => unreachable!(),
        };

        Ok(FeederOutcome::Row(self.fetch_row(idx).await?))
    }

    /// End byte (exclusive) of local row `idx`.
    fn row_end_byte(&self, idx: usize) -> u64 {
        self.index
            .offsets
            .get(idx + 1)
            .copied()
            .unwrap_or(self.end_byte)
    }

    /// Fetch local row `idx` (cache first). Sequential `unique` shards read ahead whole rows
    /// up to `readahead_bytes`, never past the shard's `byte_end`.
    async fn fetch_row(&self, idx: usize) -> Result<FeederRow, FeederError> {
        if let Some(cached) = self.cache.get(idx as u64) {
            return Ok(cached);
        }

        let n = self.index.offsets.len();
        let start = self.index.offsets[idx];
        let mut last = idx + 1;
        if self
            .shard
            .as_ref()
            .is_some_and(|s| s.shard.mode == FeederMode::Unique)
        {
            let max_rows = (self.cache.stats().capacity / 4).max(1);
            while last < n
                && last - idx < max_rows
                && self.row_end_byte(last) - start <= self.readahead_bytes
            {
                last += 1;
            }
        }
        let end = self.row_end_byte(last - 1);
        if start >= end || end > self.end_byte {
            return Err(FeederError::InvalidIndex {
                path: self.path.clone(),
                detail: format!(
                    "row {} byte range [{start}, {end}) is outside the readable window",
                    self.row_base + idx as u64
                ),
            });
        }
        let bytes = self.store.get_range(start, end).await?;

        let mut wanted = None;
        for k in idx..last {
            let a = usize::try_from(self.index.offsets[k] - start).unwrap_or(usize::MAX);
            let b = usize::try_from(self.row_end_byte(k) - start).unwrap_or(usize::MAX);
            let slice = &bytes[a.min(bytes.len())..b.min(bytes.len())];
            let global = self.row_base + k as u64;
            let values = match self.index.format {
                FeederFormat::Csv => parse_csv_row_bytes(&self.path, &self.index.headers, slice)?,
                FeederFormat::Jsonl => {
                    let line = slice.split(|&b| b == b'\n').next().unwrap_or(slice);
                    parse_jsonl_line_bytes(&self.path, global as usize + 1, line)?
                }
            };
            let row = build_feeder_row(global, values, &self.sensitive_columns);
            self.cache.insert(k as u64, row.clone());
            if k == idx {
                wanted = Some(row);
            }
        }
        wanted.ok_or_else(|| FeederError::InvalidIndex {
            path: self.path.clone(),
            detail: "row fetch produced no row".to_string(),
        })
    }
}

/// Open a remote `object_store` [`Feeder`] using SSRF-pinned HTTP Range GETs.
pub(crate) async fn open_remote_feeder(
    name: String,
    config: FeederConfig,
    options: FeederOptions,
) -> Result<Feeder, FeederError> {
    let format = validate_remote_format(&config.path, options.format)?;
    let ssrf_policy = options.ssrf_policy.clone().unwrap_or_default();
    let store = HttpRangeStore::with_object_store(
        &config.path,
        ssrf_policy,
        config.object_store.as_ref(),
        &options.object_store_auth,
    )?;
    let chunk_size = if options.range_chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        options.range_chunk_size
    };

    match config.mode {
        FeederMode::Shared | FeederMode::Unique => {
            open_remote_stream(
                name,
                config,
                format,
                store,
                options.channel_capacity,
                chunk_size,
            )
            .await
        }
        FeederMode::PerVu | FeederMode::Random | FeederMode::Zipf => {
            open_remote_indexed(
                name,
                config,
                format,
                store,
                options.idx_path,
                chunk_size,
                options.hot_row_cache_capacity,
                options.zipf_exponent,
            )
            .await
        }
    }
}

async fn open_remote_stream(
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    store: HttpRangeStore,
    channel_capacity: usize,
    chunk_size: usize,
) -> Result<Feeder, FeederError> {
    let file_len = store.head_len().await?;
    let path_buf = PathBuf::from(&config.path);

    let (headers, data_start) = if format == FeederFormat::Csv && file_len > 0 {
        let mut cursor = 0u64;
        let mut buf = Vec::new();
        loop {
            let end = (cursor + chunk_size as u64).min(file_len);
            let chunk = store.get_range(cursor, end).await?;
            if chunk.is_empty() {
                break;
            }
            buf.extend_from_slice(&chunk);
            cursor = end;
            if buf.contains(&b'\n') || cursor >= file_len {
                break;
            }
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let header_end = nl.map_or(buf.len(), |p| p + 1);
        let headers = parse_csv_header_line(&path_buf, &buf[..header_end])?;
        (headers, header_end as u64)
    } else {
        (Vec::new(), 0)
    };

    let (tx, rx) = mpsc::channel(channel_capacity);
    let mode = config.mode;
    let on_exhausted = config.on_exhausted;
    let sensitive_columns = config.sensitive_columns.clone();

    let headers_for_task = headers.clone();
    tokio::spawn(async move {
        stream_remote_range_loop(
            path_buf,
            store,
            format,
            headers_for_task,
            data_start,
            file_len,
            chunk_size,
            mode,
            on_exhausted,
            sensitive_columns,
            tx,
        )
        .await;
    });

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::Stream(StreamFeeder {
            rx: Arc::new(Mutex::new(rx)),
            exhausted_state: AtomicU8::new(STREAM_OPEN),
            _reader_thread: None,
        }),
    })
}

#[allow(clippy::too_many_arguments)]
async fn stream_remote_range_loop(
    path: PathBuf,
    store: HttpRangeStore,
    format: FeederFormat,
    headers: Vec<String>,
    data_start: u64,
    file_len: u64,
    chunk_size: usize,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    tx: mpsc::Sender<Result<FeederOutcome, FeederError>>,
) {
    let should_wrap =
        matches!(mode, FeederMode::Shared) || matches!(on_exhausted, OnExhausted::Wrap);
    let mut row_index: u64 = 0;

    loop {
        let mut cursor = data_start;
        let mut carry: Vec<u8> = Vec::new();
        let mut delivered_in_pass = 0usize;

        while cursor < file_len {
            let end = (cursor + chunk_size as u64).min(file_len);
            let bytes = match store.get_range(cursor, end).await {
                Ok(b) => b,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            };
            if bytes.is_empty() {
                break;
            }
            carry.extend_from_slice(&bytes);
            cursor = end;

            // Split only at `\n` unless we reached EOF, guaranteeing UTF-8 lines are never split.
            let split_at = if cursor >= file_len {
                carry.len()
            } else if let Some(last_nl) = carry.iter().rposition(|&b| b == b'\n') {
                last_nl + 1
            } else {
                continue;
            };

            let mut pos = 0usize;
            while pos < split_at {
                let line_end = carry[pos..split_at]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(split_at, |rel| pos + rel + 1);
                let line = &carry[pos..line_end];
                pos = line_end;

                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }

                let parsed = match format {
                    FeederFormat::Csv => parse_csv_row_bytes(&path, &headers, line),
                    FeederFormat::Jsonl => {
                        parse_jsonl_line_bytes(&path, row_index as usize + 1, line)
                    }
                };
                match parsed {
                    Ok(values) => {
                        let row = build_feeder_row(row_index, values, &sensitive_columns);
                        row_index += 1;
                        delivered_in_pass += 1;
                        if tx.send(Ok(FeederOutcome::Row(row))).await.is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
            carry.drain(..split_at);
        }

        if !should_wrap || delivered_in_pass == 0 {
            let _ = tx.send(Ok(exhausted_outcome(on_exhausted))).await;
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_remote_indexed(
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    store: HttpRangeStore,
    idx_path: Option<PathBuf>,
    chunk_size: usize,
    cache_capacity: usize,
    zipf_exponent: f64,
) -> Result<Feeder, FeederError> {
    let path_buf = PathBuf::from(&config.path);
    // Probe `<uri>.idx` (or the explicit idx_path); if absent, build via streaming Range GETs.
    let index = match load_remote_sidecar(&config.path, &store, idx_path).await? {
        Some(index) => index,
        None => build_remote_sidecar_index_with_store(&store, Some(format), chunk_size).await?,
    };

    let zipf_cdf = if config.mode == FeederMode::Zipf && index.offsets.len() <= MAX_EXACT_ZIPF_CDF {
        Some(build_zipf_cdf(index.offsets.len(), zipf_exponent))
    } else {
        None
    };

    let headers = index.headers.clone();
    let file_len = index.file_len;
    let cap = if cache_capacity == 0 {
        DEFAULT_CACHE_CAPACITY
    } else {
        cache_capacity
    };

    let indexed = ObjectStoreIndexedFeeder {
        path: path_buf,
        store,
        index,
        mode: config.mode,
        on_exhausted: config.on_exhausted,
        sensitive_columns: config.sensitive_columns.clone(),
        zipf_cdf,
        zipf_exponent,
        cache: HotRowCache::new(cap),
        row_base: 0,
        end_byte: file_len,
        shard: None,
        readahead_bytes: chunk_size as u64,
    };

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::ObjectStoreIndexed(Arc::new(indexed)),
    })
}

/// Load the `.idx` sidecar: `idx_path` (local or remote) when given, else probe `<uri>.idx`.
/// Returns `Ok(None)` only when no explicit path was given and the probe returned HTTP 404.
async fn load_remote_sidecar(
    uri: &str,
    store: &HttpRangeStore,
    idx_path: Option<PathBuf>,
) -> Result<Option<SidecarIndex>, FeederError> {
    if let Some(idx_p) = idx_path {
        let idx_str = idx_p.to_string_lossy();
        let raw = if is_remote_uri(&idx_str) {
            store.sibling(idx_str.as_ref())?.get_all().await?.to_vec()
        } else {
            std::fs::read(&idx_p).map_err(|source| FeederError::Io {
                path: idx_p.clone(),
                source,
            })?
        };
        return SidecarIndex::decode(&raw, &idx_p).map(Some);
    }
    let sidecar_uri = default_remote_sidecar_uri(uri);
    let idx_store = store.sibling(&sidecar_uri)?;
    let Some(raw) = idx_store.get_all_if_found().await? else {
        return Ok(None);
    };
    SidecarIndex::decode(&raw, Path::new(&sidecar_uri)).map(Some)
}

/// Open one worker's [`FeederShard`] of a remote indexed feeder. Requires a `.idx` sidecar
/// (never scans the whole object) and only issues Range GETs inside
/// `[shard.byte_start, shard.byte_end)`.
pub(crate) async fn open_remote_shard(
    name: String,
    config: FeederConfig,
    shard: FeederShard,
    options: FeederOptions,
) -> Result<Feeder, FeederError> {
    let format = validate_remote_format(&config.path, options.format)?;
    let ssrf_policy = options.ssrf_policy.clone().unwrap_or_default();
    let store = HttpRangeStore::with_object_store(
        &config.path,
        ssrf_policy,
        config.object_store.as_ref(),
        &options.object_store_auth,
    )?;
    let chunk_size = if options.range_chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        options.range_chunk_size
    };
    let mut index = load_remote_sidecar(&config.path, &store, options.idx_path.clone())
        .await?
        .ok_or_else(|| {
            FeederError::InvalidConfig(format!(
                "sharded feeder '{name}' requires a .idx sidecar (idx_path or '<uri>.idx')"
            ))
        })?;
    if index.format != format {
        return Err(FeederError::InvalidIndex {
            path: PathBuf::from(&config.path),
            detail: "sidecar format does not match the feeder format".to_string(),
        });
    }
    shard.validate_against(&index.offsets, index.file_len)?;
    index.offsets = index.offsets[shard.row_start as usize..shard.row_end as usize].to_vec();

    let rows = index.offsets.len();
    let zipf_cdf = if config.mode == FeederMode::Zipf && rows > 1 && rows <= MAX_EXACT_ZIPF_CDF {
        Some(build_zipf_cdf(rows, options.zipf_exponent))
    } else {
        None
    };
    let cap = if options.hot_row_cache_capacity == 0 {
        DEFAULT_CACHE_CAPACITY
    } else {
        options.hot_row_cache_capacity
    };
    let headers = index.headers.clone();
    let indexed = ObjectStoreIndexedFeeder {
        path: PathBuf::from(&config.path),
        store,
        index,
        mode: config.mode,
        on_exhausted: config.on_exhausted,
        sensitive_columns: config.sensitive_columns.clone(),
        zipf_cdf,
        zipf_exponent: options.zipf_exponent,
        cache: HotRowCache::new(cap),
        row_base: shard.row_start,
        end_byte: shard.byte_end,
        shard: Some(ShardRuntime::new(shard)),
        readahead_bytes: chunk_size as u64,
    };

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::ObjectStoreIndexed(Arc::new(indexed)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};

    struct TokioIo(TcpStream);

    impl hyper::rt::Read for TokioIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            let n = unsafe {
                let mut tbuf = ReadBuf::uninit(buf.as_mut());
                match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                    Poll::Ready(Ok(())) => tbuf.filled().len(),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            };
            unsafe { buf.advance(n) };
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for TokioIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    struct MockRangeServer {
        addr: SocketAddr,
        range_requests: Arc<AtomicU64>,
        bytes_served: Arc<AtomicU64>,
        _task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockRangeServer {
        fn drop(&mut self) {
            self._task.abort();
        }
    }

    async fn spawn_mock_range_server(routes: HashMap<String, Vec<u8>>) -> MockRangeServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let routes = Arc::new(routes);
        let range_requests = Arc::new(AtomicU64::new(0));
        let bytes_served = Arc::new(AtomicU64::new(0));
        let rr = Arc::clone(&range_requests);
        let bs = Arc::clone(&bytes_served);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                let rr = Arc::clone(&rr);
                let bs = Arc::clone(&bs);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let routes = Arc::clone(&routes);
                        let rr = Arc::clone(&rr);
                        let bs = Arc::clone(&bs);
                        async move {
                            let path = req.uri().path().to_string();
                            let Some(data) = routes.get(&path) else {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            };

                            if req.method() == Method::HEAD {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_LENGTH, data.len().to_string())
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }

                            if let Some(range_val) = req.headers().get(RANGE)
                                && let Ok(range_str) = range_val.to_str()
                                && let Some(spec) = range_str.strip_prefix("bytes=")
                                && let Some((s, e)) = spec.split_once('-')
                                && let (Ok(start), Ok(end_inc)) =
                                    (s.parse::<usize>(), e.parse::<usize>())
                            {
                                rr.fetch_add(1, Ordering::Relaxed);
                                if start >= data.len() {
                                    return Ok(Response::builder()
                                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                let end_exc = (end_inc + 1).min(data.len());
                                let slice = Bytes::copy_from_slice(&data[start..end_exc]);
                                bs.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                let cr = format!("bytes {start}-{}/{}", end_exc - 1, data.len());
                                return Ok(Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(CONTENT_RANGE, cr)
                                    .header(CONTENT_LENGTH, slice.len().to_string())
                                    .body(Full::new(slice))
                                    .unwrap());
                            }

                            bs.fetch_add(data.len() as u64, Ordering::Relaxed);
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, data.len().to_string())
                                .body(Full::new(Bytes::copy_from_slice(data)))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(stream), svc)
                        .await;
                });
            }
        });

        MockRangeServer {
            addr,
            range_requests,
            bytes_served,
            _task: task,
        }
    }

    fn loopback_policy(port: u16) -> SsrfPolicy {
        SsrfPolicy {
            allow_loopback: Some(vec![port]),
            ..SsrfPolicy::default()
        }
    }

    #[tokio::test]
    async fn compressed_gz_and_zst_remote_objects_fail_with_exit_3() {
        for uri in [
            "https://bucket.example.com/data.csv.gz",
            "s3://my-bucket/events.jsonl.zst",
            "https://bucket.example.com/archive.NDJSON.GZ?token=abc",
            "gs://bucket/rows.csv.zstd",
        ] {
            let err = Feeder::open(
                "compressed",
                FeederConfig {
                    path: uri.to_string(),
                    mode: FeederMode::Shared,
                    on_exhausted: OnExhausted::Stop,
                    sensitive_columns: vec![],
                    object_store: None,
                },
            )
            .await
            .err()
            .expect("compressed remote feeder must fail");

            assert!(
                matches!(err, FeederError::UnsupportedCompressedRange { .. }),
                "expected UnsupportedCompressedRange for {uri}, got {err:?}"
            );
            assert_eq!(err.exit_code(), 3);
        }
    }

    #[tokio::test]
    async fn ssrf_cidr_denial_blocks_loopback_and_metadata() {
        let mut routes = HashMap::new();
        routes.insert("/data.csv".to_string(), b"id,name\n1,alice\n".to_vec());
        let srv = spawn_mock_range_server(routes).await;

        // Default SsrfPolicy denies loopback 127.0.0.1
        let err = Feeder::open_with_options(
            "blocked_loopback",
            FeederConfig {
                path: format!("http://127.0.0.1:{}/data.csv", srv.addr.port()),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions::default(),
        )
        .await
        .err()
        .expect("default SSRF policy must block loopback");
        assert_eq!(err.exit_code(), 3);

        // Metadata CIDR 169.254.169.254 is blocked
        let meta_err = Feeder::open_with_options(
            "blocked_metadata",
            FeederConfig {
                path: "http://169.254.169.254/latest.csv".to_string(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions::default(),
        )
        .await
        .err()
        .expect("default SSRF policy must block metadata CIDR");
        assert_eq!(meta_err.exit_code(), 3);
    }

    #[tokio::test]
    async fn indexless_newline_aligned_range_gets_preserve_utf8_lines_in_unique_and_shared() {
        let csv_data = "id,label\n1,café-☕\n2,日本語-🚀\n3,naïve-αβγ\n";
        let mut routes = HashMap::new();
        routes.insert("/utf8.csv".to_string(), csv_data.as_bytes().to_vec());
        let srv = spawn_mock_range_server(routes).await;

        let url = format!("http://127.0.0.1:{}/utf8.csv", srv.addr.port());
        let opts = FeederOptions {
            ssrf_policy: Some(loopback_policy(srv.addr.port())),
            // Intentionally tiny chunk size (11 bytes) to force splits mid-UTF-8 and mid-line
            range_chunk_size: 11,
            ..FeederOptions::default()
        };

        let unique = Feeder::open_with_options(
            "utf8_unique",
            FeederConfig {
                path: url.clone(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            opts.clone(),
        )
        .await
        .expect("open unique remote feeder");

        let mut labels = Vec::new();
        while let FeederOutcome::Row(row) = unique.next_row(0).await.unwrap() {
            labels.push(row.get("label").unwrap().to_string());
        }
        assert_eq!(labels, vec!["café-☕", "日本語-🚀", "naïve-αβγ"]);
        assert_eq!(
            unique.next_row(0).await.unwrap(),
            FeederOutcome::ExhaustedStop
        );
        assert!(srv.range_requests.load(Ordering::Relaxed) >= 3);

        // Shared mode wraps around cleanly
        let shared = Feeder::open_with_options(
            "utf8_shared",
            FeederConfig {
                path: url.clone(),
                mode: FeederMode::Shared,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            opts,
        )
        .await
        .expect("open shared remote feeder");

        let mut shared_labels = Vec::new();
        for _ in 0..5 {
            match shared.next_row(0).await.unwrap() {
                FeederOutcome::Row(r) => shared_labels.push(r.get("label").unwrap().to_string()),
                other => panic!("unexpected outcome in shared mode: {other:?}"),
            }
        }
        assert_eq!(
            shared_labels,
            vec!["café-☕", "日本語-🚀", "naïve-αβγ", "café-☕", "日本語-🚀"]
        );

        // Also test align_slice_to_newlines partitions without splitting lines
        let store = HttpRangeStore::new(url, loopback_policy(srv.addr.port())).unwrap();
        let total = csv_data.len() as u64;
        let data_start = "id,label\n".len() as u64;
        let mid = data_start + (total - data_start) / 2;
        let (s1, e1) = align_slice_to_newlines(&store, total, data_start, data_start, mid, 16)
            .await
            .unwrap();
        let (s2, e2) = align_slice_to_newlines(&store, total, data_start, mid, total, 16)
            .await
            .unwrap();
        assert_eq!(s1, data_start);
        assert_eq!(e1, s2);
        assert_eq!(e2, total);
    }

    #[tokio::test]
    async fn idx_sidecar_and_bounded_hot_row_cache_serve_zipf_random_per_vu() {
        let mut jsonl = String::new();
        for i in 0..20 {
            jsonl.push_str(&format!("{{\"id\":\"{i}\",\"token\":\"tok_{i:02}\"}}\n"));
        }
        let raw_bytes = jsonl.as_bytes().to_vec();
        let total_len = raw_bytes.len() as u64;

        let mut routes = HashMap::new();
        routes.insert("/rows.jsonl".to_string(), raw_bytes.clone());
        let srv = spawn_mock_range_server(routes).await;
        let url = format!("http://127.0.0.1:{}/rows.jsonl", srv.addr.port());
        let policy = loopback_policy(srv.addr.port());

        // Build remote .idx sidecar and verify binary encode/decode round-trip
        let sidecar = build_remote_sidecar_index(&url, None, policy.clone(), 64)
            .await
            .expect("build remote sidecar");
        assert_eq!(sidecar.offsets.len(), 20);
        let encoded = sidecar.encode().expect("encode idx");
        let idx_path = std::env::temp_dir().join(format!(
            "loadbench_obj_store_test_{}.idx",
            std::process::id()
        ));
        std::fs::write(&idx_path, &encoded).expect("write idx");
        let decoded = SidecarIndex::decode(&encoded, &idx_path).expect("decode idx");
        assert_eq!(decoded, sidecar);

        // Reset server byte counter to verify hot-row cache avoids full dataset download
        srv.bytes_served.store(0, Ordering::Relaxed);
        srv.range_requests.store(0, Ordering::Relaxed);

        // 1. Zipf mode with bounded hot-row cache (capacity = 4)
        let zipf_feeder = Feeder::open_with_options(
            "zipf_remote",
            FeederConfig {
                path: url.clone(),
                mode: FeederMode::Zipf,
                on_exhausted: OnExhausted::Wrap,
                sensitive_columns: vec!["token".to_string()],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy.clone()),
                idx_path: Some(idx_path.clone()),
                hot_row_cache_capacity: 4,
                zipf_exponent: 1.5,
                ..FeederOptions::default()
            },
        )
        .await
        .expect("open zipf remote feeder");

        for _ in 0..40 {
            let FeederOutcome::Row(r) = zipf_feeder.next_row(0).await.unwrap() else {
                panic!("expected row");
            };
            let id: usize = r.get("id").unwrap().parse().unwrap();
            assert_eq!(r.get("token"), Some(format!("tok_{id:02}").as_str()));
            assert_eq!(r.sensitive_values(), &[format!("tok_{id:02}")]);
        }

        let stats = zipf_feeder.hot_row_cache_stats().unwrap();
        assert!(stats.len <= 4, "cache exceeded bound: {}", stats.len);
        assert!(stats.hits > 0, "expected cache hits in zipf mode");
        assert!(
            srv.range_requests.load(Ordering::Relaxed) <= stats.misses,
            "cache hits should avoid Range GETs"
        );

        // 2. PerVu mode with bounded cache
        let per_vu = Feeder::open_with_options(
            "per_vu_remote",
            FeederConfig {
                path: url.clone(),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy.clone()),
                idx_path: Some(idx_path.clone()),
                hot_row_cache_capacity: 4,
                ..FeederOptions::default()
            },
        )
        .await
        .expect("open per_vu remote feeder");

        let FeederOutcome::Row(r3) = per_vu.next_row(3).await.unwrap() else {
            panic!("expected row 3");
        };
        assert_eq!(r3.get("id"), Some("3"));
        assert_eq!(
            per_vu.next_row(20).await.unwrap(),
            FeederOutcome::ExhaustedStop
        );

        // 3. Random mode
        let random_feeder = Feeder::open_with_options(
            "random_remote",
            FeederConfig {
                path: url,
                mode: FeederMode::Random,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy),
                idx_path: Some(idx_path.clone()),
                hot_row_cache_capacity: 4,
                ..FeederOptions::default()
            },
        )
        .await
        .expect("open random remote feeder");
        let FeederOutcome::Row(rr) = random_feeder.next_row(0).await.unwrap() else {
            panic!("expected random row");
        };
        assert!(rr.get("id").is_some());
        assert!(total_len > 0);

        let _ = std::fs::remove_file(&idx_path);
    }

    #[test]
    fn default_remote_sidecar_uri_inserts_idx_before_query_and_fragment() {
        assert_eq!(
            default_remote_sidecar_uri("https://host/a.csv?sig=1#frag"),
            "https://host/a.csv.idx?sig=1#frag"
        );
        assert_eq!(
            default_remote_sidecar_uri("https://host/a.csv#frag"),
            "https://host/a.csv.idx#frag"
        );
        assert_eq!(
            default_remote_sidecar_uri("s3://bucket/dir/data.jsonl?versionId=42"),
            "s3://bucket/dir/data.jsonl.idx?versionId=42"
        );
        assert_eq!(
            default_remote_sidecar_uri("  gs://bucket/data.csv  "),
            "gs://bucket/data.csv.idx"
        );
    }

    #[tokio::test]
    async fn sidecar_probe_surfaces_non_404_and_corrupt_errors_while_404_falls_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let seen_uris: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_uris);
        let csv_body = b"id,name\n1,alice\n2,bob\n".to_vec();
        let csv_for_srv = csv_body.clone();

        let _srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_clone = Arc::clone(&seen_clone);
                let csv_for_srv = csv_for_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let seen_clone = Arc::clone(&seen_clone);
                        let csv_for_srv = csv_for_srv.clone();
                        async move {
                            let uri_str = req.uri().to_string();
                            seen_clone.lock().unwrap().push(uri_str.clone());
                            let path = req.uri().path();
                            if path == "/forbidden.csv.idx" {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::FORBIDDEN)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            if path == "/corrupt.csv.idx" {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"NOT_LBIDX")))
                                    .unwrap());
                            }
                            if path.ends_with(".idx") {
                                return Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            if req.method() == Method::HEAD {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_LENGTH, csv_for_srv.len().to_string())
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            if let Some(range_val) = req.headers().get(RANGE)
                                && let Ok(range_str) = range_val.to_str()
                                && let Some(spec) = range_str.strip_prefix("bytes=")
                                && let Some((s, e)) = spec.split_once('-')
                                && let (Ok(start), Ok(end_inc)) =
                                    (s.parse::<usize>(), e.parse::<usize>())
                            {
                                let end_exc = (end_inc + 1).min(csv_for_srv.len());
                                let slice = Bytes::copy_from_slice(&csv_for_srv[start..end_exc]);
                                let cr =
                                    format!("bytes {start}-{}/{}", end_exc - 1, csv_for_srv.len());
                                return Ok(Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(CONTENT_RANGE, cr)
                                    .header(CONTENT_LENGTH, slice.len().to_string())
                                    .body(Full::new(slice))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(csv_for_srv)))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(stream), svc)
                        .await;
                });
            }
        });

        let policy = loopback_policy(addr.port());

        // 1. get_all_if_found returns Ok(None) on 404, Err on 403.
        let store_404 = HttpRangeStore::new(
            format!("http://127.0.0.1:{}/missing.csv.idx", addr.port()),
            policy.clone(),
        )
        .unwrap();
        assert!(store_404.get_all_if_found().await.unwrap().is_none());

        let store_403 = HttpRangeStore::new(
            format!("http://127.0.0.1:{}/forbidden.csv.idx", addr.port()),
            policy.clone(),
        )
        .unwrap();
        let err_403 = store_403.get_all_if_found().await.unwrap_err();
        assert!(err_403.to_string().contains("403"), "{err_403}");

        // 2. 404 probe on signed query URL inserts .idx before ?query and falls back to Range GETs.
        let fallback = Feeder::open_with_options(
            "fallback",
            FeederConfig {
                path: format!("http://127.0.0.1:{}/fallback.csv?sig=1#frag", addr.port()),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy.clone()),
                ..FeederOptions::default()
            },
        )
        .await
        .expect("404 sidecar probe should fall back to Range GET indexing");
        assert_eq!(fallback.row_count(), Some(2));
        let recorded = seen_uris.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|u| u == "/fallback.csv.idx?sig=1"),
            "sidecar probe must insert .idx before query: {recorded:?}"
        );

        // 3. 403 probe error must surface immediately (never swallowed by Range GET fallback).
        let err_forbidden = Feeder::open_with_options(
            "forbidden",
            FeederConfig {
                path: format!("http://127.0.0.1:{}/forbidden.csv", addr.port()),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy.clone()),
                ..FeederOptions::default()
            },
        )
        .await
        .err()
        .expect("403 sidecar probe must fail");
        assert!(err_forbidden.to_string().contains("403"), "{err_forbidden}");

        // 4. Corrupt .idx bytes must surface InvalidIndex (never swallowed).
        let err_corrupt = Feeder::open_with_options(
            "corrupt",
            FeederConfig {
                path: format!("http://127.0.0.1:{}/corrupt.csv", addr.port()),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(policy),
                ..FeederOptions::default()
            },
        )
        .await
        .err()
        .expect("corrupt sidecar must fail");
        assert!(
            matches!(err_corrupt, FeederError::InvalidIndex { .. }),
            "expected InvalidIndex, got {err_corrupt:?}"
        );
    }

    #[test]
    fn sidecar_decode_rejects_index_size_overflow_without_panicking() {
        let mut bytes = Vec::with_capacity(31);
        bytes.extend_from_slice(SIDE_CAR_MAGIC);
        bytes.push(0); // FeederFormat::Csv
        bytes.extend_from_slice(&0u64.to_le_bytes()); // file_len
        bytes.extend_from_slice(&0x1fff_ffff_ffff_fffd_u64.to_le_bytes()); // row_count
        bytes.extend_from_slice(&2u32.to_le_bytes()); // header_len
        bytes.extend_from_slice(b"[]");
        assert_eq!(bytes.len(), 31);

        let err = SidecarIndex::decode(&bytes, Path::new("crafted.idx"))
            .expect_err("overflowing sidecar total byte size must return Err(InvalidIndex)");
        assert!(
            matches!(err, FeederError::InvalidIndex { .. }),
            "expected InvalidIndex, got {err:?}"
        );
    }

    #[tokio::test]
    async fn deny_all_hosts_blocks_object_store_and_redirects() {
        let mut routes = HashMap::new();
        routes.insert("/data.csv".to_string(), b"id\n1\n".to_vec());
        let srv = spawn_mock_range_server(routes).await;

        let deny_policy = SsrfPolicy {
            deny_all_hosts: true,
            allow_loopback: Some(vec![srv.addr.port()]),
            ..SsrfPolicy::default()
        };
        assert!(deny_policy.has_host_restrictions());

        let err = Feeder::open_with_options(
            "deny_all_remote",
            FeederConfig {
                path: format!("http://127.0.0.1:{}/data.csv", srv.addr.port()),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
            FeederOptions {
                ssrf_policy: Some(deny_policy.clone()),
                ..FeederOptions::default()
            },
        )
        .await
        .err()
        .expect("deny_all_hosts must block object_store fetch");
        assert_eq!(err.exit_code(), 3);
        assert_eq!(srv.range_requests.load(Ordering::Relaxed), 0);

        let cur =
            url::Url::parse(&format!("http://127.0.0.1:{}/data.csv", srv.addr.port())).unwrap();
        let redir_err = deny_policy
            .validate_redirect_url(
                &cur,
                &format!("http://localhost:{}/other.csv", srv.addr.port()),
                1,
            )
            .unwrap_err();
        assert!(matches!(
            redir_err,
            crate::safety::SsrfError::HostNotAllowed { .. }
        ));
    }
}
