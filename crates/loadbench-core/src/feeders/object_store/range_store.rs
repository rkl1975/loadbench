//! Pure-Rust SSRF-pinned HTTP Range client and newline-aligned byte-range helper.

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use url::Url;

use crate::config::types::{FeederObjectStoreConfig, ObjectStoreScheme};
use crate::feeders::object_store_auth::{
    StoreAuth, build_store_auth, resolve_object_store_uri, store_dns,
};
use crate::feeders::{FeederError, ObjectStoreAuthOptions};
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{
    PoolMode, RedirectHop, RequestBody, ShutdownController, TransportConfig, TransportError,
    TransportPool, TransportRequest, TransportResponse, prepare_redirect_hop,
};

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
/// Azure Shared Key / SAS); see [`crate::feeders::object_store_auth`].
#[derive(Clone)]
pub struct HttpRangeStore {
    pub(super) raw_uri: String,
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

    fn invalid_range_response_error(&self, range_header: &str, detail: String) -> FeederError {
        let scrubbed_uri = self.redactor.scrub_url(&self.raw_uri);
        let msg = self.redactor.scrub_str(&format!(
            "HTTP Range GET '{scrubbed_uri}' ({range_header}) returned invalid 206 response: {detail}"
        ));
        if self.auth.is_authenticated() {
            FeederError::ObjectStore(msg)
        } else {
            FeederError::Io {
                path: PathBuf::from(scrubbed_uri),
                source: std::io::Error::other(msg),
            }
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

        if range_resp.status == StatusCode::PARTIAL_CONTENT {
            return validate_single_part_content_range(
                &range_resp.headers,
                range_resp.body.len(),
                0,
                1,
            )
            .map_err(|detail| self.invalid_range_response_error("bytes=0-0", detail))
            .and_then(|content_range| {
                content_range.complete_length.ok_or_else(|| {
                    self.invalid_range_response_error(
                        "bytes=0-0",
                        "Content-Range complete length is unknown".to_string(),
                    )
                })
            });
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
                validate_single_part_content_range(
                    &resp.headers,
                    resp.body.len(),
                    start,
                    end_exclusive,
                )
                .map_err(|detail| self.invalid_range_response_error(&range_header, detail))?;
                Ok(resp.body)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SingleByteContentRange {
    start: u64,
    end_inclusive: u64,
    complete_length: Option<u64>,
}

fn parse_decimal_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_single_byte_content_range(value: &str) -> Option<SingleByteContentRange> {
    let unit = value.get(..5)?;
    if !unit.eq_ignore_ascii_case("bytes") || value.as_bytes().get(5) != Some(&b' ') {
        return None;
    }
    let (range, complete_len_str) = value.get(6..)?.split_once('/')?;
    let (start_str, end_str) = range.split_once('-')?;
    let start = parse_decimal_u64(start_str)?;
    let end_inclusive = parse_decimal_u64(end_str)?;
    let complete_length = if complete_len_str == "*" {
        None
    } else {
        Some(parse_decimal_u64(complete_len_str)?)
    };
    if start > end_inclusive || complete_length.is_some_and(|complete| end_inclusive >= complete) {
        return None;
    }
    Some(SingleByteContentRange {
        start,
        end_inclusive,
        complete_length,
    })
}

fn complete_length_display(complete_length: Option<u64>) -> String {
    complete_length.map_or_else(|| "*".to_string(), |complete| complete.to_string())
}

/// Validate that a single-part `206` response is exactly the requested range, or the shorter
/// tail available at end-of-object. Multipart responses and non-EOF subsets fail closed because
/// this API cannot communicate a byte offset or multiple disconnected parts to callers.
fn validate_single_part_content_range(
    headers: &HeaderMap,
    body_len: usize,
    requested_start: u64,
    requested_end_exclusive: u64,
) -> Result<SingleByteContentRange, String> {
    if headers.get_all(CONTENT_TYPE).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(';').next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case("multipart/byteranges")
            })
        })
    }) {
        return Err("multipart/byteranges 206 response is unsupported".to_string());
    }

    let mut content_ranges = headers.get_all(CONTENT_RANGE).iter();
    let raw = content_ranges
        .next()
        .ok_or_else(|| "missing Content-Range header".to_string())?;
    if content_ranges.next().is_some() {
        return Err("multiple Content-Range headers".to_string());
    }
    let text = raw
        .to_str()
        .map_err(|_| "non-ASCII Content-Range header".to_string())?;
    let content_range = parse_single_byte_content_range(text)
        .ok_or_else(|| "malformed Content-Range header".to_string())?;

    let enclosed_len = (content_range.end_inclusive - content_range.start)
        .checked_add(1)
        .ok_or_else(|| "malformed Content-Range header".to_string())?;
    if enclosed_len != body_len as u64 {
        return Err(format!(
            "Content-Range bytes {}-{}/{} length {enclosed_len} does not match body length {body_len}",
            content_range.start,
            content_range.end_inclusive,
            complete_length_display(content_range.complete_length)
        ));
    }

    if requested_start >= requested_end_exclusive {
        return Err("invalid empty requested byte range".to_string());
    }
    let requested_end_inclusive = requested_end_exclusive - 1;
    if content_range.start != requested_start {
        return Err(format!(
            "Content-Range starts at byte {} instead of requested byte {requested_start}",
            content_range.start
        ));
    }
    if content_range.end_inclusive > requested_end_inclusive {
        return Err(format!(
            "Content-Range ends at byte {} past requested byte {requested_end_inclusive}",
            content_range.end_inclusive
        ));
    }
    let short_at_eof = content_range
        .complete_length
        .is_some_and(|complete| content_range.end_inclusive + 1 == complete);
    if content_range.end_inclusive < requested_end_inclusive && !short_at_eof {
        return Err(format!(
            "Content-Range bytes {}-{}/{} is a non-EOF subset of the requested range",
            content_range.start,
            content_range.end_inclusive,
            complete_length_display(content_range.complete_length)
        ));
    }
    Ok(content_range)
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
// allow-public-api: re-exported at loadbench_core::feeders::object_store::align_slice_to_newlines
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
