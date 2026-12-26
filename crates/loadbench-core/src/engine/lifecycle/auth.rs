//! Background `auth.refresh_interval` token acquisition and `arc-swap` publication.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::{
    AuthConfig, ConfigError, JwtAssertionConfig, OAuth2ClientAuthMethod,
    OAuth2ClientCredentialsConfig,
};
use crate::engine::secret_files::SecretFileSource;
use crate::safety::jwt::{
    JwtAlg, JwtSigningKey, OAuthToken, build_assertion_claims, client_credentials_form,
    jwt_bearer_form, parse_token_response, sign_jwt,
};
use crate::safety::{Redactor, SsrfPolicy, is_sensitive_field_name};
use crate::transport::{RequestBody, TransportError, TransportPool, TransportRequest};

use super::render::{
    evaluate_compiled_checks, execute_compiled_step, extract_from_response, header_map_to_pairs,
};
use super::types::{CompiledStep, LifecycleError, SharedVars};

/// Handle to the background `auth.refresh_interval` refresher task.
pub struct AuthRefresher {
    stop_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl AuthRefresher {
    /// Stop the background auth refresh task and await its completion.
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.handle.await;
    }
}

/// Execute the configured auth token strategy once immediately (so initial tokens are available
/// before traffic starts) and spawn a background refresher publishing new tokens into
/// `shared_vars` via `arc-swap`.
///
/// `auth.step` refreshes every `auth.refresh_interval`. `aws_sigv4` / `mtls_client_rotation`
/// are applied by the transport layer, so with no token strategy this returns an idle handle.
pub async fn start_auth_refresh(
    auth: &AuthConfig,
    target_base: &str,
    pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    shared_vars: SharedVars,
    redactor: Redactor,
    secret_files: &SecretFileSource,
) -> Result<AuthRefresher, LifecycleError> {
    let source = AuthTokenSource::from_config(auth, secret_files, &redactor)?;
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let Some(source) = source else {
        let handle = tokio::spawn(async move {
            while stop_rx.changed().await.is_ok() {
                if *stop_rx.borrow() {
                    break;
                }
            }
        });
        return Ok(AuthRefresher { stop_tx, handle });
    };

    // Run the initial token acquisition synchronously before load phases begin.
    let mut next = source
        .run_once(
            target_base,
            &pool,
            ssrf_policy.as_ref(),
            &shared_vars,
            &redactor,
        )
        .await?;

    let target = target_base.to_string();
    let handle = tokio::spawn(async move {
        let mut consecutive_failures: u32 = 0;
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(next) => {
                    next = match source
                        .run_once(&target, &pool, ssrf_policy.as_ref(), &shared_vars, &redactor)
                        .await
                    {
                        Ok(d) => {
                            consecutive_failures = 0;
                            d
                        }
                        // Best-effort: keep the previous token and back off on repeated errors.
                        Err(_) => {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            source.retry_backoff(consecutive_failures)
                        }
                    };
                }
            }
        }
    });

    Ok(AuthRefresher { stop_tx, handle })
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

struct LoadedJwtKey {
    key: Arc<JwtSigningKey>,
    sha256: [u8; 32],
}

/// Reloadable JWT signing key backed by [`SecretFileSource`].
///
/// Pre-loaded sources (MCP / ADR-0022 one-shot snapshots) stay pinned with zero filesystem I/O.
/// Reloadable sources re-read the key on each assertion refresh, compare SHA-256 content hashes,
/// and parse the replacement before swapping so corrupt or missing files fail closed without
/// overwriting the last valid key.
struct ReloadableJwtKey {
    alg: JwtAlg,
    path: String,
    secret_files: SecretFileSource,
    loaded: std::sync::Mutex<LoadedJwtKey>,
}

impl ReloadableJwtKey {
    fn load_initial(
        path: String,
        alg: JwtAlg,
        secret_files: SecretFileSource,
        redactor: &Redactor,
    ) -> Result<Self, LifecycleError> {
        let pem = secret_files
            .read(&path)
            .map_err(|e| auth_error("jwt_assertion", redactor.scrub_str(&e.to_string())))?;
        let key = JwtSigningKey::from_pem(&pem, alg)
            .map_err(|e| auth_error("jwt_assertion", redactor.scrub_str(&e.to_string())))?;
        let sha256 = sha256_bytes(&pem);
        Ok(Self {
            alg,
            path,
            secret_files,
            loaded: std::sync::Mutex::new(LoadedJwtKey {
                key: Arc::new(key),
                sha256,
            }),
        })
    }

    fn current_or_reload(&self, redactor: &Redactor) -> Result<Arc<JwtSigningKey>, LifecycleError> {
        if !self.secret_files.supports_reload() {
            let guard = self
                .loaded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return Ok(Arc::clone(&guard.key));
        }
        let pem = self
            .secret_files
            .read(&self.path)
            .map_err(|e| auth_error("jwt_assertion", redactor.scrub_str(&e.to_string())))?;
        let digest = sha256_bytes(&pem);
        {
            let guard = self
                .loaded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.sha256 == digest {
                return Ok(Arc::clone(&guard.key));
            }
        }
        let new_key = Arc::new(
            JwtSigningKey::from_pem(&pem, self.alg)
                .map_err(|e| auth_error("jwt_assertion", redactor.scrub_str(&e.to_string())))?,
        );
        let mut guard = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.key = Arc::clone(&new_key);
        guard.sha256 = digest;
        Ok(new_key)
    }
}

/// A compiled auth token strategy.
enum AuthTokenSource {
    Step {
        compiled: Arc<CompiledStep>,
        interval: Duration,
    },
    OAuth2 {
        cfg: OAuth2ClientCredentialsConfig,
        fallback: Duration,
    },
    Jwt {
        cfg: Box<JwtAssertionConfig>,
        key: ReloadableJwtKey,
        ttl: Duration,
        fallback: Duration,
    },
}

/// Refresh cadence used when a token endpoint omits `expires_in` and no `refresh_interval` is set.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(300);

fn auth_error(strategy: &str, detail: impl Into<String>) -> LifecycleError {
    LifecycleError::Auth {
        strategy: strategy.to_string(),
        detail: detail.into(),
    }
}

impl AuthTokenSource {
    fn from_config(
        auth: &AuthConfig,
        secret_files: &SecretFileSource,
        redactor: &Redactor,
    ) -> Result<Option<Self>, LifecycleError> {
        let base_interval = auth.refresh_interval_duration()?;
        if let Some(step) = &auth.step {
            let interval = base_interval.ok_or_else(|| {
                LifecycleError::Config(ConfigError::SemanticValidation {
                    instance_path: "/auth/refresh_interval".to_string(),
                    message: "auth.refresh_interval is required when auth.step is set".to_string(),
                })
            })?;
            let compiled = Arc::new(CompiledStep::compile(step, 0, "/auth/step")?);
            return Ok(Some(Self::Step { compiled, interval }));
        }
        if let Some(cfg) = &auth.oauth2_client_credentials {
            redactor.add_global_secret(&cfg.client_secret);
            return Ok(Some(Self::OAuth2 {
                cfg: cfg.clone(),
                fallback: base_interval.unwrap_or(DEFAULT_TOKEN_REFRESH),
            }));
        }
        if let Some(cfg) = &auth.jwt_assertion {
            let alg = JwtAlg::parse(&cfg.alg)
                .map_err(|e| auth_error("jwt_assertion", redactor.scrub_str(&e.to_string())))?;
            let key = ReloadableJwtKey::load_initial(
                cfg.private_key_path.clone(),
                alg,
                secret_files.clone(),
                redactor,
            )?;
            let ttl = cfg.ttl_duration()?;
            return Ok(Some(Self::Jwt {
                cfg: Box::new(cfg.clone()),
                key,
                ttl,
                fallback: base_interval.unwrap_or_else(|| refresh_fraction(ttl)),
            }));
        }
        Ok(None)
    }

    fn retry_backoff(&self, consecutive_failures: u32) -> Duration {
        match self {
            Self::Step { interval, .. } => *interval,
            Self::OAuth2 { fallback, .. } | Self::Jwt { fallback, .. } => {
                // Retry transient failures promptly, then back off exponentially up to 30s.
                let base =
                    (*fallback / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
                let cap = (*fallback).clamp(Duration::from_secs(1), Duration::from_secs(30));
                let shift = consecutive_failures.saturating_sub(1).min(10);
                base.saturating_mul(1u32 << shift).min(cap)
            }
        }
    }

    /// Acquire a token once; returns the delay until the next refresh.
    async fn run_once(
        &self,
        target_base: &str,
        pool: &TransportPool,
        ssrf_policy: Option<&SsrfPolicy>,
        shared_vars: &SharedVars,
        redactor: &Redactor,
    ) -> Result<Duration, LifecycleError> {
        match self {
            Self::Step { compiled, interval } => {
                run_auth_once(
                    compiled,
                    target_base,
                    pool,
                    ssrf_policy,
                    shared_vars,
                    redactor,
                )
                .await?;
                Ok(*interval)
            }
            Self::OAuth2 { cfg, fallback } => {
                let (body, basic) = match cfg.auth_method.unwrap_or_default() {
                    OAuth2ClientAuthMethod::ClientSecretPost => (
                        Zeroizing::new(client_credentials_form(
                            &cfg.client_id,
                            &cfg.client_secret,
                            cfg.scope.as_deref(),
                            cfg.audience.as_deref(),
                        )),
                        None,
                    ),
                    OAuth2ClientAuthMethod::ClientSecretBasic => {
                        let mut ser = url::form_urlencoded::Serializer::new(String::new());
                        ser.append_pair("grant_type", "client_credentials");
                        if let Some(scope) = cfg.scope.as_deref() {
                            ser.append_pair("scope", scope);
                        }
                        if let Some(aud) = cfg.audience.as_deref() {
                            ser.append_pair("audience", aud);
                        }
                        let enc = |v: &str| {
                            url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
                        };
                        let creds = Zeroizing::new(format!(
                            "{}:{}",
                            enc(&cfg.client_id),
                            enc(&cfg.client_secret)
                        ));
                        let basic = Zeroizing::new(format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD.encode(creds.as_bytes())
                        ));
                        redactor.add_header_secret(&basic);
                        (Zeroizing::new(ser.finish()), Some(basic))
                    }
                };
                let token = request_token(
                    "oauth2_client_credentials",
                    &cfg.token_url,
                    &body,
                    basic.as_deref().map(String::as_str),
                    pool,
                    ssrf_policy,
                    redactor,
                )
                .await?;
                publish_token(cfg.token_var(), &token.access_token, shared_vars, redactor);
                Ok(token.refresh_after(*fallback))
            }
            Self::Jwt {
                cfg,
                key,
                ttl,
                fallback,
            } => {
                let signing_key = key.current_or_reload(redactor)?;
                let subject = cfg.subject.as_deref().unwrap_or(&cfg.issuer);
                let claims = build_assertion_claims(
                    &cfg.issuer,
                    subject,
                    &cfg.audience,
                    *ttl,
                    std::time::SystemTime::now(),
                    None,
                );
                let assertion = Zeroizing::new(
                    sign_jwt(cfg.kid.as_deref(), &claims, &signing_key)
                        .map_err(|e| auth_error("jwt_assertion", e.to_string()))?,
                );
                if let Some(token_url) = &cfg.token_url {
                    redactor.add_header_secret(&assertion);
                    let body = Zeroizing::new(jwt_bearer_form(&assertion, cfg.scope.as_deref()));
                    let token = request_token(
                        "jwt_assertion",
                        token_url,
                        &body,
                        None,
                        pool,
                        ssrf_policy,
                        redactor,
                    )
                    .await?;
                    publish_token(cfg.token_var(), &token.access_token, shared_vars, redactor);
                    Ok(token.refresh_after(*fallback))
                } else {
                    publish_token(cfg.token_var(), &assertion, shared_vars, redactor);
                    Ok(*fallback)
                }
            }
        }
    }
}

/// 80% of `d`, at least one second.
fn refresh_fraction(d: Duration) -> Duration {
    d.mul_f64(0.8).max(Duration::from_secs(1))
}

/// Store `token` in `shared_vars[var]` and taint it in the [`Redactor`].
pub(super) fn publish_token(var: &str, token: &str, shared_vars: &SharedVars, redactor: &Redactor) {
    redactor.add_header_secret(token);
    let mut next = (**shared_vars.load()).clone();
    next.insert(var.to_string(), token.to_string());
    shared_vars.store(Arc::new(next));
}

/// Maximum token endpoint response body accepted.
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;

/// POST a form to an OAuth2 token endpoint through the SSRF-checked [`TransportPool`].
async fn request_token(
    strategy: &str,
    token_url: &str,
    form: &str,
    authorization: Option<&str>,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    redactor: &Redactor,
) -> Result<OAuthToken, LifecycleError> {
    let uri: Uri =
        token_url
            .parse()
            .map_err(|e: http::uri::InvalidUri| LifecycleError::InvalidUri {
                uri: redactor.scrub_url(token_url),
                detail: redactor.scrub_str(&e.to_string()),
            })?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    if let Some(auth) = authorization {
        let mut v = HeaderValue::from_str(auth)
            .map_err(|_| auth_error(strategy, "invalid client credentials for Basic auth"))?;
        v.set_sensitive(true);
        headers.insert(http::header::AUTHORIZATION, v);
    }
    let req = TransportRequest {
        method: Method::POST,
        uri,
        headers,
        body: RequestBody::Bytes(Bytes::copy_from_slice(form.as_bytes())),
    };
    let step = || format!("auth/{strategy}");
    // Token endpoint calls are a single hop that is never SigV4-signed: the pool's request
    // signer (`auth.aws_sigv4`) targets the user's AWS service, and signing here would replace
    // Basic client auth and leak the AWS key id / session token to the IdP. Redirects are never
    // followed (a 307/308 would replay the secret form body to another origin); any 3xx fails
    // below. The SSRF policy still applies to the token URL.
    let policy = ssrf_policy.or_else(|| pool.ssrf_policy());
    if let Some(policy) = policy {
        let url = url::Url::parse(token_url).map_err(|e| LifecycleError::InvalidUri {
            uri: redactor.scrub_url(token_url),
            detail: redactor.scrub_str(&e.to_string()),
        })?;
        policy
            .validate_url_pre_dns(&url)
            .map_err(|e| LifecycleError::Transport {
                step: step(),
                source: TransportError::from(e),
            })?;
    }
    let resp = pool
        .execute_hop(0, 0, req, None, policy, false)
        .await
        .map_err(|source| LifecycleError::Transport {
            step: step(),
            source,
        })?;
    let status = resp.status.as_u16();
    if status >= 300 {
        return Err(LifecycleError::HttpStatus {
            step: step(),
            status,
        });
    }
    if resp.body.len() > MAX_TOKEN_RESPONSE_BYTES {
        return Err(auth_error(strategy, "token response exceeds 256 KiB"));
    }
    parse_token_response(&resp.body)
        .map_err(|e| auth_error(strategy, redactor.scrub_str(&e.to_string())))
}

async fn run_auth_once(
    compiled: &CompiledStep,
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
) -> Result<(), LifecycleError> {
    let current = shared_vars.load();
    let (req, _url) = compiled.render_request(target_base, &current)?;
    let resp = execute_compiled_step(pool, 0, 0, req, None, ssrf_policy)
        .await
        .map_err(|source| LifecycleError::Transport {
            step: compiled.label.clone(),
            source,
        })?;

    let status = resp.status.as_u16();
    let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

    if compiled.checks.is_empty() {
        if status >= 400 {
            return Err(LifecycleError::HttpStatus {
                step: compiled.label.clone(),
                status,
            });
        }
    } else {
        evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref()).map_err(
            |source| LifecycleError::Check {
                step: compiled.label.clone(),
                source,
            },
        )?;
    }

    let extracted = extract_from_response(
        &compiled.label,
        &compiled.extracts,
        json_body.as_ref(),
        &header_map_to_pairs(&resp.headers),
    )?;
    let mut next_ctx = (**shared_vars.load()).clone();
    for (name, val, is_secret) in extracted {
        if is_secret || is_sensitive_field_name(&name) {
            redactor.add_header_secret(&val);
        }
        next_ctx.insert(name, val);
    }
    shared_vars.store(Arc::new(next_ctx));
    Ok(())
}
