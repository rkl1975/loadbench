//! OTLP/HTTP protobuf exporter configuration and SSRF-pinned client.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};

use crate::safety::{Redactor, SsrfPolicy};
use crate::telemetry::prometheus::{
    TelemetryError, TelemetrySnapshot, build_custom_headers, build_telemetry_pool_with_transport,
    format_collector_error_body, scrub_telemetry_error, validate_collector_url,
};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, SharedDnsResolver, TlsOptions, TransportPool,
    TransportRequest,
};

use super::encode::encode_otlp_metrics_protobuf;

/// Configuration for OTLP/HTTP protobuf metric export.
#[derive(Clone)]
pub struct OtlpConfig {
    pub endpoint: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
}

impl std::fmt::Debug for OtlpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct RedactedPairs<'a>(&'a [(String, String)]);
        impl std::fmt::Debug for RedactedPairs<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_list()
                    .entries(self.0.iter().map(|(k, v)| {
                        let shown = if crate::safety::is_sensitive_header_name(k) {
                            "<redacted>"
                        } else {
                            v.as_str()
                        };
                        (k, shown)
                    }))
                    .finish()
            }
        }
        let endpoint = Redactor::new().scrub_url(&self.endpoint);
        f.debug_struct("OtlpConfig")
            .field("endpoint", &endpoint)
            .field("headers", &RedactedPairs(&self.headers))
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl OtlpConfig {
    /// Create a new OTLP/HTTP config with a 10-second default timeout.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            headers: Vec::new(),
            timeout: Duration::from_secs(10),
        }
    }
}

/// OTLP/HTTP protobuf exporter routed through `loadbench-core`'s SSRF-pinned `TransportPool`
/// (`hyper` + `tokio-rustls` `ring`, zero `reqwest`).
pub struct OtlpExporter {
    endpoint: http::Uri,
    headers: HeaderMap,
    pool: TransportPool,
    redactor: Redactor,
}

impl OtlpExporter {
    /// Construct a new [`OtlpExporter`] enforcing `ssrf_policy` with default DNS/TLS/redactor.
    pub fn new(config: OtlpConfig, ssrf_policy: SsrfPolicy) -> Result<Self, TelemetryError> {
        let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
        Self::new_with_transport(
            config,
            ssrf_policy,
            dns,
            TlsOptions::default(),
            Redactor::new(),
        )
    }

    /// Construct a new [`OtlpExporter`] sharing the runner's DNS resolver, TLS options,
    /// and [`Redactor`].
    pub fn new_with_transport(
        config: OtlpConfig,
        ssrf_policy: SsrfPolicy,
        dns: SharedDnsResolver,
        tls: TlsOptions,
        redactor: Redactor,
    ) -> Result<Self, TelemetryError> {
        for (_, val) in &config.headers {
            redactor.add_header_secret(val);
        }
        let parsed = validate_collector_url(&config.endpoint, &ssrf_policy)
            .map_err(|err| scrub_telemetry_error(err, &redactor))?;
        let endpoint: http::Uri =
            parsed
                .as_str()
                .parse()
                .map_err(|err: http::uri::InvalidUri| TelemetryError::InvalidUrl {
                    url: redactor.scrub_url(&config.endpoint),
                    reason: redactor.scrub_str(&err.to_string()),
                })?;

        let mut headers = build_custom_headers(&config.headers, &redactor)?;
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );

        let pool = build_telemetry_pool_with_transport(config.timeout, ssrf_policy, dns, tls)?;
        Ok(Self {
            endpoint,
            headers,
            pool,
            redactor,
        })
    }

    /// Encode `snapshot` as OTLP `ExportMetricsServiceRequest` protobuf and POST it.
    pub async fn export(&self, snapshot: &TelemetrySnapshot) -> Result<(), TelemetryError> {
        let payload = encode_otlp_metrics_protobuf(snapshot);
        let req = TransportRequest {
            method: Method::POST,
            uri: self.endpoint.clone(),
            headers: self.headers.clone(),
            body: RequestBody::Bytes(Bytes::from(payload)),
        };

        let resp = self.pool.execute(0, 0, req, None).await?;
        if !resp.status.is_success() {
            return Err(TelemetryError::CollectorHttpStatus {
                status: resp.status,
                body: format_collector_error_body(&resp.body, &self.redactor),
            });
        }
        Ok(())
    }
}
