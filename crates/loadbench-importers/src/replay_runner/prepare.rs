//! Replay request normalization, mutation gating, URL rebasing, and credential stripping.

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use url::Url;

use super::types::{PrepareCounters, PrepareOutcome, PreparedRequest, ReplayOptions};
use crate::replay::ReplayEvent;
use loadbench_core::safety::{is_sensitive_header_name, is_sensitive_query_param};

/// Headers that describe the original connection or framing and are never replayed.
const DROPPED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "accept-encoding",
    // Method-override headers could turn a replayed GET into a mutation server-side.
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Returns `true` for methods the mutation gate lets through by default (`GET`, `HEAD`,
/// `OPTIONS`); everything else is treated as potentially state-changing.
#[must_use]
pub fn is_safe_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// Rebase `recorded` onto `target`, keeping only path and query.
///
/// `recorded` may be absolute or origin-form (`/p?q`). A path prefix on `target` is kept in front
/// of the recorded path.
pub fn rebase_url(recorded: &str, target: &Url) -> Result<Url, String> {
    let (path, query) = if recorded.starts_with('/') {
        let parsed = Url::parse("http://rebase.invalid")
            .and_then(|base| base.join(recorded))
            .map_err(|e| format!("invalid recorded path '{recorded}': {e}"))?;
        (
            parsed.path().to_string(),
            parsed.query().map(str::to_string),
        )
    } else {
        let parsed =
            Url::parse(recorded).map_err(|e| format!("invalid recorded URL '{recorded}': {e}"))?;
        (
            parsed.path().to_string(),
            parsed.query().map(str::to_string),
        )
    };
    let mut out = target.clone();
    let prefix = target.path().trim_end_matches('/');
    out.set_path(&format!("{prefix}{path}"));
    out.set_query(query.as_deref());
    out.set_fragment(None);
    // Never inherit credentials from the target's userinfo for a replayed request.
    let _ = out.set_username("");
    let _ = out.set_password(None);
    Ok(out)
}

/// Remove sensitive query parameters from `url` (original encoding of the rest is preserved).
/// Returns the number removed.
pub fn strip_sensitive_query(url: &mut Url) -> usize {
    strip_query_params(url, true, true)
}

fn strip_query_params(url: &mut Url, strip_auth: bool, strip_method_override: bool) -> usize {
    let Some(query) = url.query().map(str::to_string) else {
        return 0;
    };
    let mut removed = 0usize;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|segment| {
            if segment.is_empty() {
                return false;
            }
            let name = segment.split('=').next().unwrap_or("");
            let decoded = percent_encoding::percent_decode_str(&name.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned();
            // `_method` is a method-override convention (Rails, Laravel): never replay it.
            let drop_auth = strip_auth && is_sensitive_query_param(&decoded);
            let drop_method =
                strip_method_override && decoded.trim().eq_ignore_ascii_case("_method");
            if drop_auth || drop_method {
                removed += 1;
                false
            } else {
                true
            }
        })
        .collect();
    if removed > 0 {
        if kept.is_empty() {
            url.set_query(None);
        } else {
            url.set_query(Some(&kept.join("&")));
        }
    }
    removed
}

/// Normalize one [`ReplayEvent`] into a sendable request, applying the mutation gate, host
/// rebasing, and credential stripping.
pub fn prepare_request(
    event: &ReplayEvent,
    options: &ReplayOptions,
    counters: &mut PrepareCounters,
) -> Result<PreparedRequest, PrepareOutcome> {
    let method = Method::from_bytes(event.method.as_bytes())
        .map_err(|e| PrepareOutcome::Invalid(format!("invalid method '{}': {e}", event.method)))?;
    if !options.allow_mutations && !is_safe_method(&event.method) {
        return Err(PrepareOutcome::SkippedMutation);
    }

    let mut url = if options.replay_recorded_hosts {
        let parsed = Url::parse(&event.url).map_err(|_| {
            PrepareOutcome::Invalid(format!(
                "recorded URL '{}' has no host to replay against",
                event.url
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(PrepareOutcome::Invalid(format!(
                "unsupported scheme '{}'",
                parsed.scheme()
            )));
        }
        parsed
    } else {
        let target = options.target.as_ref().ok_or_else(|| {
            PrepareOutcome::Invalid("no target URL configured for rebasing".to_string())
        })?;
        rebase_url(&event.url, target).map_err(PrepareOutcome::Invalid)?
    };
    url.set_fragment(None);

    if !options.preserve_auth {
        counters.stripped_query_params += strip_sensitive_query(&mut url) as u64;
        let _ = url.set_username("");
        let _ = url.set_password(None);
    } else {
        let _ = strip_query_params(&mut url, false, true);
    }

    let mut headers = HeaderMap::new();
    for (name, value) in &event.headers {
        if !options.preserve_auth && is_sensitive_header_name(name) {
            counters.stripped_headers += 1;
            continue;
        }
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.starts_with(':') || DROPPED_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.append(n, v);
        }
    }

    let body = if is_safe_method(&event.method) {
        None
    } else {
        event.body.clone()
    };
    Ok(PreparedRequest {
        method,
        url,
        headers,
        body,
    })
}
