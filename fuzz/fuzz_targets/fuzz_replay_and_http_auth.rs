//! Fuzz M7 traffic-replay readers (HAR / NDJSON / OTLP) and the MCP Streamable-HTTP auth
//! layer (`HttpAuthConfig` / `HttpAuthLayer`) (M10 #182).
//!
//! Invariants: replay readers never panic, respect their record / body / input caps, and emit
//! monotonic offsets with upper-case methods; the auth layer only lets a request through when
//! its `Host` / `:authority` and `Origin` are allow-listed and the bearer token (or verified
//! mTLS peer) matches, and `HttpAuthConfig`'s `Debug` never prints the bearer token.
#![no_main]

use std::convert::Infallible;
use std::ops::ControlFlow;
use std::sync::OnceLock;

use axum::body::Body;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, Version, header};
use libfuzzer_sys::fuzz_target;
use loadbench_core::importers::replay::{
    ReaderStats, ReplayFormat, ReplayLimits, detect_format, read_events,
};
use loadbench_mcp::http_auth::{HttpAuthConfig, HttpAuthLayer, MtlsPeerVerified};
use tower::{Layer, Service, ServiceExt, service_fn};

/// Gitleaks-safe dummy bearer token.
const DUMMY_TOKEN: &str = "fuzzfuzzfuzzfuzzfuzzfuzz";

const LIMITS: ReplayLimits = ReplayLimits {
    max_input_bytes: 1024 * 1024,
    max_records: 256,
    max_line_bytes: 64 * 1024,
    max_body_bytes: 4 * 1024,
};

#[derive(Debug)]
enum HeaderSlot {
    Host,
    Origin,
    Authorization,
    Other(u8),
}

struct AuthCase<'a> {
    custom_token: Option<&'a str>,
    require_mtls: bool,
    allowed_hosts: Vec<&'a str>,
    allowed_origins: Vec<&'a str>,
    ephemeral_port: u16,
    uri: &'a [u8],
    version: u8,
    headers: Vec<(HeaderSlot, &'a [u8])>,
    mtls_verified: bool,
    use_dummy_bearer: bool,
}

/// Auth input layout: `[flags u8][port u16 BE]` then NUL-separated fields
/// `token \0 allowed_hosts \0 allowed_origins \0 uri \0 headers`; host / origin lists are
/// `\n`-separated, headers are `name: value` lines (`host`, `origin`, `authorization`, anything
/// else becomes an `x-fuzz-*` header). `flags`: bit0 require_mtls, bit1 mtls_verified, bit2
/// use the dummy bearer, bit3 empty token field means `None`, bits4-5 HTTP version.
fn parse_auth_case(data: &[u8]) -> Option<AuthCase<'_>> {
    if data.len() < 3 {
        return None;
    }
    let flags = data[0];
    let port = u16::from_be_bytes([data[1], data[2]]);
    let parts: Vec<&[u8]> = data[3..].splitn(5, |b| *b == 0).collect();
    let field = |i: usize| parts.get(i).copied().unwrap_or_default();
    let text = |i: usize| std::str::from_utf8(field(i)).ok();
    let token = text(0)?;
    let lines = |i: usize| -> Vec<&str> {
        text(i)
            .map(|t| t.split('\n').filter(|l| !l.is_empty()).collect())
            .unwrap_or_default()
    };
    let mut headers = Vec::new();
    for line in field(4).split(|b| *b == b'\n') {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let slot = match name.to_ascii_lowercase().as_slice() {
            b"host" => HeaderSlot::Host,
            b"origin" => HeaderSlot::Origin,
            b"authorization" => HeaderSlot::Authorization,
            other => HeaderSlot::Other(other.first().copied().unwrap_or(0)),
        };
        headers.push((slot, value[1..].trim_ascii()));
    }
    let case = AuthCase {
        custom_token: (flags & 0x08 == 0 || !token.is_empty()).then_some(token),
        require_mtls: flags & 0x01 != 0,
        allowed_hosts: lines(1),
        allowed_origins: lines(2),
        ephemeral_port: port,
        uri: field(3),
        version: (flags >> 4) & 0x03,
        headers,
        mtls_verified: flags & 0x02 != 0,
        use_dummy_bearer: flags & 0x04 != 0,
    };
    Some(case)
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio runtime")
    })
}

fn check_replay(data: &[u8], format: ReplayFormat) {
    let mut last_offset = None;
    let mut sink = |ev: loadbench_core::importers::replay::ReplayEvent| {
        if let Some(prev) = last_offset {
            assert!(ev.offset >= prev, "replay offsets must be non-decreasing");
        }
        last_offset = Some(ev.offset);
        assert!(
            !ev.method.bytes().any(|b| b.is_ascii_lowercase()),
            "replay method not upper-case: {:?}",
            ev.method
        );
        if let Some(body) = &ev.body {
            assert!(
                body.len() <= LIMITS.max_body_bytes,
                "replay body exceeds cap"
            );
        }
        ControlFlow::Continue(())
    };
    if let Ok(ReaderStats {
        records_read,
        events_emitted,
        bytes_read,
        ..
    }) = read_events(data, format, &LIMITS, &mut sink)
    {
        assert!(events_emitted <= records_read, "more events than records");
        assert!(records_read <= LIMITS.max_records, "record cap exceeded");
        assert!(
            bytes_read <= data.len() as u64,
            "read more bytes than supplied"
        );
    }
}

fn host_value_allowed(cfg: &HttpAuthConfig, value: &str) -> bool {
    let v = value.trim();
    cfg.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(v))
}

fn check_auth(case: AuthCase<'_>) {
    let token = if case.use_dummy_bearer {
        Some(DUMMY_TOKEN.to_string())
    } else {
        case.custom_token.map(str::to_string)
    };
    let mut config = HttpAuthConfig {
        bearer_token: token.clone(),
        require_mtls: case.require_mtls,
        allowed_hosts: case
            .allowed_hosts
            .iter()
            .take(8)
            .map(|s| s.to_string())
            .collect(),
        allowed_origins: case
            .allowed_origins
            .iter()
            .take(8)
            .map(|s| s.to_string())
            .collect(),
    };
    config.allowed_hosts.push("localhost:0".to_string());

    let has_token = token.as_deref().is_some_and(|t| !t.trim().is_empty());
    assert_eq!(
        config.validate().is_ok(),
        has_token || case.require_mtls,
        "validate() disagrees with configured auth mechanisms"
    );
    // The token may legitimately reappear inside a (fuzzer-chosen) allowed host / origin.
    let token_in_lists = config
        .allowed_hosts
        .iter()
        .chain(&config.allowed_origins)
        .any(|v| v.contains(DUMMY_TOKEN));
    if case.use_dummy_bearer && !token_in_lists {
        assert!(
            !format!("{config:?}").contains(DUMMY_TOKEN),
            "HttpAuthConfig Debug leaked the bearer token"
        );
    }
    config.resolve_ephemeral_port(case.ephemeral_port);
    if case.ephemeral_port != 0 {
        assert!(
            !config.allowed_hosts.iter().any(|h| h.ends_with(":0")),
            "ephemeral :0 placeholder survived resolution"
        );
    }

    let version = match case.version % 4 {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        _ => Version::HTTP_3,
    };
    let mut builder = Request::builder().version(version);
    if let Ok(uri) = http::Uri::try_from(case.uri) {
        builder = builder.uri(uri);
    }
    let Ok(mut req) = builder.body(Body::empty()) else {
        return;
    };
    for (slot, value) in case.headers.iter().take(12) {
        let Ok(value) = HeaderValue::from_bytes(value) else {
            continue;
        };
        let name = match slot {
            HeaderSlot::Host => header::HOST,
            HeaderSlot::Origin => header::ORIGIN,
            HeaderSlot::Authorization => header::AUTHORIZATION,
            HeaderSlot::Other(n) => {
                match HeaderName::from_bytes(format!("x-fuzz-{n}").as_bytes()) {
                    Ok(n) => n,
                    Err(_) => continue,
                }
            }
        };
        req.headers_mut().append(name, value);
    }
    if case.mtls_verified {
        req.extensions_mut().insert(MtlsPeerVerified);
    }

    let hosts: Vec<String> = req
        .headers()
        .get_all(header::HOST)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let host_count = req.headers().get_all(header::HOST).iter().count();
    let authority = req.uri().authority().map(|a| a.as_str().to_string());
    let origins: Vec<String> = req
        .headers()
        .get_all(header::ORIGIN)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let origin_count = req.headers().get_all(header::ORIGIN).iter().count();
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let inner = service_fn(|_req: Request<Body>| async {
        Ok::<_, Infallible>(Response::new(Body::empty()))
    });
    let mut svc = HttpAuthLayer::new(config.clone()).layer(inner);
    let status = runtime().block_on(async {
        let ready = svc.ready().await.expect("infallible");
        ready.call(req).await.expect("infallible").status()
    });

    if status == StatusCode::OK {
        // Authority.
        assert!(
            host_count <= 1,
            "request with duplicate Host headers was admitted"
        );
        match hosts.first() {
            Some(h) => assert!(host_value_allowed(&config, h), "disallowed Host admitted"),
            None => {
                assert!(
                    matches!(version, Version::HTTP_2 | Version::HTTP_3),
                    "missing Host admitted on HTTP/1.x"
                );
                let auth = authority
                    .as_deref()
                    .expect("authority required without Host");
                assert!(
                    host_value_allowed(&config, auth),
                    "disallowed :authority admitted"
                );
            }
        }
        // Origin.
        assert!(origin_count <= 1, "duplicate Origin admitted");
        if origin_count == 1 {
            let o = origins.first().expect("valid Origin header");
            assert!(
                config
                    .allowed_origins
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(o.trim())),
                "disallowed Origin admitted"
            );
        }
        // Authentication.
        if has_token {
            let expected = format!("Bearer {}", token.as_deref().unwrap_or_default());
            assert_eq!(
                auth_header.as_deref(),
                Some(expected.as_str()),
                "bad bearer admitted"
            );
        } else {
            assert!(
                case.require_mtls && case.mtls_verified,
                "unauthenticated request admitted"
            );
        }
    } else {
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
            "unexpected auth status {status}"
        );
    }
}

// Input layout: `[mode u8]` then mode-specific bytes. Even `mode` = replay (`mode >> 1`
// picks Auto / HAR / NDJSON / OTLP; the rest is the trace), odd `mode` = HTTP auth (see
// `parse_auth_case`).
fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    if mode & 0x01 == 0 {
        let detected = detect_format(body);
        assert!(
            detected != ReplayFormat::Auto,
            "detect_format must pick a concrete format"
        );
        let format = match (mode >> 1) % 4 {
            0 => ReplayFormat::Auto,
            1 => ReplayFormat::Har,
            2 => ReplayFormat::Ndjson,
            _ => ReplayFormat::Otlp,
        };
        check_replay(body, format);
    } else if let Some(case) = parse_auth_case(body) {
        check_auth(case);
    }
});
