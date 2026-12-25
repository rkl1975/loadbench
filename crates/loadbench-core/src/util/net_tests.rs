use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

#[test]
fn default_options_are_fail_closed() {
    let opts = LoopbackOptions::default();
    assert!(!opts.allow_localhost_subdomains);
    assert!(!opts.allow_trailing_dot);
    assert!(!opts.allow_ipv4_mapped);
}

#[test]
fn loopback_url_rejects_adversarial_inputs_by_default() {
    let strict = LoopbackOptions::default();
    let permissive = LoopbackOptions {
        allow_localhost_subdomains: true,
        allow_trailing_dot: true,
        allow_ipv4_mapped: true,
    };

    // Standard loopback forms always pass.
    assert!(is_loopback_url("http://127.0.0.1:8080/health", strict));
    assert!(is_loopback_url("http://localhost:8080/jwks", strict));
    assert!(is_loopback_url("http://[::1]:8080/", strict));

    // Subdomain bypass blocked by default, allowed only when opted in.
    assert!(!is_loopback_url("http://evil.localhost/jwks", strict));
    assert!(is_loopback_url("http://evil.localhost/jwks", permissive));
    assert!(!is_loopback_url("http://.localhost/jwks", permissive));
    assert!(!is_loopback_url("http://evil..localhost/jwks", permissive));

    // Single trailing dot gated by option; double trailing dot always rejected.
    assert!(!is_loopback_url("http://localhost./jwks", strict));
    assert!(is_loopback_url("http://localhost./jwks", permissive));
    assert!(!is_loopback_url("http://localhost..", strict));
    assert!(!is_loopback_url("http://localhost..", permissive));

    // Template syntax fails closed before URL parsing regardless of flags.
    assert!(!is_loopback_url("http://{h}.localhost", strict));
    assert!(!is_loopback_url("http://{h}.localhost", permissive));
    assert!(!is_loopback_url("http://{{h}}.localhost:8000", permissive));
    assert!(!is_loopback_url(
        "http://127.0.0.1:8000/${PATH}",
        permissive
    ));

    // IPv4-mapped IPv6 gated by option.
    assert!(!is_loopback_url("http://[::ffff:127.0.0.1]", strict));
    assert!(is_loopback_url("http://[::ffff:127.0.0.1]", permissive));

    // Userinfo confusion always fails closed.
    assert!(!is_loopback_url(
        "http://127.0.0.1@evil.example.com/",
        strict
    ));
    assert!(!is_loopback_url(
        "http://127.0.0.1@evil.example.com/",
        permissive
    ));

    // WHATWG URL parser normalizes shorthand IPv4 `127.1` to `127.0.0.1`.
    assert!(is_loopback_url("http://127.1", strict));
}

#[test]
fn loopback_host_handles_all_variants() {
    let strict = LoopbackOptions::default();
    let mapped = LoopbackOptions {
        allow_ipv4_mapped: true,
        ..LoopbackOptions::default()
    };

    assert!(is_loopback_host(
        &url::Host::Ipv4(Ipv4Addr::LOCALHOST),
        strict
    ));
    assert!(!is_loopback_host(
        &url::Host::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        strict
    ));
    assert!(is_loopback_host(
        &url::Host::Ipv6(Ipv6Addr::LOCALHOST),
        strict
    ));

    let v4_mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    assert!(!is_loopback_host(&url::Host::Ipv6(v4_mapped), strict));
    assert!(is_loopback_host(&url::Host::Ipv6(v4_mapped), mapped));

    assert!(is_loopback_host(
        &url::Host::Domain("LOCALHOST".to_string()),
        strict
    ));
    assert!(!is_loopback_host(
        &url::Host::Domain("evil.example.com".to_string()),
        strict
    ));
}
