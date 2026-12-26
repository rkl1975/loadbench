use std::net::{IpAddr, SocketAddr};

use url::Url;

use super::*;

#[test]
fn default_policy_blocks_loopback_metadata_and_ipv4_mapped_v6() {
    let policy = SsrfPolicy::default();

    // AC1: ::ffff:169.254.169.254 and 127.0.0.1 blocked before dialing
    let mapped_meta: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
    let err = policy.validate_ip(mapped_meta, 80).unwrap_err();
    assert_eq!(
        err,
        SsrfError::BlockedIp {
            ip: "169.254.169.254".parse().unwrap(),
            port: 80,
            reason: SsrfBlockReason::MetadataLinkLocal,
        }
    );

    let loopback_v4: IpAddr = "127.0.0.1".parse().unwrap();
    let err = policy.validate_ip(loopback_v4, 8080).unwrap_err();
    assert!(matches!(
        err,
        SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        }
    ));

    let loopback_v6: IpAddr = "::1".parse().unwrap();
    assert!(matches!(
        policy.validate_ip(loopback_v6, 8080).unwrap_err(),
        SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        }
    ));

    let mapped_loopback: IpAddr = "::ffff:127.0.0.42".parse().unwrap();
    let err = policy.validate_ip(mapped_loopback, 80).unwrap_err();
    assert_eq!(
        err,
        SsrfError::BlockedIp {
            ip: "127.0.0.42".parse().unwrap(),
            port: 80,
            reason: SsrfBlockReason::Loopback,
        }
    );
}

#[test]
fn allow_private_cidrs_never_implies_allow_metadata() {
    // AC2: --allow-private-cidrs without --allow-metadata still denies 169.254.169.254
    let policy = SsrfPolicy {
        allow_private_cidrs: true,
        allow_metadata: false,
        ..Default::default()
    };

    // Private RFC1918, ULA, and CGNAT are allowed
    assert!(policy.validate_ip("10.1.2.3".parse().unwrap(), 80).is_ok());
    assert!(
        policy
            .validate_ip("172.16.5.4".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        policy
            .validate_ip("192.168.1.10".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        policy
            .validate_ip("100.64.0.1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        policy
            .validate_ip("fd12:3456::1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        policy
            .validate_ip("::ffff:10.0.0.1".parse().unwrap(), 80)
            .is_ok()
    );

    // Metadata / link-local remains denied
    assert_eq!(
        policy
            .validate_ip("169.254.169.254".parse().unwrap(), 80)
            .unwrap_err(),
        SsrfError::BlockedIp {
            ip: "169.254.169.254".parse().unwrap(),
            port: 80,
            reason: SsrfBlockReason::MetadataLinkLocal,
        }
    );
    assert_eq!(
        policy
            .validate_ip("fe80::1".parse().unwrap(), 80)
            .unwrap_err(),
        SsrfError::BlockedIp {
            ip: "fe80::1".parse().unwrap(),
            port: 80,
            reason: SsrfBlockReason::MetadataLinkLocal,
        }
    );
    assert_eq!(
        policy
            .validate_ip("::ffff:169.254.169.254".parse().unwrap(), 80)
            .unwrap_err(),
        SsrfError::BlockedIp {
            ip: "169.254.169.254".parse().unwrap(),
            port: 80,
            reason: SsrfBlockReason::MetadataLinkLocal,
        }
    );
}

#[test]
fn allow_metadata_opt_in_permits_link_local() {
    let policy = SsrfPolicy {
        allow_metadata: true,
        ..Default::default()
    };
    let pinned = policy
        .validate_ip("::ffff:169.254.169.254".parse().unwrap(), 80)
        .unwrap();
    assert_eq!(pinned, "169.254.169.254:80".parse::<SocketAddr>().unwrap());
    assert!(policy.validate_ip("fe80::1".parse().unwrap(), 80).is_ok());
}

#[test]
fn blocks_rfc1918_cgnat_ula_unspecified_multicast_broadcast_by_default() {
    let policy = SsrfPolicy::default();
    let blocked_cases = [
        ("10.0.0.1", SsrfBlockReason::PrivateCidr),
        ("172.16.0.1", SsrfBlockReason::PrivateCidr),
        ("172.31.255.254", SsrfBlockReason::PrivateCidr),
        ("192.168.0.1", SsrfBlockReason::PrivateCidr),
        ("100.64.0.1", SsrfBlockReason::Cgnat),
        ("100.127.255.254", SsrfBlockReason::Cgnat),
        ("fc00::1", SsrfBlockReason::PrivateCidr),
        ("fdff::1", SsrfBlockReason::PrivateCidr),
        ("0.0.0.0", SsrfBlockReason::Unspecified),
        ("0.1.2.3", SsrfBlockReason::Unspecified),
        ("::", SsrfBlockReason::Unspecified),
        ("224.0.0.1", SsrfBlockReason::Multicast),
        ("ff02::1", SsrfBlockReason::Multicast),
        ("255.255.255.255", SsrfBlockReason::Broadcast),
    ];

    for (ip_str, expected_reason) in blocked_cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        let err = policy.validate_ip(ip, 443).unwrap_err();
        match err {
            SsrfError::BlockedIp { reason, .. } => assert_eq!(
                reason, expected_reason,
                "unexpected block reason for {ip_str}"
            ),
            other => panic!("expected BlockedIp for {ip_str}, got {other:?}"),
        }
    }
}

#[test]
fn allows_public_ipv4_and_ipv6_and_canonicalizes_mapped_public() {
    let policy = SsrfPolicy::default();

    let v4 = policy
        .validate_ip("93.184.216.34".parse().unwrap(), 443)
        .unwrap();
    assert_eq!(v4, "93.184.216.34:443".parse::<SocketAddr>().unwrap());

    let v6 = policy
        .validate_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(), 443)
        .unwrap();
    assert_eq!(v6.port(), 443);

    let mapped_public = policy
        .validate_ip("::ffff:93.184.216.34".parse().unwrap(), 80)
        .unwrap();
    assert_eq!(
        mapped_public,
        "93.184.216.34:80".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn allow_loopback_port_filtering() {
    let any_port = SsrfPolicy {
        allow_loopback: Some(parse_allow_loopback_ports("").unwrap()),
        ..Default::default()
    };
    assert!(
        any_port
            .validate_ip("127.0.0.1".parse().unwrap(), 8080)
            .is_ok()
    );
    assert!(any_port.validate_ip("::1".parse().unwrap(), 9090).is_ok());

    let specific_ports = SsrfPolicy {
        allow_loopback: Some(parse_allow_loopback_ports("8080, 8443").unwrap()),
        ..Default::default()
    };
    assert!(
        specific_ports
            .validate_ip("127.0.0.1".parse().unwrap(), 8080)
            .is_ok()
    );
    assert!(
        specific_ports
            .validate_ip("::1".parse().unwrap(), 8443)
            .is_ok()
    );
    assert_eq!(
        specific_ports
            .validate_ip("127.0.0.1".parse().unwrap(), 9000)
            .unwrap_err(),
        SsrfError::BlockedIp {
            ip: "127.0.0.1".parse().unwrap(),
            port: 9000,
            reason: SsrfBlockReason::LoopbackPortNotAllowed,
        }
    );

    assert!(parse_allow_loopback_ports("abc").is_err());
    assert!(parse_allow_loopback_ports("0").is_err());
}

#[test]
fn allow_hosts_and_redirect_validation() {
    let policy = SsrfPolicy {
        allow_hosts: vec![
            "api.example.com".to_owned(),
            "*.staging.example.com".to_owned(),
        ],
        max_redirects: 3,
        ..Default::default()
    };

    let cur = Url::parse("https://api.example.com/start").unwrap();

    // Allowed wildcard subdomain
    let next = policy
        .validate_redirect_url(&cur, "https://v2.staging.example.com/next", 1)
        .unwrap();
    assert_eq!(next.as_str(), "https://v2.staging.example.com/next");

    // Relative redirect stays on api.example.com
    let rel = policy.validate_redirect_url(&cur, "/relative", 1).unwrap();
    assert_eq!(rel.as_str(), "https://api.example.com/relative");

    // Disallowed host
    assert!(matches!(
        policy.validate_redirect_url(&cur, "https://evil.example.org/steal", 1),
        Err(SsrfError::HostNotAllowed { .. })
    ));

    // Disallowed scheme
    assert!(matches!(
        policy.validate_redirect_url(&cur, "file:///etc/passwd", 1),
        Err(SsrfError::DisallowedScheme { .. })
    ));

    // Metadata IP literal redirect rejected
    let open_hosts = SsrfPolicy {
        max_redirects: 3,
        ..Default::default()
    };
    assert!(matches!(
        open_hosts.validate_redirect_url(&cur, "http://169.254.169.254/latest", 1),
        Err(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));

    // Max redirects enforced
    assert_eq!(
        policy.validate_redirect_url(&cur, "/hop4", 4).unwrap_err(),
        SsrfError::TooManyRedirects { max: 3 }
    );
}

#[test]
fn proxy_env_ignored_by_default_and_cidr_checked_when_enabled() {
    let fake_env = |k: &str| match k {
        "HTTP_PROXY" => Some("http://169.254.169.254:3128".to_owned()),
        "HTTPS_PROXY" => Some("https://proxy.example.com:8443".to_owned()),
        _ => None,
    };

    // Default: respect_proxy_env == false -> ignored
    let default_policy = SsrfPolicy::default();
    assert_eq!(
        default_policy
            .proxy_for_scheme_with_env("http", fake_env)
            .unwrap(),
        None
    );
    assert_eq!(
        default_policy
            .proxy_for_scheme_with_env("https", fake_env)
            .unwrap(),
        None
    );

    // Opted in: respect_proxy_env == true -> CIDR-checked
    let opt_in_policy = SsrfPolicy {
        respect_proxy_env: true,
        ..Default::default()
    };
    assert!(matches!(
        opt_in_policy.proxy_for_scheme_with_env("http", fake_env),
        Err(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));
    let https_proxy = opt_in_policy
        .proxy_for_scheme_with_env("https", fake_env)
        .unwrap()
        .unwrap();
    assert_eq!(https_proxy.as_str(), "https://proxy.example.com:8443/");
}

#[test]
fn blocks_nat64_local_nat64_and_ipv4_compatible_v6() {
    let policy = SsrfPolicy::default();
    let blocked = [
        (
            "64:ff9b::169.254.169.254",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("64:ff9b::127.0.0.1", SsrfBlockReason::Loopback),
        ("64:ff9b::10.0.0.1", SsrfBlockReason::PrivateCidr),
        ("64:ff9b::100.64.0.1", SsrfBlockReason::Cgnat),
        ("64:ff9b::0.0.0.0", SsrfBlockReason::Unspecified),
        ("64:ff9b::255.255.255.255", SsrfBlockReason::Broadcast),
        ("64:ff9b::224.0.0.1", SsrfBlockReason::Multicast),
        ("64:ff9b:1::1", SsrfBlockReason::Unspecified),
        ("64:ff9b:1::10.0.0.1", SsrfBlockReason::PrivateCidr),
        ("64:ff9b:1::127.0.0.1", SsrfBlockReason::Loopback),
        (
            "64:ff9b:1::169.254.169.254",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("::127.0.0.1", SsrfBlockReason::Loopback),
        ("::169.254.169.254", SsrfBlockReason::MetadataLinkLocal),
        ("::10.0.0.1", SsrfBlockReason::PrivateCidr),
        ("::100.64.0.1", SsrfBlockReason::Cgnat),
    ];
    for (ip_str, expected) in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            policy.validate_ip(ip, 80).unwrap_err(),
            SsrfError::BlockedIp {
                ip,
                port: 80,
                reason: expected,
            },
            "unexpected result for {ip_str}"
        );
    }

    // Public NAT64 remains allowed under default policy.
    assert!(
        policy
            .validate_ip("64:ff9b::93.184.216.34".parse().unwrap(), 443)
            .is_ok()
    );

    // allow_private_cidrs still blocks embedded metadata and loopback.
    let private_only = SsrfPolicy {
        allow_private_cidrs: true,
        ..Default::default()
    };
    assert!(
        private_only
            .validate_ip("64:ff9b:1::10.0.0.1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        private_only
            .validate_ip("64:ff9b:1:0:0:1:10.0.0.1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        private_only
            .validate_ip("64:ff9b:1::93.184.216.34".parse().unwrap(), 443)
            .is_ok()
    );
    for (ip_str, expected) in [
        ("64:ff9b:1::", SsrfBlockReason::Unspecified),
        ("64:ff9b:1::0.0.0.1", SsrfBlockReason::Unspecified),
        ("64:ff9b:1::1", SsrfBlockReason::Unspecified),
        (
            "64:ff9b:1:0:0:1:169.254.169.254",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("64:ff9b:1:0:0:1:127.0.0.1", SsrfBlockReason::Loopback),
        (
            "64:ff9b:1:a9fe:00a9:fe00:5db8:d822",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        (
            "64:ff9b:1:00a9:00fe:a9fe:5db8:d822",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        (
            "64:ff9b:1:0:00a9:fea9:fe00:1",
            SsrfBlockReason::MetadataLinkLocal,
        ),
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            private_only.validate_ip(ip, 80).unwrap_err(),
            SsrfError::BlockedIp {
                ip,
                port: 80,
                reason: expected,
            },
            "unexpected result for {ip_str}"
        );
    }
    assert!(matches!(
        private_only.validate_ip("64:ff9b::169.254.169.254".parse().unwrap(), 80),
        Err(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));
    assert!(matches!(
        private_only.validate_ip("64:ff9b:1::169.254.169.254".parse().unwrap(), 80),
        Err(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));
    assert!(matches!(
        private_only.validate_ip("::127.0.0.1".parse().unwrap(), 80),
        Err(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));
}

#[test]
fn blocks_rfc2765_6to4_and_teredo_embedded_ipv4() {
    let policy = SsrfPolicy::default();
    let blocked = [
        // RFC 2765 / SIIT IPv4-translated ::ffff:0:0:0/96
        (
            "::ffff:0:169.254.169.254",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("::ffff:0:127.0.0.1", SsrfBlockReason::Loopback),
        ("::ffff:0:10.0.0.1", SsrfBlockReason::PrivateCidr),
        ("::ffff:0:100.64.0.1", SsrfBlockReason::Cgnat),
        // RFC 3056 6to4 2002::/16
        ("2002:a9fe:a9fe::1", SsrfBlockReason::MetadataLinkLocal),
        ("2002:7f00:0001::1", SsrfBlockReason::Loopback),
        ("2002:0a00:0001::1", SsrfBlockReason::PrivateCidr),
        ("2002:6440:0001::1", SsrfBlockReason::Cgnat),
        // RFC 4380 Teredo 2001:0000::/32 (client 169.254.169.254 inverted = 5601:5601)
        (
            "2001:0:4136:e378:8000:63bf:5601:5601",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        // Teredo server 127.0.0.1
        ("2001:0:7f00:1::", SsrfBlockReason::Loopback),
        // Teredo private server 10.0.0.1 with public client (93.184.216.34 inverted = a247:27dd)
        (
            "2001:0:0a00:1:8000:63bf:a247:27dd",
            SsrfBlockReason::PrivateCidr,
        ),
    ];

    for (ip_str, expected) in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            policy.validate_ip(ip, 80).unwrap_err(),
            SsrfError::BlockedIp {
                ip,
                port: 80,
                reason: expected,
            },
            "unexpected result for {ip_str}"
        );
    }

    // Pre-DNS URL validation also rejects bracketed literals (e.g. telemetry collectors).
    for url_str in [
        "http://[::ffff:0:169.254.169.254]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://[2001:0:4136:e378:8000:63bf:5601:5601]/",
    ] {
        let url = Url::parse(url_str).unwrap();
        assert!(
            matches!(
                policy.validate_url_pre_dns(&url),
                Err(SsrfError::BlockedIp {
                    reason: SsrfBlockReason::MetadataLinkLocal,
                    ..
                })
            ),
            "expected MetadataLinkLocal block for {url_str}"
        );
    }

    // Public embedded IPv4 notations remain allowed under default policy.
    for public_ip in [
        "::ffff:0:93.184.216.34",
        "2002:5db8:d822::1",
        "2001:0:4136:e378:8000:63bf:a247:27dd",
    ] {
        assert!(
            policy.validate_ip(public_ip.parse().unwrap(), 443).is_ok(),
            "expected public embedded IPv4 {public_ip} to be allowed"
        );
    }

    // allow_private_cidrs permits RFC1918 embedded addresses but still blocks metadata & loopback.
    let private_only = SsrfPolicy {
        allow_private_cidrs: true,
        ..Default::default()
    };
    assert!(
        private_only
            .validate_ip("::ffff:0:10.0.0.1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        private_only
            .validate_ip("2002:0a00:0001::1".parse().unwrap(), 80)
            .is_ok()
    );
    assert!(
        private_only
            .validate_ip("2001:0:0a00:1:8000:63bf:a247:27dd".parse().unwrap(), 80)
            .is_ok()
    );
    for (ip_str, expected) in [
        (
            "::ffff:0:169.254.169.254",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("::ffff:0:127.0.0.1", SsrfBlockReason::Loopback),
        ("2002:a9fe:a9fe::1", SsrfBlockReason::MetadataLinkLocal),
        ("2002:7f00:0001::1", SsrfBlockReason::Loopback),
        (
            "2001:0:4136:e378:8000:63bf:5601:5601",
            SsrfBlockReason::MetadataLinkLocal,
        ),
        ("2001:0:7f00:1::", SsrfBlockReason::Loopback),
    ] {
        assert!(
            matches!(
                private_only.validate_ip(ip_str.parse().unwrap(), 80),
                Err(SsrfError::BlockedIp { reason, .. }) if reason == expected
            ),
            "allow_private_cidrs must still block {ip_str}"
        );
    }
}

#[test]
fn deny_all_hosts_fails_closed_even_when_allow_hosts_is_empty() {
    let unrestricted = SsrfPolicy::default();
    assert!(!unrestricted.has_host_restrictions());
    assert!(unrestricted.validate_host("api.example.com").is_ok());
    assert!(matches!(
        unrestricted.validate_host("   "),
        Err(SsrfError::HostNotAllowed { .. })
    ));

    let deny_all = SsrfPolicy {
        deny_all_hosts: true,
        ..Default::default()
    };
    assert!(deny_all.has_host_restrictions());
    assert!(matches!(
        deny_all.validate_host("api.example.com"),
        Err(SsrfError::HostNotAllowed { .. })
    ));
    let url = Url::parse("https://api.example.com/v1").unwrap();
    assert!(matches!(
        deny_all.validate_url_pre_dns(&url),
        Err(SsrfError::HostNotAllowed { .. })
    ));
    assert!(matches!(
        deny_all.validate_redirect_url(&url, "https://api.example.com/v2", 1),
        Err(SsrfError::HostNotAllowed { .. })
    ));

    // Even if allow_hosts is populated, deny_all_hosts still denies.
    let deny_all_with_list = SsrfPolicy {
        allow_hosts: vec!["api.example.com".to_owned()],
        deny_all_hosts: true,
        ..Default::default()
    };
    assert!(deny_all_with_list.has_host_restrictions());
    assert!(matches!(
        deny_all_with_list.validate_host("api.example.com"),
        Err(SsrfError::HostNotAllowed { .. })
    ));

    // Bracketed IPv6 literal hostnames normalize identically.
    let v6_policy = SsrfPolicy {
        allow_hosts: vec!["[2001:DB8::1]".to_owned()],
        ..Default::default()
    };
    assert!(v6_policy.has_host_restrictions());
    assert!(v6_policy.validate_host("2001:db8::1").is_ok());
    assert!(v6_policy.validate_host("[2001:db8::1]").is_ok());
}
