//! Fuzz SSRF IP canonicalization and CIDR classification (M10 #161).
//!
//! Exercises `canonicalize_ip` and `SsrfPolicy::{validate_ip, validate_url_pre_dns}` on raw
//! IPv4/IPv6 plus every IPv4-embedding IPv6 form the policy understands (IPv4-mapped,
//! IPv4-compatible, 6to4, NAT64 `64:ff9b::/96`, Teredo) and on free-form host/URL text.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use loadbench_core::safety::ssrf::{
    SsrfError, SsrfPolicy, canonicalize_ip, parse_allow_loopback_ports,
};
use url::Url;

/// Input layout (so seeds stay hand-craftable):
/// `[form u8][flags u8][port u16 BE][ip 16 bytes][tail]`, where `flags` bit0 =
/// `allow_private_cidrs`, bit1 = `allow_metadata`, bits2-3 = loopback mode (none / any port /
/// listed ports decoded from the tail with `arbitrary`), and the remaining tail is free-form
/// host / URL / port-list text.
#[derive(Debug)]
enum IpForm {
    V4([u8; 4]),
    V6([u8; 16]),
    Mapped([u8; 4]),
    Compat([u8; 4]),
    SixToFour([u8; 4], u16),
    Nat64([u8; 4]),
    Teredo {
        server: [u8; 4],
        client: [u8; 4],
        flags: u16,
        port: u16,
    },
}

const HEADER_LEN: usize = 20;

struct Input {
    form: IpForm,
    port: u16,
    loopback: Option<Vec<u16>>,
    allow_private_cidrs: bool,
    allow_metadata: bool,
    text: String,
}

fn parse_form(kind: u8, raw: &[u8; 16]) -> IpForm {
    let v4 = [raw[0], raw[1], raw[2], raw[3]];
    match kind % 7 {
        0 => IpForm::V4(v4),
        1 => IpForm::V6(*raw),
        2 => IpForm::Mapped(v4),
        3 => IpForm::Compat(v4),
        4 => IpForm::SixToFour(v4, u16::from_be_bytes([raw[4], raw[5]])),
        5 => IpForm::Nat64(v4),
        _ => IpForm::Teredo {
            server: v4,
            client: [raw[4], raw[5], raw[6], raw[7]],
            flags: u16::from_be_bytes([raw[8], raw[9]]),
            port: u16::from_be_bytes([raw[10], raw[11]]),
        },
    }
}

fn embedded_v4(form: &IpForm) -> Option<Ipv4Addr> {
    match form {
        IpForm::Mapped(o) | IpForm::SixToFour(o, _) | IpForm::Nat64(o) => Some(Ipv4Addr::from(*o)),
        _ => None,
    }
}

fn build_ip(form: &IpForm) -> IpAddr {
    match *form {
        IpForm::V4(o) => IpAddr::V4(Ipv4Addr::from(o)),
        IpForm::V6(b) => IpAddr::V6(Ipv6Addr::from(b)),
        IpForm::Mapped(o) => IpAddr::V6(Ipv4Addr::from(o).to_ipv6_mapped()),
        IpForm::Compat(o) => IpAddr::V6(Ipv4Addr::from(o).to_ipv6_compatible()),
        IpForm::SixToFour(o, subnet) => {
            let hi = u16::from_be_bytes([o[0], o[1]]);
            let lo = u16::from_be_bytes([o[2], o[3]]);
            IpAddr::V6(Ipv6Addr::new(0x2002, hi, lo, subnet, 0, 0, 0, 1))
        }
        IpForm::Nat64(o) => {
            let hi = u16::from_be_bytes([o[0], o[1]]);
            let lo = u16::from_be_bytes([o[2], o[3]]);
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, hi, lo))
        }
        IpForm::Teredo {
            server,
            client,
            flags,
            port,
        } => {
            let shi = u16::from_be_bytes([server[0], server[1]]);
            let slo = u16::from_be_bytes([server[2], server[3]]);
            let chi = !u16::from_be_bytes([client[0], client[1]]);
            let clo = !u16::from_be_bytes([client[2], client[3]]);
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, shi, slo, flags, !port, chi, clo))
        }
    }
}

fn blocked_reason(r: &Result<std::net::SocketAddr, SsrfError>) -> Option<String> {
    match r {
        Ok(_) => None,
        Err(SsrfError::BlockedIp { reason, .. }) => Some(reason.to_string()),
        Err(other) => panic!("validate_ip returned a non-BlockedIp error: {other}"),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_LEN {
        return;
    }
    let (header, tail) = data.split_at(HEADER_LEN);
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&header[4..20]);
    let form = parse_form(header[0], &raw);
    let flags = header[1];
    let port = u16::from_be_bytes([header[2], header[3]]);
    let mut u = Unstructured::new(tail);
    let loopback = match (flags >> 2) & 0x03 {
        0 | 3 => None,
        1 => Some(Vec::new()),
        _ => {
            let mut ports: Vec<u16> = Vec::arbitrary(&mut u).unwrap_or_default();
            ports.truncate(8);
            Some(ports)
        }
    };
    let text = String::from_utf8_lossy(u.take_rest()).into_owned();
    let input = Input {
        form,
        port,
        loopback,
        allow_private_cidrs: flags & 0x01 != 0,
        allow_metadata: flags & 0x02 != 0,
        text,
    };

    let policy = SsrfPolicy {
        allow_loopback: input.loopback,
        allow_private_cidrs: input.allow_private_cidrs,
        allow_metadata: input.allow_metadata,
        ..SsrfPolicy::default()
    };
    let default_policy = SsrfPolicy::default();

    let ip = build_ip(&input.form);
    let canonical = canonicalize_ip(ip);

    // Idempotence.
    assert_eq!(
        canonicalize_ip(canonical),
        canonical,
        "canonicalize_ip not idempotent"
    );
    // IPv4-mapped IPv6 always canonicalizes to the embedded IPv4 address.
    if let IpForm::Mapped(o) = input.form {
        assert_eq!(canonical, IpAddr::V4(Ipv4Addr::from(o)));
    }
    if let IpAddr::V6(v6) = canonical {
        assert!(
            v6.to_ipv4_mapped().is_none(),
            "mapped address survived canonicalization"
        );
    }

    // Classification is stable under canonicalization.
    let direct = policy.validate_ip(ip, input.port);
    let via_canonical = policy.validate_ip(canonical, input.port);
    assert_eq!(
        direct, via_canonical,
        "classification changed under canonicalization"
    );
    if let Ok(addr) = &direct {
        assert_eq!(
            addr.ip(),
            canonical,
            "pinned address is not the canonical IP"
        );
        assert_eq!(addr.port(), input.port);
    }

    // Embedded-IPv4 forms are classified exactly like the embedded IPv4 address.
    if let Some(v4) = embedded_v4(&input.form) {
        let embedded = policy.validate_ip(IpAddr::V4(v4), input.port);
        assert_eq!(
            blocked_reason(&direct),
            blocked_reason(&embedded),
            "embedded IPv4 form classified differently from {v4}"
        );
    }
    if let IpForm::Teredo { server, client, .. } = input.form {
        let server_res = policy.validate_ip(IpAddr::V4(Ipv4Addr::from(server)), input.port);
        let expected = if blocked_reason(&server_res).is_some() {
            blocked_reason(&server_res)
        } else {
            blocked_reason(&policy.validate_ip(IpAddr::V4(Ipv4Addr::from(client)), input.port))
        };
        assert_eq!(
            blocked_reason(&direct),
            expected,
            "Teredo classification mismatch"
        );
    }

    // The default (deny-all) policy always blocks loopback / RFC1918 / link-local / unspecified.
    let must_block = match canonical {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    };
    if must_block {
        assert!(
            default_policy.validate_ip(ip, input.port).is_err(),
            "default policy allowed {canonical}"
        );
    }

    // A URL whose host is the IP literal is classified the same as the bare IP.
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    if let Ok(url) = Url::parse(&format!("http://{host}:{}/", input.port)) {
        let url_res = policy.validate_url_pre_dns(&url);
        assert_eq!(
            url_res.is_err(),
            direct.is_err(),
            "URL pre-DNS check disagrees with validate_ip for {url}"
        );
    }

    // Free-form text: IP literal parsing, URL pre-DNS validation, loopback port parsing.
    let text = input.text.as_str();
    if let Ok(parsed) = text.parse::<IpAddr>() {
        let c = canonicalize_ip(parsed);
        assert_eq!(canonicalize_ip(c), c);
        assert_eq!(policy.validate_ip(parsed, 443), policy.validate_ip(c, 443));
    }
    if let Ok(url) = Url::parse(text) {
        let _ = policy.validate_url_pre_dns(&url);
        let _ = policy.validate_redirect_url(&url, text, 1);
    }
    let _ = policy.validate_host(text);
    if let Ok(ports) = parse_allow_loopback_ports(text) {
        assert!(ports.iter().all(|p| *p != 0), "port 0 accepted");
    }
});
