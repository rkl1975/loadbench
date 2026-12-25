use super::*;

#[test]
fn sdl_file_round_trips_through_schema_validation() {
    let dir = crate::test_support::TestTempDir::new("init_graphql");
    let src = dir.write_file("schema.graphql", "type Query { ping: String }");
    let out = dir.join("out.yaml");
    let args = InitNetworkArgs {
        headers: vec!["X-Api-Key: abc123secret".to_string()],
        ..Default::default()
    };
    let code = run_init_from_graphql(src.to_str().unwrap(), &args, Some(&out));
    assert_eq!(code, ExitCode::SUCCESS);
    let yaml = std::fs::read_to_string(&out).unwrap();
    assert!(yaml.contains("query Ping { ping }") && yaml.contains("${API_KEY}"));
    assert!(!yaml.contains("abc123secret"));

    std::fs::write(&src, "not sdl").unwrap();
    let code = run_init_from_graphql(src.to_str().unwrap(), &args, Some(&out));
    assert_eq!(code, ExitCode::from(3));
    for header in ["nocolon", ": empty-name"] {
        let bad_header = InitNetworkArgs {
            headers: vec![header.to_string()],
            ..Default::default()
        };
        let code = run_init_from_graphql(src.to_str().unwrap(), &bad_header, None);
        assert_eq!(code, ExitCode::from(3), "{header}");
    }
    std::fs::write(&src, "type Query { ping: String }").unwrap();
    let file_with_net_flags = InitNetworkArgs {
        allow_loopback: true,
        ..Default::default()
    };
    let code = run_init_from_graphql(src.to_str().unwrap(), &file_with_net_flags, None);
    assert_eq!(code, ExitCode::from(3));
}

#[cfg(not(feature = "protocols"))]
#[test]
fn url_introspection_is_gated() {
    let code = run_init_from_graphql("https://a.example.com", &Default::default(), None);
    assert_eq!(code, ExitCode::from(3));
}

/// One-shot HTTP mock returning `status` and `body`, reporting the raw request it saw.
#[cfg(feature = "protocols")]
fn mock(status: &'static str, body: String) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/graphql", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        // Never block forever: a request that fails before dialing must fail the test.
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut sock = loop {
            match listener.accept() {
                Ok((sock, _)) => break sock,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return String::new(),
            }
        };
        sock.set_nonblocking(false).unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        while !String::from_utf8_lossy(&seen).contains("ofType { kind name } } }") {
            match sock.read(&mut buf) {
                Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        let _ = write!(
            sock,
            "HTTP/1.1 {status}\r\nlocation: http://169.254.169.254/\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        String::from_utf8_lossy(&seen).into_owned()
    });
    (url, handle)
}

#[cfg(feature = "protocols")]
#[test]
fn introspection_obeys_ssrf_policy_and_emits_valid_yaml() {
    const SCHEMA: &str = r#"{"data":{"__schema":{"queryType":{"name":"Q"},"types":[{"kind":"OBJECT","name":"Q","fields":[{"name":"ping","args":[],"type":{"kind":"SCALAR","name":"String"}}]}]}}}"#;
    // Loopback, RFC1918, and metadata targets are refused before any dial.
    for url in [
        "http://127.0.0.1:9/graphql",
        "http://10.0.0.1/graphql",
        "http://[::ffff:169.254.169.254]/graphql",
    ] {
        let err = introspect(url, &InitNetworkArgs::default(), &[]).unwrap_err();
        assert!(err.0.contains("SSRF policy blocked"), "{url}: {}", err.0);
        assert_eq!(err.1, 3);
    }
    let allow = InitNetworkArgs {
        allow_loopback: true,
        headers: vec!["Authorization: Bearer live-secret-99".to_string()],
        ..Default::default()
    };
    let headers = allow.parsed_headers().unwrap();

    let (url, seen) = mock("200 OK", SCHEMA.to_string());
    let res = introspect(&url, &allow, &headers).unwrap();
    assert!(seen.join().unwrap().contains("Bearer live-secret-99"));
    assert!(res.yaml.contains("query Ping { ping }"));
    assert!(!res.yaml.contains("live-secret-99"));

    // allow_hosts and operator policy narrow what loopback opt-in permits.
    let narrowed = InitNetworkArgs {
        allow_hosts: Some(vec!["api.example.com".to_string()]),
        ..allow.clone()
    };
    let err = introspect("http://127.0.0.1:9/", &narrowed, &headers).unwrap_err();
    assert!(err.0.contains("allow_hosts"), "{}", err.0);

    // Redirects are not followed and errors never echo header secrets.
    let (url, seen) = mock("302 Found", "live-secret-99".to_string());
    let err = introspect(&url, &allow, &headers).unwrap_err();
    seen.join().unwrap();
    assert!(err.0.contains("302") && !err.0.contains("live-secret-99"));

    // Credentials in the URL are refused before dialing and never echoed.

    let err = introspect("http://u:url-pw-77@127.0.0.1:9/g", &allow, &headers).unwrap_err();

    assert!(
        err.0.contains("--header") && !err.0.contains("url-pw-77"),
        "{}",
        err.0
    );

    let (url, seen) = mock(
        "200 OK",
        r#"{"errors":[{"message":"disabled"}]}"#.to_string(),
    );
    let err = introspect(&url, &allow, &headers).unwrap_err();
    seen.join().unwrap();
    assert!(err.0.contains("__schema"), "{}", err.0);
}
