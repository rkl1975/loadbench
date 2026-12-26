//! M9 #148: `loadbench ui` OIDC/JWKS RBAC end to end against the real binary.
//!
//! A loopback JWKS mock (plain HTTP, allowed for loopback via the operator policy) serves an
//! ES256 and an RS256 key. The dashboard runs once over TLS (rcgen self-signed certificate) and
//! once over loopback plain HTTP (`--allow-insecure-http`); the same authentication /
//! authorization matrix is asserted on both. Everything is in-process or loopback: no network.
//!
//! The dashboard has no admin-only routes (GET = viewer, every other method = operator), so
//! admin is asserted to be a strict superset through `/api/session` and the control POSTs.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use loadbench_core::safety::{JwtAlg, JwtSigningKey, sign_jwt};
use serde_json::{Value, json};

const ISSUER: &str = "https://idp.example.test";
const AUDIENCE: &str = "loadbench-test-aud";
const ES_KID: &str = "es-test-1";
const RS_KID: &str = "rs-test-1";
/// ring's published RSA-2048 PKCS#8 test vector (public, not a secret); the same key the core
/// `safety::jwt` unit tests use. Kept as bare base64 DER so no PEM key file is committed.
const RING_TEST_RSA_PKCS8_B64: &str = concat!(
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDIp4UApaJQ247T",
    "bIW43Pg8S+GVMRT6qsdhbg6iSSL6a3qwH4VYLIFcw73rXtRnYrxTasyqi3JwWwDO",
    "8xay7FCPuWlyQbnjQjhBnMz3M57riwYhR69PWTL2E9m8CucL9tVtRDLoPhN2dYdT",
    "G/qd1WUxdBJEvnXovJImufpEtLihATWNfou3XQxySk8R7Od3diY/rv55YS6x1xZG",
    "536JgoZr4UAOr8NYDTE5tBqqc4AYc3LyLjW9VbKISWFlyIHtFU1YESRcUtVswJ1J",
    "FtTypQvPWuCiY39M+mv52q/BE9uoODtt19pt2Nsi2FEKjTEVmDMIkJoaAzJReqVe",
    "iW4VQkmzAgMBAAECggEAI6TukZDa5rY6BwDOOGq4hi2Moy4W5fiUdpBQdS+80PNq",
    "1gKjc2hkipATGs67uKnnfoIIXXtsFt1zpU+1ho9IOF/dhXh7hw1qZO1v07IN1xXZ",
    "Puw3DkdwMBqSoT7mkE+G1mQ5DtyIJJD4OyFLQeJ4mXJfFGspEvD8nXiIJtBbw+3c",
    "MzbUJRYwTWfTxIHfkq7uuXUs1zn3hGm1Ku3WIQo/e3+y1eiecSTqJqrGGWLtZjB6",
    "689c59RI0leT6jM4tizOIQ3BkUXAetn/HRFbKZRcNFhh0e7+G6QIVTFX/wXHbLZs",
    "JWkPzHxNX2USoWqgpnmgiGZSGTbAt/CJ492NeX0K8QKBgQD4W6jcKVAjlu6SKrhV",
    "lhO8RdjYs4IC+Mi4/1eyhvCtgtPhrHxWb/5zHPrlYZrt3E5rdhvcshNkcOM9cS1M",
    "xwPCnJshs+eWnjXwkl+tWy3ceroc21xAhu9XHrPqNLuyX04YHV/B0Rg23aC+/C8a",
    "Qmikq30yeLxFpTiz0jQdSDgnFwKBgQDO1BfuiMQBoDRDYfUx3NfwJXcw5AX81U62",
    "5OU5aOZc5WBC3I/F4W5S5r3D3CbsiunD+JGxxEuR+xFjSinxQkT9hQ/Vjp5PX53w",
    "J1WmGQmM/VyBlSN6htfCR/Y8ra9nuUiV1qphlTrckdy1wY2VreK/RG3QZcFRlrlv",
    "+mFWGXaTxQKBgQC/yYCHq3uQUDChPU4mAYPyAvomtdBzXQ0cF0rwuVXIl9vpTNqj",
    "oU6cNEfntM0AW/1O7OEtN3LUQHyq6Ogzfwf/VBJUH2p6nGhJA6/Q3jV3Kmrod9kw",
    "l0LiQvpqpRhA8WoMIzrcIA0T6WgFtBbnr1rBtxAyVpwFKEa2TmAiMK/0NwKBgDW7",
    "gCQmP9W0Sx+eWVcE6symzxpSgwO2XubA/JQ3nnFP3fxA1NExybmb3Hz/utUFGcoh",
    "z6gBOSjJszC6Wb8l2kqKwRxYGuTAEIYNkgC+zG5mfBvmJPt2AKOmkmAdN06ZIjRb",
    "OpRzcoFPG6nUiPXz4M6T9nuHk/ugTri6sYLuxpGJAoGBALI0mlazlyncjdZYq8GN",
    "nN8HaQu6uMahky1cgJjnN5LSq8jC03gEhHwyPlFSmjKVXD0En2YyQC5dEZAtFde7",
    "6EJMAqtU3ZbEDADY/0H1ajcguEPUXBtey/xQ2y5tWgsXtaF0PeIfamGlgC2pAnH7",
    "2m5MbRKuM5IiUql/qXNlOreq",
);

fn rsa_test_pem() -> String {
    let mut out = String::from(concat!("-----BEGIN ", "PRIVATE KEY-----\n"));
    for chunk in RING_TEST_RSA_PKCS8_B64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push('\n');
    }
    out.push_str(concat!("-----END ", "PRIVATE KEY-----\n"));
    out
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn es_key_from_rcgen(kp: &rcgen::KeyPair) -> JwtSigningKey {
    JwtSigningKey::from_pem(kp.serialize_pem().as_bytes(), JwtAlg::Es256).expect("es256 key")
}

struct Keys {
    es: JwtSigningKey,
    rs: JwtSigningKey,
    /// ES256 key that is NOT published in the JWKS (bad-signature tokens).
    rogue: JwtSigningKey,
}

impl Keys {
    fn new() -> Self {
        let es = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("es kp");
        let rogue = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("rogue");
        Self {
            es: es_key_from_rcgen(&es),
            rs: JwtSigningKey::from_pem(rsa_test_pem().as_bytes(), JwtAlg::Rs256).expect("rsa key"),
            rogue: es_key_from_rcgen(&rogue),
        }
    }

    fn jwks(&self) -> String {
        json!({"keys": [self.es.public_jwk(Some(ES_KID)), self.rs.public_jwk(Some(RS_KID))]})
            .to_string()
    }
}

fn claims(roles: Value) -> Value {
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "test-user",
        "iat": now(),
        "exp": now() + 600,
        "roles": roles,
    })
}

fn token(key: &JwtSigningKey, kid: &str, claims: &Value) -> String {
    sign_jwt(Some(kid), claims, key).expect("sign jwt")
}

/// Minimal unpadded base64url encoder (the cli crate has no base64 dependency).
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Serve `body` as the JWKS on a loopback ephemeral port; returns the port.
fn spawn_jwks(body: String, stop: Arc<AtomicBool>, hits: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind jwks");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    port
}

struct Dashboard {
    child: Child,
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    addr: String,
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn temp_dir(label: &str) -> PathBuf {
    // Unique per call: tests in this binary run in parallel and share pid + second.
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "loadbench_ui_oidc_{label}_{}_{}_{}",
        std::process::id(),
        now(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn client_config(cert_der: rustls_pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add root");
    let cfg = rustls::ClientConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(cfg)
}

fn start_dashboard(use_tls: bool, keys: &Keys) -> Dashboard {
    let dir = temp_dir(if use_tls { "tls" } else { "plain" });
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let jwks_port = spawn_jwks(keys.jwks(), Arc::clone(&stop), hits);

    let policy = dir.join("policy.yaml");
    std::fs::write(
        &policy,
        format!("cidrs:\n  allow_loopback: true\n  allow_loopback_ports: [{jwks_port}]\n"),
    )
    .expect("write policy");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_loadbench"));
    cmd.arg("ui")
        .args(["--bind", "127.0.0.1:0"])
        .arg("--runs-dir")
        .arg(dir.join("runs"))
        .arg("--policy")
        .arg(&policy)
        .args(["--oidc-issuer", ISSUER])
        .args(["--jwks-url", &format!("http://127.0.0.1:{jwks_port}/jwks")])
        .args(["--oidc-audience", AUDIENCE]);
    let mut tls = None;
    if use_tls {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
            .expect("self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");
        cmd.arg("--tls-cert")
            .arg(&cert_path)
            .arg("--tls-key")
            .arg(&key_path);
        tls = Some(client_config(cert.cert.der().clone()));
    } else {
        cmd.arg("--allow-insecure-http");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn loadbench ui");
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut addr = None;
    let scheme = if use_tls { "https" } else { "http" };
    let prefix = format!("loadbench dashboard listening on {scheme}://");
    let mut seen = String::new();
    for _ in 0..50 {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if let Some(rest) = line.trim().strip_prefix(&prefix) {
                    addr = Some(rest.trim().to_string());
                    break;
                }
                seen.push_str(&line);
            }
        }
    }
    let addr = addr.unwrap_or_else(|| panic!("dashboard did not start; stderr: {seen}"));
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = reader.read_to_end(&mut sink);
    });
    Dashboard {
        child,
        dir,
        stop,
        addr,
        tls,
    }
}

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}

impl Dashboard {
    /// Send one raw request; returns `(status, json body)`. `headers` may repeat names; `Host`
    /// is added unless `headers` already carries one.
    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, Value) {
        let tcp = TcpStream::connect(&self.addr).expect("connect dashboard");
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream: Box<dyn Wire> = match &self.tls {
            Some(cfg) => {
                let name = rustls_pki_types::ServerName::try_from("127.0.0.1").expect("name");
                let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).expect("tls conn");
                Box::new(rustls::StreamOwned::new(conn, tcp))
            }
            None => Box::new(tcp),
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            req.push_str(&format!("Host: {}\r\n", self.addr));
        }
        if !body.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).expect("write request");
        let mut raw = Vec::new();
        // A TLS peer closing without close_notify surfaces as an error after the full body.
        let _ = stream.read_to_end(&mut raw);
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let status = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let json = serde_json::from_str(body.trim()).unwrap_or(Value::Null);
        (status, json)
    }

    /// Send one GET and return only `(status, response head)`; the body is not read, so this
    /// also works for the never-ending SSE stream.
    fn get_head(&self, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
        let tcp = TcpStream::connect(&self.addr).expect("connect dashboard");
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream: Box<dyn Wire> = match &self.tls {
            Some(cfg) => {
                let name = rustls_pki_types::ServerName::try_from("127.0.0.1").expect("name");
                let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).expect("tls conn");
                Box::new(rustls::StreamOwned::new(conn, tcp))
            }
            None => Box::new(tcp),
        };
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nConnection: close\r\nHost: {}\r\n",
            self.addr
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).expect("write request");
        let mut raw = Vec::new();
        let mut byte = [0_u8; 1];
        while !raw.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => raw.push(byte[0]),
                _ => break,
            }
        }
        let head = String::from_utf8_lossy(&raw).into_owned();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, head)
    }

    fn get(&self, path: &str, bearer: Option<&str>) -> (u16, Value) {
        match bearer {
            Some(t) => self.request(
                "GET",
                path,
                &[("Authorization", &format!("Bearer {t}"))],
                "",
            ),
            None => self.request("GET", path, &[], ""),
        }
    }

    fn post(&self, path: &str, bearer: &str, csrf: &str) -> (u16, Value) {
        self.request(
            "POST",
            path,
            &[
                ("Authorization", &format!("Bearer {bearer}")),
                ("X-CSRF-Token", csrf),
            ],
            "{}",
        )
    }
}

/// A control POST that passed authentication, RBAC and CSRF reaches the handler; the
/// standalone dashboard has no run attached, so the handler answers `409 no_active_run`
/// (RBAC denials are `403`, so the two are unambiguous).
fn assert_reaches_handler((status, body): (u16, Value), what: &str) {
    assert_eq!(
        status, 409,
        "{what}: expected handler 409, got {status} {body}"
    );
    assert_eq!(body["error"], "no_active_run", "{what}");
}

fn run_matrix(use_tls: bool) {
    let keys = Keys::new();
    let dash = start_dashboard(use_tls, &keys);

    let viewer = token(&keys.rs, RS_KID, &claims(json!(["viewer"])));
    let operator = token(&keys.es, ES_KID, &claims(json!(["operator"])));
    let admin = token(&keys.es, ES_KID, &claims(json!(["admin"])));
    let admin_rs = token(&keys.rs, RS_KID, &claims(json!("admin")));

    // --- unauthenticated / invalid credentials: 401 ---
    let (s, _) = dash.get("/api/session", None);
    assert_eq!(s, 401, "no token");
    let (s, _) = dash.get("/api/session", Some("not-a-jwt"));
    assert_eq!(s, 401, "garbage token");

    let bad_sig = token(&keys.rogue, ES_KID, &claims(json!(["admin"])));
    assert_eq!(
        dash.get("/api/session", Some(&bad_sig)).0,
        401,
        "bad signature"
    );

    let mut expired = claims(json!(["admin"]));
    expired["exp"] = json!(now() - 3600);
    let expired = token(&keys.es, ES_KID, &expired);
    assert_eq!(dash.get("/api/session", Some(&expired)).0, 401, "expired");

    let mut no_exp = claims(json!(["admin"]));
    no_exp.as_object_mut().unwrap().remove("exp");
    let no_exp = token(&keys.es, ES_KID, &no_exp);
    assert_eq!(
        dash.get("/api/session", Some(&no_exp)).0,
        401,
        "missing exp"
    );

    let mut wrong_aud = claims(json!(["admin"]));
    wrong_aud["aud"] = json!("some-other-audience");
    let wrong_aud = token(&keys.es, ES_KID, &wrong_aud);
    assert_eq!(
        dash.get("/api/session", Some(&wrong_aud)).0,
        401,
        "wrong aud"
    );

    let mut wrong_iss = claims(json!(["admin"]));
    wrong_iss["iss"] = json!("https://evil.example.test");
    let wrong_iss = token(&keys.es, ES_KID, &wrong_iss);
    assert_eq!(
        dash.get("/api/session", Some(&wrong_iss)).0,
        401,
        "wrong iss"
    );

    let mut future_nbf = claims(json!(["admin"]));
    future_nbf["nbf"] = json!(now() + 3600);
    let future_nbf = token(&keys.es, ES_KID, &future_nbf);
    assert_eq!(
        dash.get("/api/session", Some(&future_nbf)).0,
        401,
        "future nbf"
    );

    // alg=none and HS256 forgeries are never accepted.
    let none_header = b64(br#"{"alg":"none","typ":"JWT","kid":"es-test-1"}"#);
    let payload = b64(claims(json!(["admin"])).to_string().as_bytes());
    let none_token = format!("{none_header}.{payload}.");
    assert_eq!(
        dash.get("/api/session", Some(&none_token)).0,
        401,
        "alg none"
    );
    let hs_header = b64(br#"{"alg":"HS256","typ":"JWT","kid":"es-test-1"}"#);
    let hs_token = format!(
        "{hs_header}.{payload}.{}",
        b64(b"forged-signature-not-real")
    );
    assert_eq!(
        dash.get("/api/session", Some(&hs_token)).0,
        401,
        "alg HS256"
    );

    // --- viewer: GET 200, POST 403, no controls ---
    let (s, session) = dash.get("/api/session", Some(&viewer));
    assert_eq!(s, 200, "viewer session");
    assert_eq!(session["role"], "viewer");
    for control in ["scale", "pause", "stop"] {
        assert_eq!(session["controls"][control], false, "viewer {control}");
    }
    let csrf = session["csrf_token"]
        .as_str()
        .expect("csrf token")
        .to_string();
    assert_eq!(
        dash.get("/api/runs", Some(&viewer)).0,
        200,
        "viewer GET runs"
    );
    let (s, body) = dash.post("/api/pause", &viewer, &csrf);
    assert_eq!(s, 403, "viewer POST pause");
    assert_eq!(body["error"], "forbidden");
    assert_eq!(
        dash.post("/api/stop", &viewer, &csrf).0,
        403,
        "viewer POST stop"
    );

    // --- operator ---
    let (s, session) = dash.get("/api/session", Some(&operator));
    assert_eq!(s, 200, "operator session");
    assert_eq!(session["role"], "operator");
    for control in ["scale", "pause", "stop"] {
        assert_eq!(session["controls"][control], true, "operator {control}");
    }
    assert_eq!(dash.get("/api/runs", Some(&operator)).0, 200);
    assert_reaches_handler(
        dash.post("/api/pause", &operator, &csrf),
        "operator POST pause",
    );
    assert_reaches_handler(
        dash.post("/api/resume", &operator, &csrf),
        "operator POST resume",
    );
    // Operators still need the CSRF token (403 from the handler, not the RBAC layer).
    let (s, body) = dash.post("/api/pause", &operator, "wrong-csrf");
    assert_eq!(s, 403, "csrf enforced");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("CSRF")
    );
    // ...and viewers are stopped by RBAC before the CSRF check.
    let (s, body) = dash.post("/api/pause", &viewer, "wrong-csrf");
    assert_eq!(s, 403);
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("requires 'operator'")
    );

    // --- admin (ES256 and RS256, role claim as array or string) ---
    for t in [&admin, &admin_rs] {
        let (s, session) = dash.get("/api/session", Some(t));
        assert_eq!(s, 200, "admin session");
        assert_eq!(session["role"], "admin");
        assert_eq!(session["controls"]["scale"], true);
        assert_eq!(dash.get("/api/runs", Some(t)).0, 200);
        assert_reaches_handler(dash.post("/api/pause", t, &csrf), "admin POST pause");
        assert_reaches_handler(dash.post("/api/resume", t, &csrf), "admin POST resume");
    }

    // --- duplicate Host / Origin -> 400 (even with a valid admin token) ---
    let auth = format!("Bearer {admin}");
    let (s, _) = dash.request(
        "GET",
        "/api/session",
        &[
            ("Authorization", &auth),
            ("Host", &dash.addr),
            ("Host", &dash.addr),
        ],
        "",
    );
    assert_eq!(s, 400, "duplicate Host");
    let origin = format!("{}://{}", if use_tls { "https" } else { "http" }, dash.addr);
    let (s, _) = dash.request(
        "GET",
        "/api/session",
        &[
            ("Authorization", &auth),
            ("Origin", &origin),
            ("Origin", &origin),
        ],
        "",
    );
    assert_eq!(s, 400, "duplicate Origin");
    // A single allowed Origin is fine; a foreign one is refused.
    let (s, _) = dash.request(
        "GET",
        "/api/session",
        &[("Authorization", &auth), ("Origin", &origin)],
        "",
    );
    assert_eq!(s, 200, "allowed Origin");
    let (s, _) = dash.request(
        "GET",
        "/api/session",
        &[
            ("Authorization", &auth),
            ("Origin", "https://evil.example.test"),
        ],
        "",
    );
    assert_eq!(s, 403, "foreign Origin");
}

/// S1-3: the SSE ticket cookie minted for an OIDC session must not outlive the bearer token
/// (`Max-Age` = exp - now, server-side expiry check) and is `Secure` when served over TLS.
fn run_sse_cookie_expiry(use_tls: bool) {
    let keys = Keys::new();
    let dash = start_dashboard(use_tls, &keys);
    let subsec_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .subsec_millis();
    if subsec_ms > 700 {
        std::thread::sleep(Duration::from_millis(u64::from(1005 - subsec_ms)));
    }
    let exp = now() + 2;
    let mut short = claims(json!(["viewer"]));
    short["exp"] = json!(exp);
    let short = token(&keys.es, ES_KID, &short);

    let (s, head) = dash.get_head(
        "/api/session",
        &[("Authorization", &format!("Bearer {short}"))],
    );
    assert_eq!(s, 200, "short-lived session: {head}");
    let set_cookie = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.trim().to_string())
        })
        .expect("Set-Cookie on /api/session");
    assert!(set_cookie.starts_with("loadbench_sse="), "{set_cookie}");
    assert_eq!(
        set_cookie.contains("; Secure"),
        use_tls,
        "Secure iff TLS: {set_cookie}"
    );
    let max_age: u64 = set_cookie
        .split(';')
        .find_map(|a| a.trim().strip_prefix("Max-Age="))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("Max-Age bound to token exp: {set_cookie}"));
    assert!((1..=3).contains(&max_age), "Max-Age {max_age} <= exp - now");
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Before expiry the cookie alone opens the SSE stream.
    let (s, head) = dash.get_head("/api/events", &[("Cookie", &cookie_pair)]);
    assert_eq!(s, 200, "cookie before expiry: {head}");

    // After the token's exp the same cookie is refused server-side (browsers would also drop
    // it via Max-Age, but a replayed cookie must not work either).
    let expiry = Duration::from_secs(exp);
    while SystemTime::now().duration_since(UNIX_EPOCH).expect("clock") < expiry {
        std::thread::sleep(Duration::from_millis(20));
    }
    let (s, head) = dash.get_head("/api/events", &[("Cookie", &cookie_pair)]);
    assert_eq!(s, 401, "cookie after token expiry: {head}");
}

#[test]
fn sse_cookie_expires_with_oidc_token_over_tls() {
    run_sse_cookie_expiry(true);
}

#[test]
fn sse_cookie_expires_with_oidc_token_over_loopback_http() {
    run_sse_cookie_expiry(false);
}

/// SEC-011: an already-open SSE stream authenticated by either an OIDC bearer token or an
/// OIDC-derived `loadbench_sse` cookie receives initial events and closes at `exp`.
#[test]
fn open_sse_streams_close_when_oidc_token_or_cookie_expires() {
    use std::io::{Read, Write};

    let keys = Keys::new();
    let dash = start_dashboard(false, &keys);
    let subsec_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .subsec_millis();
    if subsec_ms > 700 {
        std::thread::sleep(Duration::from_millis(u64::from(1005 - subsec_ms)));
    }
    let exp = now() + 2;
    let mut short = claims(json!(["viewer"]));
    short["exp"] = json!(exp);
    let short_jwt = token(&keys.es, ES_KID, &short);

    let (s, head) = dash.get_head(
        "/api/session",
        &[("Authorization", &format!("Bearer {short_jwt}"))],
    );
    assert_eq!(s, 200, "short-lived session: {head}");
    let cookie_pair = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.trim().split(';').next().unwrap().to_string())
        })
        .expect("loadbench_sse cookie");

    let open_and_wait_eof = |auth_header: (&str, String)| {
        let mut stream = std::net::TcpStream::connect(&dash.addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let req = format!(
            "GET /api/events HTTP/1.1\r\nHost: {}\r\n{}: {}\r\nConnection: close\r\n\r\n",
            dash.addr, auth_header.0, auth_header.1
        );
        stream.write_all(req.as_bytes()).expect("write");
        let mut out = Vec::new();
        let start = std::time::Instant::now();
        stream.read_to_end(&mut out).expect("read until EOF");
        let elapsed = start.elapsed();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with("HTTP/1.1 200"), "SSE start: {text}");
        assert!(
            text.contains("event: metrics"),
            "initial event missing: {text}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "SSE stream stayed open too long: {elapsed:?}"
        );
    };

    // Open both streams concurrently before `exp` so both close at the same expiry deadline.
    let auth_bearer = ("Authorization", format!("Bearer {short_jwt}"));
    let auth_cookie = ("Cookie", cookie_pair);
    std::thread::scope(|scope| {
        let t1 = scope.spawn(|| open_and_wait_eof(auth_bearer));
        let t2 = scope.spawn(|| open_and_wait_eof(auth_cookie));
        t1.join().unwrap();
        t2.join().unwrap();
    });
}

#[test]
fn oidc_rbac_matrix_over_tls() {
    run_matrix(true);
}

#[test]
fn oidc_rbac_matrix_over_loopback_http() {
    run_matrix(false);
}

fn ui_command(dir: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_loadbench"))
        .arg("ui")
        .args(["--bind", "127.0.0.1:0"])
        .arg("--runs-dir")
        .arg(dir.join("runs"))
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("run loadbench ui")
}

#[test]
fn oidc_flag_validation_fails_fast_with_exit_3() {
    let dir = temp_dir("validate");
    // --jwks-url is mandatory: no discovery.
    let out = ui_command(
        &dir,
        &[
            "--oidc-issuer",
            ISSUER,
            "--oidc-audience",
            AUDIENCE,
            "--allow-insecure-http",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--jwks-url"));
    // Non-loopback JWKS must be https.
    let out = ui_command(
        &dir,
        &[
            "--oidc-issuer",
            ISSUER,
            "--oidc-audience",
            AUDIENCE,
            "--jwks-url",
            "http://idp.example.test/jwks",
            "--allow-insecure-http",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("https"));
    // OIDC without TLS is refused unless --allow-insecure-http is explicit.
    let out = ui_command(
        &dir,
        &[
            "--oidc-issuer",
            ISSUER,
            "--oidc-audience",
            AUDIENCE,
            "--jwks-url",
            "https://idp.example.test/jwks",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("plain HTTP"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "cluster")]
#[test]
fn coordinator_oidc_flag_validation_fails_fast_with_exit_3() {
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_loadbench"))
            .arg("coordinator")
            .args(["--listen", "127.0.0.1:0", "--allow-insecure-http"])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .expect("run loadbench coordinator")
    };
    // Missing --jwks-url (no discovery).
    let out = run(&["--oidc-issuer", ISSUER, "--oidc-audience", AUDIENCE]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--jwks-url"));
    // Non-loopback JWKS over plain http.
    let out = run(&[
        "--oidc-issuer",
        ISSUER,
        "--oidc-audience",
        AUDIENCE,
        "--jwks-url",
        "http://idp.example.test/jwks",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("https"));
    // The dashboard with OIDC needs TLS (Q18) unless explicitly allowed.
    let out = run(&[
        "--ui-bind",
        "127.0.0.1:0",
        "--oidc-issuer",
        ISSUER,
        "--oidc-audience",
        AUDIENCE,
        "--jwks-url",
        "https://idp.example.test/jwks",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("plain HTTP"));
}
