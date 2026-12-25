use super::*;
use crate::config::MtlsClientRotationConfig;

#[tokio::test]
async fn h1_preloaded_client_cert_pem_skips_filesystem_and_watcher() {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["worker.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem().into_bytes();
    let key_pem = Zeroizing::new(key.serialize_pem().into_bytes());

    let auth_cfg = AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: "<preloaded:mtls_client_cert>".to_owned(),
            client_key: "<preloaded:mtls_client_key>".to_owned(),
            refresh_interval: Some("50ms".to_owned()),
        }),
        ..Default::default()
    };
    let opts = TransportAuthOptions {
        disable_cert_watcher: false,
        preloaded_client_cert_pem: Some((cert_pem.clone(), key_pem)),
        ..Default::default()
    };
    let dbg = format!("{opts:?}");
    assert!(dbg.contains("has_preloaded_client_cert_pem: true"), "{dbg}");
    assert!(!dbg.contains("PRIVATE KEY"), "{dbg}");

    let auth = build_transport_auth(Some(&auth_cfg), &SecretFileSource::default(), None, opts)
        .await
        .unwrap();
    assert!(
        auth.tasks.is_empty(),
        "must not spawn watcher for preloaded PEM"
    );
    let reloader = auth.client_cert.as_ref().unwrap();
    assert_eq!(reloader.current_pem().unwrap().0, cert_pem);
}
