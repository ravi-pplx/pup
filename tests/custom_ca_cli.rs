//! pup trusts a CA listed only in `SSL_CERT_FILE`, on every OS, for both the
//! generated SDK client and hand-written requests. macOS and Windows platform
//! verifiers ignore `SSL_CERT_FILE`, so this guards the extra-roots wiring.
// Release executables compile out the PUP_MOCK_SERVER override used here.
#![cfg(debug_assertions)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;

use chrono::{Datelike, Duration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// Short validity keeps macOS happy (it rejects long-lived leaf certificates).
fn validity(params: &mut CertificateParams) {
    let ymd =
        |d: chrono::DateTime<Utc>| rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8);
    params.not_before = ymd(Utc::now() - Duration::days(1));
    params.not_after = ymd(Utc::now() + Duration::days(30));
}

/// Starts an HTTPS server on 127.0.0.1 signed by a fresh CA. Returns the
/// server URL and the CA certificate path.
fn start_tls_server(body: &'static str) -> (String, PathBuf) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "pup test CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    validity(&mut ca_params);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    validity(&mut leaf_params);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
        .unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);
            // Handshake failures (untrusted CA) surface here; keep serving.
            let mut reader = BufReader::new(&mut tls);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let _ = write!(
                tls,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.flush();
        }
    });

    let ca_path = std::env::temp_dir().join(format!(
        "pup-test-ca-{}-{}.pem",
        std::process::id(),
        url.rsplit(':').next().unwrap()
    ));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    (url, ca_path)
}

fn pup(url: &str, ssl_cert_file: Option<&PathBuf>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pup"));
    command
        .args(["--read-only", "--output", "json"])
        .args(args)
        .env("PUP_NO_UPDATE_CHECK", "1")
        .env("PUP_MOCK_SERVER", url)
        .env("DD_ACCESS_TOKEN", "local-fixture-token")
        .env("DD_SITE", "datadoghq.com")
        .env("DD_TOKEN_STORAGE", "file")
        .env(
            "PUP_CONFIG_DIR",
            std::env::temp_dir().join(format!("pup-ca-fixture-{}", std::process::id())),
        )
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy");
    if let Some(path) = ssl_cert_file {
        command.env("SSL_CERT_FILE", path);
    }
    command.output().expect("execute pup")
}

const ALLOWLIST: &str = r#"{"data": {"attributes": {"domains": [], "enabled": false}, "id": "00000000-0000-0000-0000-000000000002", "type": "domain_allowlist"}}"#;
const LOGS: &str = r#"{"data": [], "meta": {"page": {}}}"#;

#[test]
fn sdk_client_trusts_ssl_cert_file_ca() {
    let (url, ca) = start_tls_server(ALLOWLIST);
    let output = pup(&url, Some(&ca), &["domain-allowlist", "get"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn raw_client_trusts_ssl_cert_file_ca() {
    let (url, ca) = start_tls_server(LOGS);
    let output = pup(&url, Some(&ca), &["logs", "search", "--query", "*"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn untrusted_ca_is_rejected_without_ssl_cert_file() {
    let (url, _ca) = start_tls_server(ALLOWLIST);
    let output = pup(&url, None, &["domain-allowlist", "get"]);
    assert!(
        !output.status.success(),
        "request to an untrusted CA succeeded"
    );
}

#[test]
fn unreadable_ssl_cert_file_warns_and_keeps_rejecting() {
    let (url, _ca) = start_tls_server(ALLOWLIST);
    let missing = std::env::temp_dir().join("pup-test-ca-does-not-exist.pem");
    let output = pup(&url, Some(&missing), &["domain-allowlist", "get"]);
    assert!(
        !output.status.success(),
        "request to an untrusted CA succeeded"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("could not load CA certificates"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
