#![cfg(feature = "psp-http")]

use arkhe_pix_bcb_native::signer::{
    MessageSigner, RemoteMessageSigner, RemoteSignerConfig, RemoteSignerEndpoint, SignerError,
    SigningAlgorithm,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn read_http_body<S: Read>(stream: &mut S) -> Vec<u8> {
    let mut data = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        data.extend_from_slice(&tmp[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers_str = String::from_utf8_lossy(&data[..header_end]);
    let content_length: usize = headers_str
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_length {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        data.extend_from_slice(&tmp[..n]);
    }
    data[header_end..header_end + content_length].to_vec()
}

#[test]
fn remote_signer_rejects_non_loopback_http_and_unpinned_https() {
    for bad_url in [
        "http://signer.internal:8080/v1/sign",
        "http://10.0.0.5:8080/v1/sign",
        "http://127.0.0.1.evil.example/v1/sign",
        "http://localhost.evil.example/v1/sign",
        "http://127.0.0.1@evil.example/v1/sign",
        "http://[::2]:8080/v1/sign",
    ] {
        let err = RemoteMessageSigner::new(RemoteSignerConfig {
            endpoint: RemoteSignerEndpoint::parse(bad_url).unwrap(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            server_ca_certs_pem: None,
            timeout: Duration::from_secs(2),
        })
        .err()
        .expect("non-loopback http:// must be rejected");
        assert!(matches!(err, SignerError::BackendError(_)));
    }

    // HTTPS without pinned CA bundle must fail closed.
    let err = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse("https://signer.internal:8443/v1/sign").unwrap(),
        algorithm: SigningAlgorithm::RsaPkcs1v15Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .err()
    .expect("unpinned https:// must be rejected");
    assert!(matches!(err, SignerError::BackendError(_)));
}

#[test]
fn remote_signer_signs_over_loopback_http_and_fails_closed_on_5xx_timeout_and_empty_sig() {
    let cert_fp = [0x42u8; 32];
    let cert_hex = hex::encode(cert_fp);
    let payload = b"pix-spi-pacs008-canonical-payload";
    let expected_sig = b"mock-sidecar-signature-bytes".to_vec();

    // 1. Success over loopback HTTP.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_sig_clone = expected_sig.clone();
    let cert_hex_clone = cert_hex.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let body = read_http_body(&mut stream);
        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["certificate_sha256"], cert_hex_clone);
        assert_eq!(req["algorithm"], "ES256");
        assert_eq!(req["payload_b64"], BASE64_STANDARD.encode(payload));

        let resp_body = serde_json::json!({
            "certificate_sha256": cert_hex_clone,
            "algorithm": "ES256",
            "signature_b64": BASE64_STANDARD.encode(&expected_sig_clone),
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let signer = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("http://{addr}/v1/sign")).unwrap(),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    assert_eq!(signer.sign(&cert_fp, payload).unwrap(), expected_sig);
    server.join().unwrap();

    // 2. HTTP 500 fails closed.
    let listener_500 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_500 = listener_500.local_addr().unwrap();
    let server_500 = thread::spawn(move || {
        let (mut stream, _) = listener_500.accept().unwrap();
        let _ = read_http_body(&mut stream);
        let body = r#"{"error":"hsm unavailable"}"#;
        let resp = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
    });
    let signer_500 = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("http://{addr_500}/v1/sign")).unwrap(),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    assert!(matches!(
        signer_500.sign(&cert_fp, payload),
        Err(SignerError::BackendError(_))
    ));
    server_500.join().unwrap();

    // 3. Empty signature fails closed.
    let listener_empty = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_empty = listener_empty.local_addr().unwrap();
    let server_empty = thread::spawn(move || {
        let (mut stream, _) = listener_empty.accept().unwrap();
        let _ = read_http_body(&mut stream);
        let body = r#"{"signature_b64":""}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
    });
    let signer_empty = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("http://{addr_empty}/v1/sign")).unwrap(),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    assert!(matches!(
        signer_empty.sign(&cert_fp, payload),
        Err(SignerError::BackendError(_))
    ));
    server_empty.join().unwrap();

    // 4. Sidecar timeout fails closed.
    let listener_timeout = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_timeout = listener_timeout.local_addr().unwrap();
    let server_timeout = thread::spawn(move || {
        let (_stream, _) = listener_timeout.accept().unwrap();
        thread::sleep(Duration::from_millis(400));
    });
    let signer_timeout = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("http://{addr_timeout}/v1/sign")).unwrap(),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_millis(100),
    })
    .unwrap();
    assert!(matches!(
        signer_timeout.sign(&cert_fp, payload),
        Err(SignerError::BackendError(_))
    ));
    server_timeout.join().unwrap();
}

#[cfg(unix)]
#[test]
fn remote_signer_signs_over_unix_domain_socket() {
    use std::os::unix::net::UnixListener;

    let sock_path = std::env::temp_dir().join(format!(
        "arkhe-pix-remote-signer-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let cert_fp = [0x99u8; 32];
    let payload = b"pix-unix-socket-payload";
    let expected_sig = b"unix-sidecar-signature".to_vec();
    let expected_sig_clone = expected_sig.clone();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let body = read_http_body(&mut stream);
        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["algorithm"], "RS256");
        assert_eq!(req["payload_b64"], BASE64_STANDARD.encode(payload));

        let resp_body = serde_json::json!({
            "signature_b64": BASE64_STANDARD.encode(&expected_sig_clone),
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let signer = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("unix://{}", sock_path.display())).unwrap(),
        algorithm: SigningAlgorithm::RsaPkcs1v15Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();

    assert_eq!(signer.sign(&cert_fp, payload).unwrap(), expected_sig);
    server.join().unwrap();
    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn test_kms_and_remote_signer_disable_redirects_and_reject_ssrf_host() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    // 1. RemoteMessageSigner em loopback HTTP não pode seguir redirecionamentos 302.
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits_srv = Arc::clone(&target_hits);
    let target_server = thread::spawn(move || {
        target_listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if let Ok((mut stream, _)) = target_listener.accept() {
                target_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_body(&mut stream);
                let resp_body = serde_json::json!({
                    "signature_b64": BASE64_STANDARD.encode(b"redirected-signature"),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_server = thread::spawn(move || {
        let (mut stream, _) = redirect_listener.accept().unwrap();
        let _ = read_http_body(&mut stream);
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/v1/sign\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });

    let signer = RemoteMessageSigner::new(RemoteSignerConfig {
        endpoint: RemoteSignerEndpoint::parse(&format!("http://{redirect_addr}/v1/sign")).unwrap(),
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        server_ca_certs_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    let err = signer.sign(&[0x11u8; 32], b"pix-payload");
    redirect_server.join().unwrap();
    target_server.join().unwrap();
    assert!(
        matches!(err, Err(SignerError::BackendError(_))),
        "RemoteMessageSigner deve falhar fechado ao receber redirect 302"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "RemoteMessageSigner não pode seguir redirect 302 para outro host"
    );

    // 2. RemoteMessageSigner HTTPS rejeita hosts SSRF/metadata/privados/userinfo/CRLF.
    let dummy_ca_pem = {
        use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
        use der::asn1::{BitString, UtcTime};
        use der::{Encode, EncodePem};
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{DerSignature, SigningKey};
        use p256::elliptic_curve::Generate;
        use p256::pkcs8::EncodePublicKey;
        use std::str::FromStr;
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
        use x509_cert::time::{Time, Validity};
        use x509_cert::{Certificate, TbsCertificate, Version};

        let key = SigningKey::generate();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let alg = AlgorithmIdentifierOwned {
            oid: ECDSA_WITH_SHA_256,
            parameters: None,
        };
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::from(1u64),
            signature: alg.clone(),
            issuer: Name::from_str("CN=Dummy CA,C=BR").unwrap(),
            validity: Validity {
                not_before: Time::UtcTime(
                    UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap(),
                ),
                not_after: Time::UtcTime(
                    UtcTime::from_unix_duration(Duration::from_secs(1_900_000_000)).unwrap(),
                ),
            },
            subject: Name::from_str("CN=Dummy CA,C=BR").unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned::try_from(spki.as_bytes()).unwrap(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let sig: DerSignature = key.sign(&tbs.to_der().unwrap());
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
        };
        cert.to_pem(der::pem::LineEnding::LF).unwrap().into_bytes()
    };

    for ssrf_url in [
        "https://169.254.169.254/v1/sign",
        "https://10.0.0.1/v1/sign",
        "https://192.168.1.1/v1/sign",
        "https://[fe80::1]/v1/sign",
        "https://metadata.google.internal/v1/sign",
        "https://user:pass@signer.example.com/v1/sign",
        "https://signer.example.com/v1/sign\r\nX-Injected: 1",
    ] {
        let res = RemoteMessageSigner::new(RemoteSignerConfig {
            endpoint: RemoteSignerEndpoint::parse(ssrf_url).unwrap(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            server_ca_certs_pem: Some(dummy_ca_pem.clone()),
            timeout: Duration::from_secs(2),
        });
        assert!(
            matches!(res, Err(SignerError::BackendError(_))),
            "RemoteMessageSigner HTTPS deve rejeitar host SSRF/userinfo/CRLF: {ssrf_url}"
        );
    }

    // 3. AwsKmsSigningBackend rejeita hosts SSRF/metadata/privados/userinfo/CRLF.
    #[cfg(feature = "kms-aws")]
    {
        use arkhe_pix_bcb_native::signer::aws_kms::{AwsKmsConfig, AwsKmsSigningBackend};
        for ssrf_url in [
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://metadata.google.internal",
            "https://user:pass@kms.sa-east-1.amazonaws.com",
            "https://kms.sa-east-1.amazonaws.com\r\nX-Injected: 1",
        ] {
            let res = AwsKmsSigningBackend::new(AwsKmsConfig {
                region: "sa-east-1".into(),
                access_key_id: "AKIAEXAMPLE".into(),
                secret_access_key: "secret-example".into(),
                session_token: None,
                endpoint_url: Some(ssrf_url.into()),
                server_ca_certs_pem: dummy_ca_pem.clone(),
                timeout: Duration::from_secs(2),
            });
            assert!(
                matches!(res, Err(SignerError::BackendError(_))),
                "AwsKmsSigningBackend deve rejeitar endpoint SSRF/userinfo/CRLF: {ssrf_url}"
            );
        }
    }
}
