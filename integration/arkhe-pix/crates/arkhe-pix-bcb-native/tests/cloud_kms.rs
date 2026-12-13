#![cfg(feature = "cloud-kms")]

use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateRegistry, Purpose, Registration,
};
use arkhe_pix_bcb_native::signer::cloud_kms::{AwsKmsConfig, AwsKmsSigningBackend};
use arkhe_pix_bcb_native::signer::{KmsMessageSigner, SignerError, SigningAlgorithm};
use arkhe_pix_bcb_native::NativeBcbClient;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn aws_kms_signing_backend_signs_certpia_payload_and_fails_closed_on_insecure_url() {
    // Rejects plain http:// when allow_insecure_loopback is false.
    assert!(matches!(
        AwsKmsSigningBackend::new(AwsKmsConfig {
            endpoint_url: "http://127.0.0.1:4566".into(),
            region: "sa-east-1".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret-example".into(),
            session_token: None,
            timeout: Duration::from_secs(5),
            allow_insecure_loopback: false,
        }),
        Err(SignerError::BackendError(_))
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_sig = b"aws-kms-ecdsa-der-signature-bytes".to_vec();
    let expected_sig_b64 = STANDARD.encode(&expected_sig);

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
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
        let raw = String::from_utf8_lossy(&data);
        let lower = raw.to_ascii_lowercase();
        assert!(raw.starts_with("POST / HTTP/1.1"));
        assert!(lower.contains("x-amz-target: trentservice.sign"));
        assert!(lower.contains("authorization: aws4-hmac-sha256 credential=akiaexample/"));
        assert!(lower.contains("x-amz-date:"));
        assert!(raw.contains("\"KeyId\":\"arn:aws:kms:sa-east-1:123456789012:key/certpia-1\""));
        assert!(raw.contains("\"SigningAlgorithm\":\"ECDSA_SHA_256\""));
        assert!(raw.contains("\"MessageType\":\"DIGEST\""));

        let body = serde_json::json!({
            "KeyId": "arn:aws:kms:sa-east-1:123456789012:key/certpia-1",
            "Signature": expected_sig_b64,
            "SigningAlgorithm": "ECDSA_SHA_256"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let backend = Arc::new(
        AwsKmsSigningBackend::new(AwsKmsConfig {
            endpoint_url: format!("http://{addr}"),
            region: "sa-east-1".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret-example".into(),
            session_token: Some("sts-token-demo".into()),
            timeout: Duration::from_secs(5),
            allow_insecure_loopback: true,
        })
        .unwrap(),
    );

    let certpia_fp = [0x42; 32];
    let registry = NativeCertificateRegistry::new(vec![Registration {
        certificate_sha256: certpia_fp,
        public_key_sha256: [0x99; 32],
        purpose: Purpose::CertpiaMessage,
        environment: Environment::Pix,
        valid_from: 1_000,
        valid_until: 5_000,
        chain_checked: true,
        revocation_good_until: Some(4_000),
        revoked: false,
    }])
    .unwrap();

    let signer = Arc::new(
        KmsMessageSigner::new(SigningAlgorithm::EcdsaP256Sha256, backend).bind_key(
            certpia_fp,
            "arn:aws:kms:sa-east-1:123456789012:key/certpia-1",
        ),
    );
    let client = NativeBcbClient::new("https://psp.example.com/pix/v2").with_signer(signer);

    let signed = client
        .sign_message(
            &registry,
            &certpia_fp,
            Environment::Pix,
            2_000,
            b"<pacs.008>pix-payload</pacs.008>",
        )
        .unwrap();
    assert_eq!(signed.certificate_sha256, certpia_fp);
    assert_eq!(signed.algorithm, SigningAlgorithm::EcdsaP256Sha256);
    assert_eq!(signed.signature, expected_sig);

    server.join().unwrap();
}
