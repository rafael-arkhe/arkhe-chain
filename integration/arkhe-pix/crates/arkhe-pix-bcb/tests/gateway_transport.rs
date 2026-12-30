use arkhe_pix_bcb::certificates::{
    CertificateRegistry, Environment, Purpose, Registration, TrustAttestation, TrustBrokerKey,
    TrustBrokerKeySet,
};
use arkhe_pix_bcb::{
    sign_gateway_response, verify_gateway_request, BcbClient, BcbError, CobCalendario,
    CobCalendarioResponse, CobRequest, CobResponse, CobStatus, CobValor, GatewayClientAuth,
    GatewayClientConfig, GatewayCobRequest, GatewayEndpoint, GatewayHttpClient, SignMessageRequest,
    SignedMessageResponse, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_RESPONSE_BYTES,
    HEADER_GATEWAY_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn read_http_request<S: Read>(
    stream: &mut S,
) -> (String, String, HashMap<String, String>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF before headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers.get("content-length").unwrap().parse().unwrap();
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF in body");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    (method, path, headers, body)
}

fn handle_authenticated_exchange<S: Read + Write>(
    stream: &mut S,
    client_keys: &TrustBrokerKeySet,
    gateway_sk: &SigningKey,
    gateway_key_id: &str,
    tamper_signature: bool,
) {
    let (method, path, headers, body) = read_http_request(stream);
    let now = now_secs();
    let nonce = verify_gateway_request(
        &method,
        &path,
        &headers,
        &body,
        client_keys,
        now,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .expect("gateway must authenticate client request");

    let (status, resp_body) = match path.as_str() {
        "/v1/sign" => {
            let req: SignMessageRequest = serde_json::from_slice(&body).unwrap();
            let resp = SignedMessageResponse {
                certificate_sha256: req.certificate_sha256,
                algorithm: "PS256".into(),
                signature_b64: "Z2F0ZXdheS1oc20tc2lnbmF0dXJl".into(),
                signed_at: now,
            };
            (200u16, serde_json::to_vec(&resp).unwrap())
        }
        "/v1/cob" => {
            let req: GatewayCobRequest = serde_json::from_slice(&body).unwrap();
            let resp = CobResponse {
                txid: req
                    .cob
                    .txid
                    .unwrap_or_else(|| "COB987654321098765432109876543".into()),
                revisao: 0,
                status: CobStatus::Ativa,
                calendario: CobCalendarioResponse {
                    criacao: "2026-10-24T12:00:00Z".into(),
                    expiracao: req.cob.calendario.expiracao,
                },
                valor: req.cob.valor,
                chave: req.cob.chave,
                location: Some("pix.psp.example/qr/v2/cob-location".into()),
                pix_copia_e_cola: Some("00020126580014br.gov.bcb.pix".into()),
                solicitacao_pagador: req.cob.solicitacao_pagador,
            };
            (201u16, serde_json::to_vec(&resp).unwrap())
        }
        _ => (404u16, b"{\"error\":\"not found\"}".to_vec()),
    };

    let mut sig =
        sign_gateway_response(status, gateway_key_id, now, &nonce, &resp_body, gateway_sk);
    if tamper_signature {
        sig = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    }

    let wire_head = format!(
        "HTTP/1.1 {status} OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         {HEADER_GATEWAY_KEY_ID}: {gateway_key_id}\r\n\
         {HEADER_TIMESTAMP}: {now}\r\n\
         {HEADER_NONCE}: {nonce}\r\n\
         {HEADER_SIGNATURE}: {sig}\r\n\
         \r\n",
        len = resp_body.len(),
    );
    stream.write_all(wire_head.as_bytes()).unwrap();
    stream.write_all(&resp_body).unwrap();
    stream.flush().unwrap();
}

fn attested_registry(purpose: Purpose, now: u64) -> CertificateRegistry {
    let broker_sk = SigningKey::from_bytes(&[31; 32]);
    let broker_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "broker-live",
        broker_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();
    let reg = Registration {
        certificate_sha256: [7; 32],
        public_key_sha256: [8; 32],
        purpose,
        environment: Environment::Pix,
        valid_from: now - 100,
        valid_until: now + 1000,
        chain_checked: true,
        revocation_good_until: Some(now + 500),
        revoked: false,
    };
    let att = TrustAttestation::sign(reg, "broker-live", now - 10, now + 500, &broker_sk).unwrap();
    CertificateRegistry::new(vec![att], &broker_keys, now).unwrap()
}

#[test]
fn tcp_gateway_mutually_authenticates_sign_and_cob_requests() {
    let now = now_secs();
    let client_sk = SigningKey::from_bytes(&[41; 32]);
    let gateway_sk = SigningKey::from_bytes(&[42; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "node-1",
        client_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "gw-1",
        gateway_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            handle_authenticated_exchange(&mut stream, &client_keys, &gateway_sk, "gw-1", false);
        }
    });

    let gw = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-1", client_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();

    let client = BcbClient::new("https://psp.internal", gw);

    // 1. CERTPIA signing call over mutually authenticated HTTP/1.1.
    let certpia_reg = attested_registry(Purpose::CertpiaMessage, now);
    let signed = client
        .prepare_message_signing(&certpia_reg, &[7; 32], Environment::Pix, now, b"pacs.008")
        .unwrap();
    assert_eq!(signed.certificate_sha256, hex::encode([7; 32]));
    assert_eq!(signed.algorithm, "PS256");

    // 2. CERTPIC POST /cob call over mutually authenticated HTTP/1.1.
    let certpic_reg = attested_registry(Purpose::CertpicChannel, now);
    let cob_req = CobRequest {
        txid: Some("TCP123456789012345678901234567".into()),
        calendario: CobCalendario { expiracao: 1800 },
        devedor: None,
        valor: CobValor::from_cents(9_900).unwrap(),
        chave: "pix@arkhe.example".into(),
        solicitacao_pagador: None,
        info_adicionais: None,
    };
    let cob = client
        .create_cob(&certpic_reg, &[7; 32], Environment::Pix, now, &cob_req)
        .unwrap();
    assert_eq!(cob.txid, "TCP123456789012345678901234567");
    assert_eq!(cob.valor.original, "99.00");

    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn unix_socket_gateway_mutually_authenticates_requests() {
    let now = now_secs();
    let client_sk = SigningKey::from_bytes(&[51; 32]);
    let gateway_sk = SigningKey::from_bytes(&[52; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "node-unix",
        client_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "gw-unix",
        gateway_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();

    let sock_path = std::env::temp_dir().join(format!(
        "arkhe-pix-bcb-gw-test-{}-{}.sock",
        std::process::id(),
        now
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        handle_authenticated_exchange(&mut stream, &client_keys, &gateway_sk, "gw-unix", false);
    });

    let gw = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::UnixSocket(sock_path.clone()),
        host_header: "pix-gateway.sock".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-unix", client_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();

    let client = BcbClient::new("unix://pix-gateway.sock", gw);
    let certpia_reg = attested_registry(Purpose::CertpiaMessage, now);
    let signed = client
        .prepare_message_signing(&certpia_reg, &[7; 32], Environment::Pix, now, b"pacs.002")
        .unwrap();
    assert_eq!(signed.certificate_sha256, hex::encode([7; 32]));

    server.join().unwrap();
    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn gateway_rejects_tampered_response_signature_and_enforces_timeouts() {
    let now = now_secs();
    let client_sk = SigningKey::from_bytes(&[61; 32]);
    let gateway_sk = SigningKey::from_bytes(&[62; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "node-sec",
        client_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "gw-sec",
        gateway_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();

    // Case 1: Tampered gateway response signature fails closed.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_client_keys = client_keys.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        handle_authenticated_exchange(
            &mut stream,
            &server_client_keys,
            &gateway_sk,
            "gw-sec",
            true,
        );
    });

    let gw = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(1),
        io_timeout: Duration::from_secs(1),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-sec", client_sk.clone()).unwrap(),
        gateway_keys: gateway_keys.clone(),
    })
    .unwrap();
    let client = BcbClient::new("https://psp.internal", gw);
    let certpia_reg = attested_registry(Purpose::CertpiaMessage, now);
    assert!(matches!(
        client.prepare_message_signing(&certpia_reg, &[7; 32], Environment::Pix, now, b"pacs.008"),
        Err(BcbError::GatewayAuthFailed(_))
    ));
    server.join().unwrap();

    // Case 2: Hanging gateway hits strict io_timeout and fails closed.
    let hang_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hang_addr = hang_listener.local_addr().unwrap();
    let hang_server = thread::spawn(move || {
        let (_stream, _) = hang_listener.accept().unwrap();
        thread::sleep(Duration::from_millis(500));
    });

    let timeout_gw = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(hang_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_millis(150),
        io_timeout: Duration::from_millis(150),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-sec", client_sk.clone()).unwrap(),
        gateway_keys: gateway_keys.clone(),
    })
    .unwrap();
    let timeout_client = BcbClient::new("https://psp.internal", timeout_gw);
    assert!(matches!(
        timeout_client.prepare_message_signing(
            &certpia_reg,
            &[7; 32],
            Environment::Pix,
            now,
            b"pacs.008"
        ),
        Err(BcbError::GatewayTimeout)
    ));
    hang_server.join().unwrap();

    // Case 3: Unreachable gateway fails closed with transport error.
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let unreachable_gw = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(closed_addr),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_millis(200),
        io_timeout: Duration::from_millis(200),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-sec", client_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();
    let unreachable_client = BcbClient::new("https://psp.internal", unreachable_gw);
    assert!(matches!(
        unreachable_client.prepare_message_signing(
            &certpia_reg,
            &[7; 32],
            Environment::Pix,
            now,
            b"pacs.008"
        ),
        Err(BcbError::GatewayTransport(_))
    ));
}

#[test]
fn gateway_client_rejects_duplicate_headers_transfer_encoding_and_trailing_bytes() {
    use arkhe_pix_bcb::{HttparseStrictCodec, StrictHttpCodec, StrictHttpError, StrictHttpLimits};

    let codec = HttparseStrictCodec;
    let limits = StrictHttpLimits::new(DEFAULT_MAX_RESPONSE_BYTES);

    // 1. Duplicate header rejected.
    let dup_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    assert!(matches!(
        codec.parse_response(dup_resp, limits),
        Err(StrictHttpError::DuplicateHeader(ref h)) if h == "content-length"
    ));

    // 2. Transfer-Encoding rejected.
    let te_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}";
    assert!(matches!(
        codec.parse_response(te_resp, limits),
        Err(StrictHttpError::UnsupportedTransferEncoding)
    ));

    // 3. Trailing bytes beyond Content-Length rejected.
    let trailing_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}EXTRA";
    assert!(matches!(
        codec.parse_response(trailing_resp, limits),
        Err(StrictHttpError::TrailingBytes)
    ));

    // 4. Missing Content-Length rejected.
    let no_cl_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
    assert!(matches!(
        codec.parse_response(no_cl_resp, limits),
        Err(StrictHttpError::MissingContentLength)
    ));

    // 5. HTTP/1.0 rejected.
    let http10_resp = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    assert!(matches!(
        codec.parse_response(http10_resp, limits),
        Err(StrictHttpError::UnsupportedHttpVersion)
    ));
}

#[test]
fn gateway_client_rejects_duplicate_response_headers_and_duplicate_json_keys() {
    let now = now_secs();
    let client_sk = SigningKey::from_bytes(&[71; 32]);
    let gateway_sk = SigningKey::from_bytes(&[72; 32]);
    let client_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "node-strict",
        client_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();
    let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
        "gw-strict",
        gateway_sk.verifying_key(),
        now - 100,
        now + 1000,
    )
    .unwrap()])
    .unwrap();

    let certpia_reg = attested_registry(Purpose::CertpiaMessage, now);

    // Case 1: Resposta HTTP com cabeçalho duplicado falha fechado com InvalidGatewayResponse.
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let ck1 = client_keys.clone();
    let gw_sk1 = gateway_sk.clone();
    let server1 = thread::spawn(move || {
        let (mut stream, _) = listener1.accept().unwrap();
        let (method, path, headers, body) = read_http_request(&mut stream);
        let nonce = verify_gateway_request(
            &method,
            &path,
            &headers,
            &body,
            &ck1,
            now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
        .unwrap();
        let resp_body = serde_json::to_vec(&SignedMessageResponse {
            certificate_sha256: hex::encode([7; 32]),
            algorithm: "PS256".into(),
            signature_b64: "Z2F0ZXdheS1oc20tc2lnbmF0dXJl".into(),
            signed_at: now,
        })
        .unwrap();
        let sig = sign_gateway_response(200, "gw-strict", now, &nonce, &resp_body, &gw_sk1);
        let wire_head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             {HEADER_GATEWAY_KEY_ID}: gw-strict\r\n\
             {HEADER_TIMESTAMP}: {now}\r\n\
             {HEADER_NONCE}: {nonce}\r\n\
             {HEADER_SIGNATURE}: {sig}\r\n\
             \r\n",
            len = resp_body.len(),
        );
        stream.write_all(wire_head.as_bytes()).unwrap();
        stream.write_all(&resp_body).unwrap();
        stream.flush().unwrap();
    });

    let gw1 = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(addr1),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-strict", client_sk.clone()).unwrap(),
        gateway_keys: gateway_keys.clone(),
    })
    .unwrap();
    let client1 = BcbClient::new("https://psp.internal", gw1);
    let err1 = client1
        .prepare_message_signing(&certpia_reg, &[7; 32], Environment::Pix, now, b"pacs.008")
        .unwrap_err();
    assert!(
        matches!(err1, BcbError::InvalidGatewayResponse(ref msg) if msg.contains("duplicate HTTP/1.1 header")),
        "expected duplicate HTTP/1.1 header error, got {err1:?}"
    );
    server1.join().unwrap();

    // Case 2: Resposta JSON assinada com chaves duplicadas (F0.1) falha fechado com InvalidGatewayResponse.
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = thread::spawn(move || {
        let (mut stream, _) = listener2.accept().unwrap();
        let (method, path, headers, body) = read_http_request(&mut stream);
        let nonce = verify_gateway_request(
            &method,
            &path,
            &headers,
            &body,
            &client_keys,
            now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
        .unwrap();
        let dup_json = format!(
            r#"{{"certificate_sha256":"{}","algorithm":"PS256","algorithm":"RS256","signature_b64":"Z2F0ZXdheS1oc20tc2lnbmF0dXJl","signed_at":{now}}}"#,
            hex::encode([7; 32])
        );
        let resp_body = dup_json.into_bytes();
        let sig = sign_gateway_response(200, "gw-strict", now, &nonce, &resp_body, &gateway_sk);
        let wire_head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             {HEADER_GATEWAY_KEY_ID}: gw-strict\r\n\
             {HEADER_TIMESTAMP}: {now}\r\n\
             {HEADER_NONCE}: {nonce}\r\n\
             {HEADER_SIGNATURE}: {sig}\r\n\
             \r\n",
            len = resp_body.len(),
        );
        stream.write_all(wire_head.as_bytes()).unwrap();
        stream.write_all(&resp_body).unwrap();
        stream.flush().unwrap();
    });

    let gw2 = GatewayHttpClient::new(GatewayClientConfig {
        endpoint: GatewayEndpoint::Tcp(addr2),
        host_header: "pix-gateway.internal".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        client_auth: GatewayClientAuth::new("node-strict", client_sk).unwrap(),
        gateway_keys,
    })
    .unwrap();
    let client2 = BcbClient::new("https://psp.internal", gw2);
    let err2 = client2
        .prepare_message_signing(&certpia_reg, &[7; 32], Environment::Pix, now, b"pacs.008")
        .unwrap_err();
    assert!(
        matches!(err2, BcbError::InvalidGatewayResponse(_)),
        "expected InvalidGatewayResponse on duplicate JSON keys, got {err2:?}"
    );
    server2.join().unwrap();
}
