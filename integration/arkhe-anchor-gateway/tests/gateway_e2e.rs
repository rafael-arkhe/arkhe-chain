use arkhe_anchor_gateway::{
    compute_proxy_hmac_hex, router, AnchorChainRequest, AnchorGateway, AnchorRequest,
    BitcoinAnchorInput, BitcoinRpcQuorum, CheckpointCosignRequest, CheckpointCosignResponse,
    EthereumAnchorInput, EthereumRpcQuorum, GatewayAuth, LocalEd25519WitnessSigner,
    LocalRfc3161TsaProvider, RpcQuorumConfig, SolanaAnchorInput, SolanaRpcQuorum,
    WitnessQuorumCollector, WitnessSigner, PROXY_HMAC_MAX_SKEW_SECS, PROXY_HMAC_SIG_HEADER,
    PROXY_HMAC_TS_HEADER,
};
use arkhe_verify_core::anchor_attestation::{AnchorAttestation, AnchorChain, AnchorTrustPolicy};
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tracing::Instrument;

async fn spawn_mock_rpc_with_headers<F>(handler: F) -> (String, Arc<Mutex<Vec<Option<String>>>>)
where
    F: Fn(Value) -> Value + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let traceparents = Arc::new(Mutex::new(Vec::new()));
    let tp_clone = Arc::clone(&traceparents);
    let app = Router::new().route(
        "/",
        post(move |headers: HeaderMap, Json(req): Json<Value>| {
            let h = Arc::clone(&handler);
            let tp = Arc::clone(&tp_clone);
            async move {
                let header = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                tp.lock().unwrap().push(header);
                Json(h(req))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), traceparents)
}

async fn spawn_mock_rpc<F>(handler: F) -> String
where
    F: Fn(Value) -> Value + Send + Sync + 'static,
{
    spawn_mock_rpc_with_headers(handler).await.0
}

fn build_gateway(
    btc_endpoints: Vec<String>,
    eth_endpoints: Vec<String>,
    sol_endpoints: Vec<String>,
) -> (Arc<AnchorGateway>, AnchorTrustPolicy) {
    let w1 = Arc::new(LocalEd25519WitnessSigner::from_bytes(&[10u8; 32]));
    let w2 = Arc::new(LocalEd25519WitnessSigner::from_bytes(&[20u8; 32]));
    let w3 = Arc::new(LocalEd25519WitnessSigner::from_bytes(&[30u8; 32]));
    let gen_time = 1_760_000_000u64;
    let tsa = Arc::new(
        LocalRfc3161TsaProvider::new(
            "arkhe-test-tsa",
            [1u8; 32],
            [2u8; 32],
            gen_time - 3600,
            gen_time + 3600,
            Some(gen_time),
        )
        .unwrap(),
    );
    let policy = AnchorTrustPolicy {
        witness_public_keys: vec![
            w1.public_key_bytes(),
            w2.public_key_bytes(),
            w3.public_key_bytes(),
        ],
        witness_threshold: 2,
        pinned_tsa_root_certs_der_hex: vec![tsa.root_cert_der_hex()],
        allow_rekor: false,
    };
    let gateway = Arc::new(AnchorGateway {
        bitcoin_rpc: (!btc_endpoints.is_empty()).then_some(BitcoinRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: btc_endpoints,
                min_agreement: 2,
                timeout_ms: 5_000,
            },
        }),
        ethereum_rpc: (!eth_endpoints.is_empty()).then_some(EthereumRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: eth_endpoints,
                min_agreement: 2,
                timeout_ms: 5_000,
            },
        }),
        solana_rpc: (!sol_endpoints.is_empty()).then_some(SolanaRpcQuorum {
            config: RpcQuorumConfig {
                endpoints: sol_endpoints,
                min_agreement: 2,
                timeout_ms: 5_000,
            },
        }),
        timestamp_provider: tsa,
        witness_collector: WitnessQuorumCollector {
            signers: vec![
                w1 as Arc<dyn WitnessSigner>,
                w2 as Arc<dyn WitnessSigner>,
                w3 as Arc<dyn WitnessSigner>,
            ],
        },
        trust_policy: policy.clone(),
    });
    (gateway, policy)
}

#[tokio::test]
async fn bitcoin_regtest_quorum_emits_verified_attestation_and_rejects_disagreement() {
    let txid = "11".repeat(32);
    let blockhash = "22".repeat(32);
    let merkleroot = "33".repeat(32);
    let make_btc_rpc = |bh: String, confirmations: u64| {
        let txid = txid.clone();
        let merkleroot = merkleroot.clone();
        spawn_mock_rpc(move |req| {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "sendrawtransaction" => json!({"jsonrpc":"2.0","id":1,"result": txid}),
                "getrawtransaction" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": { "txid": txid, "blockhash": bh, "confirmations": confirmations }
                }),
                "getblockheader" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": { "height": 840000, "merkleroot": merkleroot }
                }),
                _ => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}),
            }
        })
    };

    let rpc1 = make_btc_rpc(blockhash.clone(), 6).await;
    let rpc2 = make_btc_rpc(blockhash.clone(), 6).await;
    let (gateway, policy) = build_gateway(vec![rpc1, rpc2], vec![], vec![]);

    let att = gateway
        .anchor(AnchorRequest {
            chain_id: "bitcoin:regtest".into(),
            payload_digest: "44".repeat(32),
            target: AnchorChainRequest::Bitcoin(BitcoinAnchorInput {
                raw_tx_hex: Some("02000000".into()),
                tx_id: None,
                min_confirmations: 6,
            }),
        })
        .await
        .expect("bitcoin anchor");
    assert_eq!(att.chain, AnchorChain::Bitcoin);
    assert_eq!(att.finalized_block_height, 840_000);
    let verified = att.verify(&policy).expect("offline verify");
    assert_eq!(verified.verified_witnesses, 2);

    // Disagreeing RPC endpoints must fail closed.
    let rpc_a = make_btc_rpc(blockhash, 6).await;
    let rpc_b = make_btc_rpc("99".repeat(32), 6).await;
    let (bad_gw, _) = build_gateway(vec![rpc_a, rpc_b], vec![], vec![]);
    let err = bad_gw
        .anchor(AnchorRequest {
            chain_id: "bitcoin:regtest".into(),
            payload_digest: "44".repeat(32),
            target: AnchorChainRequest::Bitcoin(BitcoinAnchorInput {
                raw_tx_hex: Some("02000000".into()),
                tx_id: None,
                min_confirmations: 6,
            }),
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RPC_QUORUM"));
}

#[tokio::test]
async fn ethereum_anvil_quorum_enforces_finalized_block_and_emits_attestation() {
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-anchor-gateway-test", "info").await;
        })
        .await;

    let tx_hash = format!("0x{}", "aa".repeat(32));
    let block_hash = format!("0x{}", "bb".repeat(32));
    let state_root = format!("0x{}", "cc".repeat(32));

    let make_eth_rpc = |finalized_hex: &'static str| {
        let tx_hash = tx_hash.clone();
        let block_hash = block_hash.clone();
        let state_root = state_root.clone();
        spawn_mock_rpc_with_headers(move |req| {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "eth_sendRawTransaction" => json!({"jsonrpc":"2.0","id":1,"result": tx_hash}),
                "eth_getTransactionReceipt" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": { "status": "0x1", "blockNumber": "0x64", "blockHash": block_hash }
                }),
                "eth_getBlockByNumber" => {
                    let arg = req
                        .pointer("/params/0")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if arg == "finalized" {
                        json!({"jsonrpc":"2.0","id":1,"result": { "number": finalized_hex, "hash": block_hash }})
                    } else {
                        json!({"jsonrpc":"2.0","id":1,"result": { "number": "0x64", "hash": block_hash, "stateRoot": state_root }})
                    }
                }
                _ => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}),
            }
        })
    };

    let (rpc1, rpc1_traceparents) = make_eth_rpc("0x65").await;
    let (rpc2, rpc2_traceparents) = make_eth_rpc("0x66").await;
    let (gateway, policy) = build_gateway(vec![], vec![rpc1, rpc2], vec![]);

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    let anchor_span = tracing::info_span!("test.anchor_gateway.ethereum_quorum");
    arkhe_telemetry::restore_parent(&anchor_span, &incoming_trace);

    let att = gateway
        .anchor(AnchorRequest {
            chain_id: "eip155:31337".into(),
            payload_digest: "dd".repeat(32),
            target: AnchorChainRequest::Ethereum(EthereumAnchorInput {
                raw_tx_hex: Some("0x02f8".into()),
                tx_hash: None,
                contract_address: None,
                storage_slot: None,
            }),
        })
        .instrument(anchor_span)
        .await
        .expect("ethereum anchor");
    assert_eq!(att.chain, AnchorChain::Ethereum);
    assert_eq!(att.finalized_block_height, 0x64);
    att.verify(&policy).expect("offline verify");

    for (label, observed) in [("rpc1", &rpc1_traceparents), ("rpc2", &rpc2_traceparents)] {
        let headers = observed.lock().unwrap();
        assert!(
            !headers.is_empty(),
            "{label} deve ter recebido ao menos uma chamada JSON-RPC"
        );
        for tp in headers.iter() {
            let received = tp.as_deref().unwrap_or_else(|| {
                panic!("{label} deve receber cabeçalho W3C traceparent em todas as chamadas RPC")
            });
            assert!(
                received.starts_with(&format!("00-{parent_trace_id}-")),
                "traceparent em {label} deve preservar o trace_id pai, obtido: {received}"
            );
        }
    }

    // Non-finalized block (block 0x64 > finalized 0x60) must fail closed.
    let (unfin1, _) = make_eth_rpc("0x60").await;
    let (unfin2, _) = make_eth_rpc("0x60").await;
    let (unfin_gw, _) = build_gateway(vec![], vec![unfin1, unfin2], vec![]);
    let err = unfin_gw
        .anchor(AnchorRequest {
            chain_id: "eip155:31337".into(),
            payload_digest: "dd".repeat(32),
            target: AnchorChainRequest::Ethereum(EthereumAnchorInput {
                raw_tx_hex: Some("0x02f8".into()),
                tx_hash: None,
                contract_address: None,
                storage_slot: None,
            }),
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RPC_QUORUM"));
}

#[tokio::test]
async fn solana_quorum_enforces_finalized_status_and_http_auth() {
    let sig =
        "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
    let blockhash = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

    let make_sol_rpc = |status: &'static str| {
        spawn_mock_rpc(move |req| {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "sendTransaction" => json!({"jsonrpc":"2.0","id":1,"result": sig}),
                "getSignatureStatuses" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": { "value": [{ "slot": 12345, "confirmationStatus": status, "err": null }] }
                }),
                "getTransaction" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": {
                        "slot": 12345,
                        "meta": { "err": null },
                        "transaction": { "message": { "recentBlockhash": blockhash } }
                    }
                }),
                _ => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}),
            }
        })
    };

    // Confirmed-only (non-finalized) must fail closed.
    let conf1 = make_sol_rpc("confirmed").await;
    let conf2 = make_sol_rpc("confirmed").await;
    let (conf_gw, _) = build_gateway(vec![], vec![], vec![conf1, conf2]);
    assert!(conf_gw
        .anchor(AnchorRequest {
            chain_id: "solana:devnet".into(),
            payload_digest: "ee".repeat(32),
            target: AnchorChainRequest::Solana(SolanaAnchorInput {
                raw_tx_base64: Some("AQ==".into()),
                signature: None,
            }),
        })
        .await
        .is_err());

    // Finalized quorum over authenticated HTTP server.
    let fin1 = make_sol_rpc("finalized").await;
    let fin2 = make_sol_rpc("finalized").await;
    let (gateway, policy) = build_gateway(vec![], vec![], vec![fin1, fin2]);
    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["secret-gateway-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let req_body = AnchorRequest {
        chain_id: "solana:devnet".into(),
        payload_digest: "ee".repeat(32),
        target: AnchorChainRequest::Solana(SolanaAnchorInput {
            raw_tx_base64: Some("AQ==".into()),
            signature: None,
        }),
    };

    // Unauthenticated request must return 401.
    let unauth = client
        .post(format!("http://{addr}/v1/anchor"))
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authenticated request returns verified AnchorAttestation.
    let ok = client
        .post(format!("http://{addr}/v1/anchor"))
        .bearer_auth("secret-gateway-token")
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    let att: AnchorAttestation = ok.json().await.unwrap();
    assert_eq!(att.chain, AnchorChain::Solana);
    assert_eq!(att.finalized_block_height, 12345);
    att.verify(&policy).expect("offline verify solana");

    // Checkpoint timestamp-and-cosign endpoint.
    let cosign_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("secret-gateway-token")
        .json(&CheckpointCosignRequest {
            checkpoint_digest_hex: "12".repeat(32),
            timestamp_imprint_hex: "34".repeat(32),
            witness_domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cosign_resp.status(), reqwest::StatusCode::OK);
    let cosign: CheckpointCosignResponse = cosign_resp.json().await.unwrap();
    assert_eq!(cosign.witness_signatures.len(), 2);
}

#[tokio::test]
async fn mtls_rejects_spoofed_proxy_headers_and_requires_verified_client_cert() {
    let (gateway, _) = build_gateway(vec![], vec![], vec![]);
    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec!["CN=arkhe-test-client".into()],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();

    // Spoofed reverse-proxy headers on POST /v1/anchor must be rejected with 401 Unauthorized.
    let anchor_resp = client
        .post(format!("http://{addr}/v1/anchor"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", "CN=arkhe-test-client")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(anchor_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Spoofed reverse-proxy headers on POST /v1/timestamp-and-cosign must also be rejected with 401.
    let cosign_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", "CN=arkhe-test-client")
        .json(&CheckpointCosignRequest {
            checkpoint_digest_hex: "12".repeat(32),
            timestamp_imprint_hex: "34".repeat(32),
            witness_domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cosign_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

fn generate_ca(cn: &str) -> (String, rcgen::Issuer<'static, rcgen::KeyPair>) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    (ca_pem, issuer)
}

fn generate_server_cert(issuer: &rcgen::Issuer<'_, rcgen::KeyPair>) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn generate_client_cert(cn: &str, issuer: &rcgen::Issuer<'_, rcgen::KeyPair>) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.signed_by(&key, issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn build_mtls_reqwest_client(
    server_ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> reqwest::Client {
    let mut identity_pem = Vec::new();
    identity_pem.extend_from_slice(client_cert_pem.as_bytes());
    identity_pem.push(b'\n');
    identity_pem.extend_from_slice(client_key_pem.as_bytes());
    reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(server_ca_pem.as_bytes()).unwrap())
        .identity(reqwest::Identity::from_pem(&identity_pem).unwrap())
        .build()
        .unwrap()
}

#[tokio::test]
async fn mtls_native_rustls_accepts_allowed_client_and_rejects_untrusted_or_unlisted() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (trusted_ca_pem, trusted_ca) = generate_ca("arkhe-trusted-ca");
    let (_untrusted_ca_pem, untrusted_ca) = generate_ca("arkhe-untrusted-ca");

    let (server_cert_pem, server_key_pem) = generate_server_cert(&trusted_ca);
    let (allowed_cert_pem, allowed_key_pem) =
        generate_client_cert("arkhe-test-client", &trusted_ca);
    let (unlisted_cert_pem, unlisted_key_pem) =
        generate_client_cert("arkhe-other-client", &trusted_ca);
    let (untrusted_cert_pem, untrusted_key_pem) =
        generate_client_cert("arkhe-test-client", &untrusted_ca);

    let sig =
        "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
    let blockhash = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
    let make_sol_rpc = || {
        spawn_mock_rpc(move |req| {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "sendTransaction" => json!({"jsonrpc":"2.0","id":1,"result": sig}),
                "getSignatureStatuses" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": { "value": [{ "slot": 12345, "confirmationStatus": "finalized", "err": null }] }
                }),
                "getTransaction" => json!({
                    "jsonrpc":"2.0","id":1,
                    "result": {
                        "slot": 12345,
                        "meta": { "err": null },
                        "transaction": { "message": { "recentBlockhash": blockhash } }
                    }
                }),
                _ => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}),
            }
        })
    };

    let fin1 = make_sol_rpc().await;
    let fin2 = make_sol_rpc().await;
    let (gateway, policy) = build_gateway(vec![], vec![], vec![fin1, fin2]);
    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec!["CN=arkhe-test-client".into()],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );

    let acceptor = arkhe_anchor_gateway::build_tls_acceptor(&arkhe_anchor_gateway::TlsConfig {
        cert_pem: server_cert_pem,
        key_pem: server_key_pem,
        client_ca_pem: Some(trusted_ca_pem.clone()),
        require_client_cert: true,
    })
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        let _ = arkhe_anchor_gateway::serve_tls(listener, acceptor, app, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let anchor_body = AnchorRequest {
        chain_id: "solana:devnet".into(),
        payload_digest: "ee".repeat(32),
        target: AnchorChainRequest::Solana(SolanaAnchorInput {
            raw_tx_base64: Some("AQ==".into()),
            signature: None,
        }),
    };
    let cosign_body = CheckpointCosignRequest {
        checkpoint_digest_hex: "12".repeat(32),
        timestamp_imprint_hex: "34".repeat(32),
        witness_domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
    };

    // 1. Valid client certificate signed by trusted CA with allowed subject succeeds on both endpoints.
    let allowed_client =
        build_mtls_reqwest_client(&trusted_ca_pem, &allowed_cert_pem, &allowed_key_pem);
    let anchor_ok = allowed_client
        .post(format!("https://127.0.0.1:{}/v1/anchor", addr.port()))
        .json(&anchor_body)
        .send()
        .await
        .unwrap();
    assert_eq!(anchor_ok.status(), reqwest::StatusCode::OK);
    let att: AnchorAttestation = anchor_ok.json().await.unwrap();
    att.verify(&policy).expect("offline verify mTLS anchor");

    let cosign_ok = allowed_client
        .post(format!(
            "https://127.0.0.1:{}/v1/timestamp-and-cosign",
            addr.port()
        ))
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(cosign_ok.status(), reqwest::StatusCode::OK);
    let cosign: CheckpointCosignResponse = cosign_ok.json().await.unwrap();
    assert_eq!(cosign.witness_signatures.len(), 2);

    // 2. Client cert signed by trusted CA but with unlisted subject is rejected with 401
    //    even if it also injects spoofed x-ssl-client-* headers.
    let unlisted_client =
        build_mtls_reqwest_client(&trusted_ca_pem, &unlisted_cert_pem, &unlisted_key_pem);
    let unlisted_resp = unlisted_client
        .post(format!("https://127.0.0.1:{}/v1/anchor", addr.port()))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", "CN=arkhe-test-client")
        .json(&anchor_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Client cert signed by an untrusted CA is rejected at TLS handshake.
    let untrusted_client =
        build_mtls_reqwest_client(&trusted_ca_pem, &untrusted_cert_pem, &untrusted_key_pem);
    let untrusted_err = untrusted_client
        .post(format!("https://127.0.0.1:{}/v1/anchor", addr.port()))
        .json(&anchor_body)
        .send()
        .await;
    assert!(
        untrusted_err.is_err(),
        "client certificate from untrusted CA must fail TLS handshake"
    );

    // 4. Plain HTTP request with spoofed headers against the TLS listener fails.
    let plain_client = reqwest::Client::new();
    let plain_err = plain_client
        .post(format!("http://127.0.0.1:{}/v1/anchor", addr.port()))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", "CN=arkhe-test-client")
        .json(&anchor_body)
        .send()
        .await;
    assert!(
        plain_err.is_err(),
        "plain HTTP request must be rejected by native TLS listener"
    );

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;
}

#[test]
fn main_fails_closed_when_mtls_subjects_configured_without_client_ca() {
    let bin = env!("CARGO_BIN_EXE_arkhe-anchor-gateway");
    let output = std::process::Command::new(bin)
        .env_clear()
        .env("ARKHE_ANCHOR_GATEWAY_BIND", "127.0.0.1:0")
        .env("ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS", "CN=arkhe-test-client")
        .env("ARKHE_ANCHOR_TLS_CERT_PEM", "-----BEGIN CERTIFICATE-----\n")
        .env("ARKHE_ANCHOR_TLS_KEY_PEM", "-----BEGIN PRIVATE KEY-----\n")
        .env("ARKHE_ANCHOR_TSA_URL", "http://127.0.0.1:1/tsa")
        .output()
        .expect("spawn arkhe-anchor-gateway binary");

    assert!(
        !output.status.success(),
        "binary must fail closed when ARKHE_ANCHOR_MTLS_CLIENT_CA_PEM is missing"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("FAIL_CLOSED") && stderr.contains("ARKHE_ANCHOR_MTLS_CLIENT_CA_PEM"),
        "expected FAIL_CLOSED error mentioning ARKHE_ANCHOR_MTLS_CLIENT_CA_PEM, got: {stderr}"
    );
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema após UNIX_EPOCH")
        .as_secs()
}

#[tokio::test]
async fn mtls_rejects_untrusted_peer_and_missing_proxy_hmac() {
    let (gateway, _policy) = build_gateway(vec![], vec![], vec![]);
    let secret = b"super-secret-proxy-hmac-key".to_vec();

    // 1. Proxy confiável configurado para 127.0.0.1, mas requisição envia apenas cabeçalhos mTLS brutos sem HMAC.
    let app_missing_hmac = router(
        Arc::clone(&gateway),
        GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec!["CN=arkhe-test-client".into()],
            trusted_proxy_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            proxy_hmac_secret: Some(secret.clone()),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_missing_hmac.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    for path in ["/v1/anchor", "/v1/timestamp-and-cosign"] {
        let resp = client
            .post(format!("http://{addr}{path}"))
            .header("x-ssl-client-verify", "SUCCESS")
            .header("x-ssl-client-dn", "CN=arkhe-test-client")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "cabeçalhos mTLS sem HMAC em {path} devem retornar 401"
        );
    }

    // 2. Peer não confiável (allowlist aponta para 10.20.30.40, conexão chega de 127.0.0.1) mesmo com HMAC válido.
    let app_untrusted_peer = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec!["CN=arkhe-test-client".into()],
            trusted_proxy_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
            proxy_hmac_secret: Some(secret.clone()),
        },
    );
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener2,
            app_untrusted_peer.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let ts = current_unix_secs().to_string();
    let sig = compute_proxy_hmac_hex(&secret, &ts, "SUCCESS", "CN=arkhe-test-client");
    for path in ["/v1/anchor", "/v1/timestamp-and-cosign"] {
        let resp = client
            .post(format!("http://{addr2}{path}"))
            .header("x-ssl-client-verify", "SUCCESS")
            .header("x-ssl-client-dn", "CN=arkhe-test-client")
            .header(PROXY_HMAC_TS_HEADER, &ts)
            .header(PROXY_HMAC_SIG_HEADER, &sig)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "peer fora da allowlist em {path} deve retornar 401 mesmo com HMAC válido"
        );
    }
}

#[tokio::test]
async fn mtls_accepts_trusted_proxy_with_valid_hmac_and_rejects_expired_or_tampered() {
    let (gateway, _policy) = build_gateway(vec![], vec![], vec![]);
    let secret = b"trusted-proxy-hmac-secret-32bytes".to_vec();
    let subject = "CN=arkhe-test-client";

    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec![subject.into()],
            trusted_proxy_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            proxy_hmac_secret: Some(secret.clone()),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let cosign_body = CheckpointCosignRequest {
        checkpoint_digest_hex: "12".repeat(32),
        timestamp_imprint_hex: "34".repeat(32),
        witness_domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
    };

    // 1. Peer confiável + HMAC válido + timestamp fresco -> 200 OK.
    let now = current_unix_secs();
    let fresh_ts = now.to_string();
    let valid_sig = compute_proxy_hmac_hex(&secret, &fresh_ts, "SUCCESS", subject);
    let ok = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", subject)
        .header(PROXY_HMAC_TS_HEADER, &fresh_ts)
        .header(PROXY_HMAC_SIG_HEADER, &valid_sig)
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    let cosign: CheckpointCosignResponse = ok.json().await.unwrap();
    assert_eq!(cosign.witness_signatures.len(), 2);

    // 2. Timestamp expirado -> 401 Unauthorized.
    let expired_ts = now
        .saturating_sub(PROXY_HMAC_MAX_SKEW_SECS + 15)
        .to_string();
    let expired_sig = compute_proxy_hmac_hex(&secret, &expired_ts, "SUCCESS", subject);
    let expired_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", subject)
        .header(PROXY_HMAC_TS_HEADER, &expired_ts)
        .header(PROXY_HMAC_SIG_HEADER, &expired_sig)
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Timestamp futuro fora da janela -> 401 Unauthorized.
    let future_ts = (now + PROXY_HMAC_MAX_SKEW_SECS + 15).to_string();
    let future_sig = compute_proxy_hmac_hex(&secret, &future_ts, "SUCCESS", subject);
    let future_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", subject)
        .header(PROXY_HMAC_TS_HEADER, &future_ts)
        .header(PROXY_HMAC_SIG_HEADER, &future_sig)
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(future_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 4. DN adulterado mantendo assinatura original -> 401 Unauthorized.
    let tampered_dn_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", "CN=attacker")
        .header(PROXY_HMAC_TS_HEADER, &fresh_ts)
        .header(PROXY_HMAC_SIG_HEADER, &valid_sig)
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(tampered_dn_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 5. Assinatura HMAC adulterada -> 401 Unauthorized.
    let bad_sig = compute_proxy_hmac_hex(b"wrong-secret", &fresh_ts, "SUCCESS", subject);
    let bad_sig_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .header("x-ssl-client-verify", "SUCCESS")
        .header("x-ssl-client-dn", subject)
        .header(PROXY_HMAC_TS_HEADER, &fresh_ts)
        .header(PROXY_HMAC_SIG_HEADER, &bad_sig)
        .json(&cosign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[test]
fn witness_and_rpc_reject_private_and_metadata_egress() {
    use arkhe_anchor_gateway::HttpWitnessSigner;

    let forbidden_endpoints = [
        "https://10.0.0.1/sign",
        "https://172.16.0.1/sign",
        "https://192.168.1.1/sign",
        "https://100.64.0.1/sign",
        "https://169.254.169.254/latest/meta-data",
        "https://[fc00::1]/sign",
        "https://[fe80::1]/sign",
        "https://[fd00:ec2::254]/sign",
        "https://[::ffff:10.0.0.1]/sign",
        "https://[::ffff:169.254.169.254]/sign",
        "https://metadata.google.internal/sign",
        "https://metadata.aws.internal/sign",
        "https://metadata.azure.internal/sign",
    ];

    for endpoint in forbidden_endpoints {
        assert!(
            HttpWitnessSigner::new(endpoint, "witness-token", 1_000).is_err(),
            "HttpWitnessSigner::new deve rejeitar endpoint privado/metadata: {endpoint}"
        );

        let rpc = RpcQuorumConfig {
            endpoints: vec![endpoint.to_string()],
            min_agreement: 1,
            timeout_ms: 1_000,
        };
        assert!(
            rpc.validate().is_err(),
            "RpcQuorumConfig::validate deve rejeitar endpoint privado/metadata: {endpoint}"
        );
    }
}

#[tokio::test]
async fn unauthenticated_requests_return_401_before_reading_large_or_invalid_body() {
    use arkhe_anchor_gateway::{
        build_api_router, ANCHOR_REQUEST_BODY_LIMIT_BYTES, COSIGN_REQUEST_BODY_LIMIT_BYTES,
    };
    use axum::body::Body;
    use axum::http::Request;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use tower::ServiceExt;

    struct NeverPollBody {
        polled: Arc<AtomicBool>,
    }

    impl hyper::body::Body for NeverPollBody {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            self.polled.store(true, Ordering::SeqCst);
            Poll::Ready(None)
        }
    }

    let (gateway, _) = build_gateway(vec![], vec![], vec![]);
    let auth = GatewayAuth {
        bearer_tokens: vec!["secret-gateway-token".into()],
        allowed_mtls_subjects: vec![],
        trusted_proxy_ips: vec![],
        proxy_hmac_secret: None,
    };

    // 1. Prova objetiva via `oneshot`: corpo não é sequer consultado (`poll_frame`) em requisição não autenticada.
    for path in ["/v1/anchor", "/v1/timestamp-and-cosign"] {
        let polled = Arc::new(AtomicBool::new(false));
        let app = build_api_router(Arc::clone(&gateway), auth.clone());
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::new(NeverPollBody {
                polled: Arc::clone(&polled),
            }))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "requisição não autenticada em {path} deve retornar 401"
        );
        assert!(
            !polled.load(Ordering::SeqCst),
            "corpo da requisição não autenticada em {path} não deve ser consumido"
        );
    }

    // 2. Servidor HTTP real: payload acima do limite e JSON inválido sem auth retornam 401;
    //    payload acima do limite com auth retorna 413 Payload Too Large.
    let app = router(gateway, auth);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();

    for (path, limit) in [
        ("/v1/anchor", ANCHOR_REQUEST_BODY_LIMIT_BYTES),
        ("/v1/timestamp-and-cosign", COSIGN_REQUEST_BODY_LIMIT_BYTES),
    ] {
        let oversized_body = vec![b'a'; limit + 1024];

        let unauth_large = client
            .post(format!("http://{addr}{path}"))
            .header("content-type", "application/json")
            .body(oversized_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            unauth_large.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "payload grande sem auth em {path} deve retornar 401 antes de ler o corpo"
        );

        let unauth_invalid_json = client
            .post(format!("http://{addr}{path}"))
            .header("content-type", "application/json")
            .body("{not-valid-json")
            .send()
            .await
            .unwrap();
        assert_eq!(
            unauth_invalid_json.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "JSON inválido sem auth em {path} deve retornar 401 antes de desserializar"
        );

        let auth_large = client
            .post(format!("http://{addr}{path}"))
            .bearer_auth("secret-gateway-token")
            .header("content-type", "application/json")
            .body(oversized_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            auth_large.status(),
            reqwest::StatusCode::PAYLOAD_TOO_LARGE,
            "payload acima do limite com auth em {path} deve retornar 413"
        );
    }
}

#[tokio::test]
async fn strict_json_f01_rejects_duplicate_keys_and_unknown_fields_across_gateway_boundaries() {
    use arkhe_anchor_gateway::{HttpWitnessSigner, WitnessSignRequest};

    // 1. Endpoints HTTP /v1/anchor e /v1/timestamp-and-cosign.
    let (gateway, _) = build_gateway(vec![], vec![], vec![]);
    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["secret-gateway-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let digest = "aa".repeat(32);

    let duplicate_key_anchor_payloads = [
        // Chave duplicada no topo
        format!(
            r#"{{"chain_id":"solana:devnet","chain_id":"solana:mainnet","payload_digest":"{digest}","chain":"solana","raw_tx_base64":"AQ=="}}"#
        ),
        // Chave duplicada específica da rede
        format!(
            r#"{{"chain_id":"solana:devnet","payload_digest":"{digest}","chain":"solana","raw_tx_base64":"AQ==","raw_tx_base64":"Ag=="}}"#
        ),
    ];

    for payload in &duplicate_key_anchor_payloads {
        let resp = client
            .post(format!("http://{addr}/v1/anchor"))
            .bearer_auth("secret-gateway-token")
            .header("content-type", "application/json")
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "POST /v1/anchor deve rejeitar chave duplicada F0.1 com 400: {payload}"
        );
    }

    let unknown_field_anchor_payloads = [
        // Campo desconhecido no topo para Solana
        format!(
            r#"{{"chain_id":"solana:devnet","payload_digest":"{digest}","chain":"solana","raw_tx_base64":"AQ==","unexpected_top_field":true}}"#
        ),
        // Campo desconhecido no topo para Bitcoin
        format!(
            r#"{{"chain_id":"bitcoin:regtest","payload_digest":"{digest}","chain":"bitcoin","tx_id":"{digest}","unexpected_top_field":123}}"#
        ),
        // Campo desconhecido no topo para Ethereum
        format!(
            r#"{{"chain_id":"eip155:31337","payload_digest":"{digest}","chain":"ethereum","tx_hash":"0x{digest}","unexpected_top_field":"x"}}"#
        ),
        // Campo de outra rede (vazamento entre variantes)
        format!(
            r#"{{"chain_id":"solana:devnet","payload_digest":"{digest}","chain":"solana","raw_tx_base64":"AQ==","min_confirmations":6}}"#
        ),
    ];

    for payload in &unknown_field_anchor_payloads {
        let resp = client
            .post(format!("http://{addr}/v1/anchor"))
            .bearer_auth("secret-gateway-token")
            .header("content-type", "application/json")
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "POST /v1/anchor deve rejeitar campo desconhecido com 422: {payload}"
        );
    }

    let domain_hex = hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0");
    let dup_cosign_payload = format!(
        r#"{{"checkpoint_digest_hex":"{digest}","checkpoint_digest_hex":"{}","timestamp_imprint_hex":"{digest}","witness_domain_hex":"{domain_hex}"}}"#,
        "bb".repeat(32)
    );
    let dup_cosign_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("secret-gateway-token")
        .header("content-type", "application/json")
        .body(dup_cosign_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(
        dup_cosign_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "POST /v1/timestamp-and-cosign deve rejeitar chave duplicada F0.1 com 400"
    );

    let unknown_cosign_payload = format!(
        r#"{{"checkpoint_digest_hex":"{digest}","timestamp_imprint_hex":"{digest}","witness_domain_hex":"{domain_hex}","extra_field":true}}"#
    );
    let unknown_cosign_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("secret-gateway-token")
        .header("content-type", "application/json")
        .body(unknown_cosign_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_cosign_resp.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "POST /v1/timestamp-and-cosign deve rejeitar campo desconhecido com 422"
    );

    // 2. Resposta JSON-RPC externa com chave duplicada (`{"error":"x","result":{},"error":null}`).
    let dup_rpc_app = Router::new().route(
        "/",
        post(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"jsonrpc":"2.0","id":1,"error":"x","result":{"value":[{"slot":12345,"confirmationStatus":"finalized","err":null}]},"error":null}"#,
            )
        }),
    );
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, dup_rpc_app).await;
    });

    let sol_quorum = SolanaRpcQuorum {
        config: RpcQuorumConfig {
            endpoints: vec![format!("http://{rpc_addr}")],
            min_agreement: 1,
            timeout_ms: 2_000,
        },
    };
    let rpc_err = sol_quorum
        .broadcast_and_finalize(&SolanaAnchorInput {
            raw_tx_base64: None,
            signature: Some("5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW".into()),
        })
        .await
        .unwrap_err();
    assert!(
        rpc_err.to_string().contains("RPC_QUORUM"),
        "resposta JSON-RPC com chave duplicada deve falhar fechado: {rpc_err}"
    );
    assert!(
        !sol_quorum.config.check_quorum_readiness("getHealth").await,
        "check_quorum_readiness deve rejeitar resposta JSON-RPC com chave duplicada"
    );

    // 3. Resposta de testemunha HTTP com chave duplicada e com campo desconhecido.
    let witness_app = Router::new()
        .route(
            "/dup",
            post(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    format!(
                        r#"{{"public_key_hex":"{}","public_key_hex":"{}","signature_hex":"{}"}}"#,
                        "11".repeat(32),
                        "22".repeat(32),
                        "33".repeat(64)
                    ),
                )
            }),
        )
        .route(
            "/unknown",
            post(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    format!(
                        r#"{{"public_key_hex":"{}","signature_hex":"{}","rogue_field":1}}"#,
                        "11".repeat(32),
                        "33".repeat(64)
                    ),
                )
            }),
        );
    let witness_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let witness_addr = witness_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(witness_listener, witness_app).await;
    });

    let sign_req = WitnessSignRequest {
        domain_hex,
        object_digest_hex: digest,
    };

    let dup_witness =
        HttpWitnessSigner::new(format!("http://{witness_addr}/dup"), "tok", 2_000).unwrap();
    let dup_err = dup_witness.cosign(&sign_req).await.unwrap_err();
    assert!(
        dup_err.to_string().contains("WITNESS_QUORUM"),
        "testemunha HTTP com chave duplicada deve falhar fechado: {dup_err}"
    );

    let unknown_witness =
        HttpWitnessSigner::new(format!("http://{witness_addr}/unknown"), "tok", 2_000).unwrap();
    let unknown_err = unknown_witness.cosign(&sign_req).await.unwrap_err();
    assert!(
        unknown_err.to_string().contains("WITNESS_QUORUM"),
        "testemunha HTTP com campo desconhecido deve falhar fechado: {unknown_err}"
    );
}

#[tokio::test]
async fn strict_json_enforces_pre_extraction_auth_content_type_body_limit_and_f01() {
    use arkhe_anchor_gateway::{ANCHOR_REQUEST_BODY_LIMIT_BYTES, COSIGN_REQUEST_BODY_LIMIT_BYTES};

    let (gateway, _) = build_gateway(vec![], vec![], vec![]);
    let app = router(
        gateway,
        GatewayAuth {
            bearer_tokens: vec!["strict-token".into()],
            allowed_mtls_subjects: vec![],
            trusted_proxy_ips: vec![],
            proxy_hmac_secret: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let valid_cosign = serde_json::to_string(&CheckpointCosignRequest {
        checkpoint_digest_hex: "12".repeat(32),
        timestamp_imprint_hex: "34".repeat(32),
        witness_domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
    })
    .unwrap();

    // 1. Pré-extração: sem autenticação deve retornar 401 antes de validar Content-Type,
    //    limite de corpo ou chaves duplicadas F0.1.
    for path in ["/v1/anchor", "/v1/timestamp-and-cosign"] {
        // Sem Content-Type
        let resp = client
            .post(format!("http://{addr}{path}"))
            .body("{\"a\":1,\"a\":2}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "requisição sem auth e sem Content-Type em {path} deve retornar 401"
        );

        // Content-Type inválido (text/plain)
        let resp = client
            .post(format!("http://{addr}{path}"))
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body("not-json")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "requisição sem auth com text/plain em {path} deve retornar 401"
        );

        // Corpo acima do limite sem autenticação -> ainda 401 pré-extração
        let oversized = vec![b'a'; COSIGN_REQUEST_BODY_LIMIT_BYTES + 1024];
        let resp = client
            .post(format!("http://{addr}{path}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "requisição sem auth com corpo oversized em {path} deve retornar 401"
        );
    }

    // 2. Autenticado sem Content-Type ou com Content-Type não-JSON -> 415 Unsupported Media Type.
    for path in ["/v1/anchor", "/v1/timestamp-and-cosign"] {
        let missing_ct = client
            .post(format!("http://{addr}{path}"))
            .bearer_auth("strict-token")
            .body(valid_cosign.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            missing_ct.status(),
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type ausente em {path} deve retornar 415"
        );

        let wrong_ct = client
            .post(format!("http://{addr}{path}"))
            .bearer_auth("strict-token")
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(valid_cosign.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            wrong_ct.status(),
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type text/plain em {path} deve retornar 415"
        );
    }

    // 3. Autenticado com Content-Type: application/json; charset=utf-8 -> aceito (200 OK).
    let ok_charset = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("strict-token")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(valid_cosign.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_charset.status(), reqwest::StatusCode::OK);

    // 4. Autenticado excedendo DefaultBodyLimit -> 413 Payload Too Large.
    let oversized_cosign = format!(
        r#"{{"checkpoint_digest_hex":"{}","timestamp_imprint_hex":"{}","witness_domain_hex":"{}"}}"#,
        "12".repeat(32),
        "34".repeat(32),
        "a".repeat(COSIGN_REQUEST_BODY_LIMIT_BYTES + 256)
    );
    let too_large_cosign = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("strict-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(oversized_cosign)
        .send()
        .await
        .unwrap();
    assert_eq!(
        too_large_cosign.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "/v1/timestamp-and-cosign deve retornar 413 acima de COSIGN_REQUEST_BODY_LIMIT_BYTES"
    );

    let oversized_anchor = format!(
        r#"{{"chain_id":"bitcoin:regtest","payload_digest":"{}","chain":"bitcoin","raw_tx_hex":"{}"}}"#,
        "44".repeat(32),
        "0".repeat(ANCHOR_REQUEST_BODY_LIMIT_BYTES + 256)
    );
    let too_large_anchor = client
        .post(format!("http://{addr}/v1/anchor"))
        .bearer_auth("strict-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(oversized_anchor)
        .send()
        .await
        .unwrap();
    assert_eq!(
        too_large_anchor.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "/v1/anchor deve retornar 413 acima de ANCHOR_REQUEST_BODY_LIMIT_BYTES"
    );

    // 5. F0.1: chaves duplicadas no topo ou em campos flattened/aninhados -> 400 Bad Request.
    let dup_cosign = format!(
        r#"{{"checkpoint_digest_hex":"{}","checkpoint_digest_hex":"{}","timestamp_imprint_hex":"{}","witness_domain_hex":"{}"}}"#,
        "12".repeat(32),
        "99".repeat(32),
        "34".repeat(32),
        hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0")
    );
    let dup_cosign_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("strict-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(dup_cosign)
        .send()
        .await
        .unwrap();
    assert_eq!(
        dup_cosign_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "chave duplicada F0.1 em /v1/timestamp-and-cosign deve retornar 400"
    );
    let dup_cosign_json: Value = dup_cosign_resp.json().await.unwrap();
    assert!(
        dup_cosign_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("chave duplicada"),
        "mensagem de erro F0.1 esperada, obtida: {dup_cosign_json}"
    );

    let dup_anchor = format!(
        r#"{{"chain_id":"bitcoin:regtest","payload_digest":"{}","chain":"bitcoin","tx_id":"{}","tx_id":"{}"}}"#,
        "44".repeat(32),
        "11".repeat(32),
        "22".repeat(32)
    );
    let dup_anchor_resp = client
        .post(format!("http://{addr}/v1/anchor"))
        .bearer_auth("strict-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(dup_anchor)
        .send()
        .await
        .unwrap();
    assert_eq!(
        dup_anchor_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "chave duplicada F0.1 em /v1/anchor (campo flattened) deve retornar 400"
    );

    // 6. Campo desconhecido (deny_unknown_fields) -> 422 Unprocessable Entity.
    let unknown_field_cosign = format!(
        r#"{{"checkpoint_digest_hex":"{}","timestamp_imprint_hex":"{}","witness_domain_hex":"{}","extra":true}}"#,
        "12".repeat(32),
        "34".repeat(32),
        hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0")
    );
    let unknown_resp = client
        .post(format!("http://{addr}/v1/timestamp-and-cosign"))
        .bearer_auth("strict-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(unknown_field_cosign)
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_resp.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "campo desconhecido em /v1/timestamp-and-cosign deve retornar 422"
    );
}

#[tokio::test]
async fn rpc_and_witness_reject_duplicate_json_keys_f01() {
    use arkhe_anchor_gateway::{HttpWitnessSigner, WitnessSignRequest};

    // 1. Resposta JSON-RPC com chave duplicada ("result" duplicado) deve falhar fechado (F0.1).
    let dup_rpc_app = Router::new().route(
        "/",
        post(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"jsonrpc":"2.0","id":1,"result":"11","result":"22"}"#,
            )
        }),
    );
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_handle = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, dup_rpc_app).await;
    });

    let rpc_cfg = RpcQuorumConfig {
        endpoints: vec![format!("http://{rpc_addr}")],
        min_agreement: 1,
        timeout_ms: 2_000,
    };
    assert!(
        !rpc_cfg.check_quorum_readiness("getblockcount").await,
        "RpcQuorumConfig deve rejeitar resposta JSON-RPC com chave duplicada F0.1"
    );

    let btc_quorum = BitcoinRpcQuorum { config: rpc_cfg };
    let rpc_err = btc_quorum
        .broadcast_and_finalize(&BitcoinAnchorInput {
            raw_tx_hex: Some("02000000".into()),
            tx_id: None,
            min_confirmations: 1,
        })
        .await
        .expect_err("BitcoinRpcQuorum deve rejeitar resposta RPC com chave duplicada F0.1");
    assert!(
        rpc_err.to_string().contains("RPC_QUORUM"),
        "erro RPC_QUORUM esperado, obtido: {rpc_err}"
    );
    rpc_handle.abort();

    // 2. Resposta da testemunha HTTP com chave duplicada deve falhar fechado (F0.1).
    let dup_witness_body = format!(
        r#"{{"public_key_hex":"{}","public_key_hex":"{}","signature_hex":"{}"}}"#,
        "11".repeat(32),
        "22".repeat(32),
        "33".repeat(64)
    );
    let dup_witness_app = Router::new().route(
        "/sign",
        post(move || {
            let body = dup_witness_body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let witness_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let witness_addr = witness_listener.local_addr().unwrap();
    let witness_handle = tokio::spawn(async move {
        let _ = axum::serve(witness_listener, dup_witness_app).await;
    });

    let signer = HttpWitnessSigner::new(format!("http://{witness_addr}/sign"), "w-token", 2_000)
        .expect("HttpWitnessSigner válido");
    let witness_err = signer
        .cosign(&WitnessSignRequest {
            domain_hex: hex::encode(b"AKG:WORMGRAPH:WITNESS:v1\0"),
            object_digest_hex: "aa".repeat(32),
        })
        .await
        .expect_err("HttpWitnessSigner::cosign deve rejeitar resposta com chave duplicada F0.1");
    assert!(
        witness_err.to_string().contains("WITNESS_QUORUM")
            && witness_err
                .to_string()
                .contains("duplicate JSON object key"),
        "erro WITNESS_QUORUM F0.1 esperado, obtido: {witness_err}"
    );
    witness_handle.abort();
}
