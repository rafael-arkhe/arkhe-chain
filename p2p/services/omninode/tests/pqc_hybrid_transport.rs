//! Testes de consumidor e integração do Lote 3A (migração PQC pós-2027) para o `omninode`:
//! - Handshake KYA híbrido (`X25519 + ML-KEM-1024` + `Ed25519 + ML-DSA-65`) com rejeição
//!   *fail-closed* de ciphertext/assinatura adulterada e downgrade clássico sob `pqc_strict`;
//! - Derivação determinística de `WireGuard PQ-PSK` a partir de `ML-KEM-1024` e bloqueio
//!   *fail-closed* de túneis sem PQ-PSK sob `pqc_strict`;
//! - Transporte TLS 1.3 + `X25519MLKEM768` (`rustls::crypto::aws_lc_rs`) e validação de provas
//!   híbridas `Ed25519 + ML-DSA-65` em `transport_route`, `WebTransport` e `browser_ws`.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arkhe_kya_experimental::{mandate_digest, mandate_payload, Mandate, PROFILE as KYA_PROFILE};
use arkhe_kya_primitives::{did_key, LABEL as KYA_LABEL};
use arkhe_kya_status::{
    binding_payload, list_payload, PassportStatus, SignedStatusList, StatusEnvelope, StatusList,
    StatusPurpose, STATUS_PROFILE,
};
use arkhe_p2p_guard::PeerAllowlist;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use futures::{SinkExt, StreamExt};
use libp2p_identity::Keypair;
use omninode_service::browser_ws::{
    build_browser_handshake_transcript, build_browser_wss_tls_server_config, BrowserWsConfig,
    RelayHandshakeChallenge, RelayHandshakeErrorMessage, RelayHandshakeReceipt,
    BROWSER_HANDSHAKE_PATH, BROWSER_HANDSHAKE_PROTOCOL_VERSION,
};
use omninode_service::health::OmniNodeHealthMonitor;
use omninode_service::kya_handshake::{
    handshake_payload, HybridPeerHandshakeCredentials, KyaHandshakePolicy,
    KyaStatusAdmissionVerifier, PeerAdmissionVerifier, PeerHandshakeCredentials,
    PeerHandshakeError, RevocationEvidence,
};
use omninode_service::libp2p_transport::{
    build_webtransport_rpc_proof_transcript, send_request_over_webtransport,
    send_request_over_webtransport_with_pqc_proof, serve_libp2p_with_transport_handle,
};
use omninode_service::pqc_transport::{
    build_hybrid_tls_crypto_provider, derive_wireguard_pq_psk, HybridIdentityKeyPair,
    HybridKemHandshake, HybridKemKeyPair, PqcTransportError, PqcTransportPolicy,
    HYBRID_IDENTITY_ML_DSA_CONTEXT, TLS_HYBRID_KEM_GROUP_LABEL,
};
use omninode_service::privacy_overlay::{
    OverlayDialError, OverlayDialer, OverlayError, OverlayTarget, PrivacyMode,
    PrivacyOverlayPolicy, WireGuardOverlayConfig, WireGuardOverlayDialer, WireGuardPeerEntry,
    WireGuardPeerPublicKey, WireGuardTunnelProbe,
};
use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::transport_route::{
    Ed25519WebTransportCert, TransportAntiDowngradePolicy, TransportSecurityError,
};
use omninode_service::{Multiaddr, PeerId};
use rustls::NamedGroup;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio_tungstenite::tungstenite::Message as WsMessage;

struct ActiveWgProbe {
    iface: String,
    tx: watch::Sender<bool>,
}

impl ActiveWgProbe {
    fn new(iface: &str) -> Self {
        let (tx, _) = watch::channel(true);
        Self {
            iface: iface.to_string(),
            tx,
        }
    }
}

impl WireGuardTunnelProbe for ActiveWgProbe {
    fn interface_name(&self) -> &str {
        &self.iface
    }

    fn is_tunnel_active(&self) -> bool {
        *self.tx.borrow()
    }

    fn subscribe_liveness(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

const TEST_AUDIENCE: &str = "arkhe:omninode:p2p:v1";
const TEST_ACTION: &str = "omninode:rpc";
const TEST_CHALLENGE: &str = "omninode-pqc-lote3a-challenge-0123456789";
const BASE_NOW: u64 = 1_770_000_000;

struct Ed25519Actor {
    signing_key: SigningKey,
    peer_id: PeerId,
    did: String,
    public_key_bytes: [u8; 32],
}

impl Ed25519Actor {
    fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key_bytes = signing_key.verifying_key().to_bytes();
        let did = did_key(&public_key_bytes);
        let mut seed_copy = seed;
        let libp2p_keypair =
            Keypair::ed25519_from_bytes(&mut seed_copy).expect("keypair ed25519 libp2p");
        let peer_id = libp2p_keypair.public().to_peer_id();
        Self {
            signing_key,
            peer_id,
            did,
            public_key_bytes,
        }
    }

    fn sign_hex(&self, bytes: &[u8]) -> String {
        hex::encode(self.signing_key.sign(bytes).to_bytes())
    }

    fn hybrid_identity(&self, ml_dsa_seed: [u8; 32]) -> HybridIdentityKeyPair {
        HybridIdentityKeyPair::from_ed25519_and_ml_dsa_seed(self.signing_key.clone(), &ml_dsa_seed)
    }
}

fn encode_bsl_bitstring(revoked_indices: &[u32]) -> String {
    let mut raw = vec![0u8; 16 * 1024];
    for &idx in revoked_indices {
        let byte_idx = (idx as usize) / 8;
        let bit_mask = 0x80u8 >> (idx % 8);
        raw[byte_idx] |= bit_mask;
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&raw).expect("comprimir bitstring BSL");
    let compressed = gzip.finish().expect("finalizar gzip BSL");
    format!("u{}", URL_SAFE_NO_PAD.encode(compressed))
}

fn build_valid_kya_credentials(
    principal: &Ed25519Actor,
    peer: &Ed25519Actor,
    now: u64,
) -> (PeerHandshakeCredentials, Vec<u8>) {
    let mandate = Mandate {
        profile: KYA_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        principal_did: principal.did.clone(),
        agent_id: peer.did.clone(),
        audience: TEST_AUDIENCE.to_string(),
        actions: vec![TEST_ACTION.to_string(), "omninode:chunk".to_string()],
        not_before: now.saturating_sub(60),
        expires_at: now + 600,
    };
    let principal_signature =
        principal.sign_hex(&mandate_payload(&mandate).expect("mandate payload"));
    let digest = mandate_digest(&mandate).expect("mandate digest");
    let hs_bytes = handshake_payload(
        &peer.peer_id,
        &peer.did,
        &mandate.principal_did,
        &digest,
        TEST_CHALLENGE,
        now,
    )
    .expect("handshake payload");
    let handshake_signature = peer.sign_hex(&hs_bytes);

    let binding = PassportStatus {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        issuer: principal.did.clone(),
        passport_digest: digest,
        status_list_credential: "https://status.arkhe.test/revocation/pqc/v1".to_string(),
        status_list_index: 7,
        status_purpose: StatusPurpose::Revocation,
    };
    let binding_signature = principal.sign_hex(&binding_payload(&binding).expect("binding"));
    let list = StatusList {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        id: "https://status.arkhe.test/revocation/pqc/v1".to_string(),
        issuer: principal.did.clone(),
        status_purpose: StatusPurpose::Revocation,
        sequence: 1,
        valid_from: now.saturating_sub(60),
        valid_until: now + 300,
        encoded_list: encode_bsl_bitstring(&[]),
    };
    let list_signature = principal.sign_hex(&list_payload(&list).expect("list"));
    let status_env = StatusEnvelope {
        binding,
        binding_signature,
        status_list: Some(SignedStatusList {
            list,
            signature: list_signature,
        }),
    };

    let creds = PeerHandshakeCredentials {
        agent_did: peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: now,
        handshake_signature,
        mandate,
        principal_signature,
        delegation_chain: Vec::new(),
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(status_env)),
        suspension_status: None,
    };
    (creds, hs_bytes)
}

fn flip_first_hex_byte(hex_str: &str) -> String {
    let mut bytes = hex::decode(hex_str).expect("hex válido para adulteração");
    bytes[0] ^= 0x01;
    hex::encode(bytes)
}

#[test]
fn hybrid_kya_handshake_succeeds_and_rejects_tampered_ciphertext_signature_or_downgrade() {
    let principal = Ed25519Actor::from_seed([0x11; 32]);
    let peer = Ed25519Actor::from_seed([0x22; 32]);
    let peer_hybrid_id = peer.hybrid_identity([0x33; 32]);
    let responder_kem = HybridKemKeyPair::generate().expect("gerar par X25519+ML-KEM-1024");

    let mut policy = KyaHandshakePolicy::fail_closed(TEST_AUDIENCE, TEST_ACTION)
        .with_pqc_policy(PqcTransportPolicy::pqc_strict());
    policy.trusted_principals = vec![principal.did.clone()];
    policy.trusted_status_issuers = vec![principal.did.clone()];

    let verifier = KyaStatusAdmissionVerifier::new(policy).with_clock(|| BASE_NOW);

    let (classical, hs_payload) = build_valid_kya_credentials(&principal, &peer, BASE_NOW);

    // 1. Downgrade clássico via verify_peer_handshake falha fechado sob pqc_strict.
    let err_classical = verifier
        .verify_peer_handshake(&peer.peer_id, &classical)
        .expect_err("handshake clássico deve ser rejeitado sob pqc_strict");
    assert!(matches!(
        err_classical,
        PeerHandshakeError::PqcDowngradeRejected { .. }
    ));

    // 2. Handshake híbrido completo (X25519+ML-KEM-1024 + Ed25519+ML-DSA-65) é admitido.
    let (kem_bundle, initiator_secret) =
        HybridKemHandshake::encapsulate(&responder_kem.public_key(), &hs_payload)
            .expect("encapsular X25519+ML-KEM-1024");
    let hybrid_proof = peer_hybrid_id
        .sign_proof(&hs_payload, HYBRID_IDENTITY_ML_DSA_CONTEXT)
        .expect("assinar prova híbrida Ed25519+ML-DSA-65");

    let valid_hybrid_creds = HybridPeerHandshakeCredentials {
        credentials: classical.clone(),
        kem_exchange: Some(kem_bundle.clone()),
        identity_proof: Some(hybrid_proof.clone()),
    };

    let admitted = verifier
        .verify_hybrid_peer_handshake(&peer.peer_id, &valid_hybrid_creds, Some(&responder_kem))
        .expect("handshake KYA híbrido válido deve ser admitido");
    assert!(admitted.pqc_hybrid_verified);
    assert_eq!(admitted.admission.agent_did, peer.did);
    assert_eq!(
        admitted.session_key_digest_hex.as_deref(),
        Some(initiator_secret.session_key_digest_hex().as_str())
    );

    // 3. Ausência de KEM bundle ou prova híbrida falha fechado sob pqc_strict.
    let missing_kem = HybridPeerHandshakeCredentials {
        credentials: classical.clone(),
        kem_exchange: None,
        identity_proof: Some(hybrid_proof.clone()),
    };
    let err_missing_kem = verifier
        .verify_hybrid_peer_handshake(&peer.peer_id, &missing_kem, Some(&responder_kem))
        .expect_err("ausência de KEM híbrido deve falhar fechado sob pqc_strict");
    assert!(matches!(
        err_missing_kem,
        PeerHandshakeError::PqcDowngradeRejected { .. }
    ));

    let missing_proof = HybridPeerHandshakeCredentials {
        credentials: classical.clone(),
        kem_exchange: Some(kem_bundle.clone()),
        identity_proof: None,
    };
    let err_missing_proof = verifier
        .verify_hybrid_peer_handshake(&peer.peer_id, &missing_proof, Some(&responder_kem))
        .expect_err("ausência de prova híbrida deve falhar fechado sob pqc_strict");
    assert!(matches!(
        err_missing_proof,
        PeerHandshakeError::PqcDowngradeRejected { .. }
    ));

    // 4. Adulteração do ciphertext ML-KEM-1024 falha fechado (tag de confirmação rejeitada).
    let mut tampered_kem = kem_bundle.clone();
    tampered_kem.ml_kem_1024_ciphertext_hex =
        flip_first_hex_byte(&tampered_kem.ml_kem_1024_ciphertext_hex);
    let err_tampered_ct = verifier
        .verify_hybrid_peer_handshake(
            &peer.peer_id,
            &HybridPeerHandshakeCredentials {
                credentials: classical.clone(),
                kem_exchange: Some(tampered_kem),
                identity_proof: Some(hybrid_proof.clone()),
            },
            Some(&responder_kem),
        )
        .expect_err("ciphertext ML-KEM-1024 adulterado deve falhar fechado");
    assert!(matches!(
        err_tampered_ct,
        PeerHandshakeError::InvalidPqcHandshake { .. }
    ));

    // 5. Adulteração da assinatura ML-DSA-65 falha fechado.
    let mut tampered_proof = hybrid_proof;
    tampered_proof.ml_dsa_65_signature_hex =
        flip_first_hex_byte(&tampered_proof.ml_dsa_65_signature_hex);
    let err_tampered_sig = verifier
        .verify_hybrid_peer_handshake(
            &peer.peer_id,
            &HybridPeerHandshakeCredentials {
                credentials: classical,
                kem_exchange: Some(kem_bundle),
                identity_proof: Some(tampered_proof),
            },
            Some(&responder_kem),
        )
        .expect_err("assinatura ML-DSA-65 adulterada deve falhar fechado");
    assert!(matches!(
        err_tampered_sig,
        PeerHandshakeError::InvalidPqcHandshake { .. }
    ));
}

#[tokio::test]
async fn wireguard_pq_psk_derivation_and_pqc_strict_fail_closed_enforcement() {
    let responder_kem = HybridKemKeyPair::generate().expect("gerar par ML-KEM-1024");
    let (bundle, initiator_ss) =
        HybridKemHandshake::encapsulate(&responder_kem.public_key(), b"wg-tunnel-session-v1")
            .expect("encapsular ML-KEM-1024 para WireGuard");
    let responder_ss =
        HybridKemHandshake::decapsulate(&responder_kem, &bundle, b"wg-tunnel-session-v1")
            .expect("desencapsular ML-KEM-1024");

    let peer_a_pk = [0xAA; 32];
    let peer_b_pk = [0xBB; 32];
    let psk_ab = derive_wireguard_pq_psk(
        initiator_ss.ml_kem_1024_shared_secret(),
        &peer_a_pk,
        &peer_b_pk,
        b"arkhe-wg0-session-1",
    )
    .expect("derivar PQ-PSK");
    let psk_ba = derive_wireguard_pq_psk(
        responder_ss.ml_kem_1024_shared_secret(),
        &peer_b_pk,
        &peer_a_pk,
        b"arkhe-wg0-session-1",
    )
    .expect("derivar PQ-PSK ordem inversa");
    assert_eq!(
        psk_ab.as_bytes(),
        psk_ba.as_bytes(),
        "derivação de PQ-PSK deve ser simétrica entre ambos os pares"
    );

    let psk_other_ctx = derive_wireguard_pq_psk(
        initiator_ss.ml_kem_1024_shared_secret(),
        &peer_a_pk,
        &peer_b_pk,
        b"arkhe-wg0-session-2",
    )
    .expect("derivar PQ-PSK outro contexto");
    assert_ne!(
        psk_ab.as_bytes(),
        psk_other_ctx.as_bytes(),
        "separação de domínio/contexto deve produzir PSKs distintos"
    );

    let err_zero = derive_wireguard_pq_psk(&[0u8; 32], &peer_a_pk, &peer_b_pk, b"ctx")
        .expect_err("segredo ML-KEM nulo deve ser rejeitado fail-closed");
    assert!(matches!(
        err_zero,
        PqcTransportError::MissingWireGuardPqcPsk { .. }
    ));

    // Validação de PrivacyOverlayPolicy em modo WireGuard + pqc_strict.
    let policy_without_psk = PrivacyOverlayPolicy {
        mode: PrivacyMode::WireGuard,
        wireguard_interface: Some("wg0".to_string()),
        allow_clearnet_fallback: false,
        pqc_policy: PqcTransportPolicy::pqc_strict(),
        wireguard_pqc_psk_configured: false,
        ..PrivacyOverlayPolicy::default()
    };
    let err_policy = policy_without_psk
        .validate()
        .expect_err("política WireGuard sem PQ-PSK deve falhar fechado sob pqc_strict");
    assert!(matches!(err_policy, OverlayError::MissingPqcPsk { .. }));

    let policy_with_psk = policy_without_psk.with_wireguard_pqc_psk(true);
    policy_with_psk
        .validate()
        .expect("política WireGuard com PQ-PSK configurada deve ser aceita");

    // Validação real do WireGuardOverlayDialer em loopback sob pqc_strict.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener WireGuard loopback");
    let local_addr = listener.local_addr().expect("local_addr");
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let local_wg_pk =
        WireGuardPeerPublicKey::from_hex(&hex::encode(peer_a_pk)).expect("chave wg local");
    let remote_wg_pk =
        WireGuardPeerPublicKey::from_hex(&hex::encode(peer_b_pk)).expect("chave wg remota");
    let probe: Arc<dyn WireGuardTunnelProbe> = Arc::new(ActiveWgProbe::new("wg0"));

    let base_cfg = WireGuardOverlayConfig::new(
        "wg0",
        vec![WireGuardPeerEntry {
            public_key: remote_wg_pk,
            tunnel_endpoint: local_addr,
        }],
        Duration::from_secs(5),
    )
    .expect("configurar WireGuard")
    .with_pqc_policy(PqcTransportPolicy::pqc_strict());

    let dialer_without_psk = WireGuardOverlayDialer::new(base_cfg.clone(), Arc::clone(&probe));
    let target = OverlayTarget::WireGuardPeer {
        public_key: remote_wg_pk,
        port: local_addr.port(),
    };
    let err_dial = match dialer_without_psk.dial(&target).await {
        Ok(_) => panic!("dialer WireGuard sem PQ-PSK deve recusar túnel sob pqc_strict"),
        Err(err) => err,
    };
    assert!(matches!(err_dial, OverlayDialError::MissingPqcPsk { .. }));

    let mut cfg_with_psk = base_cfg;
    cfg_with_psk
        .derive_and_attach_peer_psk(
            &local_wg_pk,
            &remote_wg_pk,
            initiator_ss.ml_kem_1024_shared_secret(),
            b"arkhe-wg0-session-1",
        )
        .expect("anexar PQ-PSK derivada");
    assert_eq!(
        cfg_with_psk
            .peer_pqc_psk(&remote_wg_pk)
            .expect("PQ-PSK anexada")
            .as_bytes(),
        psk_ab.as_bytes()
    );

    let dialer_with_psk = WireGuardOverlayDialer::new(cfg_with_psk, probe);
    let conn = dialer_with_psk
        .dial(&target)
        .await
        .expect("dialer WireGuard com PQ-PSK deve estabelecer túnel sob pqc_strict");
    drop(conn);
    let _ = accept_task.await;
}

#[test]
fn tls13_hybrid_kem_provider_and_webtransport_pqc_envelope_validation() {
    // 1. Provedor rustls aws_lc_rs sob pqc_strict restringe exclusivamente a X25519MLKEM768.
    let strict_pqc = PqcTransportPolicy::pqc_strict();
    let strict_provider = build_hybrid_tls_crypto_provider(&strict_pqc);
    assert_eq!(strict_provider.kx_groups.len(), 1);
    assert_eq!(
        strict_provider.kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );

    let preferred_provider =
        build_hybrid_tls_crypto_provider(&PqcTransportPolicy::hybrid_preferred());
    assert_eq!(
        preferred_provider.kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );

    strict_pqc
        .validate_negotiated_tls_group(NamedGroup::X25519MLKEM768)
        .expect("X25519MLKEM768 deve ser aceito sob pqc_strict");
    let err_group = strict_pqc
        .validate_negotiated_tls_group(NamedGroup::X25519)
        .expect_err("grupo clássico X25519 deve ser rejeitado sob pqc_strict");
    assert!(matches!(
        err_group,
        PqcTransportError::ClassicalDowngradeRejected { .. }
    ));

    // 2. Envelope PQC de WebTransport vinculado ao certhash Ed25519.
    let route_policy = TransportAntiDowngradePolicy::pqc_strict();
    let cert = Ed25519WebTransportCert::generate(3600, &route_policy)
        .expect("gerar certificado WebTransport");
    let node_actor = Ed25519Actor::from_seed([0x44; 32]);
    let node_hybrid = node_actor.hybrid_identity([0x55; 32]);

    let envelope = cert
        .issue_pqc_envelope(&node_hybrid)
        .expect("emitir envelope PQC WebTransport");
    assert_eq!(envelope.tls_kem_group, TLS_HYBRID_KEM_GROUP_LABEL);

    route_policy
        .validate_webtransport_pqc_envelope(
            &cert.certhash(),
            Some(&envelope),
            Some(&node_actor.public_key_bytes),
        )
        .expect("envelope PQC válido deve passar");

    let err_missing = route_policy
        .validate_webtransport_pqc_envelope(&cert.certhash(), None, None)
        .expect_err("ausência de envelope PQC deve falhar fechado sob pqc_strict");
    assert!(matches!(
        err_missing,
        TransportSecurityError::PqcHybridRequired { .. }
    ));

    let mut downgraded_env = envelope.clone();
    downgraded_env.tls_kem_group = "X25519".to_string();
    let err_downgrade = route_policy
        .validate_webtransport_pqc_envelope(&cert.certhash(), Some(&downgraded_env), None)
        .expect_err("downgrade de grupo TLS KEM deve falhar fechado sob pqc_strict");
    assert!(matches!(
        err_downgrade,
        TransportSecurityError::PqcHybridRequired { .. }
    ));

    let mut tampered_env = envelope;
    tampered_env.hybrid_identity_proof.ml_dsa_65_signature_hex =
        flip_first_hex_byte(&tampered_env.hybrid_identity_proof.ml_dsa_65_signature_hex);
    let err_tampered = route_policy
        .validate_webtransport_pqc_envelope(&cert.certhash(), Some(&tampered_env), None)
        .expect_err("assinatura ML-DSA-65 adulterada no envelope deve falhar fechado");
    assert!(matches!(
        err_tampered,
        TransportSecurityError::PqcHybridRequired { .. }
    ));
}

#[tokio::test]
async fn webtransport_pqc_strict_enforces_tls13_x25519mlkem768_and_hybrid_proof_e2e() {
    let client = Ed25519Actor::from_seed([0x66; 32]);
    let client_hybrid = client.hybrid_identity([0x77; 32]);
    let server_keypair = Keypair::generate_ed25519();

    let allowlist = Arc::new(PeerAllowlist::new([client.peer_id]));
    let server_policy = TransportAntiDowngradePolicy::pqc_strict();
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>().expect("addr"),
        server_keypair,
        allowlist,
    )
    .with_transport_policy(server_policy.clone())
    .with_webtransport_addr(Some("127.0.0.1:0".parse::<SocketAddr>().expect("wt addr")));

    let (bound_tx, bound_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_clone = server.clone();
    let health = OmniNodeHealthMonitor::new(&server);
    let server_task = tokio::spawn(async move {
        let _ = serve_libp2p_with_transport_handle(
            &server_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            &health,
            None,
            Some(bound_tx),
        )
        .await;
    });

    let bound = tokio::time::timeout(Duration::from_secs(10), bound_rx)
        .await
        .expect("timeout aguardando bind do OmniNode")
        .expect("canal bound_info");
    let wt_addr = bound.webtransport_addr.expect("endereço WebTransport");
    let certhash = bound.certhash.expect("certhash WebTransport");

    let req = OmniNodeRequest::ChainStatus;

    // 1. Requisição WebTransport sem prova híbrida PQC falha fechado sob pqc_strict.
    let resp_no_proof =
        send_request_over_webtransport(client.peer_id, wt_addr, certhash, &server_policy, &req)
            .await
            .expect("chamada WebTransport sem prova retorna erro estruturado");
    match resp_no_proof {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("pqc_strict") || message.contains("downgrade clássico"),
                "mensagem esperada de bloqueio pqc_strict, obtido: {message}"
            );
        }
        other => panic!("esperado OmniNodeResponse::Error sob pqc_strict, obtido: {other:?}"),
    }

    // 2. Requisição com prova híbrida adulterada falha fechado.
    let transcript = build_webtransport_rpc_proof_transcript(&client.peer_id, &req)
        .expect("transcript RPC WebTransport");
    let valid_proof = client_hybrid
        .sign_proof(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT)
        .expect("assinar prova híbrida WebTransport");
    let mut tampered_proof = valid_proof.clone();
    tampered_proof.ml_dsa_65_signature_hex =
        flip_first_hex_byte(&tampered_proof.ml_dsa_65_signature_hex);

    let resp_tampered = send_request_over_webtransport_with_pqc_proof(
        client.peer_id,
        wt_addr,
        certhash,
        &server_policy,
        &req,
        Some(tampered_proof),
    )
    .await
    .expect("chamada WebTransport com prova adulterada retorna erro estruturado");
    match resp_tampered {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("prova de identidade híbrida PQC inválida"),
                "mensagem esperada de rejeição de prova híbrida, obtido: {message}"
            );
        }
        other => {
            panic!("esperado OmniNodeResponse::Error para prova adulterada, obtido: {other:?}")
        }
    }

    // 3. Requisição com prova híbrida válida atravessa TLS 1.3 X25519MLKEM768 + validação PQC
    //    (chegando até a checagem de admissão KYA, sem ser barrada pela camada PQC).
    let resp_valid_pqc = send_request_over_webtransport_with_pqc_proof(
        client.peer_id,
        wt_addr,
        certhash,
        &server_policy,
        &req,
        Some(valid_proof),
    )
    .await
    .expect("chamada WebTransport com prova híbrida válida");
    match resp_valid_pqc {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("handshake P0 obrigatório"),
                "prova PQC válida deve passar pela camada PQC e atingir o portão KYA, obtido: {message}"
            );
        }
        OmniNodeResponse::ChainStatus { .. } => {}
        other => panic!("resposta inesperada para prova PQC válida: {other:?}"),
    }

    let telemetry = server.route_telemetry_snapshot();
    assert!(
        telemetry.rejected_downgrade_attempts >= 2,
        "esperado >= 2 rejeições de downgrade/prova PQC na telemetria, obtido {}",
        telemetry.rejected_downgrade_attempts
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn browser_ws_pqc_strict_validates_wss_tls_config_and_hybrid_identity_proof_e2e() {
    // 1. Validar construção de ServerConfig TLS 1.3 X25519MLKEM768 para WSS.
    let cert = Ed25519WebTransportCert::generate(3600, &TransportAntiDowngradePolicy::pqc_strict())
        .expect("certificado de teste WSS");
    let cert_tls = cert
        .build_rustls_server_config(&PqcTransportPolicy::pqc_strict())
        .expect("ServerConfig WebTransport TLS 1.3 X25519MLKEM768");
    assert_eq!(
        cert_tls.alpn_protocols,
        vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()]
    );

    let rcgen_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("chave WSS");
    let rcgen_cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("params WSS")
        .self_signed(&rcgen_kp)
        .expect("cert WSS");
    let wss_tls = build_browser_wss_tls_server_config(
        vec![rustls_pki_types::CertificateDer::from(
            rcgen_cert.der().to_vec(),
        )],
        rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            rcgen_kp.serialize_der(),
        )),
        &PqcTransportPolicy::pqc_strict(),
    )
    .expect("ServerConfig WSS TLS 1.3 X25519MLKEM768");
    assert_eq!(wss_tls.alpn_protocols, vec![b"http/1.1".to_vec()]);

    // 2. Subir servidor /p2p/browser-handshake em modo pqc_strict.
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
        Keypair::generate_ed25519(),
        Arc::new(PeerAllowlist::empty()),
    );
    let ws_config = BrowserWsConfig::default().with_pqc_policy(PqcTransportPolicy::pqc_strict());
    let (ws_addr, shutdown_tx, ws_handle) = server
        .spawn_browser_handshake_ws_server_with_config(
            "127.0.0.1:0".parse().expect("loopback"),
            ws_config,
        )
        .await
        .expect("spawn browser_ws pqc_strict");
    let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

    let client = Ed25519Actor::from_seed([0x88; 32]);
    let client_hybrid = client.hybrid_identity([0x99; 32]);

    // Caso A: authenticate clássico sem pqcHybridProof -> PQC_DOWNGRADE_REJECTED.
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("conectar browser_ws (caso A)");
        let hello = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client.did,
            "publicKeyHex": hex::encode(client.public_key_bytes),
            "relayUrl": ws_url,
        });
        ws.send(WsMessage::Text(hello.to_string().into()))
            .await
            .expect("enviar hello");
        let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, obtido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(&challenge_text).expect("parse challenge");
        let transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_peer_id,
            &client.did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let auth = serde_json::json!({
            "type": "authenticate",
            "did": client.did,
            "nonce": challenge.nonce,
            "signatureHex": client.sign_hex(&transcript),
        });
        ws.send(WsMessage::Text(auth.to_string().into()))
            .await
            .expect("enviar authenticate clássico");
        let err_text = match ws.next().await.expect("erro").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text error, obtido {other:?}"),
        };
        let err_msg: RelayHandshakeErrorMessage =
            serde_json::from_str(&err_text).expect("parse erro");
        assert_eq!(err_msg.code, "PQC_DOWNGRADE_REJECTED");
    }

    // Caso B: authenticate com prova híbrida ML-DSA-65 adulterada -> INVALID_PQC_PROOF.
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("conectar browser_ws (caso B)");
        let hello = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client.did,
            "publicKeyHex": hex::encode(client.public_key_bytes),
            "relayUrl": ws_url,
        });
        ws.send(WsMessage::Text(hello.to_string().into()))
            .await
            .expect("enviar hello");
        let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, obtido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(&challenge_text).expect("parse challenge");
        let transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_peer_id,
            &client.did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let mut tampered_proof = client_hybrid
            .sign_proof(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT)
            .expect("assinar prova híbrida WS");
        tampered_proof.ml_dsa_65_signature_hex =
            flip_first_hex_byte(&tampered_proof.ml_dsa_65_signature_hex);
        let auth = serde_json::json!({
            "type": "authenticate",
            "did": client.did,
            "nonce": challenge.nonce,
            "signatureHex": client.sign_hex(&transcript),
            "pqcHybridProof": tampered_proof,
        });
        ws.send(WsMessage::Text(auth.to_string().into()))
            .await
            .expect("enviar authenticate adulterado");
        let err_text = match ws.next().await.expect("erro").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text error, obtido {other:?}"),
        };
        let err_msg: RelayHandshakeErrorMessage =
            serde_json::from_str(&err_text).expect("parse erro");
        assert_eq!(err_msg.code, "INVALID_PQC_PROOF");
    }

    // Caso C: authenticate com prova híbrida válida -> RelayHandshakeReceipt { pqc_verified: Some(true) }.
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("conectar browser_ws (caso C)");
        let hello = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client.did,
            "publicKeyHex": hex::encode(client.public_key_bytes),
            "relayUrl": ws_url,
        });
        ws.send(WsMessage::Text(hello.to_string().into()))
            .await
            .expect("enviar hello");
        let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, obtido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(&challenge_text).expect("parse challenge");
        let transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_peer_id,
            &client.did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let valid_proof = client_hybrid
            .sign_proof(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT)
            .expect("assinar prova híbrida WS");
        let auth = serde_json::json!({
            "type": "authenticate",
            "did": client.did,
            "nonce": challenge.nonce,
            "signatureHex": client.sign_hex(&transcript),
            "pqcHybridProof": valid_proof,
        });
        ws.send(WsMessage::Text(auth.to_string().into()))
            .await
            .expect("enviar authenticate híbrido válido");
        let receipt_text = match ws.next().await.expect("receipt").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, obtido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            serde_json::from_str(&receipt_text).expect("parse receipt");
        assert_eq!(receipt.kind, "authenticated");
        assert_eq!(receipt.pqc_verified, Some(true));
    }

    let snap = server.browser_ws_metrics_snapshot();
    assert_eq!(snap.pqc_downgrade_rejected, 1);
    assert_eq!(snap.auth_failed, 1);

    let _ = shutdown_tx.send(());
    let _ = ws_handle.await;
}

#[tokio::test]
async fn spawn_browser_handshake_ws_server_propagates_pqc_strict_from_transport_policy() {
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
        Keypair::generate_ed25519(),
        Arc::new(PeerAllowlist::empty()),
    )
    .with_transport_policy(
        TransportAntiDowngradePolicy::strict().with_pqc_policy(PqcTransportPolicy::pqc_strict()),
    );

    let (ws_addr, shutdown_tx, ws_handle) = server
        .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
        .await
        .expect("spawn browser_ws herdando pqc_strict de transport_policy");
    let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

    let client = Ed25519Actor::from_seed([0xA5; 32]);
    let client_hybrid = client.hybrid_identity([0x5A; 32]);

    // Handshake clássico sem pqcHybridProof deve ser rejeitado fail-closed.
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("conectar browser_ws (clássico)");
        let hello = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client.did,
            "publicKeyHex": hex::encode(client.public_key_bytes),
            "relayUrl": ws_url,
        });
        ws.send(WsMessage::Text(hello.to_string().into()))
            .await
            .expect("enviar hello");
        let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, obtido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(&challenge_text).expect("parse challenge");
        let transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_peer_id,
            &client.did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let auth = serde_json::json!({
            "type": "authenticate",
            "did": client.did,
            "nonce": challenge.nonce,
            "signatureHex": client.sign_hex(&transcript),
        });
        ws.send(WsMessage::Text(auth.to_string().into()))
            .await
            .expect("enviar authenticate clássico");
        let err_text = match ws.next().await.expect("erro").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text error, obtido {other:?}"),
        };
        let err_msg: RelayHandshakeErrorMessage =
            serde_json::from_str(&err_text).expect("parse erro");
        assert_eq!(err_msg.code, "PQC_DOWNGRADE_REJECTED");
        assert!(
            err_msg.message.contains("pqc_strict")
                || err_msg.message.contains("downgrade clássico"),
            "mensagem esperada de bloqueio pqc_strict, obtido: {}",
            err_msg.message
        );
    }

    // Handshake híbrido válido continua aprovado com pqc_verified = Some(true).
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("conectar browser_ws (híbrido)");
        let hello = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client.did,
            "publicKeyHex": hex::encode(client.public_key_bytes),
            "relayUrl": ws_url,
        });
        ws.send(WsMessage::Text(hello.to_string().into()))
            .await
            .expect("enviar hello");
        let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, obtido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(&challenge_text).expect("parse challenge");
        let transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_peer_id,
            &client.did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let valid_proof = client_hybrid
            .sign_proof(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT)
            .expect("assinar prova híbrida WS");
        let auth = serde_json::json!({
            "type": "authenticate",
            "did": client.did,
            "nonce": challenge.nonce,
            "signatureHex": client.sign_hex(&transcript),
            "pqcHybridProof": valid_proof,
        });
        ws.send(WsMessage::Text(auth.to_string().into()))
            .await
            .expect("enviar authenticate híbrido válido");
        let receipt_text = match ws.next().await.expect("receipt").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, obtido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            serde_json::from_str(&receipt_text).expect("parse receipt");
        assert_eq!(receipt.kind, "authenticated");
        assert_eq!(receipt.pqc_verified, Some(true));
    }

    let snap = server.browser_ws_metrics_snapshot();
    assert_eq!(snap.pqc_downgrade_rejected, 1);

    let _ = shutdown_tx.send(());
    let _ = ws_handle.await;
}

#[tokio::test]
async fn omninode_binary_boot_honors_pqc_strict_on_browser_ws_and_rejects_invalid_env() {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_nanos();
    let base_dir = std::env::temp_dir().join(format!(
        "omninode-pqc-strict-boot-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&base_dir).expect("criar diretório temporário");

    // 1. OMNINODE_PQC_STRICT=invalido deve abortar o boot fail-closed com exit(1).
    let invalid_out = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PQC_STRICT", "invalido")
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", "127.0.0.1:0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            base_dir.join("invalid-identity.key"),
        )
        .env_remove("OMNINODE_ENV")
        .env_remove("OMNINODE_STORAGE_PATH")
        .env_remove("OMNINODE_PRIVACY_MODE")
        .env_remove("OMNINODE_BROWSER_WS_ADDR")
        .env_remove("VERCEL")
        .output()
        .expect("executar omninode-service com OMNINODE_PQC_STRICT=invalido");
    assert_eq!(
        invalid_out.status.code(),
        Some(1),
        "esperado exit(1) para OMNINODE_PQC_STRICT=invalido, obtido status={:?}, stderr={}",
        invalid_out.status,
        String::from_utf8_lossy(&invalid_out.stderr)
    );
    let invalid_stderr = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(
        invalid_stderr.contains("OMNINODE_PQC_STRICT"),
        "stderr deveria mencionar OMNINODE_PQC_STRICT, obtido: {invalid_stderr}"
    );

    // 2. OMNINODE_PQC_STRICT=true + OMNINODE_BROWSER_WS_ADDR=127.0.0.1:0 deve rejeitar cliente clássico.
    let mut child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PQC_STRICT", "true")
        .env("OMNINODE_BROWSER_WS_ADDR", "127.0.0.1:0")
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", "127.0.0.1:0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            base_dir.join("strict-identity.key"),
        )
        .env_remove("OMNINODE_ENV")
        .env_remove("OMNINODE_STORAGE_PATH")
        .env_remove("OMNINODE_PRIVACY_MODE")
        .env_remove("VERCEL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar binário omninode-service com OMNINODE_PQC_STRICT=true");
    let stdout = child.stdout.take().expect("stdout piped");
    let _child_guard = ChildGuard(child);

    let bound_ws_addr = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.expect("ler linha stdout");
                if let Some(rest) = line.strip_prefix("OMNINODE_BROWSER_WS_READY=") {
                    if let Some(addr_str) = rest.split_whitespace().next() {
                        return addr_str
                            .parse::<SocketAddr>()
                            .expect("SocketAddr válido em OMNINODE_BROWSER_WS_READY");
                    }
                }
            }
            panic!("binário omninode encerrou sem emitir OMNINODE_BROWSER_WS_READY");
        }),
    )
    .await
    .expect("timeout aguardando OMNINODE_BROWSER_WS_READY")
    .expect("tarefa de leitura de stdout");

    let ws_url = format!("ws://{bound_ws_addr}{BROWSER_HANDSHAKE_PATH}");
    let client = Ed25519Actor::from_seed([0xB2; 32]);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("conectar ao browser_ws do binário omninode");
    let hello = serde_json::json!({
        "type": "hello",
        "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
        "clientRole": "browser-light-client",
        "did": client.did,
        "publicKeyHex": hex::encode(client.public_key_bytes),
        "relayUrl": ws_url,
    });
    ws.send(WsMessage::Text(hello.to_string().into()))
        .await
        .expect("enviar hello");
    let challenge_text = match ws.next().await.expect("challenge").expect("ok") {
        WsMessage::Text(t) => t,
        other => panic!("esperado Text challenge, obtido {other:?}"),
    };
    let challenge: RelayHandshakeChallenge =
        serde_json::from_str(&challenge_text).expect("parse challenge");
    let transcript = build_browser_handshake_transcript(
        &ws_url,
        &challenge.relay_peer_id,
        &client.did,
        &challenge.nonce,
        &challenge.issued_at,
        &challenge.expires_at,
    );
    let auth = serde_json::json!({
        "type": "authenticate",
        "did": client.did,
        "nonce": challenge.nonce,
        "signatureHex": client.sign_hex(&transcript),
    });
    ws.send(WsMessage::Text(auth.to_string().into()))
        .await
        .expect("enviar authenticate clássico");
    let err_text = match ws.next().await.expect("resposta de erro").expect("ok") {
        WsMessage::Text(t) => t,
        other => panic!("esperado Text error, obtido {other:?}"),
    };
    let err_msg: RelayHandshakeErrorMessage =
        serde_json::from_str(&err_text).expect("parse erro fail-closed");
    assert_eq!(err_msg.code, "PQC_DOWNGRADE_REJECTED");
    assert!(
        err_msg.message.contains("pqc_strict") || err_msg.message.contains("downgrade clássico"),
        "mensagem esperada de bloqueio pqc_strict, obtido: {}",
        err_msg.message
    );

    drop(_child_guard);
    let _ = std::fs::remove_dir_all(&base_dir);
}
