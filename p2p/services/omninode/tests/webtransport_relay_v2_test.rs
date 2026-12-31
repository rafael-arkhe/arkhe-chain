//! Testes de integração e consumidor P2 (Onda 1: `P2P-AC09` + `P2P-AC11`) para
//! `WebTransport` (certhash Ed25519 rotacionável), `Circuit Relay v2` autenticado,
//! política anti-downgrade fail-closed e telemetria honesta de rota ativa no `omninode`.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_kya_experimental::{mandate_digest, mandate_payload, Mandate, PROFILE as KYA_PROFILE};
use arkhe_kya_primitives::{did_key, LABEL as KYA_LABEL};
use arkhe_kya_status::{
    binding_payload, list_payload, PassportStatus, SignedStatusList, StatusEnvelope, StatusList,
    StatusPurpose, STATUS_PROFILE,
};
use arkhe_p2p_guard::{PeerAdmissionPolicy, PeerAllowlist};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_core::multiaddr::Protocol;
use libp2p_identity::Keypair;
use omninode_service::health::OmniNodeHealthMonitor;
use omninode_service::kya_handshake::{
    handshake_payload, KyaHandshakePolicy, KyaStatusAdmissionVerifier, PeerHandshakeCredentials,
    RevocationEvidence,
};
use omninode_service::libp2p_transport::{
    send_request, send_request_over_webtransport, send_request_with_policy,
    serve_libp2p_with_transport_handle, BoundTransportInfo,
};
use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::transport_route::{
    CerthashDigest, TransportAntiDowngradePolicy, TransportRoute, TransportSecurityError,
};
use omninode_service::{Multiaddr, PeerId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const TEST_AUDIENCE: &str = "arkhe:omninode:p2p:v1";
const TEST_ACTION: &str = "omninode:rpc";
const TEST_CHALLENGE: &str = "omninode-p2-webtransport-challenge-0123456789";
const BASE_NOW: u64 = 1_770_000_000;

struct Ed25519Actor {
    signing_key: SigningKey,
    peer_id: PeerId,
    did: String,
}

impl Ed25519Actor {
    fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey = signing_key.verifying_key().to_bytes();
        let did = did_key(&pubkey);
        let mut seed_copy = seed;
        let libp2p_keypair =
            Keypair::ed25519_from_bytes(&mut seed_copy).expect("keypair ed25519 libp2p");
        let peer_id = libp2p_keypair.public().to_peer_id();
        Self {
            signing_key,
            peer_id,
            did,
        }
    }

    fn sign_hex(&self, bytes: &[u8]) -> String {
        hex::encode(self.signing_key.sign(bytes).to_bytes())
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

fn build_valid_handshake_credentials(
    root: &Ed25519Actor,
    agent: &Ed25519Actor,
    status_issuer: &Ed25519Actor,
) -> PeerHandshakeCredentials {
    let mandate = Mandate {
        profile: KYA_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        principal_did: root.did.clone(),
        agent_id: agent.did.clone(),
        audience: TEST_AUDIENCE.to_string(),
        actions: vec![TEST_ACTION.to_string()],
        not_before: BASE_NOW - 60,
        expires_at: BASE_NOW + 600,
    };
    let principal_signature =
        root.sign_hex(&mandate_payload(&mandate).expect("payload do mandato"));
    let digest = mandate_digest(&mandate).expect("digest do mandato");
    let list_id = "https://status.arkhe.example/p2-list-1";
    let binding = PassportStatus {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        issuer: status_issuer.did.clone(),
        passport_digest: digest.clone(),
        status_list_credential: list_id.to_string(),
        status_list_index: 7,
        status_purpose: StatusPurpose::Revocation,
    };
    let binding_signature =
        status_issuer.sign_hex(&binding_payload(&binding).expect("payload do binding BSL"));
    let list = StatusList {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        id: list_id.to_string(),
        issuer: status_issuer.did.clone(),
        status_purpose: StatusPurpose::Revocation,
        encoded_list: encode_bsl_bitstring(&[]),
        sequence: 1,
        valid_from: BASE_NOW - 60,
        valid_until: BASE_NOW + 600,
    };
    let list_signature =
        status_issuer.sign_hex(&list_payload(&list).expect("payload da lista BSL"));
    let status_envelope = StatusEnvelope {
        binding,
        binding_signature,
        status_list: Some(SignedStatusList {
            list,
            signature: list_signature,
        }),
    };

    let payload = handshake_payload(
        &agent.peer_id,
        &agent.did,
        &mandate.principal_did,
        &digest,
        TEST_CHALLENGE,
        BASE_NOW,
    )
    .expect("handshake payload");
    let handshake_signature = agent.sign_hex(&payload);
    PeerHandshakeCredentials {
        agent_did: agent.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: BASE_NOW,
        handshake_signature,
        mandate,
        principal_signature,
        delegation_chain: Vec::new(),
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(status_envelope)),
        suspension_status: None,
    }
}

async fn spawn_omninode_with_transport(
    server: OmniNodeServer,
    relay_circuit_listen_addr: Option<Multiaddr>,
) -> (
    BoundTransportInfo,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let health = OmniNodeHealthMonitor::new(&server);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (info_tx, info_rx) = oneshot::channel::<BoundTransportInfo>();
    let task = tokio::spawn(async move {
        serve_libp2p_with_transport_handle(
            &server,
            async move {
                let _ = shutdown_rx.await;
            },
            &health,
            relay_circuit_listen_addr,
            Some(info_tx),
        )
        .await
    });
    let info = info_rx
        .await
        .expect("omninode deve notificar BoundTransportInfo");
    (info, shutdown_tx, task)
}

#[tokio::test]
async fn browser_handshake_over_webtransport_succeeds() {
    let root = Ed25519Actor::from_seed([0x11; 32]);
    let browser_client = Ed25519Actor::from_seed([0x22; 32]);
    let status_issuer = Ed25519Actor::from_seed([0x33; 32]);
    let clock = Arc::new(AtomicU64::new(BASE_NOW));

    let mut kya_policy = KyaHandshakePolicy::fail_closed(TEST_AUDIENCE, TEST_ACTION);
    kya_policy.trusted_principals.push(root.did.clone());
    kya_policy
        .trusted_status_issuers
        .push(status_issuer.did.clone());
    kya_policy.minimum_status_sequence = 1;
    kya_policy.max_status_age_seconds = 300;
    kya_policy.max_handshake_age_seconds = 300;

    let verifier = Arc::new(KyaStatusAdmissionVerifier::new(kya_policy).with_clock({
        let clock = Arc::clone(&clock);
        move || clock.load(Ordering::SeqCst)
    }));

    let allowlist: Arc<dyn PeerAdmissionPolicy> =
        Arc::new(PeerAllowlist::new([browser_client.peer_id]));
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        allowlist,
    )
    .with_webtransport_addr(Some("127.0.0.1:0".parse().unwrap()))
    .with_handshake_verifier(verifier);

    let (info, shutdown_tx, task) = spawn_omninode_with_transport(server.clone(), None).await;
    let wt_addr = info
        .webtransport_addr
        .expect("listener WebTransport deve estar ativo");
    let certhash = info
        .certhash
        .expect("certhash Ed25519 inicial deve ser publicado");
    let wt_multiaddr = info
        .webtransport_multiaddr
        .as_ref()
        .expect("multiaddr WebTransport deve ser publicado");

    let policy = TransportAntiDowngradePolicy::strict();
    assert_eq!(
        policy.validate_multiaddr(wt_multiaddr, true),
        Ok(TransportRoute::DirectWebTransport),
        "multiaddr WebTransport deve conter /quic-v1/webtransport/certhash"
    );

    // 1. Antes do handshake P0 KYA/BSL, RPC sobre WebTransport deve falhar fechado.
    let pre_handshake = send_request_over_webtransport(
        browser_client.peer_id,
        wt_addr,
        certhash,
        &policy,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("transporte WebTransport deve responder com erro fail-closed");
    assert!(
        matches!(pre_handshake, OmniNodeResponse::Error { .. }),
        "RPC sem handshake P0 deve retornar erro fail-closed, obtido: {pre_handshake:?}"
    );

    // 2. Executa handshake P0 KYA/BSL autenticado sobre WebTransport (HTTP/3 + QUIC + TLS 1.3).
    let credentials = build_valid_handshake_credentials(&root, &browser_client, &status_issuer);
    let handshake_resp = send_request_over_webtransport(
        browser_client.peer_id,
        wt_addr,
        certhash,
        &policy,
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(credentials),
        },
    )
    .await
    .expect("handshake browser sobre WebTransport deve concluir com sucesso");
    match handshake_resp {
        OmniNodeResponse::HandshakeAdmitted { admission } => {
            assert_eq!(admission.agent_did, browser_client.did);
        }
        other => panic!("esperado HandshakeAdmitted sobre WebTransport, obtido: {other:?}"),
    }

    // 3. Após admissão P0, chamada ChainStatus sobre WebTransport deve ter sucesso.
    let status_resp = send_request_over_webtransport(
        browser_client.peer_id,
        wt_addr,
        certhash,
        &policy,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus sobre WebTransport deve suceder após handshake");
    assert!(matches!(
        status_resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    // 4. Verifica telemetria honesta da rota ativa (WebTransport direto, não relayed).
    let snap = server.route_telemetry_snapshot();
    assert_eq!(snap.active_route, Some(TransportRoute::DirectWebTransport));
    assert!(!snap.is_relayed);
    assert!(snap.direct_webtransport_connections >= 2);
    assert_eq!(snap.certhash_generation, 1);
    assert_eq!(snap.current_certhash_hex, Some(certhash.to_hex()));
    assert!(snap.wave_status.wave1_webtransport_relay_v2_enabled);
    assert!(snap.wave_status.wave2_webrtc_stun_turn_dcutr_scheduled);

    let _ = shutdown_tx.send(());
    task.await.expect("join").expect("encerramento limpo");
}

#[tokio::test]
async fn plaintext_fallback_fails_closed() {
    let client_kp = Keypair::generate_ed25519();
    let client_peer = client_kp.public().to_peer_id();
    let allowlist: Arc<dyn PeerAdmissionPolicy> = Arc::new(PeerAllowlist::new([client_peer]));

    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        allowlist,
    );

    let (info, shutdown_tx, task) = spawn_omninode_with_transport(server.clone(), None).await;
    let policy = TransportAntiDowngradePolicy::strict();
    let tracker = server.route_tracker();

    // 1. Contrato de política bloqueia Plaintext e qualquer downgrade a partir de WebTransport.
    assert!(matches!(
        policy.validate_route(TransportRoute::Plaintext),
        Err(TransportSecurityError::PlaintextFallbackForbidden { .. })
    ));
    assert!(matches!(
        policy.validate_transition(
            TransportRoute::DirectWebTransport,
            TransportRoute::Plaintext
        ),
        Err(TransportSecurityError::DowngradeForbidden { .. })
    ));

    // 2. Cliente libp2p recusa fail-closed fallback sem autenticação (plaintext) e registra métrica.
    let unauth_err = send_request_with_policy(
        &client_kp,
        info.peer_id,
        info.libp2p_addr.clone(),
        &OmniNodeRequest::ChainStatus,
        &policy,
        false,
        Some(&tracker),
    )
    .await
    .expect_err("fallback plaintext sem autenticação deve falhar fechado");
    assert_eq!(unauth_err.kind(), io::ErrorKind::PermissionDenied);

    // 3. Cliente libp2p recusa fail-closed esquemas plaintext (/ws, /http).
    let mut ws_addr = info.libp2p_addr.clone();
    ws_addr.push(Protocol::Ws("/".into()));
    let ws_err = send_request_with_policy(
        &client_kp,
        info.peer_id,
        ws_addr,
        &OmniNodeRequest::ChainStatus,
        &policy,
        true,
        Some(&tracker),
    )
    .await
    .expect_err("rota /ws plaintext deve falhar fechado");
    assert_eq!(ws_err.kind(), io::ErrorKind::PermissionDenied);

    let snap = server.route_telemetry_snapshot();
    assert_eq!(snap.rejected_plaintext_attempts, 2);
    assert_ne!(snap.active_route, Some(TransportRoute::Plaintext));

    // 4. Conexão TCP plaintext bruta (sem Noise) no listener libp2p do omninode é recusada.
    let tcp_port = info
        .libp2p_addr
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("porta TCP do listener");
    let raw_addr = SocketAddr::from(([127, 0, 0, 1], tcp_port));
    let mut raw_stream = TcpStream::connect(raw_addr)
        .await
        .expect("conectar socket TCP bruto para teste negativo");
    let _ = raw_stream
        .write_all(b"GET /plaintext HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await;
    let _ = raw_stream.flush().await;
    let _ = raw_stream.shutdown().await;

    let mut reply_buf = vec![0u8; 256];
    let read_res = tokio::time::timeout(Duration::from_secs(2), raw_stream.read(&mut reply_buf))
        .await
        .expect("servidor deve encerrar ou responder multistream sem aceitar plaintext");
    if let Ok(n) = read_res {
        let payload = &reply_buf[..n];
        assert!(
            !String::from_utf8_lossy(payload).contains("chain_status"),
            "servidor não pode responder RPC sobre canal TCP plaintext"
        );
    }

    let _ = shutdown_tx.send(());
    task.await.expect("join").expect("encerramento limpo");
}

#[tokio::test]
async fn webtransport_certhash_ed25519_rotation_invalidates_stale_hash() {
    let client_kp = Keypair::generate_ed25519();
    let client_peer = client_kp.public().to_peer_id();
    let allowlist: Arc<dyn PeerAdmissionPolicy> = Arc::new(PeerAllowlist::new([client_peer]));

    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        allowlist,
    )
    .with_insecure_no_kya_handshake()
    .with_webtransport_addr(Some("127.0.0.1:0".parse().unwrap()));

    let (info, shutdown_tx, task) = spawn_omninode_with_transport(server.clone(), None).await;
    let wt_addr = info.webtransport_addr.expect("porta WebTransport ativa");
    let initial_hash: CerthashDigest = info.certhash.expect("certhash inicial");
    let policy = TransportAntiDowngradePolicy::strict();

    // 1. Conexão com o certhash inicial (geração 1) sucede.
    let resp_v1 = send_request_over_webtransport(
        client_peer,
        wt_addr,
        initial_hash,
        &policy,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("RPC WebTransport com certhash geração 1 deve suceder");
    assert!(matches!(resp_v1, OmniNodeResponse::ChainStatus { .. }));

    // 2. Rotaciona o certificado Ed25519 em runtime (reload_config sem derrubar o listener).
    let rotated = info
        .rotate_webtransport_cert()
        .await
        .expect("rotação de certificado Ed25519 em runtime deve suceder");
    assert_eq!(rotated.generation, 2);
    assert_ne!(rotated.certhash, initial_hash);
    assert_eq!(
        policy.validate_multiaddr(&rotated.multiaddr, true),
        Ok(TransportRoute::DirectWebTransport)
    );

    // 3. O certhash antigo (geração 1) agora falha fechado no pinning TLS 1.3.
    let stale_err = send_request_over_webtransport(
        client_peer,
        wt_addr,
        initial_hash,
        &policy,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect_err("certhash obsoleto após rotação deve falhar fechado");
    assert_eq!(stale_err.kind(), io::ErrorKind::PermissionDenied);

    // 4. O novo certhash (geração 2) conecta e conclui o RPC com sucesso.
    let resp_v2 = send_request_over_webtransport(
        client_peer,
        wt_addr,
        rotated.certhash,
        &policy,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("RPC WebTransport com novo certhash geração 2 deve suceder");
    assert!(matches!(resp_v2, OmniNodeResponse::ChainStatus { .. }));

    let snap = server.route_telemetry_snapshot();
    assert_eq!(snap.certhash_generation, 2);
    assert_eq!(snap.current_certhash_hex, Some(rotated.certhash.to_hex()));

    let _ = shutdown_tx.send(());
    task.await.expect("join").expect("encerramento limpo");
}

#[tokio::test]
async fn circuit_relay_v2_authenticated_route_exposes_honest_relayed_telemetry() {
    let relay_kp = Keypair::generate_ed25519();
    let target_kp = Keypair::generate_ed25519();
    let client_kp = Keypair::generate_ed25519();

    let relay_peer = relay_kp.public().to_peer_id();
    let target_peer = target_kp.public().to_peer_id();
    let client_peer = client_kp.public().to_peer_id();

    // 1. Nó Relay autenticado (permite target e client via PeerAllowlist).
    let relay_server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        relay_kp,
        Arc::new(PeerAllowlist::new([target_peer, client_peer])),
    )
    .with_insecure_no_kya_handshake();
    let (relay_info, relay_shutdown_tx, relay_task) =
        spawn_omninode_with_transport(relay_server, None).await;

    // 2. Nó Alvo reserva circuito Circuit Relay v2 no nó Relay.
    let mut circuit_listen_addr = relay_info.libp2p_addr.clone();
    circuit_listen_addr.push(Protocol::P2p(relay_peer));
    circuit_listen_addr.push(Protocol::P2pCircuit);

    let target_server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        target_kp,
        Arc::new(PeerAllowlist::new([relay_peer, client_peer])),
    )
    .with_insecure_no_kya_handshake();
    let (target_info, target_shutdown_tx, target_task) =
        spawn_omninode_with_transport(target_server.clone(), Some(circuit_listen_addr)).await;

    let mut client_dial_circuit_addr = target_info
        .relayed_listen_addr
        .clone()
        .expect("alvo deve obter endereço /p2p-circuit reservado no relay");
    if !client_dial_circuit_addr
        .iter()
        .any(|p| matches!(p, Protocol::P2p(id) if id == target_peer))
    {
        client_dial_circuit_addr.push(Protocol::P2p(target_peer));
    }

    // 3. Política direct_only() bloqueia circuito relay fail-closed.
    let direct_only_err = send_request_with_policy(
        &client_kp,
        target_peer,
        client_dial_circuit_addr.clone(),
        &OmniNodeRequest::ChainStatus,
        &TransportAntiDowngradePolicy::direct_only(),
        true,
        None,
    )
    .await
    .expect_err("política direct_only deve recusar rota RelayedCircuitV2");
    assert_eq!(direct_only_err.kind(), io::ErrorKind::PermissionDenied);

    // 4. Cliente disca exclusivamente via Circuit Relay v2 autenticado (Noise + Yamux).
    let response = send_request(
        &client_kp,
        target_peer,
        client_dial_circuit_addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("RPC autenticado sobre Circuit Relay v2 deve suceder");
    assert!(matches!(
        response,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    // 5. Telemetria honesta no alvo NUNCA esconde o modo Relayed.
    let snap = target_server.route_telemetry_snapshot();
    assert_eq!(snap.active_route, Some(TransportRoute::RelayedCircuitV2));
    assert!(
        snap.is_relayed,
        "telemetria do OmniNode deve reportar is_relayed=true para conexões Circuit Relay v2"
    );
    assert!(snap.relayed_circuit_v2_connections >= 1);

    let _ = target_shutdown_tx.send(());
    let _ = relay_shutdown_tx.send(());
    target_task.await.expect("join alvo").expect("exit alvo");
    relay_task.await.expect("join relay").expect("exit relay");
}
