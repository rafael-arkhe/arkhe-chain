//! Testes de integração canônicos do plano P2 (`P2TransportPolicy` / `TransportAntiDowngradePolicy`)
//! no `omninode-service`: conectividade browser (WebRTC/QUIC), Circuit Relay v2 autenticado,
//! registro NAT/relay explícito sem *spoofing* e bloqueio *fail-closed* de plaintext e downgrade
//! silencioso (`I-04`, `I-05`, `P2P-AC10..AC12`).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use arkhe_inference_router::SemanticInferenceRouter;
use arkhe_p2p_guard::{P2pGuardPolicy, PeerAllowlist};
use libp2p_core::multiaddr::Protocol;
use omninode_service::health::OmniNodeHealthMonitor;
use omninode_service::libp2p_transport::{
    send_request, send_request_over_webtransport, send_request_with_browser_policy,
    serve_libp2p_multiaddr_with_health_and_shutdown, serve_libp2p_with_transport_handle,
};
use omninode_service::server::{OmniNodeConfig, OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::transport_route::{
    relay_server_config_from_guard, DisabledWebRtcBridgeSidecar, ExplicitNatRelayRecord,
    NatReachability, NatRelayMode, P2TransportPolicy, TransportAntiDowngradePolicy, TransportRoute,
    TransportSecurityError, WebRtcBridgeError, WebRtcBridgeForwardRequest,
    WebRtcBridgeQualification, WebRtcBridgeSidecar, WEBRTC_BRIDGE_QUALIFICATION_STATUS,
};
use omninode_service::{Libp2pKeypair, Multiaddr, PeerId};
use tokio::sync::oneshot;

fn with_p2p_suffix(mut addr: Multiaddr, peer_id: PeerId) -> Multiaddr {
    if !addr.iter().any(|p| matches!(p, Protocol::P2p(_))) {
        addr.push(Protocol::P2p(peer_id));
    }
    addr
}

#[tokio::test]
async fn neg_omninode_blocks_plaintext_and_silent_relay_downgrade() {
    let client_key = Libp2pKeypair::generate_ed25519();
    let target_peer_id = Libp2pKeypair::generate_ed25519().public().to_peer_id();
    let policy = TransportAntiDowngradePolicy::browser_strict();

    // 1. Plaintext HTTP/WS é bloqueado fail-closed pela política P2 canônica antes de qualquer dial.
    let plaintext_ws: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/ws/p2p/{target_peer_id}")
        .parse()
        .unwrap();
    let ws_err = send_request_with_browser_policy(
        &client_key,
        target_peer_id,
        plaintext_ws,
        &OmniNodeRequest::ChainStatus,
        &policy,
        NatReachability::Private,
    )
    .await
    .expect_err("transporte plaintext /ws deve ser bloqueado fail-closed");
    assert!(
        matches!(
            ws_err,
            TransportSecurityError::PlaintextFallbackForbidden { .. }
        ),
        "esperado PlaintextFallbackForbidden, obtido: {ws_err:?}"
    );

    let plaintext_http: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/http/p2p/{target_peer_id}")
        .parse()
        .unwrap();
    let http_err = send_request(
        &client_key,
        target_peer_id,
        plaintext_http,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect_err("send_request padrão também deve bloquear /http plaintext fail-closed");
    assert_eq!(http_err.kind(), std::io::ErrorKind::PermissionDenied);

    // 2. Circuit Relay v2 sem autenticação mútua (/p2p/<relay>/p2p-circuit/p2p/<target>) falha fechado.
    let unauth_circuit: Multiaddr =
        format!("/ip4/127.0.0.1/tcp/4001/p2p-circuit/p2p/{target_peer_id}")
            .parse()
            .unwrap();
    let circuit_err = send_request_with_browser_policy(
        &client_key,
        target_peer_id,
        unauth_circuit,
        &OmniNodeRequest::ChainStatus,
        &policy,
        NatReachability::Private,
    )
    .await
    .expect_err("Circuit Relay v2 sem identidade de relay deve ser rejeitado");
    assert!(
        matches!(
            circuit_err,
            TransportSecurityError::UnauthenticatedCircuitRelayRejected { .. }
        ),
        "esperado UnauthenticatedCircuitRelayRejected, obtido: {circuit_err:?}"
    );

    // 3. Downgrade silencioso de transporte direto para WebRTC ou Circuit Relay v2 falha fechado.
    assert!(matches!(
        policy.validate_route_transition(
            TransportRoute::DirectWebTransport,
            TransportRoute::DirectWebRtc,
            false,
        ),
        Err(TransportSecurityError::SilentDowngradeRejected {
            from: TransportRoute::DirectWebTransport,
            to: TransportRoute::DirectWebRtc,
        })
    ));
    assert!(matches!(
        policy.validate_route_transition(
            TransportRoute::DirectWebRtc,
            TransportRoute::RelayedCircuitV2,
            false,
        ),
        Err(TransportSecurityError::SilentDowngradeRejected {
            from: TransportRoute::DirectWebRtc,
            to: TransportRoute::RelayedCircuitV2,
        })
    ));
    assert!(matches!(
        policy.validate_route_transition(
            TransportRoute::DirectWebTransport,
            TransportRoute::RelayedCircuitV2,
            false,
        ),
        Err(TransportSecurityError::SilentDowngradeRejected {
            from: TransportRoute::DirectWebTransport,
            to: TransportRoute::RelayedCircuitV2,
        })
    ));
    // Com aprovação explícita, a transição para Circuit Relay v2 autenticado é registrada.
    assert!(policy
        .validate_route_transition(
            TransportRoute::DirectWebRtc,
            TransportRoute::RelayedCircuitV2,
            true,
        )
        .is_ok());
}

#[tokio::test]
async fn connects_browser_peer_via_webtransport_or_webrtc() {
    let server_key = Libp2pKeypair::generate_ed25519();
    let client_key = Libp2pKeypair::generate_ed25519();
    let client_peer_id = client_key.public().to_peer_id();

    let allowlist = Arc::new(PeerAllowlist::new([client_peer_id]));
    let listen_tcp: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let policy: Arc<dyn P2TransportPolicy> =
        Arc::new(TransportAntiDowngradePolicy::browser_strict());

    // 1. Caminho browser Onda 1: WebTransport (HTTP/3 + QUIC + TLS 1.3 com certhash Ed25519).
    // WebRTC permanece isolado no sidecar experimental `p2p/experimental/webrtc-bridge`
    // (`NOT_PRODUCTION_QUALIFIED`) e programado para a Onda 2 (transport_route.rs) até o
    // upstream `webrtc-dtls` migrar de `p256 0.13` / `crypto-bigint 0.5.5` (RUSTSEC-2026-0387).
    let wt_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        listen_tcp.clone(),
        server_key.clone(),
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        allowlist.clone(),
        P2pGuardPolicy::default(),
    )
    .with_insecure_no_kya_handshake()
    .with_webtransport_addr(Some("127.0.0.1:0".parse().unwrap()));

    let wt_health = OmniNodeHealthMonitor::new(&wt_server);
    let (wt_shutdown_tx, wt_shutdown_rx) = oneshot::channel();
    let (wt_info_tx, wt_info_rx) = oneshot::channel();

    let wt_srv = wt_server.clone();
    let wt_srv_health = wt_health.clone();
    let wt_server_task = tokio::spawn(async move {
        serve_libp2p_with_transport_handle(
            &wt_srv,
            async move {
                let _ = wt_shutdown_rx.await;
            },
            &wt_srv_health,
            None,
            Some(wt_info_tx),
        )
        .await
    });

    let bound_info = tokio::time::timeout(Duration::from_secs(10), wt_info_rx)
        .await
        .expect("timeout aguardando listener WebTransport do OmniNode")
        .expect("canal BoundTransportInfo fechado");
    let wt_addr = bound_info
        .webtransport_addr
        .expect("OmniNode deve expor socket UDP WebTransport na Onda 1");
    let wt_certhash = bound_info
        .certhash
        .expect("OmniNode deve expor certhash Ed25519 para WebTransport");
    let wt_multiaddr = bound_info
        .webtransport_multiaddr
        .expect("OmniNode deve expor multiaddr WebTransport com /certhash/...");

    let wt_route = policy
        .validate_dial_addr(&wt_multiaddr)
        .expect("multiaddr WebTransport Onda 1 deve ser aceito por P2TransportPolicy");
    assert_eq!(wt_route, TransportRoute::DirectWebTransport);
    let wt_record = policy
        .verify_nat_relay_mode(wt_route, &wt_multiaddr, NatReachability::Public, false)
        .expect("modo NAT/relay direto para WebTransport deve ser válido sem spoofing");
    assert_eq!(wt_record.route, TransportRoute::DirectWebTransport);
    assert_eq!(wt_record.mode, NatRelayMode::PublicDirect);

    let wt_resp = send_request_over_webtransport(
        client_peer_id,
        wt_addr,
        wt_certhash,
        &TransportAntiDowngradePolicy::strict(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect(
        "handshake e RPC via WebTransport (/quic-v1/webtransport/certhash/...) devem ter sucesso",
    );
    assert!(
        matches!(wt_resp, OmniNodeResponse::ChainStatus { chain_len: 0, .. }),
        "resposta RPC esperada via WebTransport: ChainStatus, obtido: {wt_resp:?}"
    );

    let snap = wt_server.route_telemetry_snapshot();
    assert!(snap.wave_status.wave1_webtransport_relay_v2_enabled);
    assert!(snap.wave_status.wave2_webrtc_stun_turn_dcutr_scheduled);

    let _ = wt_shutdown_tx.send(());
    wt_server_task
        .await
        .expect("task do servidor WebTransport")
        .expect("encerramento limpo do OmniNode WebTransport");

    // 2. Também valida conectividade direta QUIC v1 no swarm unificado (Onda 1).
    let listen_quic: Multiaddr = "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap();
    let quic_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        listen_tcp,
        server_key,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        allowlist,
        P2pGuardPolicy::default(),
    )
    .with_insecure_no_kya_handshake();

    let health = OmniNodeHealthMonitor::new(&quic_server);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let records = Arc::new(RwLock::new(Vec::<ExplicitNatRelayRecord>::new()));

    let srv = quic_server.clone();
    let srv_health = health.clone();
    let srv_records = Arc::clone(&records);
    let srv_policy = Arc::clone(&policy);
    let server_task = tokio::spawn(async move {
        serve_libp2p_multiaddr_with_health_and_shutdown(
            &srv,
            vec![listen_quic],
            srv_policy,
            Some(srv_records),
            async move {
                let _ = shutdown_rx.await;
            },
            &srv_health,
            Some(bound_tx),
        )
        .await
    });

    let (server_peer_id, bound_addrs) = tokio::time::timeout(Duration::from_secs(10), bound_rx)
        .await
        .expect("timeout aguardando listeners do OmniNode")
        .expect("canal de listeners fechado");

    let quic_addr = bound_addrs
        .iter()
        .find(|addr| addr.iter().any(|p| matches!(p, Protocol::QuicV1)))
        .cloned()
        .expect("OmniNode deve expor endereço QUIC v1");
    let quic_resp = send_request(
        &client_key,
        server_peer_id,
        with_p2p_suffix(quic_addr, server_peer_id),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("RPC via QUIC v1 deve ter sucesso no swarm unificado");
    assert!(matches!(
        quic_resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    // 3. Valida fronteira IPC fail-closed para o sidecar experimental WebRTC (NOT_PRODUCTION_QUALIFIED).
    let webrtc_sidecar = DisabledWebRtcBridgeSidecar;
    assert_eq!(
        webrtc_sidecar.qualification(),
        WebRtcBridgeQualification::NotProductionQualified
    );
    assert_eq!(
        webrtc_sidecar.qualification().as_str(),
        WEBRTC_BRIDGE_QUALIFICATION_STATUS
    );
    let sample_webrtc_addr: Multiaddr = format!(
        "/ip4/127.0.0.1/udp/4002/webrtc-direct/certhash/uEiCrq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw/p2p/{server_peer_id}"
    )
    .parse()
    .expect("multiaddr WebRTC de contrato válido");
    assert_eq!(
        webrtc_sidecar
            .validate_webrtc_dial(&sample_webrtc_addr, policy.as_ref())
            .expect("política deve continuar reconhecendo Multiaddr DirectWebRtc"),
        TransportRoute::DirectWebRtc
    );
    assert!(matches!(
        webrtc_sidecar.forward_cbor_rpc(WebRtcBridgeForwardRequest {
            remote_peer_id: server_peer_id.to_string(),
            remote_multiaddr: sample_webrtc_addr.to_string(),
            payload_cbor: vec![0xa0],
        }),
        Err(WebRtcBridgeError::SidecarUnavailable { .. })
    ));

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("task do servidor")
        .expect("encerramento limpo do OmniNode");
}

#[tokio::test]
async fn enforces_circuit_relay_v2_auth_and_rejects_silent_downgrade() {
    let relay_key = Libp2pKeypair::generate_ed25519();
    let target_key = Libp2pKeypair::generate_ed25519();
    let client_key = Libp2pKeypair::generate_ed25519();

    let relay_peer_id = relay_key.public().to_peer_id();
    let target_peer_id = target_key.public().to_peer_id();
    let client_peer_id = client_key.public().to_peer_id();

    let guard_policy = P2pGuardPolicy {
        max_established_incoming: 16,
        max_established_total: 32,
        max_established_per_peer: 4,
        ..P2pGuardPolicy::default()
    };
    let relay_cfg = relay_server_config_from_guard(&guard_policy);
    assert_eq!(relay_cfg.max_reservations, 16);
    assert_eq!(relay_cfg.max_reservations_per_peer, 4);
    assert_eq!(relay_cfg.max_circuits, 32);
    assert_eq!(relay_cfg.max_circuits_per_peer, 4);

    let policy: Arc<dyn P2TransportPolicy> =
        Arc::new(TransportAntiDowngradePolicy::browser_strict());

    // Topologia real 3 nós: Relay OmniNode -> Target OmniNode reservado -> Client Peer via Circuit Relay v2.
    let relay_allowlist = Arc::new(PeerAllowlist::new([target_peer_id, client_peer_id]));
    let relay_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        relay_key,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        relay_allowlist,
        guard_policy.clone(),
    )
    .with_insecure_no_kya_handshake();
    let relay_health = OmniNodeHealthMonitor::new(&relay_server);
    let (relay_shutdown_tx, relay_shutdown_rx) = oneshot::channel();
    let (relay_bound_tx, relay_bound_rx) = oneshot::channel();

    let relay_srv_clone = relay_server.clone();
    let relay_health_clone = relay_health.clone();
    let relay_policy_clone = Arc::clone(&policy);
    let relay_task = tokio::spawn(async move {
        serve_libp2p_multiaddr_with_health_and_shutdown(
            &relay_srv_clone,
            Vec::new(),
            relay_policy_clone,
            None,
            async move {
                let _ = relay_shutdown_rx.await;
            },
            &relay_health_clone,
            Some(relay_bound_tx),
        )
        .await
    });

    let (bound_relay_peer, relay_addrs) =
        tokio::time::timeout(Duration::from_secs(10), relay_bound_rx)
            .await
            .expect("timeout aguardando Relay OmniNode")
            .expect("canal do relay fechado");
    assert_eq!(bound_relay_peer, relay_peer_id);
    let relay_tcp_addr = relay_addrs
        .into_iter()
        .next()
        .expect("endereço TCP do relay");

    let mut circuit_listen_addr = relay_tcp_addr.clone();
    circuit_listen_addr.push(Protocol::P2p(relay_peer_id));
    circuit_listen_addr.push(Protocol::P2pCircuit);

    let target_allowlist = Arc::new(PeerAllowlist::new([relay_peer_id, client_peer_id]));
    let target_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        target_key,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        target_allowlist,
        guard_policy,
    )
    .with_insecure_no_kya_handshake();
    let target_health = OmniNodeHealthMonitor::new(&target_server);
    let (target_shutdown_tx, target_shutdown_rx) = oneshot::channel();
    let (target_bound_tx, target_bound_rx) = oneshot::channel();

    let target_srv_clone = target_server.clone();
    let target_health_clone = target_health.clone();
    let target_policy_clone = Arc::clone(&policy);
    let target_task = tokio::spawn(async move {
        serve_libp2p_multiaddr_with_health_and_shutdown(
            &target_srv_clone,
            vec![circuit_listen_addr],
            target_policy_clone,
            None,
            async move {
                let _ = target_shutdown_rx.await;
            },
            &target_health_clone,
            Some(target_bound_tx),
        )
        .await
    });

    let (bound_target_peer, target_addrs) =
        tokio::time::timeout(Duration::from_secs(10), target_bound_rx)
            .await
            .expect("timeout aguardando reserva Circuit Relay v2 do Target OmniNode")
            .expect("canal do target fechado");
    assert_eq!(bound_target_peer, target_peer_id);
    assert!(
        target_addrs
            .iter()
            .any(|addr| addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))),
        "Target OmniNode deve anunciar endereço reservado via /p2p-circuit, obtido: {target_addrs:?}"
    );

    let mut relayed_dial_addr = relay_tcp_addr;
    relayed_dial_addr.push(Protocol::P2p(relay_peer_id));
    relayed_dial_addr.push(Protocol::P2pCircuit);
    relayed_dial_addr.push(Protocol::P2p(target_peer_id));

    let (resp, record) = send_request_with_browser_policy(
        &client_key,
        target_peer_id,
        relayed_dial_addr,
        &OmniNodeRequest::ChainStatus,
        policy.as_ref(),
        NatReachability::Private,
    )
    .await
    .expect("RPC autenticado via Circuit Relay v2 deve concluir com sucesso");

    assert!(matches!(
        resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));
    assert_eq!(record.route, TransportRoute::RelayedCircuitV2);
    assert_eq!(
        record.mode,
        NatRelayMode::PrivateRelayed {
            relay_peer: relay_peer_id.to_string(),
        }
    );

    let _ = target_shutdown_tx.send(());
    let _ = relay_shutdown_tx.send(());
    target_task
        .await
        .expect("task target")
        .expect("encerramento target");
    relay_task
        .await
        .expect("task relay")
        .expect("encerramento relay");
}

#[tokio::test]
async fn records_explicit_nat_relay_mode_without_spoofing() {
    let relay_key = Libp2pKeypair::generate_ed25519();
    let target_key = Libp2pKeypair::generate_ed25519();
    let client_key = Libp2pKeypair::generate_ed25519();

    let relay_peer_id = relay_key.public().to_peer_id();
    let target_peer_id = target_key.public().to_peer_id();
    let client_peer_id = client_key.public().to_peer_id();

    let policy: Arc<dyn P2TransportPolicy> =
        Arc::new(TransportAntiDowngradePolicy::browser_strict());

    let relay_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        relay_key,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        Arc::new(PeerAllowlist::new([target_peer_id, client_peer_id])),
        P2pGuardPolicy::default(),
    )
    .with_insecure_no_kya_handshake();
    let relay_health = OmniNodeHealthMonitor::new(&relay_server);
    let (relay_shutdown_tx, relay_shutdown_rx) = oneshot::channel();
    let (relay_bound_tx, relay_bound_rx) = oneshot::channel();
    let relay_srv_clone = relay_server.clone();
    let relay_health_clone = relay_health.clone();
    let relay_policy_clone = Arc::clone(&policy);
    let relay_task = tokio::spawn(async move {
        serve_libp2p_multiaddr_with_health_and_shutdown(
            &relay_srv_clone,
            Vec::new(),
            relay_policy_clone,
            None,
            async move {
                let _ = relay_shutdown_rx.await;
            },
            &relay_health_clone,
            Some(relay_bound_tx),
        )
        .await
    });

    let (_, relay_addrs) = tokio::time::timeout(Duration::from_secs(10), relay_bound_rx)
        .await
        .expect("timeout relay")
        .expect("canal relay");
    let relay_tcp_addr = relay_addrs.into_iter().next().unwrap();

    let mut circuit_listen_addr = relay_tcp_addr.clone();
    circuit_listen_addr.push(Protocol::P2p(relay_peer_id));
    circuit_listen_addr.push(Protocol::P2pCircuit);

    let target_records = Arc::new(RwLock::new(Vec::<ExplicitNatRelayRecord>::new()));
    let target_server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        target_key,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        Arc::new(PeerAllowlist::new([relay_peer_id, client_peer_id])),
        P2pGuardPolicy::default(),
    )
    .with_insecure_no_kya_handshake();
    let target_health = OmniNodeHealthMonitor::new(&target_server);
    let (target_shutdown_tx, target_shutdown_rx) = oneshot::channel();
    let (target_bound_tx, target_bound_rx) = oneshot::channel();
    let target_srv_clone = target_server.clone();
    let target_health_clone = target_health.clone();
    let target_policy_clone = Arc::clone(&policy);
    let target_records_clone = Arc::clone(&target_records);
    let target_task = tokio::spawn(async move {
        serve_libp2p_multiaddr_with_health_and_shutdown(
            &target_srv_clone,
            vec![circuit_listen_addr],
            target_policy_clone,
            Some(target_records_clone),
            async move {
                let _ = target_shutdown_rx.await;
            },
            &target_health_clone,
            Some(target_bound_tx),
        )
        .await
    });

    let _ = tokio::time::timeout(Duration::from_secs(10), target_bound_rx)
        .await
        .expect("timeout target")
        .expect("canal target");

    let mut relayed_dial_addr = relay_tcp_addr;
    relayed_dial_addr.push(Protocol::P2p(relay_peer_id));
    relayed_dial_addr.push(Protocol::P2pCircuit);
    relayed_dial_addr.push(Protocol::P2p(target_peer_id));

    let (_resp, client_record) = send_request_with_browser_policy(
        &client_key,
        target_peer_id,
        relayed_dial_addr.clone(),
        &OmniNodeRequest::ChainStatus,
        policy.as_ref(),
        NatReachability::Private,
    )
    .await
    .expect("conexão via Circuit Relay v2 deve registrar modo NAT/relay explícito");

    assert_eq!(client_record.route, TransportRoute::RelayedCircuitV2);
    assert_eq!(
        client_record.mode,
        NatRelayMode::PrivateRelayed {
            relay_peer: relay_peer_id.to_string(),
        }
    );
    assert_eq!(client_record.relay_peer, Some(relay_peer_id.to_string()));

    // O servidor alvo também deve ter registrado explicitamente a conexão relayed sem spoofing.
    let recorded = target_records.read().unwrap().clone();
    assert!(
        recorded.iter().any(|rec| {
            rec.route == TransportRoute::RelayedCircuitV2
                && rec.mode
                    == NatRelayMode::PrivateRelayed {
                        relay_peer: relay_peer_id.to_string(),
                    }
        }),
        "Target OmniNode deve registrar NatRelayMode::PrivateRelayed sem spoofing, obtido: {recorded:?}"
    );

    // Tentativas de spoofing: alegar DirectWebTransport ou DirectWebRtc para endereço relayed falha fechado.
    assert!(matches!(
        policy.verify_nat_relay_mode(
            TransportRoute::DirectWebTransport,
            &relayed_dial_addr,
            NatReachability::Private,
            false,
        ),
        Err(TransportSecurityError::NatRelaySpoofingRejected { .. })
    ));
    assert!(matches!(
        policy.verify_nat_relay_mode(
            TransportRoute::DirectWebRtc,
            &relayed_dial_addr,
            NatReachability::Public,
            false,
        ),
        Err(TransportSecurityError::NatRelaySpoofingRejected { .. })
    ));

    let _ = target_shutdown_tx.send(());
    let _ = relay_shutdown_tx.send(());
    target_task
        .await
        .expect("task target")
        .expect("encerramento target");
    relay_task
        .await
        .expect("task relay")
        .expect("encerramento relay");
}
