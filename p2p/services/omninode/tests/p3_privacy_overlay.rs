//! Testes de integração canônicos do plano P3 (`arkhe-p2p-core::privacy_overlay` -> `omninode`)
//! em Domínio B (`I-06`, `P2P-AC13..AC15`).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_core::privacy_overlay::{
    GatewayHealthStatus, OverlayGatewayHealthProbe, PrivacyMode as CorePrivacyMode,
    PrivacyOverlayEnforcer as CorePrivacyOverlayEnforcer, PrivacyOverlayError, TorGatewayConfig,
    WireGuardGatewayConfig,
};
use arkhe_p2p_guard::{PeerAdmissionPolicy, StakeAdmissionConfig};
use libp2p_identity::Keypair;
use omninode_service::admission::ReputationStakeAdmissionPolicy;
use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::libp2p_transport::{
    send_request_with_privacy_policy, serve_libp2p_with_transport_handle, BoundTransportInfo,
};
use omninode_service::privacy_overlay::{
    spawn_overlay_watchdog, OverlayError, OverlayProbe, OverlayTarget, PrivacyMode,
    PrivacyOverlayEnforcer, PrivacyOverlayPolicy, SidecarOverlayHealth, SidecarOverlayProbe,
};
use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::Multiaddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct AllowAllAdmissionPolicy;

impl PeerAdmissionPolicy for AllowAllAdmissionPolicy {
    fn check_peer(
        &self,
        _peer_id: &libp2p_identity::PeerId,
    ) -> Result<(), arkhe_p2p_guard::PeerAdmissionError> {
        Ok(())
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema válido")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-privacy-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

fn write_fake_wg_interface(sys_net_root: &Path, iface: &str, operstate: &str, flags: &str) {
    let dir = sys_net_root.join(iface);
    std::fs::create_dir_all(&dir).expect("criar diretório de interface falsa");
    std::fs::write(dir.join("operstate"), format!("{operstate}\n")).expect("gravar operstate");
    std::fs::write(dir.join("flags"), format!("{flags}\n")).expect("gravar flags");
}

async fn reserve_unreachable_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reservar porta loopback efêmera");
    let addr = listener.local_addr().expect("ler endereço local");
    drop(listener);
    addr
}

async fn spawn_clearnet_canary_listener() -> (
    Multiaddr,
    Arc<AtomicUsize>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("iniciar listener clearnet canário");
    let addr = listener.local_addr().expect("endereço do canário");
    let multiaddr: Multiaddr = format!("/ip4/{}/tcp/{}", addr.ip(), addr.port())
        .parse()
        .expect("Multiaddr válido");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = Arc::clone(&accepted);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    if res.is_ok() {
                        accepted_clone.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });

    (multiaddr, accepted, stop_tx, handle)
}

async fn spawn_mock_tor_socks5_sidecar(
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("iniciar sidecar SOCKS5 simulado");
    let addr = listener.local_addr().expect("endereço do sidecar SOCKS5");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                Ok((mut socket, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let mut greeting = [0u8; 3];
                        if socket.read_exact(&mut greeting).await.is_ok()
                            && greeting == [0x05, 0x01, 0x00]
                        {
                            let _ = socket.write_all(&[0x05, 0x00]).await;
                        }
                    });
                }
            }
        }
    });

    (addr, stop_tx, handle)
}

async fn get_http_json(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("conectar ao servidor de saúde");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
    (status, json)
}

#[tokio::test]
async fn neg_omninode_uses_core_enforcer_and_blocks_clearnet_fallback() {
    // 1. Garantia em tempo de compilação: PrivacyMode e PrivacyOverlayEnforcer no omninode
    //    são exatamente os tipos canônicos de arkhe-p2p-core (zero enum duplicado).
    let canonical_mode: CorePrivacyMode = PrivacyMode::TorOnion;
    assert_eq!(canonical_mode, PrivacyMode::TorOnion);
    struct DummyCoreProbe;
    impl OverlayGatewayHealthProbe for DummyCoreProbe {
        fn probe_tor(
            &self,
            _cfg: &TorGatewayConfig,
        ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
            unreachable!("probe dummy apenas para verificação de TypeId")
        }

        fn probe_wireguard(
            &self,
            _cfg: &WireGuardGatewayConfig,
        ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
            unreachable!("probe dummy apenas para verificação de TypeId")
        }
    }
    assert_eq!(
        std::any::TypeId::of::<PrivacyOverlayEnforcer<DummyCoreProbe>>(),
        std::any::TypeId::of::<CorePrivacyOverlayEnforcer<DummyCoreProbe>>()
    );

    // 2. Fallback clearnet é bloqueado fail-closed pelo PrivacyOverlayEnforcer do core em todos
    //    os modos restritos.
    for mode in [
        PrivacyMode::TorOnion,
        PrivacyMode::WireGuard,
        PrivacyMode::TorOverWireGuard,
    ] {
        let mut invalid = match mode {
            PrivacyMode::TorOnion => {
                PrivacyOverlayPolicy::tor_only("127.0.0.1:9050".parse().unwrap())
            }
            PrivacyMode::WireGuard => PrivacyOverlayPolicy::wireguard_only("wg0"),
            PrivacyMode::TorOverWireGuard => {
                PrivacyOverlayPolicy::tor_over_wireguard("127.0.0.1:9050".parse().unwrap(), "wg0")
            }
            PrivacyMode::Standard => unreachable!(),
        };
        invalid.allow_clearnet_fallback = true;
        assert_eq!(
            invalid.validate(),
            Err(OverlayError::ClearnetFallbackForbidden { mode })
        );
    }

    // 3. Mesmo com saúde simulada degradada, ensure_dial_permitted consulta o enforcer do core
    //    e bloqueia qualquer destino clearnet público sem fallback.
    let policy = PrivacyOverlayPolicy::tor_only("127.0.0.1:9050".parse().unwrap());
    let healthy = SidecarOverlayHealth {
        mode: PrivacyMode::TorOnion,
        tor_reachable: Some(true),
        wireguard_up: None,
        clearnet_blocked: true,
    };
    let clearnet_addr: Multiaddr = "/ip4/93.184.216.34/tcp/9001".parse().unwrap();
    let err = policy
        .ensure_dial_permitted(&clearnet_addr, &healthy)
        .expect_err("enforcer do core deve bloquear discagem clearnet em TorOnion");
    assert!(matches!(err, OverlayError::ClearnetDialBlocked { .. }));

    // 4. Em runtime real com sidecar Tor fora do ar, nenhuma conexão chega ao canário clearnet.
    let (canary_addr, accepted_connections, stop_tx, canary_handle) =
        spawn_clearnet_canary_listener().await;
    let dead_tor_addr = reserve_unreachable_loopback_addr().await;
    let dead_policy = PrivacyOverlayPolicy::tor_only(dead_tor_addr)
        .with_probe_timeout(Duration::from_millis(250));
    let probe = SidecarOverlayProbe::new();
    let client_kp = Keypair::generate_ed25519();
    let remote_peer = Keypair::generate_ed25519().public().to_peer_id();

    let dial_err = send_request_with_privacy_policy(
        &client_kp,
        remote_peer,
        canary_addr,
        &OmniNodeRequest::ChainStatus,
        &dead_policy,
        &probe,
    )
    .await
    .expect_err("discagem deve falhar fechado quando o sidecar Tor está inacessível");
    assert_eq!(dial_err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        0,
        "nenhuma conexão clearnet de fallback pode ser aberta quando o sidecar Tor falha"
    );

    let _ = stop_tx.send(());
    let _ = canary_handle.await;
}

#[tokio::test]
async fn fails_closed_when_wg_interface_absent() {
    let (canary_addr, accepted_connections, stop_tx, canary_handle) =
        spawn_clearnet_canary_listener().await;
    let empty_sys_net = unique_temp_dir("wg-absent");

    let policy =
        PrivacyOverlayPolicy::wireguard_only("wg0").with_probe_timeout(Duration::from_millis(250));
    let probe = SidecarOverlayProbe::with_sys_net_root(&empty_sys_net);
    let client_kp = Keypair::generate_ed25519();
    let remote_peer = Keypair::generate_ed25519().public().to_peer_id();

    let probe_err = probe
        .probe(&policy)
        .await
        .expect_err("sonda deve falhar fechado quando interface wg0 está ausente");
    assert_eq!(
        probe_err,
        OverlayError::WireGuardInterfaceAbsent {
            interface: "wg0".to_string(),
        }
    );

    let dial_err = send_request_with_privacy_policy(
        &client_kp,
        remote_peer,
        canary_addr,
        &OmniNodeRequest::ChainStatus,
        &policy,
        &probe,
    )
    .await
    .expect_err("discagem deve falhar fechado quando interface wg0 está ausente");

    assert_eq!(dial_err.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        dial_err.to_string().contains("wg0"),
        "mensagem de erro deve identificar a interface wg0 ausente, obtido: {dial_err}"
    );
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        0,
        "nenhuma conexão clearnet de fallback pode ser aberta quando wg0 está ausente"
    );

    let _ = stop_tx.send(());
    let _ = canary_handle.await;
    let _ = std::fs::remove_dir_all(&empty_sys_net);
}

#[tokio::test]
async fn blocks_dial_and_marks_readyz_503_when_tor_sidecar_crashes_mid_flight() {
    let sys_net = unique_temp_dir("tor-crash");
    write_fake_wg_interface(&sys_net, "wg0", "unknown", "0x10d1");

    let (tor_addr, tor_stop_tx, tor_handle) = spawn_mock_tor_socks5_sidecar().await;
    let policy =
        PrivacyOverlayPolicy::tor_only(tor_addr).with_probe_timeout(Duration::from_millis(300));
    let probe = Arc::new(SidecarOverlayProbe::with_sys_net_root(&sys_net));

    // 1. Com o sidecar Tor saudável, a sonda aprova e /readyz responde 200.
    let health_ok = probe
        .probe(&policy)
        .await
        .expect("sonda deve aprovar com sidecar Tor saudável");
    assert!(health_ok.is_healthy());
    assert_eq!(health_ok.tor_reachable, Some(true));
    assert_eq!(health_ok.wireguard_up, None);
    assert!(health_ok.clearnet_blocked);

    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        Arc::new(AllowAllAdmissionPolicy),
    );
    let admission_policy = Arc::new(ReputationStakeAdmissionPolicy::empty(
        StakeAdmissionConfig::default(),
    ));
    let monitor = OmniNodeHealthMonitor::with_admission_and_privacy_overlay(
        &server,
        admission_policy,
        false,
        policy.clone(),
        probe.clone(),
    );
    monitor.set_listener_ready(true);
    monitor.beat();

    let (health_addr, health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .unwrap();

    let (status, body) = get_http_json(health_addr, "/readyz").await;
    assert_eq!(
        status, 200,
        "readyz esperado 200 com sidecars ativos: {body}"
    );
    assert_eq!(body["components"]["privacy_overlay"], "ready");

    // 2. Simula queda abrupta do sidecar Tor em execução.
    let _ = tor_stop_tx.send(());
    let _ = tor_handle.await;

    let (status_after, body_after) = get_http_json(health_addr, "/readyz").await;
    assert_eq!(
        status_after, 503,
        "readyz deve transicionar imediatamente para 503 após queda do sidecar Tor: {body_after}"
    );
    assert_eq!(body_after["ready"], false);
    assert_eq!(body_after["components"]["privacy_overlay"], "unavailable");

    // 3. Qualquer tentativa de discagem subsequente falha fechado sem tocar em clearnet.
    let (canary_addr, accepted_connections, canary_stop_tx, canary_handle) =
        spawn_clearnet_canary_listener().await;
    let client_kp = Keypair::generate_ed25519();
    let remote_peer = Keypair::generate_ed25519().public().to_peer_id();
    let dial_err = send_request_with_privacy_policy(
        &client_kp,
        remote_peer,
        canary_addr,
        &OmniNodeRequest::ChainStatus,
        &policy,
        probe.as_ref(),
    )
    .await
    .expect_err("discagem deve ser bloqueada após queda do sidecar Tor");
    assert_eq!(dial_err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(accepted_connections.load(Ordering::SeqCst), 0);

    let _ = canary_stop_tx.send(());
    let _ = canary_handle.await;
    health_handle.abort();
    let _ = std::fs::remove_dir_all(&sys_net);
}

#[tokio::test]
async fn blocks_clearnet_target_even_when_tor_sidecar_is_reachable() {
    let (tor_addr, tor_stop_tx, tor_handle) = spawn_mock_tor_socks5_sidecar().await;
    let policy =
        PrivacyOverlayPolicy::tor_only(tor_addr).with_probe_timeout(Duration::from_millis(300));
    let probe = SidecarOverlayProbe::new();
    let client_kp = Keypair::generate_ed25519();
    let remote_peer = Keypair::generate_ed25519().public().to_peer_id();

    let public_clearnet_addr: Multiaddr = "/ip4/93.184.216.34/tcp/9001"
        .parse()
        .expect("Multiaddr público válido");

    let err = send_request_with_privacy_policy(
        &client_kp,
        remote_peer,
        public_clearnet_addr,
        &OmniNodeRequest::ChainStatus,
        &policy,
        &probe,
    )
    .await
    .expect_err("discagem clearnet direta deve ser bloqueada mesmo com Tor saudável");

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        err.to_string().contains("discagem clearnet bloqueada"),
        "erro deve sinalizar bloqueio explícito de clearnet, obtido: {err}"
    );

    let _ = tor_stop_tx.send(());
    let _ = tor_handle.await;
}

#[tokio::test]
async fn allows_wireguard_dial_when_interface_up_and_rejects_non_loopback_sidecar() {
    // 1. Sidecar Tor em endereço não-loopback deve falhar fechado.
    let non_loopback = PrivacyOverlayPolicy::tor_only("192.0.2.10:9050".parse().unwrap());
    assert!(matches!(
        non_loopback.validate(),
        Err(OverlayError::NonLoopbackSidecar { .. })
    ));

    // 2. Com wg0 ativa (operstate="unknown" + IFF_UP), discagem no overlay WireGuard funciona.
    let sys_net = unique_temp_dir("wg-up");
    write_fake_wg_interface(&sys_net, "wg0", "unknown", "0x10d1");
    let probe = SidecarOverlayProbe::with_sys_net_root(&sys_net);
    let policy =
        PrivacyOverlayPolicy::wireguard_only("wg0").with_probe_timeout(Duration::from_millis(300));

    let server_kp = Keypair::generate_ed25519();
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        server_kp,
        Arc::new(AllowAllAdmissionPolicy),
    )
    .with_insecure_no_kya_handshake();
    let monitor = OmniNodeHealthMonitor::new(&server);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let server_task = tokio::spawn({
        let server = server.clone();
        let monitor = monitor.clone();
        async move {
            server
                .serve_until_with_health_and_addr(shutdown_rx, &monitor, Some(bound_tx))
                .await
        }
    });

    let (peer_id, bound_addr) = bound_rx.await.expect("servidor OmniNode vinculado");
    let client_kp = Keypair::generate_ed25519();

    let resp = send_request_with_privacy_policy(
        &client_kp,
        peer_id,
        bound_addr.clone(),
        &OmniNodeRequest::ChainStatus,
        &policy,
        &probe,
    )
    .await
    .expect("discagem deve ser permitida quando interface wg0 está ativa");
    assert!(matches!(resp, OmniNodeResponse::ChainStatus { .. }));

    // 3. Se wg0 cair (operstate="down"), a próxima discagem falha fechado imediatamente.
    write_fake_wg_interface(&sys_net, "wg0", "down", "0x1000");
    let err_down = send_request_with_privacy_policy(
        &client_kp,
        peer_id,
        bound_addr,
        &OmniNodeRequest::ChainStatus,
        &policy,
        &probe,
    )
    .await
    .expect_err("discagem deve falhar fechado quando interface wg0 cai para down");
    assert_eq!(err_down.kind(), io::ErrorKind::ConnectionRefused);
    assert!(err_down.to_string().contains("não está ativa"));

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&sys_net);
}

#[tokio::test]
async fn runtime_swarm_blocks_clearnet_dial_when_tor_sidecar_drops_after_boot() {
    let (tor_addr, tor_stop_tx, tor_handle) = spawn_mock_tor_socks5_sidecar().await;
    let policy =
        PrivacyOverlayPolicy::tor_only(tor_addr).with_probe_timeout(Duration::from_millis(250));
    let probe = Arc::new(SidecarOverlayProbe::new());

    // 1. Acopla política TorOnion + sonda diretamente ao OmniNodeServer.
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        Arc::new(AllowAllAdmissionPolicy),
    )
    .with_privacy_overlay(policy.clone(), probe.clone());
    assert_eq!(server.privacy_overlay_policy().mode, PrivacyMode::TorOnion);

    // O monitor de saúde herda automaticamente a política/sonda acoplada ao OmniNodeServer.
    let monitor = OmniNodeHealthMonitor::with_heartbeat_max_age(&server, Duration::from_millis(90));
    let (health_addr, health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .expect("iniciar servidor de saúde em loopback");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (bound_info_tx, bound_info_rx) = oneshot::channel::<BoundTransportInfo>();
    let swarm_task = tokio::spawn({
        let server = server.clone();
        let monitor = monitor.clone();
        async move {
            serve_libp2p_with_transport_handle(
                &server,
                async move {
                    let _ = shutdown_rx.await;
                },
                &monitor,
                None,
                Some(bound_info_tx),
            )
            .await
        }
    });

    let bound_info = bound_info_rx
        .await
        .expect("swarm runtime do OmniNode deve inicializar com sidecar Tor saudável");

    // 2. Com sidecar Tor ativo após o boot, /readyz reporta 200 e discagem clearnet pública já é bloqueada.
    let (status_boot, body_boot) = get_http_json(health_addr, "/readyz").await;
    assert_eq!(
        status_boot, 200,
        "readyz esperado 200 com sidecar Tor saudável: {body_boot}"
    );
    assert_eq!(body_boot["components"]["privacy_overlay"], "ready");

    let remote_peer = Keypair::generate_ed25519().public().to_peer_id();
    let public_clearnet_addr: Multiaddr = "/ip4/93.184.216.34/tcp/9001"
        .parse()
        .expect("Multiaddr público válido");
    let clearnet_err = bound_info
        .dial_peer(remote_peer, public_clearnet_addr)
        .await
        .expect_err("swarm runtime deve bloquear discagem clearnet pública mesmo com Tor ativo");
    assert_eq!(clearnet_err.kind(), io::ErrorKind::PermissionDenied);

    // 3. Simula queda do sidecar Tor após o boot bem-sucedido.
    let (canary_addr, accepted_connections, canary_stop_tx, canary_handle) =
        spawn_clearnet_canary_listener().await;
    let _ = tor_stop_tx.send(());
    let _ = tor_handle.await;

    // Aguarda pelo menos um ciclo da revalidação periódica em serve_libp2p_core.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (status_after, body_after) = get_http_json(health_addr, "/readyz").await;
    assert_eq!(
        status_after, 503,
        "readyz deve transicionar para 503 após queda do sidecar Tor em runtime: {body_after}"
    );
    assert_eq!(body_after["ready"], false);
    assert_eq!(body_after["components"]["privacy_overlay"], "unavailable");

    // 4. Discagem de saída no swarm runtime falha fechado sem abrir nenhuma conexão clearnet.
    let swarm_dial_err = bound_info
        .dial_peer(remote_peer, canary_addr.clone())
        .await
        .expect_err("swarm runtime deve bloquear discagem de saída após queda do sidecar Tor");
    assert_eq!(swarm_dial_err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        0,
        "nenhuma conexão clearnet de fallback pode atingir o canário após queda do sidecar Tor"
    );

    // 5. Discagem de saída RPC pelo caminho do daemon (OmniNodeServer::send_outbound_request)
    //    também falha fechado sem tocar no canário clearnet.
    let rpc_dial_err = server
        .send_outbound_request(remote_peer, canary_addr, &OmniNodeRequest::ChainStatus)
        .await
        .expect_err(
            "send_outbound_request deve falhar fechado quando o sidecar Tor cai após o boot",
        );
    assert_eq!(rpc_dial_err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        0,
        "send_outbound_request não pode fazer fallback clearnet quando o sidecar Tor está fora do ar"
    );

    let _ = shutdown_tx.send(());
    swarm_task
        .await
        .expect("join do swarm runtime")
        .expect("encerramento limpo do swarm");
    let _ = canary_stop_tx.send(());
    let _ = canary_handle.await;
    health_handle.abort();
}

fn extract_k8s_omninode_env(deployment_yaml: &str) -> HashMap<String, String> {
    let mut env_vars = HashMap::new();
    let mut current_name: Option<String> = None;

    for line in deployment_yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            let name = rest
                .split('#')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if name.starts_with("OMNINODE_") {
                current_name = Some(name.to_string());
            } else {
                current_name = None;
            }
        } else if let Some(rest) = trimmed.strip_prefix("value:") {
            if let Some(name) = current_name.take() {
                let value = rest
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                env_vars.insert(name, value);
            }
        } else if trimmed.starts_with("valueFrom:") {
            current_name = None;
        }
    }

    env_vars
}

fn extract_systemd_omninode_env(service_unit: &str) -> HashMap<String, String> {
    let mut env_vars = HashMap::new();
    for line in service_unit.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Environment=") {
            if let Some((key, val)) = rest.split_once('=') {
                let key = key.trim();
                if key.starts_with("OMNINODE_") {
                    let value = val.trim().trim_matches('"').trim_matches('\'').to_string();
                    env_vars.insert(key.to_string(), value);
                }
            }
        }
    }
    env_vars
}

#[test]
fn domain_b_manifests_enforce_default_deny_and_no_clearnet_fallback() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ops/domain-b/omninode-privacy-overlay");
    assert!(
        manifest_dir.is_dir(),
        "diretório de manifestos de Domínio B deve existir em {}",
        manifest_dir.display()
    );

    // Valor desconhecido no enum canônico deve ser rejeitado fail-closed,
    // enquanto tor_over_wireguard é suportado explicitamente por PrivacyMode::from_str.
    assert!(
        PrivacyMode::from_str("unknown_privacy_mode").is_err(),
        "modo inexistente não pertence ao enum PrivacyMode e deve falhar em PrivacyMode::from_str"
    );
    assert_eq!(
        PrivacyMode::from_str("tor_over_wireguard")
            .expect("tor_over_wireguard deve ser aceito por PrivacyMode::from_str"),
        PrivacyMode::TorOverWireGuard
    );

    let deployment = std::fs::read_to_string(manifest_dir.join("k8s/deployment.yaml"))
        .expect("ler k8s/deployment.yaml");
    assert!(deployment.contains("arkhe.io/domain: domain-b"));
    assert!(deployment.contains("hostNetwork: false"));
    assert!(deployment.contains("name: omninode"));
    assert!(deployment.contains("name: tor"));
    assert!(deployment.contains("name: wireguard"));

    // Extrai as variáveis OMNINODE_* reais do Deployment e valida o boot via PrivacyMode + PrivacyOverlayPolicy.
    let k8s_env = extract_k8s_omninode_env(&deployment);
    let k8s_mode_raw = k8s_env
        .get("OMNINODE_PRIVACY_MODE")
        .expect("k8s/deployment.yaml deve declarar OMNINODE_PRIVACY_MODE");
    let k8s_mode = PrivacyMode::from_str(k8s_mode_raw).unwrap_or_else(|err| {
        panic!("OMNINODE_PRIVACY_MODE inválido em k8s/deployment.yaml ('{k8s_mode_raw}'): {err}")
    });
    assert_eq!(
        k8s_mode,
        PrivacyMode::TorOnion,
        "k8s/deployment.yaml deve alinhar OMNINODE_PRIVACY_MODE a PrivacyMode::TorOnion"
    );
    assert!(k8s_mode.requires_tor());
    assert!(!k8s_mode.allows_direct_clearnet());
    assert_eq!(
        k8s_env
            .get("OMNINODE_ALLOW_CLEARNET_FALLBACK")
            .map(String::as_str),
        Some("false")
    );
    let k8s_policy = PrivacyOverlayPolicy::from_env_with_lookup(|key| {
        k8s_env
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    })
    .expect("boot com variáveis exatas de k8s/deployment.yaml deve validar sem erro de parser");
    assert_eq!(k8s_policy.mode, PrivacyMode::TorOnion);
    assert_eq!(
        k8s_policy.tor_socks_addr,
        Some("127.0.0.1:9050".parse().unwrap())
    );
    assert_eq!(k8s_policy.wireguard_interface, None);
    assert!(!k8s_policy.allow_clearnet_fallback);
    k8s_policy
        .validate()
        .expect("política carregada de k8s/deployment.yaml deve passar validate()");

    // Confirma também que o perfil dual-gateway tor_over_wireguard com as mesmas variáveis de manifesto
    // carrega e valida em modo fail-closed.
    let mut tor_over_wg_env = k8s_env.clone();
    tor_over_wg_env.insert(
        "OMNINODE_PRIVACY_MODE".to_string(),
        "tor_over_wireguard".to_string(),
    );
    let tor_over_wg_policy = PrivacyOverlayPolicy::from_env_with_lookup(|key| {
        tor_over_wg_env
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    })
    .expect("boot com OMNINODE_PRIVACY_MODE=tor_over_wireguard deve validar sem erro");
    assert_eq!(tor_over_wg_policy.mode, PrivacyMode::TorOverWireGuard);
    assert!(tor_over_wg_policy.mode.requires_tor());
    assert!(tor_over_wg_policy.mode.requires_wireguard());
    assert_eq!(
        tor_over_wg_policy.tor_socks_addr,
        Some("127.0.0.1:9050".parse().unwrap())
    );
    assert_eq!(
        tor_over_wg_policy.wireguard_interface.as_deref(),
        Some("wg0")
    );
    assert!(!tor_over_wg_policy.allow_clearnet_fallback);
    tor_over_wg_policy
        .validate()
        .expect("política TorOverWireGuard deve passar validate()");

    let netpol = std::fs::read_to_string(manifest_dir.join("k8s/network-policy.yaml"))
        .expect("ler k8s/network-policy.yaml");
    assert!(netpol.contains("kind: NetworkPolicy"));
    assert!(netpol.contains("omninode-domain-b-default-deny"));
    assert!(netpol.contains("ingress: []"));
    assert!(netpol.contains("egress: []"));
    assert!(netpol.contains("port: 51820"));
    assert!(
        !netpol.contains("0.0.0.0/0"),
        "NetworkPolicy de Domínio B não pode liberar 0.0.0.0/0"
    );
    assert!(
        !netpol.contains("port: 53"),
        "NetworkPolicy de Domínio B deve bloquear egress DNS clearnet (porta 53)"
    );

    let systemd_omni = std::fs::read_to_string(manifest_dir.join("systemd/arkhe-omninode.service"))
        .expect("ler systemd/arkhe-omninode.service");
    assert!(systemd_omni.contains("BindsTo=arkhe-omninode-wg.service arkhe-omninode-tor.service"));

    // Extrai as variáveis OMNINODE_* reais da unidade systemd e valida o boot via PrivacyMode + PrivacyOverlayPolicy.
    let systemd_env = extract_systemd_omninode_env(&systemd_omni);
    let systemd_mode_raw = systemd_env
        .get("OMNINODE_PRIVACY_MODE")
        .expect("systemd/arkhe-omninode.service deve declarar OMNINODE_PRIVACY_MODE");
    let systemd_mode = PrivacyMode::from_str(systemd_mode_raw).unwrap_or_else(|err| {
        panic!(
            "OMNINODE_PRIVACY_MODE inválido em systemd/arkhe-omninode.service ('{systemd_mode_raw}'): {err}"
        )
    });
    assert_eq!(
        systemd_mode,
        PrivacyMode::TorOnion,
        "systemd/arkhe-omninode.service deve alinhar OMNINODE_PRIVACY_MODE a PrivacyMode::TorOnion"
    );
    assert_eq!(
        systemd_env
            .get("OMNINODE_ALLOW_CLEARNET_FALLBACK")
            .map(String::as_str),
        Some("false")
    );
    let systemd_policy = PrivacyOverlayPolicy::from_env_with_lookup(|key| {
        systemd_env
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    })
    .expect("boot com variáveis exatas de systemd/arkhe-omninode.service deve validar sem erro");
    assert_eq!(systemd_policy, k8s_policy);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSocks5Connect {
    atyp: u8,
    host: String,
    port: u16,
}

async fn spawn_forwarding_socks5_proxy(
    backend_addr: SocketAddr,
) -> (
    SocketAddr,
    Arc<tokio::sync::Mutex<Vec<RecordedSocks5Connect>>>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("iniciar proxy SOCKS5 encaminhador");
    let proxy_addr = listener.local_addr().expect("endereço do proxy SOCKS5");
    let recorded = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut client, _)) = accept_res else {
                break;
            };
            let rec = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                // Sonda de saúde encerra após o greeting; discagem real envia CONNECT (CMD=0x01).
                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
                    let _ = client
                        .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                }

                let atyp = req_hdr[3];
                let host = match atyp {
                    0x03 => {
                        let mut len_buf = [0u8; 1];
                        if client.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len_buf[0] as usize];
                        if client.read_exact(&mut domain).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&domain).into_owned()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_buf);

                rec.lock()
                    .await
                    .push(RecordedSocks5Connect { atyp, host, port });

                let Ok(mut upstream) = TcpStream::connect(backend_addr).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (proxy_addr, recorded, stop_tx, handle)
}

#[tokio::test]
async fn send_request_with_privacy_policy_routes_onion_via_socks5_and_fails_closed_on_tor_or_wg_drop(
) {
    let sys_net = unique_temp_dir("tor-over-wg-dial");
    write_fake_wg_interface(&sys_net, "wg0", "unknown", "0x10d1");
    let probe = SidecarOverlayProbe::with_sys_net_root(&sys_net);

    // 1. Sobe um OmniNodeServer real em loopback para servir ChainStatus via túnel SOCKS5.
    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        Arc::new(AllowAllAdmissionPolicy),
    )
    .with_insecure_no_kya_handshake();
    let monitor = OmniNodeHealthMonitor::new(&server);
    let (shutdown_srv_tx, shutdown_srv_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let server_task = tokio::spawn({
        let server = server.clone();
        let monitor = monitor.clone();
        async move {
            server
                .serve_until_with_health_and_addr(shutdown_srv_rx, &monitor, Some(bound_tx))
                .await
        }
    });

    let (server_peer_id, bound_addr) = bound_rx.await.expect("servidor OmniNode vinculado");
    let server_socket = match OverlayTarget::from_multiaddr(&bound_addr).unwrap() {
        OverlayTarget::Socket(addr) => addr,
        other => panic!("esperado SocketAddr, obtido {other:?}"),
    };

    let (proxy_addr, recorded, proxy_stop_tx, proxy_handle) =
        spawn_forwarding_socks5_proxy(server_socket).await;

    let onion_host = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";
    let onion_multiaddr: Multiaddr = format!("/dns4/{onion_host}/tcp/{}", server_socket.port())
        .parse()
        .expect("Multiaddr .onion válido");
    let client_kp = Keypair::generate_ed25519();

    // 2. Sob PrivacyMode::TorOnion, send_request_with_privacy_policy DEVE rotear .onion via SOCKS5.
    let tor_policy =
        PrivacyOverlayPolicy::tor_only(proxy_addr).with_probe_timeout(Duration::from_millis(500));
    let tor_resp = send_request_with_privacy_policy(
        &client_kp,
        server_peer_id,
        onion_multiaddr.clone(),
        &OmniNodeRequest::ChainStatus,
        &tor_policy,
        &probe,
    )
    .await
    .expect("TorOnion deve rotear destino .onion pelo proxy SOCKS5 local");
    assert!(matches!(tor_resp, OmniNodeResponse::ChainStatus { .. }));

    // 3. Sob PrivacyMode::TorOverWireGuard, valida Tor + wg0 juntos e roteia .onion via SOCKS5.
    let tor_wg_policy = PrivacyOverlayPolicy::tor_over_wireguard(proxy_addr, "wg0")
        .with_probe_timeout(Duration::from_millis(500));
    let health = probe
        .probe(&tor_wg_policy)
        .await
        .expect("sonda TorOverWireGuard deve aprovar com Tor e wg0 saudáveis");
    assert_eq!(health.mode, PrivacyMode::TorOverWireGuard);
    assert_eq!(health.tor_reachable, Some(true));
    assert_eq!(health.wireguard_up, Some(true));
    assert!(health.clearnet_blocked);

    let tor_wg_resp = send_request_with_privacy_policy(
        &client_kp,
        server_peer_id,
        onion_multiaddr.clone(),
        &OmniNodeRequest::ChainStatus,
        &tor_wg_policy,
        &probe,
    )
    .await
    .expect("TorOverWireGuard deve rotear destino .onion pelo proxy SOCKS5 local");
    assert!(matches!(tor_wg_resp, OmniNodeResponse::ChainStatus { .. }));

    // Confirma que ambas as chamadas atravessaram o proxy SOCKS5 com ATYP=0x03 (DNS remoto).
    {
        let connects = recorded.lock().await;
        assert_eq!(connects.len(), 2);
        for connect in connects.iter() {
            assert_eq!(connect.atyp, 0x03);
            assert_eq!(connect.host, onion_host);
            assert_eq!(connect.port, server_socket.port());
        }
    }

    // 4. Se wg0 cair para down, TorOverWireGuard falha fechado sem tocar no proxy SOCKS5.
    write_fake_wg_interface(&sys_net, "wg0", "down", "0x1000");
    let wg_down_err = send_request_with_privacy_policy(
        &client_kp,
        server_peer_id,
        onion_multiaddr.clone(),
        &OmniNodeRequest::ChainStatus,
        &tor_wg_policy,
        &probe,
    )
    .await
    .expect_err("TorOverWireGuard deve falhar fechado quando wg0 fica down");
    assert_eq!(wg_down_err.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        wg_down_err.to_string().contains("wg0"),
        "erro deve identificar wg0 down, obtido: {wg_down_err}"
    );
    assert_eq!(
        recorded.lock().await.len(),
        2,
        "nenhum novo CONNECT SOCKS5 deve ocorrer quando wg0 está down"
    );

    // 5. Restaura wg0 e derruba o proxy SOCKS5: TorOnion e TorOverWireGuard falham fechado.
    write_fake_wg_interface(&sys_net, "wg0", "unknown", "0x10d1");
    let _ = proxy_stop_tx.send(());
    let _ = proxy_handle.await;

    let tor_down_err = send_request_with_privacy_policy(
        &client_kp,
        server_peer_id,
        onion_multiaddr.clone(),
        &OmniNodeRequest::ChainStatus,
        &tor_policy,
        &probe,
    )
    .await
    .expect_err("TorOnion deve falhar fechado quando o proxy SOCKS5 cai");
    assert_eq!(tor_down_err.kind(), io::ErrorKind::ConnectionRefused);

    let tor_wg_down_err = send_request_with_privacy_policy(
        &client_kp,
        server_peer_id,
        onion_multiaddr,
        &OmniNodeRequest::ChainStatus,
        &tor_wg_policy,
        &probe,
    )
    .await
    .expect_err("TorOverWireGuard deve falhar fechado quando o proxy SOCKS5 cai");
    assert_eq!(tor_wg_down_err.kind(), io::ErrorKind::ConnectionRefused);

    let _ = shutdown_srv_tx.send(());
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&sys_net);
}

#[tokio::test]
async fn overlay_watchdog_triggers_shutdown_on_sidecar_loss() {
    let probe: Arc<dyn OverlayProbe> = Arc::new(SidecarOverlayProbe::new());

    // 1. Em PrivacyMode::Standard o watchdog não deve ser iniciado.
    assert!(
        spawn_overlay_watchdog(
            PrivacyOverlayPolicy::standard(),
            Arc::clone(&probe),
            Duration::from_millis(50),
        )
        .is_none(),
        "watchdog de overlay não deve ser ativado em PrivacyMode::Standard"
    );

    // 2. Com sidecar Tor saudável no boot, o servidor sobe normalmente e permanece ativo.
    let (tor_addr, tor_stop_tx, tor_handle) = spawn_mock_tor_socks5_sidecar().await;
    let policy =
        PrivacyOverlayPolicy::tor_only(tor_addr).with_probe_timeout(Duration::from_millis(250));
    let boot_health = probe
        .probe(&policy)
        .await
        .expect("sonda inicial deve aprovar com sidecar Tor saudável");
    assert!(boot_health.is_healthy());

    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Keypair::generate_ed25519(),
        Arc::new(AllowAllAdmissionPolicy),
    );
    let admission_policy = Arc::new(ReputationStakeAdmissionPolicy::empty(
        StakeAdmissionConfig::default(),
    ));
    let monitor = OmniNodeHealthMonitor::with_admission_and_privacy_overlay(
        &server,
        admission_policy,
        false,
        policy.clone(),
        Arc::clone(&probe),
    );

    let watchdog = spawn_overlay_watchdog(
        policy.clone(),
        Arc::clone(&probe),
        Duration::from_millis(50),
    )
    .expect("watchdog deve ser iniciado quando mode != Standard");
    let overlay_failure: Arc<std::sync::Mutex<Option<OverlayError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let overlay_failure_clone = Arc::clone(&overlay_failure);
    let shutdown_rx = watchdog.shutdown_rx;
    let cancel_tx = watchdog.cancel_tx;
    let watchdog_handle = watchdog.handle;

    let server_task = tokio::spawn({
        let server = server.clone();
        let monitor = monitor.clone();
        async move {
            let monitor_for_shutdown = monitor.clone();
            let shutdown_fut = async move {
                if let Ok(err) = shutdown_rx.await {
                    monitor_for_shutdown.mark_unhealthy();
                    if let Ok(mut guard) = overlay_failure_clone.lock() {
                        *guard = Some(err);
                    }
                }
            };
            server.run_with_shutdown(&monitor, shutdown_fut).await
        }
    });

    // Aguarda múltiplos ticks saudáveis; servidor não pode encerrar prematuramente.
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        !server_task.is_finished(),
        "servidor não deve encerrar enquanto o sidecar Tor permanece saudável"
    );

    // 3. Simula queda abrupta do sidecar Tor após o boot.
    let _ = tor_stop_tx.send(());
    let _ = tor_handle.await;

    let server_result = tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("watchdog deve acionar shutdown fail-closed do servidor após queda do sidecar")
        .expect("tarefa do servidor deve concluir sem pânico");
    assert!(
        server_result.is_ok(),
        "run_with_shutdown deve encerrar ordenadamente ao receber sinal fail-closed do watchdog"
    );

    let recorded_err = overlay_failure
        .lock()
        .expect("mutex de erro do watchdog íntegro")
        .take()
        .expect("watchdog deve reportar OverlayError ao acionar shutdown");
    assert!(
        matches!(recorded_err, OverlayError::TorSidecarUnreachable { .. }),
        "erro esperado TorSidecarUnreachable após queda do sidecar Tor, obtido: {recorded_err:?}"
    );

    drop(cancel_tx);
    tokio::time::timeout(Duration::from_secs(1), watchdog_handle)
        .await
        .expect("tarefa do watchdog deve encerrar após disparar shutdown")
        .expect("watchdog não deve entrar em pânico");

    // 4. Cancelamento cooperativo encerra watchdog saudável sem disparar shutdown_rx.
    let (tor_addr_2, tor_stop_tx_2, tor_handle_2) = spawn_mock_tor_socks5_sidecar().await;
    let policy_2 =
        PrivacyOverlayPolicy::tor_only(tor_addr_2).with_probe_timeout(Duration::from_millis(250));
    let watchdog_2 = spawn_overlay_watchdog(policy_2, probe, Duration::from_millis(50))
        .expect("watchdog deve ser iniciado para cancelamento cooperativo");
    let _ = watchdog_2.cancel_tx.send(());
    tokio::time::timeout(Duration::from_secs(1), watchdog_2.handle)
        .await
        .expect("watchdog deve encerrar rapidamente ao receber cancelamento")
        .expect("watchdog cancelado não deve entrar em pânico");
    assert!(
        watchdog_2.shutdown_rx.await.is_err(),
        "cancelamento cooperativo não deve emitir erro de shutdown fail-closed"
    );

    let _ = tor_stop_tx_2.send(());
    let _ = tor_handle_2.await;
}
