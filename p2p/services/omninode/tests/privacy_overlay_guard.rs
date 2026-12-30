//! Testes de integração fail-closed do overlay de privacidade Tor/WireGuard em Domínio B
//! (`I-06`, `P2P-AC13..AC15`).

mod privacy_overlay_guard {
    use std::io;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use arkhe_p2p_guard::{PeerAdmissionPolicy, StakeAdmissionConfig};
    use libp2p_identity::Keypair;
    use omninode_service::admission::ReputationStakeAdmissionPolicy;
    use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
    use omninode_service::libp2p_transport::send_request_with_privacy_policy;
    use omninode_service::privacy_overlay::{
        OverlayError, OverlayProbe, PrivacyMode, PrivacyOverlayPolicy, SidecarOverlayProbe,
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
    async fn rejects_clearnet_dial_when_tor_sidecar_unreachable() {
        let (canary_addr, accepted_connections, stop_tx, canary_handle) =
            spawn_clearnet_canary_listener().await;
        let dead_tor_addr = reserve_unreachable_loopback_addr().await;

        let policy = PrivacyOverlayPolicy::tor_only(dead_tor_addr)
            .with_probe_timeout(Duration::from_millis(250));
        let probe = SidecarOverlayProbe::new();
        let client_kp = Keypair::generate_ed25519();
        let remote_peer = Keypair::generate_ed25519().public().to_peer_id();

        let err = send_request_with_privacy_policy(
            &client_kp,
            remote_peer,
            canary_addr,
            &OmniNodeRequest::ChainStatus,
            &policy,
            &probe,
        )
        .await
        .expect_err("discagem deve falhar fechado quando o sidecar Tor está inacessível");

        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(
            err.to_string().contains("sidecar Tor inacessível"),
            "mensagem deve indicar indisponibilidade do sidecar Tor, obtido: {err}"
        );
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

        let policy = PrivacyOverlayPolicy::wireguard_only("wg0")
            .with_probe_timeout(Duration::from_millis(250));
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
        let policy = PrivacyOverlayPolicy::tor_over_wireguard(tor_addr, "wg0")
            .with_probe_timeout(Duration::from_millis(300));
        let probe = Arc::new(SidecarOverlayProbe::with_sys_net_root(&sys_net));

        // 1. Com ambos os sidecars saudáveis, a sonda aprova e /readyz responde 200.
        let health_ok = probe
            .probe(&policy)
            .await
            .expect("sonda deve aprovar com wg0 ativa e sidecar Tor saudável");
        assert!(health_ok.is_healthy());
        assert_eq!(health_ok.tor_reachable, Some(true));
        assert_eq!(health_ok.wireguard_up, Some(true));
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
    async fn allows_wireguard_dial_when_interface_up_and_forbids_clearnet_fallback() {
        // 1. Invariante I-06: allow_clearnet_fallback=true é proibido fora de PrivacyMode::Standard.
        for mode in [
            PrivacyMode::TorRequired,
            PrivacyMode::WireGuardRequired,
            PrivacyMode::TorOnly,
            PrivacyMode::WireGuardOnly,
            PrivacyMode::TorOverWireGuard,
        ] {
            let mut invalid = match mode {
                PrivacyMode::TorRequired => {
                    let mut p = PrivacyOverlayPolicy::tor_only("127.0.0.1:9050".parse().unwrap());
                    p.mode = PrivacyMode::TorRequired;
                    p
                }
                PrivacyMode::WireGuardRequired => {
                    let mut p = PrivacyOverlayPolicy::wireguard_only("wg0");
                    p.mode = PrivacyMode::WireGuardRequired;
                    p
                }
                PrivacyMode::TorOnly => {
                    PrivacyOverlayPolicy::tor_only("127.0.0.1:9050".parse().unwrap())
                }
                PrivacyMode::WireGuardOnly => PrivacyOverlayPolicy::wireguard_only("wg0"),
                PrivacyMode::TorOverWireGuard => PrivacyOverlayPolicy::tor_over_wireguard(
                    "127.0.0.1:9050".parse().unwrap(),
                    "wg0",
                ),
                PrivacyMode::Standard => unreachable!(),
            };
            invalid.allow_clearnet_fallback = true;
            assert_eq!(
                invalid.validate(),
                Err(OverlayError::ClearnetFallbackForbidden { mode })
            );
        }

        // 2. Sidecar Tor em endereço não-loopback deve falhar fechado.
        let non_loopback = PrivacyOverlayPolicy::tor_only("192.0.2.10:9050".parse().unwrap());
        assert!(matches!(
            non_loopback.validate(),
            Err(OverlayError::NonLoopbackSidecar { .. })
        ));

        // 3. Com wg0 ativa (operstate="unknown" + IFF_UP), discagem no overlay WireGuard funciona.
        let sys_net = unique_temp_dir("wg-up");
        write_fake_wg_interface(&sys_net, "wg0", "unknown", "0x10d1");
        let probe = SidecarOverlayProbe::with_sys_net_root(&sys_net);
        let policy = PrivacyOverlayPolicy::wireguard_only("wg0")
            .with_probe_timeout(Duration::from_millis(300));

        let server_kp = Keypair::generate_ed25519();
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            server_kp,
            Arc::new(AllowAllAdmissionPolicy),
        );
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

        // 4. Se wg0 cair (operstate="down"), a próxima discagem falha fechado imediatamente.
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

    #[test]
    fn domain_b_manifests_enforce_default_deny_and_no_clearnet_fallback() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../ops/domain-b/omninode-privacy-overlay");
        assert!(
            manifest_dir.is_dir(),
            "diretório de manifestos de Domínio B deve existir em {}",
            manifest_dir.display()
        );

        let deployment = std::fs::read_to_string(manifest_dir.join("k8s/deployment.yaml"))
            .expect("ler k8s/deployment.yaml");
        assert!(deployment.contains("arkhe.io/domain: domain-b"));
        assert!(deployment.contains("hostNetwork: false"));
        assert!(deployment.contains("name: omninode"));
        assert!(deployment.contains("name: tor"));
        assert!(deployment.contains("name: wireguard"));
        assert!(deployment.contains("OMNINODE_PRIVACY_MODE"));
        assert!(deployment.contains("tor_over_wireguard"));
        assert!(deployment.contains("OMNINODE_ALLOW_CLEARNET_FALLBACK"));
        assert!(deployment.contains("\"false\""));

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

        let systemd_omni =
            std::fs::read_to_string(manifest_dir.join("systemd/arkhe-omninode.service"))
                .expect("ler systemd/arkhe-omninode.service");
        assert!(
            systemd_omni.contains("BindsTo=arkhe-omninode-wg.service arkhe-omninode-tor.service")
        );
        assert!(systemd_omni.contains("OMNINODE_PRIVACY_MODE=tor_over_wireguard"));
        assert!(systemd_omni.contains("OMNINODE_ALLOW_CLEARNET_FALLBACK=false"));
    }
}
