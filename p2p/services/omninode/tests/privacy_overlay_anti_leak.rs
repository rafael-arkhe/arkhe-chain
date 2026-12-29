//! Suíte determinística anti-vazamento dos gateways de overlay de privacidade (`Tor/SOCKS5` e `WireGuard`)
//! em Domínio B (`omninode-service`), cobrindo `I-06` e `P2P-AC13..AC15`.

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use libp2p_core::Multiaddr;
use libp2p_identity::Keypair;
use omninode_service::health::OmniNodeHealthMonitor;
use omninode_service::libp2p_transport::send_request_with_overlay;
use omninode_service::privacy_overlay::{
    bridge_overlay_connection_to_loopback, ensure_domain_b_runtime_with_lookup,
    ControllableWireGuardTunnel, LinuxWireGuardInterfaceProbe, OverlayDialError, OverlayDialer,
    OverlayHealth, OverlayTarget, PolymorphicOverlayDialer, PrivacyMode, TorSocks5Config,
    TorSocks5Dialer, WireGuardOverlayConfig, WireGuardPeerEntry, WireGuardPeerPublicKey,
    WireGuardTunnelProbe,
};
use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

/// Registro de uma requisição `CONNECT` recebida pelo servidor SOCKS5 local determinístico.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSocks5Connect {
    atyp: u8,
    host: String,
    port: u16,
}

/// Inicia um proxy RFC 1928 SOCKS5 determinístico em loopback (`127.0.0.1:0`) que
/// registra cada `CONNECT` recebido e encaminha o túnel para `backend_addr`.
async fn spawn_deterministic_socks5_proxy(
    backend_addr: SocketAddr,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<RecordedSocks5Connect>>>,
    oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy SOCKS5 loopback");
    let proxy_addr = listener.local_addr().expect("endereço local SOCKS5");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut client, _)) = accept_res else {
                break;
            };
            let rec = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                // 1. Greeting RFC 1928: VER, NMETHODS, METHODS...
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

                // 2. Request RFC 1928: VER, CMD, RSV, ATYP (sondas de saúde encerram aqui).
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
                    0x01 => {
                        let mut octets = [0u8; 4];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(octets).to_string()
                    }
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
                    0x04 => {
                        let mut octets = [0u8; 16];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(octets).to_string()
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

                // Reply RFC 1928: sucesso (REP=0x00), BND.ADDR=127.0.0.1:0.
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

    (proxy_addr, recorded, shutdown_tx)
}

/// Inicia um servidor TCP de eco determinístico em loopback e retorna seu endereço.
async fn spawn_echo_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend echo");
    let addr = listener.local_addr().expect("endereço echo");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

/// Reserva e libera imediatamente uma porta loopback fechada para simular proxy Tor fora do ar.
fn closed_loopback_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("reservar porta loopback fechada");
    listener.local_addr().expect("ler endereço loopback")
}

/// Inicia um listener clearnet canário que contabiliza qualquer tentativa indevida de conexão.
async fn spawn_clearnet_canary() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind canário clearnet");
    let addr = listener.local_addr().expect("endereço canário clearnet");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, hits, handle)
}

#[tokio::test]
async fn tor_required_blocks_clearnet_fallback_on_proxy_down() {
    let (canary_addr, canary_hits, canary_handle) = spawn_clearnet_canary().await;
    let dead_proxy = closed_loopback_addr();
    let cfg = TorSocks5Config::new(dead_proxy, Duration::from_millis(400))
        .expect("config Tor loopback válida");
    let dialer = PolymorphicOverlayDialer::tor_required(cfg);

    assert_eq!(dialer.privacy_mode(), PrivacyMode::TorRequired);

    // 1. Sonda de saúde deve reportar Unavailable quando o proxy Tor/Arti está fora do ar.
    let health = dialer.health().await;
    assert!(
        !health.is_healthy(),
        "OverlayHealth deve ser não-saudável com proxy fora do ar: {health:?}"
    );
    assert!(matches!(health, OverlayHealth::Unavailable { .. }));

    // 2. Dial direto via OverlayDialer deve falhar fechado sem tocar o alvo clearnet.
    let err = match dialer.dial(&OverlayTarget::Socket(canary_addr)).await {
        Ok(_) => panic!("TorRequired deve bloquear discagem quando proxy está indisponível"),
        Err(err) => err,
    };
    assert!(
        matches!(err, OverlayDialError::ClearnetLeakBlocked { .. }),
        "esperado ClearnetLeakBlocked, obtido: {err:?}"
    );

    // 3. send_request_with_overlay também deve bloquear sem fallback clearnet.
    let client_id = Keypair::generate_ed25519();
    let remote_peer_id = Keypair::generate_ed25519().public().to_peer_id();
    let canary_multiaddr: Multiaddr =
        format!("/ip4/{}/tcp/{}", canary_addr.ip(), canary_addr.port())
            .parse()
            .unwrap();
    let rpc_err = send_request_with_overlay(
        &client_id,
        remote_peer_id,
        canary_multiaddr,
        &OmniNodeRequest::ChainStatus,
        &dialer,
    )
    .await
    .expect_err("send_request_with_overlay deve falhar fechado quando proxy Tor cai");
    assert_eq!(rpc_err.kind(), std::io::ErrorKind::PermissionDenied);

    // 4. Prova empírica anti-vazamento: 0 conexões alcançaram o canário clearnet.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "VAZAMENTO DETECTADO: canário clearnet recebeu conexão sob TorRequired com proxy fora do ar"
    );

    canary_handle.abort();
}

#[tokio::test]
async fn wireguard_mode_rejects_unauthenticated_peer_and_drops_on_tunnel_loss() {
    let (echo_addr, echo_handle) = spawn_echo_backend().await;
    let (canary_addr, canary_hits, canary_handle) = spawn_clearnet_canary().await;

    let authorized_key = WireGuardPeerPublicKey([0xA5; 32]);
    let unauthorized_key = WireGuardPeerPublicKey([0x5A; 32]);

    let tunnel = Arc::new(ControllableWireGuardTunnel::new("wg0", true));
    let wg_cfg = WireGuardOverlayConfig::new(
        "wg0",
        vec![WireGuardPeerEntry {
            public_key: authorized_key,
            tunnel_endpoint: echo_addr,
        }],
        Duration::from_secs(2),
    )
    .expect("config WireGuard válida");

    let dialer = PolymorphicOverlayDialer::wireguard_required(wg_cfg, tunnel.clone());
    assert_eq!(dialer.privacy_mode(), PrivacyMode::WireGuardRequired);
    assert!(dialer.health().await.is_healthy());

    // 1. Par com chave pública não autenticada deve ser rejeitado (fail-closed).
    let unauth_err = match dialer
        .dial(&OverlayTarget::WireGuardPeer {
            public_key: unauthorized_key,
            port: echo_addr.port(),
        })
        .await
    {
        Ok(_) => panic!("par WireGuard não autenticado deve ser rejeitado"),
        Err(err) => err,
    };
    assert!(
        matches!(
            unauth_err,
            OverlayDialError::UnauthenticatedWireGuardPeer { .. }
        ),
        "esperado UnauthenticatedWireGuardPeer, obtido: {unauth_err:?}"
    );

    // 2. Destino clearnet sem chave pública WireGuard deve ser rejeitado sem tocar o canário.
    let clearnet_err = match dialer.dial(&OverlayTarget::Socket(canary_addr)).await {
        Ok(_) => panic!("alvo clearnet sem chave WireGuard deve ser rejeitado"),
        Err(err) => err,
    };
    assert!(matches!(
        clearnet_err,
        OverlayDialError::UnauthenticatedWireGuardPeer { .. }
    ));
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    // 3. Par autenticado com túnel ativo conecta e trafega dados reais pela ponte loopback.
    let conn = dialer
        .dial(&OverlayTarget::WireGuardPeer {
            public_key: authorized_key,
            port: echo_addr.port(),
        })
        .await
        .expect("par WireGuard autenticado deve conectar com túnel ativo");
    assert!(conn.is_tunnel_alive());

    let (bridge_addr, bridge_handle) = bridge_overlay_connection_to_loopback(conn)
        .await
        .expect("criar ponte loopback WireGuard");
    let mut local_client = TcpStream::connect(bridge_addr)
        .await
        .expect("conectar na ponte loopback WireGuard");
    local_client
        .write_all(b"arkhe-wg-ping")
        .await
        .expect("escrever payload no túnel");
    let mut echoed = [0u8; 13];
    local_client
        .read_exact(&mut echoed)
        .await
        .expect("ler eco do túnel");
    assert_eq!(&echoed, b"arkhe-wg-ping");

    // 4. Queda súbita do túnel deve encerrar imediatamente a conexão ativa e bloquear novos dials.
    tunnel.set_active(false);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut drop_buf = [0u8; 16];
    let read_after_drop =
        tokio::time::timeout(Duration::from_millis(500), local_client.read(&mut drop_buf))
            .await
            .expect("leitura deve concluir imediatamente após queda do túnel");
    match read_after_drop {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("conexão deveria ter sido derrubada na perda do túnel, leu {n} bytes"),
    }

    let health_after_drop = dialer.health().await;
    assert!(
        !health_after_drop.is_healthy(),
        "OverlayHealth deve refletir perda do túnel WireGuard: {health_after_drop:?}"
    );

    let redial_err = match dialer
        .dial(&OverlayTarget::WireGuardPeer {
            public_key: authorized_key,
            port: echo_addr.port(),
        })
        .await
    {
        Ok(_) => panic!("novo dial deve falhar fechado quando túnel WireGuard está caído"),
        Err(err) => err,
    };
    assert!(
        matches!(redial_err, OverlayDialError::TunnelLost { .. }),
        "esperado TunnelLost, obtido: {redial_err:?}"
    );
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);

    bridge_handle.abort();
    echo_handle.abort();
    canary_handle.abort();
}

#[tokio::test]
async fn dns_resolution_never_leaks_locally_under_tor_mode() {
    let (echo_addr, echo_handle) = spawn_echo_backend().await;
    let (proxy_addr, recorded, shutdown_tx) = spawn_deterministic_socks5_proxy(echo_addr).await;

    let cfg = TorSocks5Config::new(proxy_addr, Duration::from_secs(2))
        .expect("config Tor loopback válida");
    let dialer = TorSocks5Dialer::new(cfg);

    // 1. Política explícita bloqueia qualquer tentativa de resolução DNS local em TorRequired.
    let dns_guard_err = dialer
        .guard_local_dns("arkhe-no-local-dns.invalid")
        .expect_err("guard_local_dns deve falhar fechado sob TorRequired");
    assert!(matches!(
        dns_guard_err,
        OverlayDialError::LocalDnsLeakBlocked { .. }
    ));

    // 2. Discagem de domínio .invalid (irresolvível em DNS local) deve chegar intacta ao SOCKS5
    //    com ATYP=0x03 (DOMAINNAME), provando zero consulta DNS local.
    let synthetic_host = "arkhe-no-local-dns.invalid";
    let mut conn = dialer
        .dial(&OverlayTarget::HostPort {
            host: synthetic_host.to_string(),
            port: 9001,
        })
        .await
        .expect("TorSocks5Dialer deve enviar hostname bruto via ATYP=0x03 sem DNS local");
    conn.stream_mut()
        .write_all(b"tor-remote-dns-ok")
        .await
        .unwrap();
    let mut reply = [0u8; 17];
    conn.stream_mut().read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"tor-remote-dns-ok");

    // 3. Discagem de endereço .onion v3 também deve usar ATYP=0x03 sem resolução DNS local.
    let onion_v3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    let mut onion_conn = dialer
        .dial(&OverlayTarget::OnionV3 {
            address: onion_v3.to_string(),
            port: 9001,
        })
        .await
        .expect("TorSocks5Dialer deve encaminhar .onion via ATYP=0x03");
    onion_conn
        .stream_mut()
        .write_all(b"onion-v3")
        .await
        .unwrap();
    let mut onion_reply = [0u8; 8];
    onion_conn
        .stream_mut()
        .read_exact(&mut onion_reply)
        .await
        .unwrap();
    assert_eq!(&onion_reply, b"onion-v3");

    let connects = recorded.lock().await.clone();
    assert_eq!(connects.len(), 2);
    assert_eq!(
        connects[0],
        RecordedSocks5Connect {
            atyp: 0x03,
            host: synthetic_host.to_string(),
            port: 9001,
        }
    );
    assert_eq!(
        connects[1],
        RecordedSocks5Connect {
            atyp: 0x03,
            host: onion_v3.to_string(),
            port: 9001,
        }
    );

    let _ = shutdown_tx.send(());
    echo_handle.abort();
}

#[test]
fn stateless_vercel_runtime_is_rejected_fail_closed() {
    for (var, value) in [
        ("VERCEL", "1"),
        ("VERCEL_ENV", "production"),
        ("VERCEL_URL", "arkhe.vercel.app"),
        ("NEXT_RUNTIME", "edge"),
        ("AWS_LAMBDA_FUNCTION_NAME", "arkhe-fn"),
    ] {
        let err = ensure_domain_b_runtime_with_lookup(|key| {
            if key == var {
                Some(value.to_string())
            } else {
                None
            }
        })
        .expect_err("runtime stateless deve ser bloqueado em Domínio B");
        assert!(
            matches!(err, OverlayDialError::StatelessRuntimeProhibited { .. }),
            "esperado StatelessRuntimeProhibited para {var}={value}, obtido: {err:?}"
        );
    }

    // Ambiente limpo em Domínio B é autorizado.
    ensure_domain_b_runtime_with_lookup(|_| None).expect("Domínio B limpo deve ser aceito");

    // Binário real omninode-service deve encerrar fail-closed se VERCEL=1 estiver definido.
    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let output = Command::new(bin)
        .arg("--allow-volatile-state")
        .env("VERCEL", "1")
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", closed_loopback_addr().to_string())
        .output()
        .expect("executar omninode-service sob VERCEL=1");
    assert!(
        !output.status.success(),
        "omninode-service deve falhar fechado quando VERCEL=1 está definido"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("FAIL_CLOSED") && stderr.contains("VERCEL"),
        "stderr deveria indicar bloqueio fail-closed em Vercel, obtido: {stderr}"
    );
}

#[tokio::test]
async fn tor_socks5_rejects_non_loopback_proxy_and_tracks_health() {
    let bad_cfg =
        TorSocks5Config::new("203.0.113.10:9050".parse().unwrap(), Duration::from_secs(1))
            .expect_err("proxy SOCKS5 não-loopback deve ser rejeitado");
    assert!(matches!(bad_cfg, OverlayDialError::InvalidConfig(_)));

    let (echo_addr, echo_handle) = spawn_echo_backend().await;
    let (proxy_addr, _recorded, shutdown_tx) = spawn_deterministic_socks5_proxy(echo_addr).await;

    let dialer =
        TorSocks5Dialer::new(TorSocks5Config::new(proxy_addr, Duration::from_millis(500)).unwrap());
    assert!(
        dialer.health().await.is_healthy(),
        "TorSocks5Dialer deve reportar Healthy com proxy ativo"
    );

    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !dialer.health().await.is_healthy(),
        "TorSocks5Dialer deve reportar Unavailable após parada do proxy"
    );

    echo_handle.abort();
}

#[test]
fn linux_wireguard_sysfs_probe_detects_interface_up_and_down() {
    let tmp_dir = std::env::temp_dir().join(format!("arkhe-wg-sysfs-probe-{}", std::process::id()));
    let iface_dir = tmp_dir.join("wg0");
    std::fs::create_dir_all(&iface_dir).unwrap();
    std::fs::write(iface_dir.join("operstate"), "unknown\n").unwrap();
    std::fs::write(iface_dir.join("flags"), "0x1\n").unwrap();

    let probe = LinuxWireGuardInterfaceProbe::with_sysfs_base("wg0", tmp_dir.clone());
    assert!(probe.is_tunnel_active());

    std::fs::write(iface_dir.join("operstate"), "down\n").unwrap();
    std::fs::write(iface_dir.join("flags"), "0x0\n").unwrap();
    assert!(!probe.is_tunnel_active());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn libp2p_send_request_with_overlay_tunnels_via_socks5_and_blocks_on_proxy_down() {
    let server_identity = Keypair::generate_ed25519();
    let client_identity = Keypair::generate_ed25519();

    let server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        server_identity,
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    );
    let health = OmniNodeHealthMonitor::new(&server);
    let (shutdown_srv_tx, shutdown_srv_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let server_task = tokio::spawn({
        let server = server.clone();
        let health = health.clone();
        async move {
            server
                .serve_until_with_health_and_addr(shutdown_srv_rx, &health, Some(bound_tx))
                .await
        }
    });

    let (server_peer_id, bound_multiaddr) = bound_rx.await.expect("omninode bound");
    let server_socket = match OverlayTarget::from_multiaddr(&bound_multiaddr).unwrap() {
        OverlayTarget::Socket(addr) => addr,
        other => panic!("esperado SocketAddr, obtido {other:?}"),
    };

    // Inicia proxy SOCKS5 encaminhando para o OmniNodeServer real.
    let (proxy_addr, recorded, shutdown_proxy_tx) =
        spawn_deterministic_socks5_proxy(server_socket).await;
    let dialer = PolymorphicOverlayDialer::tor_required(
        TorSocks5Config::new(proxy_addr, Duration::from_secs(2)).unwrap(),
    );

    // 1. Chamada libp2p via domínio sintético .invalid atravessa o proxy SOCKS5 sem DNS local.
    let synthetic_multiaddr: Multiaddr =
        format!("/dns4/omninode-hidden.invalid/tcp/{}", server_socket.port())
            .parse()
            .unwrap();
    let resp = send_request_with_overlay(
        &client_identity,
        server_peer_id,
        synthetic_multiaddr.clone(),
        &OmniNodeRequest::ChainStatus,
        &dialer,
    )
    .await;
    // O handshake libp2p Noise+Yamux atravessou o SOCKS5; como não houve PeerHandshake KYA,
    // o OmniNode desconecta ou responde erro, mas o CONNECT SOCKS5 DEVE ter ocorrido com ATYP=0x03.
    match resp {
        Ok(OmniNodeResponse::ChainStatus { .. }) | Err(_) => {}
        Ok(other) => panic!("resposta inesperada: {other:?}"),
    }
    let connects = recorded.lock().await.clone();
    assert_eq!(connects.len(), 1);
    assert_eq!(connects[0].atyp, 0x03);
    assert_eq!(connects[0].host, "omninode-hidden.invalid");
    assert_eq!(connects[0].port, server_socket.port());

    // 2. Derruba o proxy SOCKS5: send_request_with_overlay DEVE falhar fechado com PermissionDenied
    //    mesmo com o OmniNodeServer ainda escutando diretamente em clearnet loopback.
    let _ = shutdown_proxy_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;

    let blocked_err = send_request_with_overlay(
        &client_identity,
        server_peer_id,
        bound_multiaddr,
        &OmniNodeRequest::ChainStatus,
        &dialer,
    )
    .await
    .expect_err("send_request_with_overlay deve falhar fechado quando proxy Tor cai");
    assert_eq!(blocked_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        blocked_err.to_string().contains("FAIL_CLOSED"),
        "erro deve sinalizar bloqueio fail-closed, obtido: {blocked_err}"
    );

    let _ = shutdown_srv_tx.send(());
    let _ = server_task.await;
}
