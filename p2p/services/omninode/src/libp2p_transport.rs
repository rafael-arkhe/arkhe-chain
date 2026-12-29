//! Transporte unificado multi-transporte `libp2p` do `omninode` (`I-05`, `P2P-AC09..AC12`).
//!
//! Suporta simultaneamente TCP + Noise + Yamux, QUIC v1 / WebTransport (com validação de
//! `/certhash/...`), WebRTC (`libp2p-webrtc` `/webrtc-direct/certhash/...`) e
//! `Circuit Relay v2` autenticado (`libp2p-relay`) com `AutoNAT` e `DCUtR`, servindo
//! `/arkhe/omninode/rpc/1.0.0` (`OmniNodeRequest`) e `/arkhe/omninode/chunk/1.0.0`
//! (`ChunkRequest`) sob `connection_limits::Behaviour`, `PeerAdmissionPolicy`,
//! `TokenBucketRateLimiter<PeerId>`, `BoundedWorkerPool` e [`BrowserTransportPolicy`].

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arkhe_omninode_client::{ChunkRequest, ChunkResponse, CHUNK_FETCH_PROTOCOL};
use arkhe_p2p_guard::{connection_limits_behaviour, BoundedWorkerPool, TokenBucketRateLimiter};
use futures::future::Either;
use futures::StreamExt;
use libp2p_autonat as autonat;
use libp2p_connection_limits as connection_limits;
use libp2p_core::muxing::StreamMuxerBox;
use libp2p_core::transport::{Boxed, OrTransport};
use libp2p_core::{upgrade, ConnectedPoint, Multiaddr, Transport};
use libp2p_dcutr as dcutr;
use libp2p_identify as identify;
use libp2p_identity::{Keypair, PeerId};
use libp2p_noise as noise;
use libp2p_quic as quic;
use libp2p_relay as relay;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::dial_opts::DialOpts;
use libp2p_swarm::{self as swarm, NetworkBehaviour, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_webrtc as webrtc;
use libp2p_yamux as yamux;
use tokio::sync::{mpsc, oneshot};

use crate::browser_transport::{
    relay_server_config_from_guard, BrowserTransportError, BrowserTransportPolicy,
    ExplicitNatRelayRecord, NatReachability, StrictBrowserTransportPolicy,
};
use crate::health::OmniNodeHealthMonitor;
use crate::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer, MAX_REQUEST_BYTES};

/// Protocolo `libp2p` request-response CBOR para chamadas RPC do `omninode`.
pub const OMNINODE_RPC_PROTOCOL: &str = "/arkhe/omninode/rpc/1.0.0";

const OMNINODE_IDENTIFY_PROTOCOL: &str = "/arkhe/omninode/1.0.0";
const DEFAULT_RPC_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

mod behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p_swarm::derive_prelude")]
    pub(super) struct OmniNodeBehaviour {
        pub(super) connection_limits: connection_limits::Behaviour,
        pub(super) identify: identify::Behaviour,
        pub(super) relay_server: relay::Behaviour,
        pub(super) relay_client: relay::client::Behaviour,
        pub(super) autonat: autonat::Behaviour,
        pub(super) dcutr: dcutr::Behaviour,
        pub(super) rpc: request_response::Behaviour<
            request_response::cbor::codec::Codec<OmniNodeRequest, OmniNodeResponse>,
        >,
        pub(super) chunks: request_response::Behaviour<
            request_response::cbor::codec::Codec<ChunkRequest, ChunkResponse>,
        >,
    }

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p_swarm::derive_prelude")]
    pub(super) struct OmniNodeClientBehaviour {
        pub(super) identify: identify::Behaviour,
        pub(super) relay_client: relay::client::Behaviour,
        pub(super) dcutr: dcutr::Behaviour,
        pub(super) rpc: request_response::Behaviour<
            request_response::cbor::codec::Codec<OmniNodeRequest, OmniNodeResponse>,
        >,
    }
}

use behaviour::{
    OmniNodeBehaviour, OmniNodeBehaviourEvent, OmniNodeClientBehaviour,
    OmniNodeClientBehaviourEvent,
};

enum OutboundReply {
    Rpc(
        request_response::ResponseChannel<OmniNodeResponse>,
        Box<OmniNodeResponse>,
    ),
    Chunk(
        request_response::ResponseChannel<ChunkResponse>,
        ChunkResponse,
    ),
}

fn bounded_rpc_codec() -> request_response::cbor::codec::Codec<OmniNodeRequest, OmniNodeResponse> {
    request_response::cbor::codec::Codec::<OmniNodeRequest, OmniNodeResponse>::default()
        .set_request_size_maximum(MAX_REQUEST_BYTES as u64)
        .set_response_size_maximum(MAX_REQUEST_BYTES as u64)
}

fn bounded_chunk_codec() -> request_response::cbor::codec::Codec<ChunkRequest, ChunkResponse> {
    request_response::cbor::codec::Codec::<ChunkRequest, ChunkResponse>::default()
        .set_request_size_maximum(MAX_REQUEST_BYTES as u64)
        .set_response_size_maximum(MAX_REQUEST_BYTES as u64)
}

fn build_unified_transport(
    identity: &Keypair,
    relay_transport: relay::client::Transport,
) -> io::Result<Boxed<(PeerId, StreamMuxerBox)>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let tcp_noise =
        noise::Config::new(identity).map_err(|err| io::Error::other(err.to_string()))?;
    let tcp_transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(tcp_noise)
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));

    let relay_noise =
        noise::Config::new(identity).map_err(|err| io::Error::other(err.to_string()))?;
    let relay_transport = relay_transport
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(relay_noise)
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));

    let quic_transport = quic::tokio::Transport::new(quic::Config::new(identity))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));

    let webrtc_cert = webrtc::tokio::Certificate::generate(&mut rand::thread_rng())
        .map_err(|err| io::Error::other(format!("falha ao gerar certificado WebRTC: {err}")))?;
    let webrtc_transport = webrtc::tokio::Transport::new(identity.clone(), webrtc_cert)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)));

    let tcp_or_relay = OrTransport::new(tcp_transport, relay_transport).map(|out, _| match out {
        Either::Left(v) => v,
        Either::Right(v) => v,
    });
    let quic_or_webrtc =
        OrTransport::new(quic_transport, webrtc_transport).map(|out, _| match out {
            Either::Left(v) => v,
            Either::Right(v) => v,
        });
    let unified = OrTransport::new(quic_or_webrtc, tcp_or_relay)
        .map(|out, _| match out {
            Either::Left(v) => v,
            Either::Right(v) => v,
        })
        .boxed();

    Ok(unified)
}

/// Construtor unificado multi-transporte `libp2p` (QUIC/WebTransport, WebRTC, Circuit Relay v2
/// autenticado e TCP+Noise+Yamux) que substitui o antigo construtor TCP-only.
fn build_unified_swarm<B, F>(
    identity: Keypair,
    behaviour_fn: F,
    idle_connection_timeout: Duration,
) -> io::Result<Swarm<B>>
where
    B: NetworkBehaviour,
    F: FnOnce(relay::client::Behaviour) -> B,
{
    let peer_id = identity.public().to_peer_id();
    let (relay_transport, relay_client) = relay::client::new(peer_id);
    let transport = build_unified_transport(&identity, relay_transport)?;
    let behaviour = behaviour_fn(relay_client);
    let config =
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(idle_connection_timeout);
    Ok(Swarm::new(transport, behaviour, peer_id, config))
}

/// Tamanho máximo aceito para arquivo de chave privada persistente `libp2p` (16 KiB).
pub const MAX_LIBP2P_KEYFILE_BYTES: usize = 16 * 1024;

/// Carrega uma identidade `libp2p` persistente codificada em protobuf a partir de `path`.
///
/// # Contrato de Custódia (fail-closed)
/// - Abre `path` atomicamente em descritor único com `O_NOFOLLOW | O_NONBLOCK` (via
///   [`arkhe_core::read_regular_file_bounded`]), rejeitando *symlinks* e entradas não regulares
///   com `io::ErrorKind::InvalidInput` sem janela TOCTOU.
/// - Em sistemas Unix, valida no descritor aberto (`fstat`) que nenhum bit de grupo ou outros
///   esteja ativo (`mode & 0o077 == 0`, típico `0600`); caso contrário, falha fechado com
///   `io::ErrorKind::PermissionDenied`.
/// - Limita estritamente a leitura a [`MAX_LIBP2P_KEYFILE_BYTES`] e mantém o material da chave
///   privada em [`arkhe_core::Zeroizing`], zerando a memória ao sair do escopo.
pub fn load_persistent_keypair(path: &Path) -> io::Result<Keypair> {
    let bytes = arkhe_core::read_regular_file_bounded(path, MAX_LIBP2P_KEYFILE_BYTES, true)?;
    Keypair::from_protobuf_encoding(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Carrega uma identidade `libp2p` persistente de `path`, criando e persistindo atomicamente
/// uma nova chave Ed25519 caso o arquivo ainda não exista.
///
/// # Contrato de Custódia (fail-closed)
/// - Se `path` já existir (incluindo *symlinks* válidos ou quebrados), delega para
///   [`load_persistent_keypair`], rejeitando *symlinks* (`io::ErrorKind::InvalidInput`) e
///   permissões permissivas (`mode & 0o077 != 0` -> `io::ErrorKind::PermissionDenied`).
/// - Quando inexistente, cria o arquivo atomicamente com `create_new(true)` e modo `0600`
///   em Unix (eliminando janela TOCTOU `0644 -> 0600`), grava os bytes codificados, garante
///   durabilidade com `sync_all()`, reforça `0600` no descritor e executa `fsync` no
///   diretório pai em Unix.
pub fn load_or_create_persistent_keypair(path: &Path) -> io::Result<Keypair> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => return load_persistent_keypair(path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let keypair = Keypair::generate_ed25519();
    let encoded = arkhe_core::Zeroizing::new(
        keypair
            .to_protobuf_encoding()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?,
    );

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(&encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.sync_all()?;
    #[cfg(unix)]
    {
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent_dir)?.sync_all()?;
    }
    Ok(keypair)
}

/// Executa o swarm `libp2p` unificado do `OmniNodeServer` servindo `/arkhe/omninode/rpc/1.0.0`
/// e `/arkhe/omninode/chunk/1.0.0` até o sinal de `shutdown`, atualizando o monitor de saúde.
pub async fn serve_libp2p_until_with_health(
    server: &OmniNodeServer,
    shutdown: oneshot::Receiver<()>,
    health: &OmniNodeHealthMonitor,
    bound_tx: Option<oneshot::Sender<(PeerId, Multiaddr)>>,
) -> io::Result<()> {
    serve_libp2p_with_health_and_shutdown(
        server,
        async move {
            let _ = shutdown.await;
        },
        health,
        bound_tx,
    )
    .await
}

/// Executa o swarm `libp2p` unificado do `OmniNodeServer` até concluir o futuro `shutdown`,
/// atualizando o monitor de saúde e opcionalmente notificando o endereço vinculado.
pub async fn serve_libp2p_with_health_and_shutdown<F>(
    server: &OmniNodeServer,
    shutdown: F,
    health: &OmniNodeHealthMonitor,
    bound_tx: Option<oneshot::Sender<(PeerId, Multiaddr)>>,
) -> io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let (multi_tx, multi_rx) = oneshot::channel::<(PeerId, Vec<Multiaddr>)>();
    let forward = async move {
        if let (Some(tx), Ok((peer_id, addrs))) = (bound_tx, multi_rx.await) {
            if let Some(first) = addrs.into_iter().next() {
                let _ = tx.send((peer_id, first));
            }
        }
    };
    let forward_handle = tokio::spawn(forward);
    let result = serve_libp2p_multiaddr_with_health_and_shutdown(
        server,
        Vec::new(),
        Arc::new(StrictBrowserTransportPolicy::strict_default()),
        None,
        shutdown,
        health,
        Some(multi_tx),
    )
    .await;
    let _ = forward_handle.await;
    result
}

/// Executa o swarm `libp2p` multi-transporte do `OmniNodeServer` escutando o endereço primário
/// e endereços adicionais browser-compatíveis (ex.: `/webrtc-direct`, `/quic-v1`, `/p2p-circuit`),
/// aplicando [`BrowserTransportPolicy`] e registrando modo NAT/relay explícito sem *spoofing*.
#[allow(clippy::too_many_arguments)]
pub async fn serve_libp2p_multiaddr_with_health_and_shutdown<F>(
    server: &OmniNodeServer,
    extra_listen_addrs: Vec<Multiaddr>,
    browser_policy: Arc<dyn BrowserTransportPolicy>,
    nat_relay_records: Option<Arc<RwLock<Vec<ExplicitNatRelayRecord>>>>,
    shutdown: F,
    health: &OmniNodeHealthMonitor,
    bound_addrs_tx: Option<oneshot::Sender<(PeerId, Vec<Multiaddr>)>>,
) -> io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    browser_policy
        .validate_policy()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

    tokio::pin!(shutdown);
    let guard_policy = server.guard_policy().clone();
    let admission_policy = server.admission_policy();
    let rate_limiter = TokenBucketRateLimiter::<PeerId>::from_policy(&guard_policy);
    let worker_pool = BoundedWorkerPool::from_policy(&guard_policy);
    let reply_capacity = guard_policy
        .worker_pool_concurrency
        .saturating_mul(4)
        .max(16);
    let (reply_tx, mut reply_rx) = mpsc::channel::<OutboundReply>(reply_capacity);

    let identity = server.identity().clone();
    let local_peer_id = identity.public().to_peer_id();
    let relay_config = relay_server_config_from_guard(&guard_policy);

    let mut swarm = build_unified_swarm(
        identity.clone(),
        move |relay_client| OmniNodeBehaviour {
            connection_limits: connection_limits_behaviour(&guard_policy),
            identify: identify::Behaviour::new(identify::Config::new(
                OMNINODE_IDENTIFY_PROTOCOL.to_string(),
                identity.public(),
            )),
            relay_server: relay::Behaviour::new(local_peer_id, relay_config),
            relay_client,
            autonat: autonat::Behaviour::new(local_peer_id, autonat::Config::default()),
            dcutr: dcutr::Behaviour::new(local_peer_id),
            rpc: request_response::Behaviour::with_codec(
                bounded_rpc_codec(),
                [(
                    StreamProtocol::new(OMNINODE_RPC_PROTOCOL),
                    ProtocolSupport::Full,
                )],
                request_response::Config::default(),
            ),
            chunks: request_response::Behaviour::with_codec(
                bounded_chunk_codec(),
                [(
                    StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                    ProtocolSupport::Full,
                )],
                request_response::Config::default(),
            ),
        },
        Duration::from_secs(30),
    )?;

    let mut listen_targets = Vec::with_capacity(1 + extra_listen_addrs.len());
    listen_targets.push(server.listen_addr().clone());
    listen_targets.extend(extra_listen_addrs);

    let expected_listeners = listen_targets.len();
    for addr in listen_targets {
        swarm
            .listen_on(addr)
            .map_err(|err| io::Error::other(err.to_string()))?;
    }

    let mut bound_addrs = Vec::with_capacity(expected_listeners);
    while bound_addrs.len() < expected_listeners {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                if !address
                    .iter()
                    .any(|proto| matches!(proto, libp2p_core::multiaddr::Protocol::P2pCircuit))
                {
                    swarm.add_external_address(address.clone());
                }
                bound_addrs.push(address);
            }
            SwarmEvent::ListenerError { error, .. } => {
                return Err(io::Error::other(error.to_string()));
            }
            _ => {}
        }
    }

    let _guard = health.loop_exit_guard();
    health.set_listener_ready(true);
    health.beat();

    tracing::info!(
        service = "omninode",
        peer_id = %local_peer_id,
        listeners = ?bound_addrs,
        "Servidor OmniNode libp2p multi-transporte escutando (QUIC + WebRTC + Circuit Relay v2 + AutoNAT + DCUtR + TCP/Noise/Yamux)"
    );

    if let Some(tx) = bound_addrs_tx {
        let _ = tx.send((local_peer_id, bound_addrs));
    }

    let mut nat_reachability = NatReachability::Unknown;
    let mut dcutr_upgraded_peers: HashSet<PeerId> = HashSet::new();
    let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
    heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            _ = heartbeat_ticker.tick() => {
                health.beat();
            }
            Some(reply) = reply_rx.recv() => {
                match reply {
                    OutboundReply::Rpc(channel, response) => {
                        let _ = swarm.behaviour_mut().rpc.send_response(channel, *response);
                    }
                    OutboundReply::Chunk(channel, response) => {
                        let _ = swarm.behaviour_mut().chunks.send_response(channel, response);
                    }
                }
            }
            event = swarm.select_next_some() => {
                health.beat();
                match event {
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        if let Err(reason) = admission_policy.check_peer(&peer_id) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer_id,
                                reason = %reason,
                                "Conexão rejeitada pela política fail-closed de admissão"
                            );
                            let _ = swarm.disconnect_peer_id(peer_id);
                            continue;
                        }
                        let mut observed_addr = match &endpoint {
                            ConnectedPoint::Dialer { address, .. } => address.clone(),
                            ConnectedPoint::Listener {
                                local_addr,
                                send_back_addr,
                            } => {
                                if send_back_addr.iter().any(|p| {
                                    matches!(p, libp2p_core::multiaddr::Protocol::P2pCircuit)
                                }) {
                                    send_back_addr.clone()
                                } else if local_addr.iter().any(|p| {
                                    matches!(
                                        p,
                                        libp2p_core::multiaddr::Protocol::P2pCircuit
                                            | libp2p_core::multiaddr::Protocol::WebRTCDirect
                                            | libp2p_core::multiaddr::Protocol::WebTransport
                                    )
                                }) {
                                    local_addr.clone()
                                } else {
                                    send_back_addr.clone()
                                }
                            }
                        };
                        if observed_addr.iter().any(|p| {
                            matches!(p, libp2p_core::multiaddr::Protocol::P2pCircuit)
                        }) {
                            let has_peer_after_circuit = observed_addr
                                .iter()
                                .skip_while(|p| {
                                    !matches!(p, libp2p_core::multiaddr::Protocol::P2pCircuit)
                                })
                                .skip(1)
                                .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::P2p(_)));
                            if !has_peer_after_circuit {
                                observed_addr.push(libp2p_core::multiaddr::Protocol::P2p(peer_id));
                            }
                        }
                        if let Ok(route) = browser_policy.classify_multiaddr(&observed_addr) {
                            let upgraded = dcutr_upgraded_peers.contains(&peer_id);
                            if let Ok(record) = browser_policy.verify_nat_relay_mode(
                                route,
                                &observed_addr,
                                nat_reachability,
                                upgraded,
                            ) {
                                tracing::info!(
                                    service = "omninode",
                                    peer_id = %peer_id,
                                    route = ?record.route,
                                    mode = ?record.mode,
                                    "Rota browser/relay registrada explicitamente sem spoofing"
                                );
                                if let Some(sink) = &nat_relay_records {
                                    if let Ok(mut guard) = sink.write() {
                                        guard.push(record);
                                    }
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::Autonat(
                        autonat::Event::StatusChanged { new, .. }
                    )) => {
                        nat_reachability = match new {
                            autonat::NatStatus::Public(_) => NatReachability::Public,
                            autonat::NatStatus::Private => NatReachability::Private,
                            autonat::NatStatus::Unknown => NatReachability::Unknown,
                        };
                    }
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::Dcutr(
                        dcutr::Event { remote_peer_id, result }
                    )) => {
                        if result.is_ok() {
                            dcutr_upgraded_peers.insert(remote_peer_id);
                        }
                    }
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::RelayServer(
                        relay::Event::ReservationReqAccepted { src_peer_id, .. }
                    )) => {
                        if let Err(reason) = admission_policy.check_peer(&src_peer_id) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %src_peer_id,
                                reason = %reason,
                                "Reserva Circuit Relay v2 desconectada por falha na política de admissão"
                            );
                            let _ = swarm.disconnect_peer_id(src_peer_id);
                        }
                    }
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::Rpc(
                        request_response::Event::Message {
                            peer,
                            message: request_response::Message::Request {
                                request,
                                channel,
                                ..
                            },
                            ..
                        }
                    )) => {
                        if let Err(reason) = admission_policy.check_peer(&peer) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                reason = %reason,
                                "Requisição RPC recusada antes de alocar verificação"
                            );
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        if !rate_limiter.check_and_consume(&peer) {
                            let _ = swarm.behaviour_mut().rpc.send_response(
                                channel,
                                OmniNodeResponse::Error {
                                    message: "Limite de taxa excedido para o par".to_string(),
                                },
                            );
                            continue;
                        }
                        if let OmniNodeRequest::PeerHandshake { credentials } = request {
                            match server.verify_peer_handshake(&peer, &credentials) {
                                Ok(admission) => {
                                    tracing::info!(
                                        service = "omninode",
                                        peer_id = %peer,
                                        agent_did = %admission.agent_did,
                                        status_sequence = admission.status_sequence,
                                        expires_at = admission.expires_at_unix_secs,
                                        "Handshake P0 KYA/BSL admitido para o par"
                                    );
                                    let _ = swarm.behaviour_mut().rpc.send_response(
                                        channel,
                                        OmniNodeResponse::HandshakeAdmitted { admission },
                                    );
                                }
                                Err(reason) => {
                                    tracing::warn!(
                                        service = "omninode",
                                        peer_id = %peer,
                                        reason = %reason,
                                        "Handshake P0 KYA/BSL rejeitado (fail-closed)"
                                    );
                                    let _ = swarm.behaviour_mut().rpc.send_response(
                                        channel,
                                        OmniNodeResponse::Error {
                                            message: format!(
                                                "handshake P0 rejeitado (fail-closed): {reason}"
                                            ),
                                        },
                                    );
                                }
                            }
                            continue;
                        }
                        if let Err(reason) = server.check_peer_handshake_admission(&peer) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                reason = %reason,
                                "Requisição RPC recusada: handshake P0 KYA/BSL ausente ou expirado (fail-closed)"
                            );
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        let srv = server.clone();
                        let tx = reply_tx.clone();
                        if worker_pool
                            .try_spawn(async move {
                                let response = srv.handle_request(request).await;
                                let _ = tx
                                    .send(OutboundReply::Rpc(channel, Box::new(response)))
                                    .await;
                            })
                            .is_err()
                        {
                            // Pool de workers saturado: descarta requisição sem travar o loop de eventos.
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                "Pool de workers P2P saturado ao despachar requisição RPC"
                            );
                        }
                    }
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::Chunks(
                        request_response::Event::Message {
                            peer,
                            message: request_response::Message::Request {
                                request,
                                channel,
                                ..
                            },
                            ..
                        }
                    )) => {
                        if let Err(reason) = admission_policy.check_peer(&peer) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                reason = %reason,
                                "Requisição de chunk recusada antes de leitura de armazenamento"
                            );
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        if let Err(reason) = server.check_peer_handshake_admission(&peer) {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                reason = %reason,
                                "Requisição de chunk recusada: handshake P0 KYA/BSL ausente ou expirado (fail-closed)"
                            );
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        if !rate_limiter.check_and_consume(&peer) {
                            let _ = swarm
                                .behaviour_mut()
                                .chunks
                                .send_response(channel, ChunkResponse { data: None });
                            continue;
                        }
                        let storage = server.storage.clone();
                        let tx = reply_tx.clone();
                        if worker_pool
                            .try_spawn(async move {
                                let cid = request.cid;
                                let data = match storage.get_by_cid_str_async(cid.clone()).await {
                                    Ok(bytes) => bytes,
                                    Err(err) => {
                                        tracing::error!(
                                            service = "omninode",
                                            cid = %cid,
                                            error = %err,
                                            "Erro ao ler chunk no armazenamento assíncrono"
                                        );
                                        None
                                    }
                                };
                                let _ = tx
                                    .send(OutboundReply::Chunk(channel, ChunkResponse { data }))
                                    .await;
                            })
                            .is_err()
                        {
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                "Pool de workers P2P saturado ao despachar requisição de chunk"
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

/// Cliente `libp2p` multi-transporte autenticado para enviar uma requisição `OmniNodeRequest`
/// sobre TCP/Noise/Yamux, QUIC/WebTransport, WebRTC (`/webrtc-direct/certhash/...`) ou
/// `Circuit Relay v2` autenticado (`/p2p/<relay>/p2p-circuit/p2p/<destino>`).
pub async fn send_request(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
) -> io::Result<OmniNodeResponse> {
    let identity = client_identity.clone();
    let local_peer_id = identity.public().to_peer_id();
    let mut swarm = build_unified_swarm(
        identity.clone(),
        move |relay_client| OmniNodeClientBehaviour {
            identify: identify::Behaviour::new(identify::Config::new(
                OMNINODE_IDENTIFY_PROTOCOL.to_string(),
                identity.public(),
            )),
            relay_client,
            dcutr: dcutr::Behaviour::new(local_peer_id),
            rpc: request_response::Behaviour::with_codec(
                bounded_rpc_codec(),
                [(
                    StreamProtocol::new(OMNINODE_RPC_PROTOCOL),
                    ProtocolSupport::Outbound,
                )],
                request_response::Config::default()
                    .with_request_timeout(DEFAULT_RPC_CLIENT_TIMEOUT),
            ),
        },
        DEFAULT_RPC_CLIENT_TIMEOUT,
    )?;

    let needs_webrtc_listener = remote_addr
        .iter()
        .any(|proto| matches!(proto, libp2p_core::multiaddr::Protocol::WebRTCDirect));
    if needs_webrtc_listener {
        let local_webrtc: Multiaddr = "/ip4/127.0.0.1/udp/0/webrtc-direct"
            .parse()
            .expect("multiaddr WebRTC local válido");
        swarm
            .listen_on(local_webrtc)
            .map_err(|err| io::Error::other(err.to_string()))?;
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { .. } => break,
                SwarmEvent::ListenerError { error, .. } => {
                    return Err(io::Error::other(error.to_string()));
                }
                _ => {}
            }
        }
    }

    let dial_opts = DialOpts::peer_id(remote_peer_id)
        .addresses(vec![remote_addr])
        .build();
    swarm
        .dial(dial_opts)
        .map_err(|err| io::Error::new(io::ErrorKind::ConnectionRefused, err.to_string()))?;

    let mut request_sent = false;
    let payload = request.clone();

    let rpc_future = async move {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. }
                    if peer_id == remote_peer_id && !request_sent =>
                {
                    request_sent = true;
                    swarm
                        .behaviour_mut()
                        .rpc
                        .send_request(&remote_peer_id, payload.clone());
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. }
                    if peer_id.is_none() || peer_id == Some(remote_peer_id) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("falha ao conectar ao OmniNode: {error}"),
                    ));
                }
                SwarmEvent::ConnectionClosed { peer_id, .. } if peer_id == remote_peer_id => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "conexão encerrada pelo OmniNode (par não admitido ou desconectado)",
                    ));
                }
                SwarmEvent::Behaviour(OmniNodeClientBehaviourEvent::Rpc(
                    request_response::Event::Message {
                        message: request_response::Message::Response { response, .. },
                        ..
                    },
                )) => {
                    return Ok(response);
                }
                SwarmEvent::Behaviour(OmniNodeClientBehaviourEvent::Rpc(
                    request_response::Event::OutboundFailure { error, .. },
                )) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("falha na requisição libp2p ao OmniNode: {error}"),
                    ));
                }
                _ => {}
            }
        }
    };

    tokio::time::timeout(DEFAULT_RPC_CLIENT_TIMEOUT, rpc_future)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "tempo limite excedido aguardando resposta do OmniNode",
            )
        })?
}

/// Cliente browser-compatível fail-closed: valida `remote_addr` contra [`BrowserTransportPolicy`]
/// antes de discar, executa a chamada RPC real e retorna o registro explícito de modo NAT/relay
/// sem *spoofing*.
pub async fn send_request_with_policy(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    policy: &dyn BrowserTransportPolicy,
    nat_reachability: NatReachability,
) -> Result<(OmniNodeResponse, ExplicitNatRelayRecord), BrowserTransportError> {
    let route = policy.validate_dial_addr(&remote_addr)?;
    let record = policy.verify_nat_relay_mode(route, &remote_addr, nat_reachability, false)?;
    let response = send_request(client_identity, remote_peer_id, remote_addr, request)
        .await
        .map_err(|err| BrowserTransportError::TransportNotSupported {
            address: format!("erro de transporte ao discar {remote_peer_id}: {err}"),
        })?;
    Ok((response, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-omninode-libp2p-key-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_or_create_creates_0600_keyfile_and_reloads_same_peer_id() {
        let dir = unique_test_dir("create-reload");
        let key_path = dir.join("identity.key");

        let created = load_or_create_persistent_keypair(&key_path)
            .expect("criar chave de identidade atomicamente em 0600");
        let sym_meta = std::fs::symlink_metadata(&key_path).expect("ler metadados");
        assert!(!sym_meta.file_type().is_symlink());
        assert!(sym_meta.file_type().is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(sym_meta.permissions().mode() & 0o777, 0o600);
        }

        let reloaded =
            load_or_create_persistent_keypair(&key_path).expect("recarregar chave 0600 existente");
        assert_eq!(
            created.public().to_peer_id(),
            reloaded.public().to_peer_id()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_permissive_modes_and_symlinks_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = unique_test_dir("reject-permissive-symlink");
        let key_path = dir.join("identity.key");
        let _ = load_or_create_persistent_keypair(&key_path).expect("criar chave 0600");

        for bad_mode in [0o644u32, 0o640, 0o604, 0o666] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode))
                .expect("definir permissão permissiva");
            let err_load = load_persistent_keypair(&key_path)
                .expect_err("load_persistent_keypair deve rejeitar permissão permissiva");
            assert_eq!(err_load.kind(), io::ErrorKind::PermissionDenied);

            let err_or_create = load_or_create_persistent_keypair(&key_path)
                .expect_err("load_or_create_persistent_keypair deve rejeitar permissão permissiva");
            assert_eq!(err_or_create.kind(), io::ErrorKind::PermissionDenied);
        }

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restaurar 0600");

        let valid_symlink = dir.join("valid-symlink.key");
        symlink(&key_path, &valid_symlink).expect("criar symlink válido");
        assert_eq!(
            load_persistent_keypair(&valid_symlink)
                .expect_err("load_persistent_keypair deve rejeitar symlink válido")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            load_or_create_persistent_keypair(&valid_symlink)
                .expect_err("load_or_create_persistent_keypair deve rejeitar symlink válido")
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let dangling_symlink = dir.join("dangling-symlink.key");
        symlink(dir.join("nonexistent-target.key"), &dangling_symlink)
            .expect("criar symlink quebrado");
        assert_eq!(
            load_or_create_persistent_keypair(&dangling_symlink)
                .expect_err("load_or_create_persistent_keypair deve rejeitar symlink quebrado")
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_persistent_keypair_rejects_oversized_and_symlink_atomically() {
        let dir = unique_test_dir("oversized-symlink-atomic");
        let valid_key_path = dir.join("valid.key");
        let _ = load_or_create_persistent_keypair(&valid_key_path).expect("criar chave 0600");

        // 1. Diretório (não-regular) deve falhar fechado com InvalidInput.
        let dir_err = load_persistent_keypair(&dir)
            .expect_err("diretório não pode ser aceito como arquivo de chave");
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

        // 2. Arquivo de chave acima de MAX_LIBP2P_KEYFILE_BYTES deve falhar fechado mesmo em 0600.
        let oversized_path = dir.join("oversized.key");
        let oversized_file = std::fs::File::create(&oversized_path).unwrap();
        oversized_file
            .set_len((MAX_LIBP2P_KEYFILE_BYTES as u64) + 1)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&oversized_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let oversized_err = load_persistent_keypair(&oversized_path)
            .expect_err("arquivo de chave acima do limite deve ser rejeitado");
        assert_eq!(oversized_err.kind(), io::ErrorKind::InvalidData);
        assert!(
            oversized_err
                .to_string()
                .contains(&MAX_LIBP2P_KEYFILE_BYTES.to_string()),
            "mensagem de erro deve mencionar o limite MAX_LIBP2P_KEYFILE_BYTES, obtido: {oversized_err}"
        );

        // 3. Symlink para chave válida deve falhar fechado atomicamente via O_NOFOLLOW.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_path = dir.join("atomic-symlink.key");
            symlink(&valid_key_path, &sym_path).unwrap();
            let sym_err = load_persistent_keypair(&sym_path)
                .expect_err("symlink de chave deve ser rejeitado atomicamente");
            assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
