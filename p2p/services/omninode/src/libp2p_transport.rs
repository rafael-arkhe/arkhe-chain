//! Transporte unificado `libp2p` (TCP + Noise + Yamux + CBOR) do `omninode`.
//!
//! Serve simultaneamente os protocolos `/arkhe/omninode/rpc/1.0.0` (`OmniNodeRequest`) e
//! `/arkhe/omninode/chunk/1.0.0` (`ChunkRequest`) sob um único swarm protegido por
//! `connection_limits::Behaviour`, `PeerAdmissionPolicy`, `TokenBucketRateLimiter<PeerId>`
//! e `BoundedWorkerPool`.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use arkhe_omninode_client::{ChunkRequest, ChunkResponse, CHUNK_FETCH_PROTOCOL};
use arkhe_p2p_guard::{
    connection_limits_behaviour, BoundedWorkerPool, PeerAdmissionError, QuarantineDecision,
    TokenBucketRateLimiter, ViolationKind,
};
use futures::StreamExt;
use libp2p_connection_limits as connection_limits;
use libp2p_core::{upgrade, Multiaddr, Transport};
use libp2p_identity::{Keypair, PeerId};
use libp2p_noise as noise;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::dial_opts::DialOpts;
use libp2p_swarm::{self as swarm, NetworkBehaviour, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_yamux as yamux;
use tokio::sync::{mpsc, oneshot};

use crate::health::OmniNodeHealthMonitor;
use crate::privacy_overlay::{
    bridge_overlay_connection_to_loopback, ensure_domain_b_runtime, OverlayDialer, OverlayProbe,
    OverlayTarget, PolymorphicOverlayDialer, PrivacyMode, PrivacyOverlayPolicy,
};
use crate::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer, MAX_REQUEST_BYTES};

/// Protocolo `libp2p` request-response CBOR para chamadas RPC do `omninode`.
pub const OMNINODE_RPC_PROTOCOL: &str = "/arkhe/omninode/rpc/1.0.0";

const DEFAULT_RPC_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

mod behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p_swarm::derive_prelude")]
    pub(super) struct OmniNodeBehaviour {
        pub(super) connection_limits: connection_limits::Behaviour,
        pub(super) rpc: request_response::Behaviour<
            request_response::cbor::codec::Codec<OmniNodeRequest, OmniNodeResponse>,
        >,
        pub(super) chunks: request_response::Behaviour<
            request_response::cbor::codec::Codec<ChunkRequest, ChunkResponse>,
        >,
    }
}

use behaviour::{OmniNodeBehaviour, OmniNodeBehaviourEvent};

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

fn build_tcp_swarm<B: NetworkBehaviour>(
    identity: Keypair,
    behaviour: B,
    idle_connection_timeout: Duration,
) -> io::Result<Swarm<B>> {
    let peer_id = identity.public().to_peer_id();
    let noise_cfg =
        noise::Config::new(&identity).map_err(|err| io::Error::other(err.to_string()))?;
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise_cfg)
        .multiplex(yamux::Config::default())
        .boxed();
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

    let mut swarm = build_tcp_swarm(
        server.identity().clone(),
        OmniNodeBehaviour {
            connection_limits: connection_limits_behaviour(&guard_policy),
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

    let local_peer_id = *swarm.local_peer_id();
    swarm
        .listen_on(server.listen_addr().clone())
        .map_err(|err| io::Error::other(err.to_string()))?;

    let bound_addr = loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => break address,
            SwarmEvent::ListenerError { error, .. } => {
                return Err(io::Error::other(error.to_string()));
            }
            _ => {}
        }
    };

    let _guard = health.loop_exit_guard();
    health.set_listener_ready(true);
    health.beat();

    tracing::info!(
        service = "omninode",
        peer_id = %local_peer_id,
        listen = %bound_addr,
        "Servidor OmniNode libp2p escutando (Noise + Yamux + CBOR)"
    );

    if let Some(tx) = bound_tx {
        let _ = tx.send((local_peer_id, bound_addr));
    }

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
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        if let Err(reason) = admission_policy.check_peer(&peer_id) {
                            if !matches!(
                                reason,
                                PeerAdmissionError::Quarantined { .. }
                                    | PeerAdmissionError::QuarantineStoreUnavailable { .. }
                            ) {
                                let _ = server
                                    .record_peer_violation(&peer_id, ViolationKind::AclDenied);
                            }
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer_id,
                                reason = %reason,
                                "Conexão rejeitada pela política fail-closed de admissão"
                            );
                            let _ = swarm.disconnect_peer_id(peer_id);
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
                            if !matches!(
                                reason,
                                PeerAdmissionError::Quarantined { .. }
                                    | PeerAdmissionError::QuarantineStoreUnavailable { .. }
                            ) {
                                let _ =
                                    server.record_peer_violation(&peer, ViolationKind::AclDenied);
                            }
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
                            match server
                                .record_peer_violation(&peer, ViolationKind::RateLimitExceeded)
                            {
                                Ok(QuarantineDecision::Quarantined { record, signal }) => {
                                    server.revoke_peer_handshake(&peer);
                                    tracing::warn!(
                                        service = "omninode",
                                        peer_id = %peer,
                                        strike_count = record.strike_count,
                                        banned_until_unix_secs = record.banned_until_unix_secs,
                                        signal_digest = %hex::encode(signal.signal_digest),
                                        "Par colocado em quarentena persistente por flood de taxa; revogação propagada"
                                    );
                                    let _ = swarm.behaviour_mut().rpc.send_response(
                                        channel,
                                        OmniNodeResponse::Error {
                                            message: format!(
                                                "Par em quarentena por excesso de taxa até {} (strike {})",
                                                record.banned_until_unix_secs,
                                                record.strike_count
                                            ),
                                        },
                                    );
                                    let _ = swarm.disconnect_peer_id(peer);
                                }
                                Ok(QuarantineDecision::Warning {
                                    violations,
                                    remaining_before_ban,
                                }) => {
                                    let _ = swarm.behaviour_mut().rpc.send_response(
                                        channel,
                                        OmniNodeResponse::Error {
                                            message: format!(
                                                "Limite de taxa excedido para o par (violação {violations}; restam {remaining_before_ban} antes da quarentena)"
                                            ),
                                        },
                                    );
                                }
                                Err(err) => {
                                    server.revoke_peer_handshake(&peer);
                                    tracing::error!(
                                        service = "omninode",
                                        peer_id = %peer,
                                        error = %err,
                                        "Falha fail-closed ao persistir violação de taxa na quarentena"
                                    );
                                    let _ = swarm.behaviour_mut().rpc.send_response(
                                        channel,
                                        OmniNodeResponse::Error {
                                            message: format!(
                                                "Guarda de quarentena indisponível (fail-closed): {err}"
                                            ),
                                        },
                                    );
                                    let _ = swarm.disconnect_peer_id(peer);
                                }
                            }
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
                                    let quarantine_outcome = server.record_peer_violation(
                                        &peer,
                                        ViolationKind::HandshakeFailed,
                                    );
                                    let should_disconnect = matches!(
                                        quarantine_outcome,
                                        Ok(QuarantineDecision::Quarantined { .. }) | Err(_)
                                    );
                                    tracing::warn!(
                                        service = "omninode",
                                        peer_id = %peer,
                                        reason = %reason,
                                        quarantined = should_disconnect,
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
                                    if should_disconnect {
                                        let _ = swarm.disconnect_peer_id(peer);
                                    }
                                }
                            }
                            continue;
                        }
                        if let Err(reason) = server.check_peer_handshake_admission(&peer) {
                            let _ = server
                                .record_peer_violation(&peer, ViolationKind::HandshakeFailed);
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
                        let (channel_tx, channel_rx) = oneshot::channel();
                        if worker_pool
                            .try_spawn(async move {
                                let Ok(channel) = channel_rx.await else {
                                    return;
                                };
                                let response = srv.handle_request(request).await;
                                let _ = tx
                                    .send(OutboundReply::Rpc(channel, Box::new(response)))
                                    .await;
                            })
                            .is_err()
                        {
                            // Pool de workers saturado: responde fail-closed sem travar o loop de eventos.
                            tracing::warn!(
                                service = "omninode",
                                peer_id = %peer,
                                "Pool de workers P2P saturado ao despachar requisição RPC"
                            );
                            let _ = swarm.behaviour_mut().rpc.send_response(
                                channel,
                                OmniNodeResponse::Error {
                                    message: "Pool de workers P2P saturado (backpressure fail-closed)"
                                        .to_string(),
                                },
                            );
                        } else {
                            let _ = channel_tx.send(channel);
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
                            if !matches!(
                                reason,
                                PeerAdmissionError::Quarantined { .. }
                                    | PeerAdmissionError::QuarantineStoreUnavailable { .. }
                            ) {
                                let _ =
                                    server.record_peer_violation(&peer, ViolationKind::AclDenied);
                            }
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
                            let _ = server
                                .record_peer_violation(&peer, ViolationKind::HandshakeFailed);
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
                            let outcome = server
                                .record_peer_violation(&peer, ViolationKind::RateLimitExceeded);
                            let _ = swarm
                                .behaviour_mut()
                                .chunks
                                .send_response(channel, ChunkResponse { data: None });
                            if matches!(
                                outcome,
                                Ok(QuarantineDecision::Quarantined { .. }) | Err(_)
                            ) {
                                server.revoke_peer_handshake(&peer);
                                let _ = swarm.disconnect_peer_id(peer);
                            }
                            continue;
                        }
                        let storage = server.storage.clone();
                        let tx = reply_tx.clone();
                        let (channel_tx, channel_rx) = oneshot::channel();
                        if worker_pool
                            .try_spawn(async move {
                                let Ok(channel) = channel_rx.await else {
                                    return;
                                };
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
                            let _ = swarm
                                .behaviour_mut()
                                .chunks
                                .send_response(channel, ChunkResponse { data: None });
                        } else {
                            let _ = channel_tx.send(channel);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

/// Cliente `libp2p` autenticado para enviar uma requisição `OmniNodeRequest` sobre
/// TCP + Noise + Yamux + CBOR (`/arkhe/omninode/rpc/1.0.0`), usando o [`OverlayDialer`]
/// padrão (`PrivacyMode::Standard`) em Domínio B.
pub async fn send_request(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
) -> io::Result<OmniNodeResponse> {
    let default_dialer = PolymorphicOverlayDialer::standard();
    send_request_with_overlay(
        client_identity,
        remote_peer_id,
        remote_addr,
        request,
        &default_dialer,
    )
    .await
}

/// Envia uma requisição `OmniNodeRequest` substituindo o dialer direto quando
/// `policy.mode != PrivacyMode::Standard` (`I-06`, `P2P-AC13..AC15`).
///
/// Antes de abrir qualquer conexão de saída:
/// 1. Valida `policy` em modo fail-closed (rejeitando `allow_clearnet_fallback=true` fora de `Standard`).
/// 2. Executa `probe.probe(policy)` para confirmar saúde do sidecar Tor e/ou interface WireGuard.
/// 3. Valida `policy.ensure_dial_permitted(&remote_addr, &health)`, bloqueando discagem clearnet
///    direta sem nunca fazer fallback silencioso.
pub async fn send_request_with_privacy_policy(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    policy: &PrivacyOverlayPolicy,
    probe: &dyn OverlayProbe,
) -> io::Result<OmniNodeResponse> {
    policy.validate().map_err(io::Error::from)?;
    if !policy.mode.allows_direct_clearnet() {
        let health = probe.probe(policy).await.map_err(io::Error::from)?;
        policy
            .ensure_dial_permitted(&remote_addr, &health)
            .map_err(io::Error::from)?;
    }

    execute_rpc_over_multiaddr(client_identity, remote_peer_id, remote_addr, request, None).await
}

/// Cliente `libp2p` autenticado protegido por [`OverlayDialer`] polimórfico (`Standard`,
/// `TorRequired`, `WireGuardRequired`, `TorOnly`, `WireGuardOnly` ou `TorOverWireGuard`).
///
/// Em modos restritos, o dial ocorre exclusivamente através do gateway de overlay via ponte
/// loopback efêmera; qualquer falha do proxy ou perda do túnel aborta em modo fail-closed
/// sem jamais discar `remote_addr` em clearnet.
pub async fn send_request_with_overlay(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    dialer: &dyn OverlayDialer,
) -> io::Result<OmniNodeResponse> {
    ensure_domain_b_runtime()
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

    let (effective_addr, bridge_guard) = match dialer.privacy_mode() {
        PrivacyMode::Standard => (remote_addr, None),
        PrivacyMode::TorRequired
        | PrivacyMode::WireGuardRequired
        | PrivacyMode::TorOnly
        | PrivacyMode::WireGuardOnly
        | PrivacyMode::TorOverWireGuard => {
            let target = OverlayTarget::from_multiaddr(&remote_addr)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            let overlay_conn = dialer
                .dial(&target)
                .await
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
            let (bridge_addr, bridge_handle) =
                bridge_overlay_connection_to_loopback(overlay_conn).await?;
            let bridge_multiaddr: Multiaddr =
                format!("/ip4/{}/tcp/{}", bridge_addr.ip(), bridge_addr.port())
                    .parse()
                    .map_err(|err: libp2p_core::multiaddr::Error| {
                        io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
                    })?;
            (bridge_multiaddr, Some(bridge_handle))
        }
    };

    execute_rpc_over_multiaddr(
        client_identity,
        remote_peer_id,
        effective_addr,
        request,
        bridge_guard,
    )
    .await
}

async fn execute_rpc_over_multiaddr(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    effective_addr: Multiaddr,
    request: &OmniNodeRequest,
    bridge_guard: Option<tokio::task::JoinHandle<()>>,
) -> io::Result<OmniNodeResponse> {
    let mut swarm = build_tcp_swarm(
        client_identity.clone(),
        request_response::Behaviour::with_codec(
            bounded_rpc_codec(),
            [(
                StreamProtocol::new(OMNINODE_RPC_PROTOCOL),
                ProtocolSupport::Outbound,
            )],
            request_response::Config::default().with_request_timeout(DEFAULT_RPC_CLIENT_TIMEOUT),
        ),
        DEFAULT_RPC_CLIENT_TIMEOUT,
    )?;

    let dial_opts = DialOpts::peer_id(remote_peer_id)
        .addresses(vec![effective_addr])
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
                        .send_request(&remote_peer_id, payload.clone());
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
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
                SwarmEvent::Behaviour(request_response::Event::Message {
                    message: request_response::Message::Response { response, .. },
                    ..
                }) => {
                    return Ok(response);
                }
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    error, ..
                }) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("falha na requisição libp2p ao OmniNode: {error}"),
                    ));
                }
                _ => {}
            }
        }
    };

    let result = tokio::time::timeout(DEFAULT_RPC_CLIENT_TIMEOUT, rpc_future)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "tempo limite excedido aguardando resposta do OmniNode",
            )
        })?;

    if let Some(handle) = bridge_guard {
        handle.abort();
    }

    result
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
