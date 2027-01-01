//! Transporte unificado multi-transporte `libp2p` Onda 1 (TCP + Noise + Yamux + QUIC v1 +
//! `Circuit Relay v2` autenticado + `AutoNAT` + `DCUtR` + CBOR) e listener `WebTransport`
//! (HTTP/3 sobre QUIC + TLS 1.3 com `certhash` Ed25519 rotacionável) do `omninode`
//! (`I-05`, `P2P-AC09..AC12`). O suporte experimental a WebRTC permanece isolado no sidecar
//! `p2p/experimental/webrtc-bridge` (`NOT_PRODUCTION_QUALIFIED`).
//!
//! WebRTC (`libp2p-webrtc`) permanece programado para a Onda 2 (alinhado a
//! `transport_route::TransportWaveStatus`) até que o upstream `webrtc-dtls` migre de
//! `p256 0.13`/`crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`) para `>= 0.7.6`.
//!
//! Serve simultaneamente os protocolos `/arkhe/omninode/rpc/1.0.0` (`OmniNodeRequest`) e
//! `/arkhe/omninode/chunk/1.0.0` (`ChunkRequest`) sob um único swarm protegido por
//! `connection_limits::Behaviour`, `relay::Behaviour` (servidor/cliente Circuit Relay v2 com
//! quotas herdadas de `arkhe-p2p-guard::P2pGuardPolicy`), `TransportAntiDowngradePolicy`,
//! [`P2TransportPolicy`], `PeerAdmissionPolicy`, `TokenBucketRateLimiter<PeerId>` e
//! `BoundedWorkerPool`.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arkhe_core::{from_canonical_cbor, to_canonical_cbor};
use arkhe_omninode_client::{ChunkRequest, ChunkResponse, CHUNK_FETCH_PROTOCOL};
use arkhe_p2p_guard::{
    connection_limits_behaviour, BoundedWorkerPool, PeerAdmissionError, QuarantineDecision,
    TokenBucketRateLimiter, ViolationKind,
};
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
use libp2p_yamux as yamux;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::health::OmniNodeHealthMonitor;
use crate::pqc_transport::{
    build_hybrid_tls_crypto_provider, HybridIdentityProof, PqcTransportPolicy,
    HYBRID_IDENTITY_ML_DSA_CONTEXT,
};
use crate::privacy_overlay::{
    bridge_overlay_connection_to_loopback, ensure_domain_b_runtime, OverlayDialer, OverlayProbe,
    OverlayTarget, PolymorphicOverlayDialer, PrivacyMode, PrivacyOverlayPolicy,
    SidecarOverlayHealth, TorSocks5Config,
};
use crate::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer, MAX_REQUEST_BYTES};
use crate::transport_route::{
    relay_server_config_from_guard, ActiveRouteTracker, CerthashDigest, Ed25519WebTransportCert,
    ExplicitNatRelayRecord, NatReachability, P2TransportPolicy, TransportAntiDowngradePolicy,
    TransportRoute, TransportSecurityError, DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
};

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

/// Envelope CBOR delimitado trafegado em streams bidirecionais `WebTransport` (HTTP/3 + QUIC).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct WebTransportRpcFrame {
    peer_id: String,
    request: OmniNodeRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hybrid_proof: Option<HybridIdentityProof>,
}

/// Constrói o transcript canônico assinado pela prova híbrida `Ed25519 + ML-DSA-65`
/// em frames RPC `WebTransport`.
pub fn build_webtransport_rpc_proof_transcript(
    peer_id: &PeerId,
    request: &OmniNodeRequest,
) -> io::Result<Vec<u8>> {
    let request_cbor = to_canonical_cbor(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let request_hash = blake3::hash(&request_cbor);
    Ok(format!(
        "arkhe-omninode-webtransport-rpc-v1\npeer_id={peer_id}\nrequest_blake3={}",
        request_hash.to_hex()
    )
    .into_bytes())
}

/// Resultado de uma rotação em runtime do certificado Ed25519 `WebTransport`.
#[derive(Clone, Debug)]
pub struct WebTransportCertRotation {
    pub generation: u64,
    pub certhash: CerthashDigest,
    pub multiaddr: Multiaddr,
}

type DialPeerCommand = (PeerId, Multiaddr, oneshot::Sender<io::Result<()>>);

/// Metadados de runtime e controle de rotação de certificado expostos após o bind do `omninode`.
#[derive(Clone, Debug)]
pub struct BoundTransportInfo {
    pub peer_id: PeerId,
    pub libp2p_addr: Multiaddr,
    pub relayed_listen_addr: Option<Multiaddr>,
    pub webtransport_addr: Option<SocketAddr>,
    pub webtransport_multiaddr: Option<Multiaddr>,
    pub certhash: Option<CerthashDigest>,
    rotate_cert_tx: Option<mpsc::Sender<oneshot::Sender<io::Result<WebTransportCertRotation>>>>,
    dial_peer_tx: Option<mpsc::Sender<DialPeerCommand>>,
}

impl BoundTransportInfo {
    /// Solicita uma discagem de saída no swarm em execução do `omninode`, sujeita à validação
    /// contínua fail-closed da [`PrivacyOverlayPolicy`] e [`OverlayProbe`] acopladas ao servidor.
    pub async fn dial_peer(&self, peer_id: PeerId, addr: Multiaddr) -> io::Result<()> {
        let Some(tx) = &self.dial_peer_tx else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "canal de discagem de saída do swarm não está habilitado nesta instância do OmniNode",
            ));
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send((peer_id, addr, reply_tx)).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "loop do OmniNode encerrado antes da discagem de saída",
            )
        })?;
        reply_rx.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "canal de confirmação da discagem de saída encerrado",
            )
        })?
    }

    /// Solicita rotação imediata do certificado Ed25519 do listener `WebTransport` em runtime
    /// via `Endpoint::reload_config(..., false)`, invalidando o `certhash` anterior.
    pub async fn rotate_webtransport_cert(&self) -> io::Result<WebTransportCertRotation> {
        let Some(tx) = &self.rotate_cert_tx else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "listener WebTransport não está habilitado nesta instância do OmniNode",
            ));
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(reply_tx).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "loop do OmniNode encerrado antes da rotação de certificado WebTransport",
            )
        })?;
        reply_rx.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "canal de confirmação da rotação de certificado WebTransport encerrado",
            )
        })?
    }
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

    let tcp_or_relay = OrTransport::new(relay_transport, tcp_transport).map(|out, _| match out {
        Either::Left(v) => v,
        Either::Right(v) => v,
    });
    let unified = OrTransport::new(quic_transport, tcp_or_relay)
        .map(|out, _| match out {
            Either::Left(v) => v,
            Either::Right(v) => v,
        })
        .boxed();

    Ok(unified)
}

/// Construtor unificado multi-transporte `libp2p` Onda 1 (QUIC v1, Circuit Relay v2
/// autenticado e TCP+Noise+Yamux; suporte experimental a WebRTC isolado no sidecar
/// `p2p/experimental/webrtc-bridge` — `NOT_PRODUCTION_QUALIFIED` — e programado para a Onda 2
/// até correção upstream de `RUSTSEC-2026-0387`) que substitui o antigo construtor TCP-only.
fn build_unified_swarm<B, F>(
    identity: Keypair,
    behaviour_fn: F,
    idle_connection_timeout: Duration,
) -> io::Result<Swarm<B>>
where
    B: NetworkBehaviour,
    F: FnOnce(PeerId, relay::client::Behaviour) -> B,
{
    let peer_id = identity.public().to_peer_id();
    let (relay_transport, relay_client) = relay::client::new(peer_id);
    let transport = build_unified_transport(&identity, relay_transport)?;
    let behaviour = behaviour_fn(peer_id, relay_client);
    let config =
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(idle_connection_timeout);
    Ok(Swarm::new(transport, behaviour, peer_id, config))
}

fn webtransport_tls_crypto_provider(
    pqc_policy: &PqcTransportPolicy,
) -> rustls::crypto::CryptoProvider {
    build_hybrid_tls_crypto_provider(pqc_policy)
}

/// Verificador TLS 1.3 estrito (fail-closed) que fixa o `certhash` SHA-256 Ed25519
/// do servidor `WebTransport` e verifica a assinatura criptográfica do handshake TLS 1.3.
#[derive(Debug)]
struct PinnedEd25519CerthashVerifier {
    expected: CerthashDigest,
    policy: TransportAntiDowngradePolicy,
    supported_schemes: Vec<SignatureScheme>,
}

impl PinnedEd25519CerthashVerifier {
    fn new(expected: CerthashDigest, policy: TransportAntiDowngradePolicy) -> Self {
        let provider = webtransport_tls_crypto_provider(&policy.pqc_policy);
        let supported_schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Self {
            expected,
            policy,
            supported_schemes,
        }
    }
}

impl ServerCertVerifier for PinnedEd25519CerthashVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = CerthashDigest::from_cert_der(end_entity.as_ref());
        self.policy
            .validate_webtransport_certhash(&self.expected, &actual)
            .map_err(|err| RustlsError::General(err.to_string()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General(
            "TLS 1.2 recusado no transporte WebTransport (exige QUIC + TLS 1.3)".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let provider = webtransport_tls_crypto_provider(&self.policy.pqc_policy);
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

async fn write_bounded_cbor<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = to_canonical_cbor(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if payload.len() > MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "frame WebTransport ({} bytes) excede MAX_REQUEST_BYTES ({MAX_REQUEST_BYTES})",
                payload.len()
            ),
        ));
    }
    let len_prefix = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_prefix).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_bounded_cbor<R, T>(reader: &mut R) -> io::Result<T>
where
    R: tokio::io::AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "tamanho de frame WebTransport inválido ({len} bytes; limite {MAX_REQUEST_BYTES})"
            ),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    from_canonical_cbor(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

async fn handle_webtransport_session(
    incoming: wtransport::endpoint::IncomingSession,
    server: OmniNodeServer,
    rate_limiter: TokenBucketRateLimiter<PeerId>,
) {
    let route_tracker = server.route_tracker();
    if let Err(err) = server
        .transport_policy()
        .validate_route(TransportRoute::DirectWebTransport)
    {
        route_tracker.record_downgrade_rejection(&err.to_string());
        return;
    }

    let Ok(session_request) = incoming.await else {
        return;
    };
    let Ok(connection) = session_request.accept().await else {
        return;
    };
    let Ok((mut send_stream, mut recv_stream)) = connection.accept_bi().await else {
        return;
    };

    let frame: WebTransportRpcFrame = match read_bounded_cbor(&mut recv_stream).await {
        Ok(frame) => frame,
        Err(err) => {
            tracing::warn!(
                service = "omninode",
                error = %err,
                "Frame CBOR inválido recebido em sessão WebTransport (fail-closed)"
            );
            return;
        }
    };

    let peer_id: PeerId = match frame.peer_id.parse() {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(
                service = "omninode",
                error = %err,
                "PeerId inválido em sessão WebTransport (fail-closed)"
            );
            let _ = write_bounded_cbor(
                &mut send_stream,
                &OmniNodeResponse::Error {
                    message: "PeerId inválido no envelope WebTransport (fail-closed)".to_string(),
                },
            )
            .await;
            return;
        }
    };

    let pqc_policy = &server.transport_policy().pqc_policy;
    if let Some(proof) = frame.hybrid_proof.as_ref() {
        let ed_pk_raw = match hex::decode(&proof.ed25519_public_key_hex) {
            Ok(bytes) => bytes,
            Err(err) => {
                let reason = format!(
                    "chave pública Ed25519 hex inválida na prova híbrida WebTransport: {err}"
                );
                route_tracker.record_downgrade_rejection(&reason);
                let _ = write_bounded_cbor(
                    &mut send_stream,
                    &OmniNodeResponse::Error { message: reason },
                )
                .await;
                let _ = send_stream.finish().await;
                return;
            }
        };
        let ed_pk = match libp2p_identity::ed25519::PublicKey::try_from_bytes(&ed_pk_raw) {
            Ok(pk) => pk,
            Err(err) => {
                let reason =
                    format!("chave pública Ed25519 inválida na prova híbrida WebTransport: {err}");
                route_tracker.record_downgrade_rejection(&reason);
                let _ = write_bounded_cbor(
                    &mut send_stream,
                    &OmniNodeResponse::Error { message: reason },
                )
                .await;
                let _ = send_stream.finish().await;
                return;
            }
        };
        let derived_peer_id = PeerId::from_public_key(&libp2p_identity::PublicKey::from(ed_pk));
        if derived_peer_id != peer_id {
            let reason = format!(
                "prova híbrida WebTransport vinculada a PeerId '{derived_peer_id}' diverge do par declarado '{peer_id}' (fail-closed)"
            );
            route_tracker.record_downgrade_rejection(&reason);
            let _ = write_bounded_cbor(
                &mut send_stream,
                &OmniNodeResponse::Error { message: reason },
            )
            .await;
            let _ = send_stream.finish().await;
            return;
        }
        let transcript = match build_webtransport_rpc_proof_transcript(&peer_id, &frame.request) {
            Ok(t) => t,
            Err(err) => {
                let _ = write_bounded_cbor(
                    &mut send_stream,
                    &OmniNodeResponse::Error {
                        message: format!(
                            "falha ao serializar transcript PQC WebTransport (fail-closed): {err}"
                        ),
                    },
                )
                .await;
                let _ = send_stream.finish().await;
                return;
            }
        };
        if let Err(err) = proof.verify(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT, None) {
            let reason = format!(
                "prova de identidade híbrida PQC inválida em sessão WebTransport (fail-closed): {err}"
            );
            route_tracker.record_downgrade_rejection(&reason);
            tracing::warn!(
                service = "omninode",
                peer_id = %peer_id,
                error = %err,
                "Prova híbrida Ed25519+ML-DSA-65 rejeitada em sessão WebTransport (fail-closed)"
            );
            let _ = write_bounded_cbor(
                &mut send_stream,
                &OmniNodeResponse::Error { message: reason },
            )
            .await;
            let _ = send_stream.finish().await;
            return;
        }
    } else if pqc_policy.is_pqc_strict() || pqc_policy.require_hybrid_identity_proof {
        let reason = "downgrade clássico rejeitado em WebTransport: prova de identidade híbrida PQC obrigatória sob pqc_strict (fail-closed)".to_string();
        route_tracker.record_downgrade_rejection(&reason);
        tracing::warn!(
            service = "omninode",
            peer_id = %peer_id,
            "Sessão WebTransport sem prova híbrida PQC rejeitada sob pqc_strict (fail-closed)"
        );
        let _ = write_bounded_cbor(
            &mut send_stream,
            &OmniNodeResponse::Error { message: reason },
        )
        .await;
        let _ = send_stream.finish().await;
        return;
    }

    let admission_policy = server.admission_policy();
    if let Err(reason) = admission_policy.check_peer(&peer_id) {
        tracing::warn!(
            service = "omninode",
            peer_id = %peer_id,
            reason = %reason,
            "Sessão WebTransport rejeitada pela política fail-closed de admissão"
        );
        let _ = write_bounded_cbor(
            &mut send_stream,
            &OmniNodeResponse::Error {
                message: format!("par não admitido no transporte WebTransport: {reason}"),
            },
        )
        .await;
        return;
    }

    if !rate_limiter.check_and_consume(&peer_id) {
        let _ = write_bounded_cbor(
            &mut send_stream,
            &OmniNodeResponse::Error {
                message: "Limite de taxa excedido para o par".to_string(),
            },
        )
        .await;
        return;
    }

    route_tracker.record_connection(&peer_id, TransportRoute::DirectWebTransport);

    let response = match frame.request {
        OmniNodeRequest::PeerHandshake { credentials } => {
            match server.verify_peer_handshake(&peer_id, &credentials) {
                Ok(admission) => {
                    tracing::info!(
                        service = "omninode",
                        peer_id = %peer_id,
                        agent_did = %admission.agent_did,
                        transport_route = "direct_webtransport",
                        relayed = false,
                        "Handshake P0 KYA/BSL admitido sobre WebTransport"
                    );
                    OmniNodeResponse::HandshakeAdmitted { admission }
                }
                Err(reason) => {
                    tracing::warn!(
                        service = "omninode",
                        peer_id = %peer_id,
                        reason = %reason,
                        transport_route = "direct_webtransport",
                        "Handshake P0 KYA/BSL rejeitado sobre WebTransport (fail-closed)"
                    );
                    OmniNodeResponse::Error {
                        message: format!("handshake P0 rejeitado (fail-closed): {reason}"),
                    }
                }
            }
        }
        other => match server.check_peer_handshake_admission(&peer_id) {
            Ok(()) => server.handle_request(other).await,
            Err(reason) => {
                tracing::warn!(
                    service = "omninode",
                    peer_id = %peer_id,
                    reason = %reason,
                    transport_route = "direct_webtransport",
                    "Requisição RPC sobre WebTransport recusada: handshake P0 ausente ou expirado"
                );
                OmniNodeResponse::Error {
                    message: format!("handshake P0 obrigatório (fail-closed): {reason}"),
                }
            }
        },
    };

    let _ = write_bounded_cbor(&mut send_stream, &response).await;
    let _ = send_stream.finish().await;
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

/// Executa o swarm `libp2p` unificado do `OmniNodeServer` servindo `/arkhe/omninode/rpc/1.0.0`,
/// `/arkhe/omninode/chunk/1.0.0`, `Circuit Relay v2` e opcionalmente `WebTransport` até o sinal
/// de `shutdown`, atualizando o monitor de saúde.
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
    let (info_tx, info_rx) = oneshot::channel::<BoundTransportInfo>();
    if let Some(legacy_tx) = bound_tx {
        tokio::spawn(async move {
            if let Ok(info) = info_rx.await {
                let _ = legacy_tx.send((info.peer_id, info.libp2p_addr));
            }
        });
    }
    serve_libp2p_with_transport_handle(server, shutdown, health, None, Some(info_tx)).await
}

/// Executa o transporte unificado Onda 1 do `OmniNodeServer` (`TCP + Noise + Yamux`, `QUIC v1`,
/// `Circuit Relay v2` autenticado, `AutoNAT`, `DCUtR` e `WebTransport` com `certhash` Ed25519
/// rotacionável; WebRTC programado para a Onda 2), aceitando opcionalmente um endereço de reserva
/// `/p2p-circuit` em um nó relay e notificando [`BoundTransportInfo`].
pub async fn serve_libp2p_with_transport_handle<F>(
    server: &OmniNodeServer,
    shutdown: F,
    health: &OmniNodeHealthMonitor,
    relay_circuit_listen_addr: Option<Multiaddr>,
    bound_info_tx: Option<oneshot::Sender<BoundTransportInfo>>,
) -> io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    serve_libp2p_core(
        server,
        Vec::new(),
        Arc::new(TransportAntiDowngradePolicy::browser_strict()),
        None,
        relay_circuit_listen_addr,
        shutdown,
        health,
        bound_info_tx,
        None,
    )
    .await
}

/// Executa o swarm `libp2p` multi-transporte do `OmniNodeServer` escutando o endereço primário
/// e endereços adicionais da Onda 1 (ex.: `/quic-v1`, `/p2p-circuit`),
/// aplicando [`P2TransportPolicy`] e registrando modo NAT/relay explícito sem *spoofing*.
#[allow(clippy::too_many_arguments)]
pub async fn serve_libp2p_multiaddr_with_health_and_shutdown<F>(
    server: &OmniNodeServer,
    extra_listen_addrs: Vec<Multiaddr>,
    browser_policy: Arc<dyn P2TransportPolicy>,
    nat_relay_records: Option<Arc<RwLock<Vec<ExplicitNatRelayRecord>>>>,
    shutdown: F,
    health: &OmniNodeHealthMonitor,
    bound_addrs_tx: Option<oneshot::Sender<(PeerId, Vec<Multiaddr>)>>,
) -> io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    serve_libp2p_core(
        server,
        extra_listen_addrs,
        browser_policy,
        nat_relay_records,
        None,
        shutdown,
        health,
        None,
        bound_addrs_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_libp2p_core<F>(
    server: &OmniNodeServer,
    extra_listen_addrs: Vec<Multiaddr>,
    browser_policy: Arc<dyn P2TransportPolicy>,
    nat_relay_records: Option<Arc<RwLock<Vec<ExplicitNatRelayRecord>>>>,
    relay_circuit_listen_addr: Option<Multiaddr>,
    shutdown: F,
    health: &OmniNodeHealthMonitor,
    bound_info_tx: Option<oneshot::Sender<BoundTransportInfo>>,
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
    let transport_policy = server.transport_policy().clone();
    let privacy_policy = server.privacy_overlay_policy().clone();
    let overlay_probe = server.overlay_probe();
    let route_tracker = server.route_tracker();

    validate_runtime_privacy_overlay(&privacy_policy, overlay_probe.as_ref(), None).await?;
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
        move |peer_id, relay_client| OmniNodeBehaviour {
            connection_limits: connection_limits_behaviour(&guard_policy),
            identify: identify::Behaviour::new(identify::Config::new(
                OMNINODE_IDENTIFY_PROTOCOL.to_string(),
                identity.public(),
            )),
            relay_server: relay::Behaviour::new(peer_id, relay_config),
            relay_client,
            autonat: autonat::Behaviour::new(peer_id, autonat::Config::default()),
            dcutr: dcutr::Behaviour::new(peer_id),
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
    let primary_bound_addr = bound_addrs
        .first()
        .cloned()
        .ok_or_else(|| io::Error::other("nenhum endereço primário vinculado no OmniNode"))?;

    let mut relayed_listen_addr = None;
    if let Some(circuit_addr) = relay_circuit_listen_addr {
        validate_runtime_privacy_overlay(
            &privacy_policy,
            overlay_probe.as_ref(),
            Some(&circuit_addr),
        )
        .await?;
        transport_policy
            .validate_route(TransportRoute::RelayedCircuitV2)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        swarm
            .listen_on(circuit_addr)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let reserved = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::NewListenAddr { address, .. }
                        if matches!(
                            TransportRoute::classify_multiaddr(&address, true),
                            TransportRoute::RelayedCircuitV2
                        ) =>
                    {
                        return Ok(address);
                    }
                    SwarmEvent::ListenerError { error, .. } => {
                        return Err(io::Error::other(error.to_string()));
                    }
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "tempo limite excedido aguardando reserva Circuit Relay v2",
            )
        })??;
        relayed_listen_addr = Some(reserved);
    }

    let cert_validity_secs = transport_policy
        .max_cert_validity_secs
        .min(DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS);
    let mut wt_endpoint: Option<wtransport::Endpoint<wtransport::endpoint::endpoint_side::Server>> =
        None;
    let mut wt_cert: Option<Ed25519WebTransportCert> = None;
    let mut wt_rotate_rx: Option<
        mpsc::Receiver<oneshot::Sender<io::Result<WebTransportCertRotation>>>,
    > = None;
    let mut wt_bound_addr = None;
    let mut wt_multiaddr = None;
    let mut wt_certhash = None;
    let mut wt_rotate_tx = None;

    if let Some(bind_wt_addr) = server.webtransport_addr() {
        transport_policy
            .validate_route(TransportRoute::DirectWebTransport)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        let cert = Ed25519WebTransportCert::generate(cert_validity_secs, &transport_policy)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let wt_tls_cfg = cert.build_rustls_server_config(&transport_policy.pqc_policy)?;
        let wt_cfg = wtransport::ServerConfig::builder()
            .with_bind_address(bind_wt_addr)
            .with_custom_tls(wt_tls_cfg)
            .build();
        let endpoint = wtransport::Endpoint::server(wt_cfg)?;
        let actual_wt_addr = endpoint.local_addr()?;
        let multiaddr = cert.webtransport_multiaddr(actual_wt_addr, local_peer_id);
        let certhash = cert.certhash();
        route_tracker.record_certhash_rotation(cert.generation(), &certhash);
        let (tx, rx) = mpsc::channel(8);
        wt_bound_addr = Some(actual_wt_addr);
        wt_multiaddr = Some(multiaddr.clone());
        wt_certhash = Some(certhash);
        wt_rotate_tx = Some(tx);
        wt_endpoint = Some(endpoint);
        wt_cert = Some(cert);
        wt_rotate_rx = Some(rx);

        tracing::info!(
            service = "omninode",
            peer_id = %local_peer_id,
            webtransport_addr = %actual_wt_addr,
            webtransport_multiaddr = %multiaddr,
            certhash_sha256 = %certhash.to_hex(),
            "Listener WebTransport (HTTP/3 + QUIC + certhash Ed25519) ativo no OmniNode"
        );
    }

    let _guard = health.loop_exit_guard();
    health.set_listener_ready(true);
    health.beat();

    tracing::info!(
        service = "omninode",
        peer_id = %local_peer_id,
        listen = %primary_bound_addr,
        listeners = ?bound_addrs,
        relayed_listen = ?relayed_listen_addr,
        webtransport_listen = ?wt_bound_addr,
        "Servidor OmniNode libp2p multi-transporte escutando (QUIC v1 + WebTransport + Circuit Relay v2 + AutoNAT + DCUtR + TCP/Noise/Yamux; WebRTC Onda 2)"
    );

    let (dial_peer_tx, mut dial_peer_rx) = mpsc::channel::<DialPeerCommand>(16);

    if let Some(tx) = bound_info_tx {
        let _ = tx.send(BoundTransportInfo {
            peer_id: local_peer_id,
            libp2p_addr: primary_bound_addr,
            relayed_listen_addr,
            webtransport_addr: wt_bound_addr,
            webtransport_multiaddr: wt_multiaddr,
            certhash: wt_certhash,
            rotate_cert_tx: wt_rotate_tx,
            dial_peer_tx: Some(dial_peer_tx),
        });
    }
    if let Some(tx) = bound_addrs_tx {
        let _ = tx.send((local_peer_id, bound_addrs));
    }

    let mut nat_reachability = NatReachability::Unknown;
    let mut dcutr_upgraded_peers: HashSet<PeerId> = HashSet::new();
    let mut overlay_degraded: Option<String> = None;
    let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
    heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let accept_wt = async {
            match wt_endpoint.as_ref() {
                Some(endpoint) => endpoint.accept().await,
                None => std::future::pending().await,
            }
        };
        let recv_rotate = async {
            match wt_rotate_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            _ = heartbeat_ticker.tick() => {
                if !privacy_policy.mode.allows_direct_clearnet() {
                    match validate_runtime_privacy_overlay(
                        &privacy_policy,
                        overlay_probe.as_ref(),
                        None,
                    )
                    .await
                    {
                        Ok(_) => {
                            overlay_degraded = None;
                        }
                        Err(err) => {
                            let reason = err.to_string();
                            tracing::error!(
                                service = "omninode",
                                privacy_mode = %privacy_policy.mode,
                                error = %reason,
                                "Overlay de privacidade degradado em revalidação periódica; desconectando pares ativos (fail-closed, sem fallback clearnet)"
                            );
                            overlay_degraded = Some(reason);
                            let active_peers: Vec<PeerId> =
                                swarm.connected_peers().copied().collect();
                            for peer in active_peers {
                                let _ = swarm.disconnect_peer_id(peer);
                            }
                        }
                    }
                }
                health.beat();
            }
            Some((peer_id, addr, reply_tx)) = dial_peer_rx.recv() => {
                let dial_result = match validate_runtime_privacy_overlay(
                    &privacy_policy,
                    overlay_probe.as_ref(),
                    Some(&addr),
                )
                .await
                {
                    Ok(_) => {
                        overlay_degraded = None;
                        let dial_opts = DialOpts::peer_id(peer_id)
                            .addresses(vec![addr])
                            .build();
                        swarm.dial(dial_opts).map_err(|err| {
                            io::Error::new(io::ErrorKind::ConnectionRefused, err.to_string())
                        })
                    }
                    Err(err) => {
                        if !privacy_policy.mode.allows_direct_clearnet()
                            && err.kind() == io::ErrorKind::ConnectionRefused
                        {
                            overlay_degraded = Some(err.to_string());
                        }
                        tracing::warn!(
                            service = "omninode",
                            peer_id = %peer_id,
                            target = %addr,
                            privacy_mode = %privacy_policy.mode,
                            error = %err,
                            "Discagem de saída do swarm bloqueada pela política de overlay de privacidade (fail-closed)"
                        );
                        Err(err)
                    }
                };
                let _ = reply_tx.send(dial_result);
            }
            incoming_wt = accept_wt => {
                health.beat();
                if !privacy_policy.mode.allows_direct_clearnet() {
                    if let Err(err) = validate_runtime_privacy_overlay(
                        &privacy_policy,
                        overlay_probe.as_ref(),
                        None,
                    )
                    .await
                    {
                        overlay_degraded = Some(err.to_string());
                        tracing::warn!(
                            service = "omninode",
                            privacy_mode = %privacy_policy.mode,
                            error = %err,
                            "Sessão WebTransport rejeitada: overlay de privacidade degradado em runtime (fail-closed)"
                        );
                        drop(incoming_wt);
                        continue;
                    }
                }
                let srv = server.clone();
                let rl = rate_limiter.clone();
                if worker_pool
                    .try_spawn(async move {
                        handle_webtransport_session(incoming_wt, srv, rl).await;
                    })
                    .is_err()
                {
                    tracing::warn!(
                        service = "omninode",
                        "Pool de workers P2P saturado ao aceitar sessão WebTransport"
                    );
                }
            }
            Some(reply_tx) = recv_rotate => {
                if let (Some(endpoint), Some(cert), Some(actual_wt_addr)) =
                    (wt_endpoint.as_ref(), wt_cert.as_mut(), wt_bound_addr)
                {
                    let result = (|| -> io::Result<WebTransportCertRotation> {
                        let new_hash = cert
                            .rotate(cert_validity_secs, &transport_policy)
                            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
                        let new_tls_cfg =
                            cert.build_rustls_server_config(&transport_policy.pqc_policy)?;
                        let new_cfg = wtransport::ServerConfig::builder()
                            .with_bind_address(actual_wt_addr)
                            .with_custom_tls(new_tls_cfg)
                            .build();
                        endpoint.reload_config(new_cfg, false)?;
                        route_tracker.record_certhash_rotation(cert.generation(), &new_hash);
                        let new_multiaddr =
                            cert.webtransport_multiaddr(actual_wt_addr, local_peer_id);
                        tracing::info!(
                            service = "omninode",
                            peer_id = %local_peer_id,
                            certhash_generation = cert.generation(),
                            certhash_sha256 = %new_hash.to_hex(),
                            "Certificado Ed25519 WebTransport rotacionado em runtime"
                        );
                        Ok(WebTransportCertRotation {
                            generation: cert.generation(),
                            certhash: new_hash,
                            multiaddr: new_multiaddr,
                        })
                    })();
                    let _ = reply_tx.send(result);
                }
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
                        if !privacy_policy.mode.allows_direct_clearnet() {
                            if let Err(err) = validate_runtime_privacy_overlay(
                                &privacy_policy,
                                overlay_probe.as_ref(),
                                None,
                            )
                            .await
                            {
                                overlay_degraded = Some(err.to_string());
                                tracing::warn!(
                                    service = "omninode",
                                    peer_id = %peer_id,
                                    privacy_mode = %privacy_policy.mode,
                                    error = %err,
                                    "Conexão encerrada: overlay de privacidade degradado em runtime (fail-closed)"
                                );
                                let _ = swarm.disconnect_peer_id(peer_id);
                                continue;
                            }
                            overlay_degraded = None;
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
                                            | libp2p_core::multiaddr::Protocol::QuicV1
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

                        let route = if endpoint.is_relayed() {
                            TransportRoute::RelayedCircuitV2
                        } else {
                            TransportRoute::classify_multiaddr(endpoint.get_remote_address(), true)
                        };
                        let is_encrypted_browser_or_quic =
                            browser_policy.classify_dial_multiaddr(&observed_addr).is_ok()
                                || (observed_addr.iter().any(|p| {
                                    matches!(p, libp2p_core::multiaddr::Protocol::QuicV1)
                                }) && !observed_addr.iter().any(|p| {
                                    matches!(
                                        p,
                                        libp2p_core::multiaddr::Protocol::WebTransport
                                            | libp2p_core::multiaddr::Protocol::Http
                                            | libp2p_core::multiaddr::Protocol::Ws(_)
                                    )
                                }));
                        if !is_encrypted_browser_or_quic {
                            if let Err(err) = transport_policy.validate_route(route) {
                                route_tracker.record_downgrade_rejection(&err.to_string());
                                let _ = swarm.disconnect_peer_id(peer_id);
                                continue;
                            }
                        }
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
                                transport_route = %route.as_label(),
                                relayed = route.is_relayed(),
                                "Conexão rejeitada pela política fail-closed de admissão"
                            );
                            let _ = swarm.disconnect_peer_id(peer_id);
                            continue;
                        }
                        if route != TransportRoute::Plaintext {
                            route_tracker.record_connection(&peer_id, route);
                        }
                        if let Ok(browser_route) =
                            browser_policy.classify_dial_multiaddr(&observed_addr)
                        {
                            let upgraded = dcutr_upgraded_peers.contains(&peer_id);
                            if let Ok(record) = browser_policy.verify_nat_relay_mode(
                                browser_route,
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
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established == 0 {
                            route_tracker.record_disconnection(&peer_id);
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
                    SwarmEvent::Behaviour(OmniNodeBehaviourEvent::RelayServer(relay_event)) => {
                        match relay_event {
                            relay::Event::ReservationReqAccepted { src_peer_id, .. } => {
                                if overlay_degraded.is_some() {
                                    let _ = swarm.disconnect_peer_id(src_peer_id);
                                } else if let Err(reason) = admission_policy.check_peer(&src_peer_id) {
                                    tracing::warn!(
                                        service = "omninode",
                                        peer_id = %src_peer_id,
                                        reason = %reason,
                                        "Reserva Circuit Relay v2 revogada pela política de admissão (fail-closed)"
                                    );
                                    let _ = swarm.disconnect_peer_id(src_peer_id);
                                } else {
                                    tracing::info!(
                                        service = "omninode",
                                        peer_id = %src_peer_id,
                                        transport_route = "relayed_circuit_v2",
                                        relayed = true,
                                        "Reserva Circuit Relay v2 autenticada aceita no OmniNode"
                                    );
                                }
                            }
                            relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id } => {
                                if overlay_degraded.is_some()
                                    || admission_policy.check_peer(&src_peer_id).is_err()
                                    || admission_policy.check_peer(&dst_peer_id).is_err()
                                {
                                    tracing::warn!(
                                        service = "omninode",
                                        src_peer_id = %src_peer_id,
                                        dst_peer_id = %dst_peer_id,
                                        "Circuito Relay v2 rejeitado pela política de admissão (fail-closed)"
                                    );
                                    let _ = swarm.disconnect_peer_id(src_peer_id);
                                } else {
                                    tracing::info!(
                                        service = "omninode",
                                        src_peer_id = %src_peer_id,
                                        dst_peer_id = %dst_peer_id,
                                        transport_route = "relayed_circuit_v2",
                                        relayed = true,
                                        "Circuito Relay v2 autenticado estabelecido"
                                    );
                                }
                            }
                            _ => {}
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
                        if !privacy_policy.mode.allows_direct_clearnet() {
                            if let Err(err) = validate_runtime_privacy_overlay(
                                &privacy_policy,
                                overlay_probe.as_ref(),
                                None,
                            )
                            .await
                            {
                                overlay_degraded = Some(err.to_string());
                                tracing::warn!(
                                    service = "omninode",
                                    peer_id = %peer,
                                    privacy_mode = %privacy_policy.mode,
                                    error = %err,
                                    "Requisição RPC recusada: overlay de privacidade degradado em runtime (fail-closed)"
                                );
                                let _ = swarm.behaviour_mut().rpc.send_response(
                                    channel,
                                    OmniNodeResponse::Error {
                                        message: format!(
                                            "FAIL_CLOSED: overlay de privacidade indisponível em runtime: {err}"
                                        ),
                                    },
                                );
                                let _ = swarm.disconnect_peer_id(peer);
                                continue;
                            }
                            overlay_degraded = None;
                        }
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
                        if !privacy_policy.mode.allows_direct_clearnet() {
                            if let Err(err) = validate_runtime_privacy_overlay(
                                &privacy_policy,
                                overlay_probe.as_ref(),
                                None,
                            )
                            .await
                            {
                                overlay_degraded = Some(err.to_string());
                                tracing::warn!(
                                    service = "omninode",
                                    peer_id = %peer,
                                    privacy_mode = %privacy_policy.mode,
                                    error = %err,
                                    "Requisição de chunk recusada: overlay de privacidade degradado em runtime (fail-closed)"
                                );
                                let _ = swarm
                                    .behaviour_mut()
                                    .chunks
                                    .send_response(channel, ChunkResponse { data: None });
                                let _ = swarm.disconnect_peer_id(peer);
                                continue;
                            }
                            overlay_degraded = None;
                        }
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

/// Cliente `libp2p` multi-transporte autenticado para enviar uma requisição `OmniNodeRequest`
/// sobre TCP/Noise/Yamux, QUIC v1 ou `Circuit Relay v2` autenticado
/// (`/p2p/<relay>/p2p-circuit/p2p/<destino>`), com política anti-downgrade estrita
/// (rejeita plaintext fail-closed) e [`OverlayDialer`] padrão (`PrivacyMode::Standard`) em Domínio B.
pub async fn send_request(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
) -> io::Result<OmniNodeResponse> {
    let has_plaintext = remote_addr.iter().any(|p| {
        matches!(
            p,
            libp2p_core::multiaddr::Protocol::Http | libp2p_core::multiaddr::Protocol::Ws(_)
        )
    });
    let is_direct_quic_v1 = remote_addr
        .iter()
        .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::QuicV1))
        && !remote_addr
            .iter()
            .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::WebTransport));

    if !is_direct_quic_v1 || has_plaintext {
        let policy = TransportAntiDowngradePolicy::strict();
        policy
            .validate_multiaddr(&remote_addr, true)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
    }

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

/// Variante explícita de [`send_request`] que aplica `policy` e opcionalmente registra
/// rejeições fail-closed de plaintext/downgrade em `tracker`.
pub async fn send_request_with_policy(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    policy: &TransportAntiDowngradePolicy,
    authenticated: bool,
    tracker: Option<&ActiveRouteTracker>,
) -> io::Result<OmniNodeResponse> {
    let route = match policy.validate_multiaddr(&remote_addr, authenticated) {
        Ok(route) => route,
        Err(err) => {
            if let Some(tracker) = tracker {
                tracker.record_plaintext_rejection(&err.to_string());
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                err.to_string(),
            ));
        }
    };

    execute_rpc_over_multiaddr(
        client_identity,
        remote_peer_id,
        remote_addr,
        request,
        None,
        route.is_relayed(),
    )
    .await
}

/// Valida continuamente em runtime a [`PrivacyOverlayPolicy`] e a saúde real do sidecar via
/// [`OverlayProbe`] (`TorOnion`/`WireGuard`), opcionalmente verificando se o `outbound_target`
/// é permitido sem fallback clearnet (`I-06`, `P2P-AC13..AC15`).
pub async fn validate_runtime_privacy_overlay(
    policy: &PrivacyOverlayPolicy,
    probe: &dyn OverlayProbe,
    outbound_target: Option<&Multiaddr>,
) -> io::Result<SidecarOverlayHealth> {
    policy.validate().map_err(io::Error::from)?;
    if policy.mode.allows_direct_clearnet() {
        return Ok(SidecarOverlayHealth {
            mode: PrivacyMode::Standard,
            tor_reachable: None,
            wireguard_up: None,
            clearnet_blocked: false,
        });
    }

    let health = probe.probe(policy).await.map_err(io::Error::from)?;
    if !health.is_healthy() || health.mode != policy.mode {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "FAIL_CLOSED: overlay de privacidade '{}' degradado em runtime (saúde observada: {:?}); fallback clearnet bloqueado",
                policy.mode, health
            ),
        ));
    }

    if let Some(target) = outbound_target {
        policy
            .ensure_dial_permitted(target, &health)
            .map_err(io::Error::from)?;
    }

    Ok(health)
}

/// Envia uma requisição `OmniNodeRequest` de saída utilizando a identidade, a política
/// anti-downgrade, a [`PrivacyOverlayPolicy`] e a [`OverlayProbe`] acopladas a `server`
/// (substituindo o dialer fixo `PolymorphicOverlayDialer::standard()` no caminho do daemon).
pub async fn send_request_from_server(
    server: &OmniNodeServer,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
) -> io::Result<OmniNodeResponse> {
    let has_plaintext = remote_addr.iter().any(|p| {
        matches!(
            p,
            libp2p_core::multiaddr::Protocol::Http | libp2p_core::multiaddr::Protocol::Ws(_)
        )
    });
    let is_direct_quic_v1 = remote_addr
        .iter()
        .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::QuicV1))
        && !remote_addr
            .iter()
            .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::WebTransport));

    if !is_direct_quic_v1 || has_plaintext {
        server
            .transport_policy()
            .validate_multiaddr(&remote_addr, true)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
    }

    send_request_with_privacy_policy(
        server.identity(),
        remote_peer_id,
        remote_addr,
        request,
        server.privacy_overlay_policy(),
        server.overlay_probe().as_ref(),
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
/// 4. Sempre que `policy.mode.requires_tor()` e o destino for `.onion`, roteia a discagem exclusivamente
///    via [`PolymorphicOverlayDialer::tor_required`] e [`send_request_with_overlay`] sobre o proxy SOCKS5 local.
pub async fn send_request_with_privacy_policy(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    policy: &PrivacyOverlayPolicy,
    probe: &dyn OverlayProbe,
) -> io::Result<OmniNodeResponse> {
    validate_runtime_privacy_overlay(policy, probe, Some(&remote_addr)).await?;

    if policy.mode.requires_tor() {
        if let Ok(OverlayTarget::OnionV3 { .. }) = OverlayTarget::from_multiaddr(&remote_addr) {
            let proxy_addr = policy.tor_socks_addr.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("tor_socks_addr ausente na política '{}'", policy.mode),
                )
            })?;
            let cfg = TorSocks5Config::new(proxy_addr, policy.probe_timeout)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            let dialer = PolymorphicOverlayDialer::tor_required(cfg);
            return send_request_with_overlay(
                client_identity,
                remote_peer_id,
                remote_addr,
                request,
                &dialer,
            )
            .await;
        }
    }

    let is_relayed = TransportRoute::classify_multiaddr(&remote_addr, true).is_relayed();
    execute_rpc_over_multiaddr(
        client_identity,
        remote_peer_id,
        remote_addr,
        request,
        None,
        is_relayed,
    )
    .await
}

/// Cliente `libp2p` autenticado protegido por [`OverlayDialer`] polimórfico (`Standard`,
/// `TorOnion`, `WireGuard` ou `TorOverWireGuard`).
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
        PrivacyMode::TorOnion | PrivacyMode::WireGuard | PrivacyMode::TorOverWireGuard => {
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

    let is_relayed = TransportRoute::classify_multiaddr(&effective_addr, true).is_relayed();
    execute_rpc_over_multiaddr(
        client_identity,
        remote_peer_id,
        effective_addr,
        request,
        bridge_guard,
        is_relayed,
    )
    .await
}

async fn execute_rpc_over_multiaddr(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    effective_addr: Multiaddr,
    request: &OmniNodeRequest,
    bridge_guard: Option<tokio::task::JoinHandle<()>>,
    is_relayed: bool,
) -> io::Result<OmniNodeResponse> {
    let identity = client_identity.clone();
    let mut swarm = build_unified_swarm(
        identity.clone(),
        move |local_peer_id, relay_client| OmniNodeClientBehaviour {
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

    let needs_webrtc_sidecar = effective_addr
        .iter()
        .any(|proto| matches!(proto, libp2p_core::multiaddr::Protocol::WebRTCDirect));
    if needs_webrtc_sidecar {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "transporte WebRTC isolado no sidecar experimental p2p/experimental/webrtc-bridge (NOT_PRODUCTION_QUALIFIED; RUSTSEC-2026-0387)",
        ));
    }
    let dial_opts = if is_relayed {
        DialOpts::unknown_peer_id().address(effective_addr).build()
    } else {
        DialOpts::peer_id(remote_peer_id)
            .addresses(vec![effective_addr])
            .build()
    };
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
                SwarmEvent::ConnectionClosed { peer_id, cause, .. }
                    if peer_id == remote_peer_id =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!(
                            "conexão encerrada pelo OmniNode (par não admitido ou desconectado): {cause:?}"
                        ),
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

/// Cliente `WebTransport` (HTTP/3 sobre QUIC + TLS 1.3 com KEM híbrido `X25519MLKEM768`)
/// autenticado por `certhash` Ed25519 pinado, rejeitando fail-closed qualquer divergência
/// de certificado ou tentativa de plaintext.
pub async fn send_request_over_webtransport(
    client_peer_id: PeerId,
    server_addr: SocketAddr,
    expected_certhash: CerthashDigest,
    policy: &TransportAntiDowngradePolicy,
    request: &OmniNodeRequest,
) -> io::Result<OmniNodeResponse> {
    send_request_over_webtransport_with_pqc_proof(
        client_peer_id,
        server_addr,
        expected_certhash,
        policy,
        request,
        None,
    )
    .await
}

/// Variante de [`send_request_over_webtransport`] que anexa uma [`HybridIdentityProof`]
/// (`Ed25519 + ML-DSA-65`) sobre o frame RPC, exigida quando o servidor opera em `pqc_strict`.
pub async fn send_request_over_webtransport_with_pqc_proof(
    client_peer_id: PeerId,
    server_addr: SocketAddr,
    expected_certhash: CerthashDigest,
    policy: &TransportAntiDowngradePolicy,
    request: &OmniNodeRequest,
    hybrid_proof: Option<HybridIdentityProof>,
) -> io::Result<OmniNodeResponse> {
    policy
        .validate_route(TransportRoute::DirectWebTransport)
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

    let verifier = Arc::new(PinnedEd25519CerthashVerifier::new(
        expected_certhash,
        policy.clone(),
    ));
    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        webtransport_tls_crypto_provider(&policy.pqc_policy),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|err| io::Error::other(err.to_string()))?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();
    tls_config.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];

    let client_config = wtransport::ClientConfig::builder()
        .with_bind_default()
        .with_custom_tls(tls_config)
        .build();

    let endpoint = wtransport::Endpoint::client(client_config)?;
    let url = format!("https://{server_addr}/arkhe/omninode");

    let rpc_future = async move {
        let connection = endpoint
            .connect(&url)
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        let opening = connection
            .open_bi()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        let (mut send_stream, mut recv_stream) = opening
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;

        let frame = WebTransportRpcFrame {
            peer_id: client_peer_id.to_string(),
            request: request.clone(),
            hybrid_proof,
        };
        write_bounded_cbor(&mut send_stream, &frame).await?;
        send_stream
            .finish()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;

        read_bounded_cbor::<_, OmniNodeResponse>(&mut recv_stream).await
    };

    tokio::time::timeout(DEFAULT_RPC_CLIENT_TIMEOUT, rpc_future)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "tempo limite excedido aguardando resposta WebTransport do OmniNode",
            )
        })?
}

/// Cliente browser-compatível fail-closed: valida `remote_addr` contra [`P2TransportPolicy`]
/// antes de discar, executa a chamada RPC real e retorna o registro explícito de modo NAT/relay
/// sem *spoofing*.
pub async fn send_request_with_browser_policy(
    client_identity: &Keypair,
    remote_peer_id: PeerId,
    remote_addr: Multiaddr,
    request: &OmniNodeRequest,
    policy: &dyn P2TransportPolicy,
    nat_reachability: NatReachability,
) -> Result<(OmniNodeResponse, ExplicitNatRelayRecord), TransportSecurityError> {
    let route = policy.validate_dial_addr(&remote_addr)?;
    let record = policy.verify_nat_relay_mode(route, &remote_addr, nat_reachability, false)?;
    let is_relayed = route.is_relayed();
    let response = execute_rpc_over_multiaddr(
        client_identity,
        remote_peer_id,
        remote_addr,
        request,
        None,
        is_relayed,
    )
    .await
    .map_err(|err| TransportSecurityError::TransportNotSupported {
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
