//! Servidor WebSocket endurecido para o handshake autenticado do Browser Node
//! (`/p2p/browser-handshake`, assinatura Ed25519 mútua com o `Keypair` real do `omninode`).
//!
//! # Invariantes de Segurança (fail-closed)
//! 1. **Limite de transporte de 64 KiB:** `accept_hdr_async_with_config` impõe
//!    `max_message_size = Some(64 KiB)` e `max_frame_size = Some(64 KiB)` na camada
//!    `tungstenite`, bloqueando alocação ilimitada contra DoS por frame/mensagem.
//! 2. **Admissão acoplada ao `P2pGuardPolicy`:** cada conexão TCP recebida passa por
//!    *rate limit* por endereço IP (`TokenBucketRateLimiter<IpAddr>`) e teto global
//!    de conexões concorrentes via `Semaphore` antes de alocar tarefa WebSocket, além
//!    de *timeout* de inatividade pós-autenticação.
//! 3. **Desserialização JSON estrita (AACA F0.1):** todas as mensagens de entrada são
//!    analisadas com `arkhe_core::from_strict_json_slice` (rejeitando chaves duplicadas,
//!    colisões NFC e *trailing bytes*) e `#[serde(deny_unknown_fields)]` em todas as
//!    variantes de [`BrowserHandshakeInbound`].
//! 4. **Fechamento fail-closed e observabilidade:** frames binários, inválidos, acima
//!    do limite ou variantes inesperadas encerram imediatamente a conexão e incrementam
//!    contadores estruturados de rejeição (atômicos + OpenTelemetry).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::from_strict_json_slice;
use arkhe_p2p_guard::{P2pGuardPolicy, TokenBucketRateLimiter};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use futures::{SinkExt, StreamExt};
use opentelemetry::KeyValue;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::{
    error::Error as WsError,
    handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
    http::StatusCode,
    protocol::WebSocketConfig,
    Message as WsMessage,
};

use crate::pqc_transport::{
    build_tls13_server_config, HybridIdentityProof, PqcTransportError, PqcTransportPolicy,
    HYBRID_IDENTITY_ML_DSA_CONTEXT,
};
use crate::server::OmniNodeServer;

/// Versão canônica do protocolo de handshake autenticado do Browser Node (`@arkhe/p2p-browser-sdk`).
pub const BROWSER_HANDSHAKE_PROTOCOL_VERSION: &str = "arkhe-p2p-browser/1";

/// Rota WebSocket canônica exposta pelo `omninode` para o handshake autenticado do Browser Node.
pub const BROWSER_HANDSHAKE_PATH: &str = "/p2p/browser-handshake";

/// Limite rígido de 64 KiB por frame e por mensagem no servidor WebSocket de handshake do Browser Node.
pub const MAX_BROWSER_WS_FRAME_BYTES: usize = 64 * 1024;

/// Validade máxima do desafio de handshake Ed25519 em segundos.
pub const BROWSER_CHALLENGE_TTL_SECS: i64 = 30;

/// Timeout padrão de leitura para cada etapa do handshake inicial (`hello` e `authenticate`).
pub const DEFAULT_BROWSER_WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão de inatividade para sessões WebSocket pós-autenticação.
pub const DEFAULT_BROWSER_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const BROWSER_CHALLENGE_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-challenge-v1";
const BROWSER_HANDSHAKE_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-handshake-v1";
const BROWSER_RECEIPT_DOMAIN_SEPARATOR: &str = "arkhe-p2p-browser-receipt-v1";
const ED25519_DID_KEY_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];

/// Mensagem inicial enviada pelo Browser Node no handshake autenticado (`/p2p/browser-handshake`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHelloMessage {
    pub protocol_version: String,
    pub client_role: String,
    pub did: String,
    pub public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

/// Desafio assinado em Ed25519 emitido pelo `omninode` com seu `PeerId` real.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeChallenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub relay_id: String,
    pub relay_peer_id: String,
    pub relay_public_key_hex: String,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    pub challenge_signature_hex: String,
}

/// Resposta de autenticação assinada pela chave Ed25519 não-extraível do Browser Node
/// (e opcionalmente por prova híbrida `Ed25519 + ML-DSA-65`, obrigatória sob `pqc_strict`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayAuthenticateMessage {
    pub did: String,
    pub nonce: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_hybrid_proof: Option<HybridIdentityProof>,
}

/// Recibo de autenticação assinado em Ed25519 pelo `omninode` contendo apenas peers verificados.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeReceipt {
    #[serde(rename = "type")]
    pub kind: String,
    pub relay_id: String,
    pub relay_peer_id: String,
    pub relay_public_key_hex: String,
    pub session_id: String,
    pub nonce: String,
    pub client_did: String,
    pub active_transport: String,
    pub verified_peer_ids: Vec<String>,
    pub verified_peer_count: usize,
    pub server_time: String,
    pub receipt_signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_verified: Option<bool>,
}

/// Erro estruturado fail-closed retornado pelo `omninode` durante o handshake WebSocket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayHandshakeErrorMessage {
    #[serde(rename = "type")]
    pub kind: String,
    pub code: String,
    pub message: String,
}

/// Envelope de mensagens enviadas pelo Browser Node ao `omninode`.
///
/// Todas as variantes aplicam `#[serde(deny_unknown_fields)]` em conjunto com
/// `arkhe_core::from_strict_json_slice` (AACA F0.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BrowserHandshakeInbound {
    Hello(RelayHelloMessage),
    Authenticate(RelayAuthenticateMessage),
    #[serde(rename = "signed-frame")]
    SignedFrame {
        #[serde(rename = "frameType")]
        frame_type: String,
        did: String,
        #[serde(rename = "sessionId")]
        session_id: String,
        #[serde(rename = "sentAt")]
        sent_at: String,
        #[serde(rename = "payloadBase64")]
        payload_base64: String,
        #[serde(rename = "signatureHex")]
        signature_hex: String,
    },
}

/// Configuração de execução do servidor WebSocket `/p2p/browser-handshake`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserWsConfig {
    /// Limite máximo de bytes por mensagem e por frame (nunca excede [`MAX_BROWSER_WS_FRAME_BYTES`]).
    pub max_frame_bytes: usize,
    /// Timeout para cada etapa do handshake inicial (`hello` e `authenticate`).
    pub handshake_timeout: Duration,
    /// Timeout de inatividade para conexões já autenticadas.
    pub idle_timeout: Duration,
    /// Política PQC híbrida (`X25519MLKEM768` no WSS/TLS 1.3 + prova `Ed25519 + ML-DSA-65`).
    pub pqc_policy: PqcTransportPolicy,
}

impl Default for BrowserWsConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: MAX_BROWSER_WS_FRAME_BYTES,
            handshake_timeout: DEFAULT_BROWSER_WS_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_BROWSER_WS_IDLE_TIMEOUT,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }
}

impl BrowserWsConfig {
    /// Deriva a configuração WebSocket a partir de [`P2pGuardPolicy`], mantendo
    /// o teto rígido de 64 KiB por mensagem/frame.
    #[must_use]
    pub fn from_guard_policy(policy: &P2pGuardPolicy) -> Self {
        let idle_secs = policy.replay_max_age_secs.clamp(5, 300);
        Self {
            max_frame_bytes: MAX_BROWSER_WS_FRAME_BYTES,
            handshake_timeout: DEFAULT_BROWSER_WS_HANDSHAKE_TIMEOUT,
            idle_timeout: Duration::from_secs(idle_secs),
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }

    /// Configura a política PQC híbrida aplicada ao servidor WebSocket `/p2p/browser-handshake`.
    #[must_use]
    pub const fn with_pqc_policy(mut self, pqc_policy: PqcTransportPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
    }

    /// Retorna o limite efetivo de bytes por frame/mensagem limitado a 64 KiB.
    #[must_use]
    pub fn effective_max_frame_bytes(&self) -> usize {
        self.max_frame_bytes.clamp(1, MAX_BROWSER_WS_FRAME_BYTES)
    }

    /// Constrói o [`WebSocketConfig`] do `tungstenite` impondo `max_message_size`
    /// e `max_frame_size` limitados a 64 KiB.
    #[must_use]
    pub fn ws_protocol_config(&self) -> WebSocketConfig {
        let limit = self.effective_max_frame_bytes();
        WebSocketConfig::default()
            .max_message_size(Some(limit))
            .max_frame_size(Some(limit))
    }
}

/// Motivos estruturados de rejeição fail-closed no servidor WebSocket do Browser Node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrowserWsRejectionReason {
    RateLimited,
    ConnectionLimitSaturated,
    InvalidRoute,
    HandshakeTimeout,
    IdleTimeout,
    FrameTooLarge,
    BinaryFrame,
    InvalidJson,
    InvalidFrame,
    AuthFailed,
    PqcDowngradeRejected,
    ProtocolError,
}

impl BrowserWsRejectionReason {
    /// Rótulo estável para métricas OpenTelemetry e logs estruturados.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::ConnectionLimitSaturated => "connection_limit_saturated",
            Self::InvalidRoute => "invalid_route",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::IdleTimeout => "idle_timeout",
            Self::FrameTooLarge => "frame_too_large",
            Self::BinaryFrame => "binary_frame",
            Self::InvalidJson => "invalid_json",
            Self::InvalidFrame => "invalid_frame",
            Self::AuthFailed => "auth_failed",
            Self::PqcDowngradeRejected => "pqc_downgrade_rejected",
            Self::ProtocolError => "protocol_error",
        }
    }
}

/// Instantâneo imutável dos contadores estruturados de rejeição do servidor WebSocket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrowserWsRejectionSnapshot {
    pub rate_limited: u64,
    pub connection_limit_saturated: u64,
    pub invalid_route: u64,
    pub handshake_timeout: u64,
    pub idle_timeout: u64,
    pub frame_too_large: u64,
    pub binary_frame: u64,
    pub invalid_json: u64,
    pub invalid_frame: u64,
    pub auth_failed: u64,
    pub pqc_downgrade_rejected: u64,
    pub protocol_error: u64,
}

impl BrowserWsRejectionSnapshot {
    /// Total acumulado de rejeições em todas as categorias.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.rate_limited
            + self.connection_limit_saturated
            + self.invalid_route
            + self.handshake_timeout
            + self.idle_timeout
            + self.frame_too_large
            + self.binary_frame
            + self.invalid_json
            + self.invalid_frame
            + self.auth_failed
            + self.pqc_downgrade_rejected
            + self.protocol_error
    }
}

/// Contadores atômicos e OpenTelemetry de rejeições do servidor WebSocket `/p2p/browser-handshake`.
#[derive(Default, Debug)]
pub struct BrowserWsRejectionCounters {
    rate_limited: AtomicU64,
    connection_limit_saturated: AtomicU64,
    invalid_route: AtomicU64,
    handshake_timeout: AtomicU64,
    idle_timeout: AtomicU64,
    frame_too_large: AtomicU64,
    binary_frame: AtomicU64,
    invalid_json: AtomicU64,
    invalid_frame: AtomicU64,
    auth_failed: AtomicU64,
    pqc_downgrade_rejected: AtomicU64,
    protocol_error: AtomicU64,
}

impl BrowserWsRejectionCounters {
    /// Registra uma rejeição estruturada no contador atômico, OpenTelemetry e `tracing`.
    pub fn record(&self, reason: BrowserWsRejectionReason, peer_ip: IpAddr, detail: &str) {
        match reason {
            BrowserWsRejectionReason::RateLimited => {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::ConnectionLimitSaturated => {
                self.connection_limit_saturated
                    .fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::InvalidRoute => {
                self.invalid_route.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::HandshakeTimeout => {
                self.handshake_timeout.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::IdleTimeout => {
                self.idle_timeout.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::FrameTooLarge => {
                self.frame_too_large.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::BinaryFrame => {
                self.binary_frame.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::InvalidJson => {
                self.invalid_json.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::InvalidFrame => {
                self.invalid_frame.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::AuthFailed => {
                self.auth_failed.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::PqcDowngradeRejected => {
                self.pqc_downgrade_rejected.fetch_add(1, Ordering::Relaxed);
            }
            BrowserWsRejectionReason::ProtocolError => {
                self.protocol_error.fetch_add(1, Ordering::Relaxed);
            }
        }

        let label = reason.as_label();
        opentelemetry::global::meter("arkhe.omninode")
            .u64_counter("omninode.browser_ws.rejections")
            .build()
            .add(1, &[KeyValue::new("reason", label)]);

        tracing::warn!(
            service = "omninode",
            component = "browser_ws",
            reason = label,
            peer_ip = %peer_ip,
            detail = detail,
            "Rejeição fail-closed no servidor WebSocket /p2p/browser-handshake"
        );
    }

    /// Retorna um instantâneo consistente dos contadores de rejeição.
    #[must_use]
    pub fn snapshot(&self) -> BrowserWsRejectionSnapshot {
        BrowserWsRejectionSnapshot {
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            connection_limit_saturated: self.connection_limit_saturated.load(Ordering::Relaxed),
            invalid_route: self.invalid_route.load(Ordering::Relaxed),
            handshake_timeout: self.handshake_timeout.load(Ordering::Relaxed),
            idle_timeout: self.idle_timeout.load(Ordering::Relaxed),
            frame_too_large: self.frame_too_large.load(Ordering::Relaxed),
            binary_frame: self.binary_frame.load(Ordering::Relaxed),
            invalid_json: self.invalid_json.load(Ordering::Relaxed),
            invalid_frame: self.invalid_frame.load(Ordering::Relaxed),
            auth_failed: self.auth_failed.load(Ordering::Relaxed),
            pqc_downgrade_rejected: self.pqc_downgrade_rejected.load(Ordering::Relaxed),
            protocol_error: self.protocol_error.load(Ordering::Relaxed),
        }
    }
}

/// Constrói um [`rustls::ServerConfig`] TLS 1.3 com KEM híbrido (`X25519MLKEM768` via
/// `aws_lc_rs`) para terminação WSS (`wss://.../p2p/browser-handshake`).
pub fn build_browser_wss_tls_server_config(
    cert_chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    private_key: rustls_pki_types::PrivateKeyDer<'static>,
    pqc_policy: &PqcTransportPolicy,
) -> Result<rustls::ServerConfig, PqcTransportError> {
    build_tls13_server_config(
        cert_chain,
        private_key,
        vec![b"http/1.1".to_vec()],
        pqc_policy,
    )
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do relay em [`RelayHandshakeChallenge`].
#[must_use]
pub fn build_browser_challenge_transcript(
    relay_peer_id: &str,
    relay_public_key_hex: &str,
    client_did: &str,
    nonce: &str,
    issued_at: &str,
    expires_at: &str,
) -> Vec<u8> {
    format!(
        "{BROWSER_CHALLENGE_DOMAIN_SEPARATOR}\nrelayPeerId={relay_peer_id}\nrelayPublicKeyHex={relay_public_key_hex}\nclientDid={client_did}\nnonce={nonce}\nissuedAt={issued_at}\nexpiresAt={expires_at}"
    )
    .into_bytes()
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do Browser Node em [`RelayAuthenticateMessage`].
#[must_use]
pub fn build_browser_handshake_transcript(
    relay_url: &str,
    relay_id: &str,
    did: &str,
    nonce: &str,
    issued_at: &str,
    expires_at: &str,
) -> Vec<u8> {
    format!(
        "{BROWSER_HANDSHAKE_DOMAIN_SEPARATOR}\nrelayUrl={relay_url}\nrelayId={relay_id}\ndid={did}\nnonce={nonce}\nissuedAt={issued_at}\nexpiresAt={expires_at}"
    )
    .into_bytes()
}

/// Constrói o transcript canônico assinado pela chave Ed25519 do relay em [`RelayHandshakeReceipt`].
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_browser_receipt_transcript(
    relay_peer_id: &str,
    session_id: &str,
    client_did: &str,
    nonce: &str,
    active_transport: &str,
    verified_peer_ids: &[String],
    verified_peer_count: usize,
    server_time: &str,
) -> Vec<u8> {
    let peers_csv = verified_peer_ids.join(",");
    format!(
        "{BROWSER_RECEIPT_DOMAIN_SEPARATOR}\nrelayPeerId={relay_peer_id}\nsessionId={session_id}\nclientDid={client_did}\nnonce={nonce}\nactiveTransport={active_transport}\nverifiedPeerIds={peers_csv}\nverifiedPeerCount={verified_peer_count}\nserverTime={server_time}"
    )
    .into_bytes()
}

/// Calcula o teto global de conexões concorrentes do servidor WebSocket a partir de [`P2pGuardPolicy`].
#[must_use]
pub fn max_browser_ws_connections_from_policy(policy: &P2pGuardPolicy) -> usize {
    policy
        .max_established_incoming
        .min(policy.max_established_total)
        .max(1) as usize
}

/// Inicia o servidor WebSocket do handshake autenticado do Browser Node na rota
/// `/p2p/browser-handshake` com configuração derivada de [`P2pGuardPolicy`] e da
/// política PQC de transporte vigente no servidor.
pub async fn spawn_browser_handshake_ws_server(
    server: &OmniNodeServer,
    bind_addr: SocketAddr,
) -> std::io::Result<(SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
    let config = BrowserWsConfig::from_guard_policy(server.guard_policy())
        .with_pqc_policy(server.transport_policy().pqc_policy);
    spawn_browser_handshake_ws_server_with_config(server, bind_addr, config).await
}

/// Inicia o servidor WebSocket do handshake autenticado do Browser Node com [`BrowserWsConfig`] explícita.
pub async fn spawn_browser_handshake_ws_server_with_config(
    server: &OmniNodeServer,
    bind_addr: SocketAddr,
    config: BrowserWsConfig,
) -> std::io::Result<(SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
    // Garante fail-closed no startup que a identidade do nó é Ed25519.
    let _ = server
        .identity()
        .clone()
        .try_into_ed25519()
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("identidade do omninode deve ser Ed25519 para handshake browser: {err}"),
            )
        })?;

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let guard_policy = server.guard_policy();
    let max_connections = max_browser_ws_connections_from_policy(guard_policy);
    let connection_semaphore = Arc::new(Semaphore::new(max_connections));
    let rate_limiter = TokenBucketRateLimiter::<IpAddr>::from_policy(guard_policy);
    let metrics = server.browser_ws_metrics();
    let server_clone = server.clone();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        break;
                    };
                    let peer_ip = peer_addr.ip();

                    // 1. Rate limit por IP acoplado ao P2pGuardPolicy (fail-closed antes de spawn).
                    if !rate_limiter.check_and_consume(&peer_ip) {
                        metrics.record(
                            BrowserWsRejectionReason::RateLimited,
                            peer_ip,
                            "limite de taxa de handshake por IP excedido",
                        );
                        drop(stream);
                        continue;
                    }

                    // 2. Teto global de conexões via semáforo acoplado ao P2pGuardPolicy.
                    let permit = match Arc::clone(&connection_semaphore).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            metrics.record(
                                BrowserWsRejectionReason::ConnectionLimitSaturated,
                                peer_ip,
                                "semáforo global de conexões browser-ws saturado",
                            );
                            drop(stream);
                            continue;
                        }
                    };

                    let srv = server_clone.clone();
                    let conn_metrics = Arc::clone(&metrics);
                    tokio::spawn(async move {
                        handle_browser_handshake_connection(
                            srv,
                            stream,
                            peer_ip,
                            config,
                            conn_metrics,
                            permit,
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok((local_addr, shutdown_tx, handle))
}

fn decode_ed25519_did_key(did: &str) -> Result<[u8; 32], String> {
    let multibase = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| "DID deve usar prefixo W3C did:key:z".to_string())?;
    let decoded = bs58::decode(multibase)
        .into_vec()
        .map_err(|err| format!("DID Base58BTC inválido: {err}"))?;
    if decoded.len() != 34 || decoded[..2] != ED25519_DID_KEY_MULTICODEC_PREFIX {
        return Err(
            "Prefixo multicodec Ed25519 (0xed01) ou comprimento inválido no DID".to_string(),
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded[2..34]);
    Ok(key)
}

async fn send_ws_json<S, T>(ws_tx: &mut S, payload: &T) -> bool
where
    S: futures::Sink<WsMessage> + Unpin,
    T: Serialize,
{
    let Ok(text) = serde_json::to_string(payload) else {
        return false;
    };
    ws_tx.send(WsMessage::Text(text.into())).await.is_ok()
}

async fn send_ws_error<S>(ws_tx: &mut S, code: &str, message: impl Into<String>)
where
    S: futures::Sink<WsMessage> + Unpin,
{
    let err_msg = RelayHandshakeErrorMessage {
        kind: "error".to_string(),
        code: code.to_string(),
        message: message.into(),
    };
    let _ = send_ws_json(ws_tx, &err_msg).await;
    let _ = ws_tx.send(WsMessage::Close(None)).await;
}

fn resolve_browser_relay_url(
    hello_relay_url: Option<&str>,
    host_header: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = hello_relay_url {
        let trimmed = raw.trim();
        let valid_scheme = trimmed.starts_with("wss://") || trimmed.starts_with("ws://");
        if !valid_scheme {
            return Err("relayUrl inválido: esquema deve ser wss:// ou ws://".to_string());
        }
        let after_scheme = trimmed
            .strip_prefix("wss://")
            .or_else(|| trimmed.strip_prefix("ws://"))
            .unwrap_or("");
        let path = after_scheme
            .find('/')
            .map(|idx| &after_scheme[idx..])
            .unwrap_or("/");
        let path_only = path.split('?').next().unwrap_or(path);
        if path_only.trim_end_matches('/') != BROWSER_HANDSHAKE_PATH {
            return Err(format!(
                "relayUrl inválido: rota deve ser {BROWSER_HANDSHAKE_PATH}"
            ));
        }
        return Ok(trimmed.to_string());
    }

    let host = host_header.unwrap_or("127.0.0.1");
    let scheme = if host.starts_with("127.0.0.1")
        || host.starts_with("localhost")
        || host.starts_with("[::1]")
    {
        "ws"
    } else {
        "wss"
    };
    Ok(format!("{scheme}://{host}{BROWSER_HANDSHAKE_PATH}"))
}

fn classify_ws_error(err: &WsError) -> (BrowserWsRejectionReason, &'static str, &'static str) {
    match err {
        WsError::Capacity(_) => (
            BrowserWsRejectionReason::FrameTooLarge,
            "FRAME_TOO_LARGE",
            "Frame ou mensagem WebSocket excedeu o limite máximo de 64 KiB (fail-closed).",
        ),
        _ => (
            BrowserWsRejectionReason::ProtocolError,
            "PROTOCOL_ERROR",
            "Erro de protocolo WebSocket; conexão encerrada em modo fail-closed.",
        ),
    }
}

#[derive(Clone, Copy)]
struct HandshakeReadSpec {
    stage: &'static str,
    invalid_code: &'static str,
    invalid_message: &'static str,
}

async fn read_handshake_inbound<S, R>(
    ws_tx: &mut S,
    ws_rx: &mut R,
    config: &BrowserWsConfig,
    peer_ip: IpAddr,
    metrics: &BrowserWsRejectionCounters,
    spec: HandshakeReadSpec,
) -> Option<BrowserHandshakeInbound>
where
    S: futures::Sink<WsMessage> + Unpin,
    R: futures::Stream<Item = Result<WsMessage, WsError>> + Unpin,
{
    let max_frame_bytes = config.effective_max_frame_bytes();
    match tokio::time::timeout(config.handshake_timeout, ws_rx.next()).await {
        Ok(Some(Ok(WsMessage::Text(text)))) => {
            if text.len() > max_frame_bytes {
                metrics.record(
                    BrowserWsRejectionReason::FrameTooLarge,
                    peer_ip,
                    "frame de texto acima de 64 KiB durante handshake",
                );
                send_ws_error(
                    ws_tx,
                    "FRAME_TOO_LARGE",
                    "Frame de texto excede o limite de 64 KiB.",
                )
                .await;
                return None;
            }
            match from_strict_json_slice::<BrowserHandshakeInbound>(text.as_bytes()) {
                Ok(envelope) => Some(envelope),
                Err(_) => {
                    metrics.record(BrowserWsRejectionReason::InvalidJson, peer_ip, spec.stage);
                    send_ws_error(ws_tx, spec.invalid_code, spec.invalid_message).await;
                    None
                }
            }
        }
        Ok(Some(Ok(WsMessage::Binary(_)))) => {
            metrics.record(
                BrowserWsRejectionReason::BinaryFrame,
                peer_ip,
                "frame binário rejeitado durante handshake",
            );
            send_ws_error(
                ws_tx,
                "BINARY_FRAME_FORBIDDEN",
                "Frames binários não são permitidos em /p2p/browser-handshake (fail-closed).",
            )
            .await;
            None
        }
        Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => None,
        Ok(Some(Ok(_))) => {
            metrics.record(
                BrowserWsRejectionReason::InvalidFrame,
                peer_ip,
                "frame inesperado durante handshake",
            );
            send_ws_error(
                ws_tx,
                "INVALID_FRAME",
                "Frame WebSocket inesperado durante handshake (fail-closed).",
            )
            .await;
            None
        }
        Ok(Some(Err(err))) => {
            let (reason, code, msg) = classify_ws_error(&err);
            metrics.record(reason, peer_ip, spec.stage);
            send_ws_error(ws_tx, code, msg).await;
            None
        }
        Err(_) => {
            metrics.record(
                BrowserWsRejectionReason::HandshakeTimeout,
                peer_ip,
                spec.stage,
            );
            send_ws_error(
                ws_tx,
                "HANDSHAKE_TIMEOUT",
                "Timeout ao aguardar mensagem do handshake.",
            )
            .await;
            None
        }
    }
}

async fn handle_browser_handshake_connection(
    server: OmniNodeServer,
    stream: tokio::net::TcpStream,
    peer_ip: IpAddr,
    config: BrowserWsConfig,
    metrics: Arc<BrowserWsRejectionCounters>,
    _permit: OwnedSemaphorePermit,
) {
    let mut captured_host: Option<String> = None;
    let mut route_rejected = false;
    let ws_protocol_cfg = config.ws_protocol_config();
    let max_frame_bytes = config.effective_max_frame_bytes();

    let ws_stream = match tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        |req: &WsRequest, response: WsResponse| -> Result<WsResponse, ErrorResponse> {
            let path = req.uri().path().trim_end_matches('/');
            if path != BROWSER_HANDSHAKE_PATH {
                route_rejected = true;
                let mut err = ErrorResponse::new(Some(format!(
                    "Rota WebSocket não suportada; utilize {BROWSER_HANDSHAKE_PATH}"
                )));
                *err.status_mut() = StatusCode::NOT_FOUND;
                return Err(err);
            }
            if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok()) {
                captured_host = Some(host.to_string());
            }
            Ok(response)
        },
        Some(ws_protocol_cfg),
    )
    .await
    {
        Ok(ws) => ws,
        Err(_) => {
            if route_rejected {
                metrics.record(
                    BrowserWsRejectionReason::InvalidRoute,
                    peer_ip,
                    "rota WebSocket diferente de /p2p/browser-handshake",
                );
            } else {
                metrics.record(
                    BrowserWsRejectionReason::ProtocolError,
                    peer_ip,
                    "falha no upgrade HTTP/WebSocket",
                );
            }
            return;
        }
    };

    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let Ok(relay_ed25519) = server.identity().clone().try_into_ed25519() else {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "identidade Ed25519 do omninode indisponível",
        );
        send_ws_error(
            &mut ws_tx,
            "RELAY_KEY_INVALID",
            "Identidade Ed25519 do omninode indisponível.",
        )
        .await;
        return;
    };
    let relay_peer_id = server.peer_id().to_string();
    let relay_pub_hex = hex::encode(relay_ed25519.public().to_bytes());

    // 1. Aguardar mensagem inicial `hello` (JSON estrito F0.1).
    let hello = match read_handshake_inbound(
        &mut ws_tx,
        &mut ws_rx,
        &config,
        peer_ip,
        &metrics,
        HandshakeReadSpec {
            stage: "hello",
            invalid_code: "INVALID_HELLO",
            invalid_message:
                "Primeira mensagem do handshake deve ser um envelope hello válido (JSON estrito).",
        },
    )
    .await
    {
        Some(BrowserHandshakeInbound::Hello(hello)) => hello,
        Some(_) => {
            metrics.record(
                BrowserWsRejectionReason::InvalidFrame,
                peer_ip,
                "variante inesperada ao aguardar hello",
            );
            send_ws_error(
                &mut ws_tx,
                "INVALID_HELLO",
                "Primeira mensagem do handshake deve ser um envelope hello válido.",
            )
            .await;
            return;
        }
        None => return,
    };

    if hello.protocol_version != BROWSER_HANDSHAKE_PROTOCOL_VERSION
        || hello.client_role != "browser-light-client"
    {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "versão de protocolo ou papel do cliente incompatível",
        );
        send_ws_error(
            &mut ws_tx,
            "UNSUPPORTED_PROTOCOL",
            "Versão de protocolo ou papel do cliente Browser Node incompatível.",
        )
        .await;
        return;
    }

    let client_pub_bytes = match decode_ed25519_did_key(&hello.did) {
        Ok(bytes) => bytes,
        Err(err) => {
            metrics.record(
                BrowserWsRejectionReason::AuthFailed,
                peer_ip,
                "formato de DID:key Ed25519 inválido",
            );
            send_ws_error(&mut ws_tx, "INVALID_DID_FORMAT", err).await;
            return;
        }
    };
    if hello.public_key_hex.to_ascii_lowercase() != hex::encode(client_pub_bytes) {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "publicKeyHex diverge da chave pública derivada do DID:key",
        );
        send_ws_error(
            &mut ws_tx,
            "INVALID_DID_FORMAT",
            "publicKeyHex diverge da chave pública Ed25519 derivada do DID:key.",
        )
        .await;
        return;
    }
    let Ok(client_verifying_key) = Ed25519VerifyingKey::from_bytes(&client_pub_bytes) else {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "chave pública Ed25519 do cliente rejeitada criptograficamente",
        );
        send_ws_error(
            &mut ws_tx,
            "INVALID_DID_FORMAT",
            "Chave pública Ed25519 do cliente rejeitada criptograficamente.",
        )
        .await;
        return;
    };

    let relay_url =
        match resolve_browser_relay_url(hello.relay_url.as_deref(), captured_host.as_deref()) {
            Ok(url) => url,
            Err(err) => {
                metrics.record(
                    BrowserWsRejectionReason::AuthFailed,
                    peer_ip,
                    "relayUrl inválido no envelope hello",
                );
                send_ws_error(&mut ws_tx, "INVALID_RELAY_URL", err).await;
                return;
            }
        };

    // 2. Emitir desafio assinado em Ed25519 pela chave real do omninode.
    let mut nonce_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let now = Utc::now();
    let expires = now + ChronoDuration::seconds(BROWSER_CHALLENGE_TTL_SECS);
    let issued_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let expires_at = expires.to_rfc3339_opts(SecondsFormat::Millis, true);

    let challenge_transcript = build_browser_challenge_transcript(
        &relay_peer_id,
        &relay_pub_hex,
        &hello.did,
        &nonce,
        &issued_at,
        &expires_at,
    );
    let challenge_signature_hex = hex::encode(relay_ed25519.sign(&challenge_transcript));

    let challenge = RelayHandshakeChallenge {
        kind: "challenge".to_string(),
        relay_id: relay_peer_id.clone(),
        relay_peer_id: relay_peer_id.clone(),
        relay_public_key_hex: relay_pub_hex.clone(),
        nonce: nonce.clone(),
        issued_at: issued_at.clone(),
        expires_at: expires_at.clone(),
        challenge_signature_hex,
    };
    if !send_ws_json(&mut ws_tx, &challenge).await {
        return;
    }

    // 3. Aguardar `authenticate` (JSON estrito F0.1) e verificar assinatura Ed25519 do cliente.
    let auth = match read_handshake_inbound(
        &mut ws_tx,
        &mut ws_rx,
        &config,
        peer_ip,
        &metrics,
        HandshakeReadSpec {
            stage: "authenticate",
            invalid_code: "INVALID_AUTHENTICATE",
            invalid_message:
                "Esperada mensagem authenticate assinada pelo Browser Node (JSON estrito).",
        },
    )
    .await
    {
        Some(BrowserHandshakeInbound::Authenticate(auth)) => auth,
        Some(_) => {
            metrics.record(
                BrowserWsRejectionReason::InvalidFrame,
                peer_ip,
                "variante inesperada ao aguardar authenticate",
            );
            send_ws_error(
                &mut ws_tx,
                "INVALID_AUTHENTICATE",
                "Esperada mensagem authenticate assinada pelo Browser Node.",
            )
            .await;
            return;
        }
        None => return,
    };

    if Utc::now() > expires {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "desafio de handshake expirado antes da autenticação",
        );
        send_ws_error(
            &mut ws_tx,
            "CHALLENGE_EXPIRED",
            "Desafio de handshake expirado antes da autenticação.",
        )
        .await;
        return;
    }
    if auth.did != hello.did || auth.nonce != nonce {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "DID ou nonce divergente em authenticate",
        );
        send_ws_error(
            &mut ws_tx,
            "HANDSHAKE_MISMATCH",
            "DID ou nonce em authenticate diverge do desafio emitido.",
        )
        .await;
        return;
    }

    let Ok(sig_bytes) = hex::decode(&auth.signature_hex) else {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "assinatura hexadecimal malformada em authenticate",
        );
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura hexadecimal malformada em authenticate.",
        )
        .await;
        return;
    };
    let Ok(sig_array): Result<[u8; 64], _> = sig_bytes.try_into() else {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "assinatura Ed25519 com comprimento diferente de 64 bytes",
        );
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura Ed25519 em authenticate deve ter exatamente 64 bytes.",
        )
        .await;
        return;
    };
    let client_sig = Ed25519Signature::from_bytes(&sig_array);
    let handshake_transcript = build_browser_handshake_transcript(
        &relay_url,
        &relay_peer_id,
        &hello.did,
        &nonce,
        &issued_at,
        &expires_at,
    );
    if client_verifying_key
        .verify_strict(&handshake_transcript, &client_sig)
        .is_err()
    {
        metrics.record(
            BrowserWsRejectionReason::AuthFailed,
            peer_ip,
            "assinatura Ed25519 do cliente inválida em authenticate",
        );
        send_ws_error(
            &mut ws_tx,
            "INVALID_SIGNATURE",
            "Assinatura Ed25519 do Browser Node falhou na verificação estrita (fail-closed).",
        )
        .await;
        return;
    }

    let pqc_verified = if let Some(pqc_proof) = auth.pqc_hybrid_proof.as_ref() {
        if let Err(err) = pqc_proof.verify(
            &handshake_transcript,
            HYBRID_IDENTITY_ML_DSA_CONTEXT,
            Some(&client_pub_bytes),
        ) {
            metrics.record(
                BrowserWsRejectionReason::AuthFailed,
                peer_ip,
                "prova de identidade híbrida Ed25519+ML-DSA-65 inválida em authenticate",
            );
            send_ws_error(
                &mut ws_tx,
                "INVALID_PQC_PROOF",
                format!("Prova híbrida PQC do Browser Node inválida (fail-closed): {err}"),
            )
            .await;
            return;
        }
        Some(true)
    } else if config.pqc_policy.is_pqc_strict() || config.pqc_policy.require_hybrid_identity_proof {
        metrics.record(
            BrowserWsRejectionReason::PqcDowngradeRejected,
            peer_ip,
            "downgrade clássico rejeitado em /p2p/browser-handshake sob pqc_strict",
        );
        send_ws_error(
            &mut ws_tx,
            "PQC_DOWNGRADE_REJECTED",
            "Prova de identidade híbrida Ed25519+ML-DSA-65 obrigatória sob pqc_strict (fail-closed).",
        )
        .await;
        return;
    } else {
        None
    };

    // 4. Emitir `RelayHandshakeReceipt` assinado listando apenas peers verificados do libp2p_transport.
    let mut sess_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut sess_bytes);
    let session_id = format!("sess-{}", hex::encode(sess_bytes));
    let active_transport = "circuit-relay-v2".to_string();
    let verified_peer_ids = server.verified_libp2p_peer_ids();
    let verified_peer_count = verified_peer_ids.len();
    let server_time = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);

    let receipt_transcript = build_browser_receipt_transcript(
        &relay_peer_id,
        &session_id,
        &hello.did,
        &nonce,
        &active_transport,
        &verified_peer_ids,
        verified_peer_count,
        &server_time,
    );
    let receipt_signature_hex = hex::encode(relay_ed25519.sign(&receipt_transcript));

    let receipt = RelayHandshakeReceipt {
        kind: "authenticated".to_string(),
        relay_id: relay_peer_id.clone(),
        relay_peer_id,
        relay_public_key_hex: relay_pub_hex,
        session_id: session_id.clone(),
        nonce,
        client_did: hello.did.clone(),
        active_transport,
        verified_peer_ids,
        verified_peer_count,
        server_time,
        receipt_signature_hex,
        pqc_verified,
    };
    if !send_ws_json(&mut ws_tx, &receipt).await {
        return;
    }

    // 5. Loop pós-autenticação com timeout de inatividade e fechamento fail-closed em frames inválidos/binários.
    loop {
        let next_item = match tokio::time::timeout(config.idle_timeout, ws_rx.next()).await {
            Ok(Some(item)) => item,
            Ok(None) => break,
            Err(_) => {
                metrics.record(
                    BrowserWsRejectionReason::IdleTimeout,
                    peer_ip,
                    "conexão WebSocket encerrada por timeout de inatividade",
                );
                send_ws_error(
                    &mut ws_tx,
                    "IDLE_TIMEOUT",
                    "Conexão encerrada por inatividade (fail-closed).",
                )
                .await;
                break;
            }
        };

        let msg = match next_item {
            Ok(msg) => msg,
            Err(err) => {
                let (reason, code, detail_msg) = classify_ws_error(&err);
                metrics.record(reason, peer_ip, "post_auth_ws_error");
                send_ws_error(&mut ws_tx, code, detail_msg).await;
                break;
            }
        };

        match msg {
            WsMessage::Close(_) => break,
            WsMessage::Ping(payload) => {
                if ws_tx.send(WsMessage::Pong(payload)).await.is_err() {
                    break;
                }
            }
            WsMessage::Pong(_) => {}
            WsMessage::Binary(_) => {
                metrics.record(
                    BrowserWsRejectionReason::BinaryFrame,
                    peer_ip,
                    "frame binário rejeitado em sessão autenticada",
                );
                send_ws_error(
                    &mut ws_tx,
                    "BINARY_FRAME_FORBIDDEN",
                    "Frames binários são proibidos após autenticação (fail-closed).",
                )
                .await;
                break;
            }
            WsMessage::Frame(_) => {
                metrics.record(
                    BrowserWsRejectionReason::InvalidFrame,
                    peer_ip,
                    "frame bruto inesperado em sessão autenticada",
                );
                send_ws_error(
                    &mut ws_tx,
                    "INVALID_FRAME",
                    "Frame WebSocket bruto não suportado (fail-closed).",
                )
                .await;
                break;
            }
            WsMessage::Text(text) => {
                if text.len() > max_frame_bytes {
                    metrics.record(
                        BrowserWsRejectionReason::FrameTooLarge,
                        peer_ip,
                        "frame de texto acima de 64 KiB em sessão autenticada",
                    );
                    send_ws_error(
                        &mut ws_tx,
                        "FRAME_TOO_LARGE",
                        "Frame de texto excede o limite de 64 KiB (fail-closed).",
                    )
                    .await;
                    break;
                }

                let inbound = match from_strict_json_slice::<BrowserHandshakeInbound>(
                    text.as_bytes(),
                ) {
                    Ok(inbound) => inbound,
                    Err(_) => {
                        metrics.record(
                            BrowserWsRejectionReason::InvalidJson,
                            peer_ip,
                            "JSON inválido ou violação F0.1 em sessão autenticada",
                        );
                        send_ws_error(
                            &mut ws_tx,
                            "INVALID_FRAME",
                            "Payload JSON inválido ou não canônico em sessão autenticada (fail-closed).",
                        )
                        .await;
                        break;
                    }
                };

                let BrowserHandshakeInbound::SignedFrame {
                    frame_type,
                    did,
                    session_id: frame_session_id,
                    sent_at,
                    payload_base64,
                    signature_hex,
                } = inbound
                else {
                    metrics.record(
                        BrowserWsRejectionReason::InvalidFrame,
                        peer_ip,
                        "variante não permitida após autenticação",
                    );
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME",
                        "Apenas envelopes signed-frame são aceitos após autenticação (fail-closed).",
                    )
                    .await;
                    break;
                };

                if did != hello.did || frame_session_id != session_id {
                    metrics.record(
                        BrowserWsRejectionReason::InvalidFrame,
                        peer_ip,
                        "DID ou sessionId divergente em signed-frame",
                    );
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME",
                        "Frame assinado com DID ou sessionId divergente.",
                    )
                    .await;
                    break;
                }
                let frame_transcript = format!(
                    "arkhe-p2p-browser-frame-v1\nframeType={frame_type}\ndid={did}\nsessionId={frame_session_id}\nsentAt={sent_at}\npayloadBase64={payload_base64}"
                );
                let valid = hex::decode(&signature_hex)
                    .ok()
                    .and_then(|b| <[u8; 64]>::try_from(b).ok())
                    .map(|arr| Ed25519Signature::from_bytes(&arr))
                    .is_some_and(|sig| {
                        client_verifying_key
                            .verify_strict(frame_transcript.as_bytes(), &sig)
                            .is_ok()
                    });
                if !valid {
                    metrics.record(
                        BrowserWsRejectionReason::AuthFailed,
                        peer_ip,
                        "assinatura Ed25519 de signed-frame inválida",
                    );
                    send_ws_error(
                        &mut ws_tx,
                        "INVALID_FRAME_SIGNATURE",
                        "Assinatura Ed25519 de frame inválida (fail-closed).",
                    )
                    .await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::OmniNodeConfig;
    use crate::storage::ChunkStorage;
    use arkhe_inference_router::SemanticInferenceRouter;
    use arkhe_p2p_guard::PeerAllowlist;
    use libp2p_identity::Keypair;
    use tokio_tungstenite::MaybeTlsStream;
    use tokio_tungstenite::WebSocketStream;

    fn make_client_did_and_kp() -> (libp2p_identity::ed25519::Keypair, [u8; 32], String) {
        let client_kp = Keypair::generate_ed25519()
            .try_into_ed25519()
            .expect("client ed25519");
        let client_pub = client_kp.public().to_bytes();
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&ED25519_DID_KEY_MULTICODEC_PREFIX);
        prefixed.extend_from_slice(&client_pub);
        let client_did = format!("did:key:z{}", bs58::encode(prefixed).into_string());
        (client_kp, client_pub, client_did)
    }

    async fn authenticate_browser_client(
        ws_url: &str,
    ) -> (
        WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
        libp2p_identity::ed25519::Keypair,
        String,
        RelayHandshakeReceipt,
    ) {
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .expect("connect to /p2p/browser-handshake");
        let (client_kp, client_pub, client_did) = make_client_did_and_kp();

        let hello_json = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client_did,
            "publicKeyHex": hex::encode(client_pub),
            "relayUrl": ws_url,
        });
        ws_stream
            .send(WsMessage::Text(hello_json.to_string().into()))
            .await
            .expect("send hello");

        let challenge_text = match ws_stream
            .next()
            .await
            .expect("challenge frame")
            .expect("ok")
        {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, recebido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            from_strict_json_slice(challenge_text.as_bytes()).expect("parse challenge");

        let hs_transcript = build_browser_handshake_transcript(
            ws_url,
            &challenge.relay_id,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let client_sig_hex = hex::encode(client_kp.sign(&hs_transcript));
        let auth_json = serde_json::json!({
            "type": "authenticate",
            "did": client_did,
            "nonce": challenge.nonce,
            "signatureHex": client_sig_hex,
        });
        ws_stream
            .send(WsMessage::Text(auth_json.to_string().into()))
            .await
            .expect("send authenticate");

        let receipt_text = match ws_stream.next().await.expect("receipt frame").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, recebido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            from_strict_json_slice(receipt_text.as_bytes()).expect("parse receipt");

        (ws_stream, client_kp, client_did, receipt)
    }

    async fn expect_ws_error_and_close(
        ws_stream: &mut WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
        expected_code: &str,
    ) {
        let frame = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
            .await
            .expect("timeout aguardando erro fail-closed")
            .expect("stream encerrado sem payload de erro")
            .expect("frame de erro deve decodificar");
        let text = match frame {
            WsMessage::Text(t) => t,
            other => panic!("esperado envelope Text de erro, recebido {other:?}"),
        };
        let err_msg: RelayHandshakeErrorMessage =
            from_strict_json_slice(text.as_bytes()).expect("parse error envelope");
        assert_eq!(err_msg.kind, "error");
        assert_eq!(err_msg.code, expected_code);

        // Conexão deve encerrar fail-closed logo após o envelope de erro.
        let closing = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
            .await
            .expect("timeout aguardando fechamento da conexão");
        assert!(
            matches!(closing, None | Some(Ok(WsMessage::Close(_))) | Some(Err(_))),
            "esperado fechamento fail-closed após erro, recebido {closing:?}"
        );
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_mutually_authenticates_and_lists_verified_libp2p_peers() {
        let server_identity = Keypair::generate_ed25519();
        let expected_relay_peer_id = server_identity.public().to_peer_id();
        let relay_ed25519_pub = server_identity
            .clone()
            .try_into_ed25519()
            .expect("ed25519")
            .public()
            .to_bytes();

        let verified_peer_kp = Keypair::generate_ed25519();
        let verified_peer_id = verified_peer_kp.public().to_peer_id();

        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            server_identity,
            Arc::new(PeerAllowlist::new(vec![verified_peer_id])),
        )
        .with_insecure_no_kya_handshake();
        // Registra peer autenticado no ActiveRouteTracker (mesma trilha do libp2p_transport).
        server.route_tracker().record_connection(
            &verified_peer_id,
            crate::transport_route::TransportRoute::DirectTcpNoise,
        );

        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");

        // 1. Rota incorreta deve ser rejeitada (404).
        let bad_url = format!("ws://{ws_addr}/wrong-path");
        assert!(
            tokio_tungstenite::connect_async(&bad_url).await.is_err(),
            "rota diferente de /p2p/browser-handshake deve ser rejeitada"
        );

        // 2. Handshake Ed25519 mútuo completo em /p2p/browser-handshake.
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect to /p2p/browser-handshake");

        let (client_kp, client_pub, client_did) = make_client_did_and_kp();

        let hello_json = serde_json::json!({
            "type": "hello",
            "protocolVersion": BROWSER_HANDSHAKE_PROTOCOL_VERSION,
            "clientRole": "browser-light-client",
            "did": client_did,
            "publicKeyHex": hex::encode(client_pub),
            "relayUrl": ws_url,
        });
        ws_stream
            .send(WsMessage::Text(hello_json.to_string().into()))
            .await
            .expect("send hello");

        let challenge_text = match ws_stream
            .next()
            .await
            .expect("challenge frame")
            .expect("ok")
        {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text challenge, recebido {other:?}"),
        };
        let challenge: RelayHandshakeChallenge =
            serde_json::from_str(challenge_text.as_str()).expect("parse challenge");
        assert_eq!(challenge.relay_peer_id, expected_relay_peer_id.to_string());
        assert_eq!(
            challenge.relay_public_key_hex,
            hex::encode(relay_ed25519_pub)
        );

        // Verifica assinatura Ed25519 do desafio emitida pelo omninode.
        let relay_vk =
            Ed25519VerifyingKey::from_bytes(&relay_ed25519_pub).expect("relay verifying key");
        let challenge_sig_bytes: [u8; 64] = hex::decode(&challenge.challenge_signature_hex)
            .expect("challenge sig hex")
            .try_into()
            .expect("64 bytes");
        let challenge_transcript = build_browser_challenge_transcript(
            &challenge.relay_peer_id,
            &challenge.relay_public_key_hex,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        relay_vk
            .verify_strict(
                &challenge_transcript,
                &Ed25519Signature::from_bytes(&challenge_sig_bytes),
            )
            .expect("assinatura do desafio do omninode deve verificar");

        // Envia authenticate assinado pelo Browser Node.
        let hs_transcript = build_browser_handshake_transcript(
            &ws_url,
            &challenge.relay_id,
            &client_did,
            &challenge.nonce,
            &challenge.issued_at,
            &challenge.expires_at,
        );
        let client_sig_hex = hex::encode(client_kp.sign(&hs_transcript));
        let auth_json = serde_json::json!({
            "type": "authenticate",
            "did": client_did,
            "nonce": challenge.nonce,
            "signatureHex": client_sig_hex,
        });
        ws_stream
            .send(WsMessage::Text(auth_json.to_string().into()))
            .await
            .expect("send authenticate");

        let receipt_text = match ws_stream.next().await.expect("receipt frame").expect("ok") {
            WsMessage::Text(t) => t,
            other => panic!("esperado Text receipt, recebido {other:?}"),
        };
        let receipt: RelayHandshakeReceipt =
            serde_json::from_str(receipt_text.as_str()).expect("parse receipt");
        assert_eq!(receipt.relay_peer_id, expected_relay_peer_id.to_string());
        assert_eq!(
            receipt.verified_peer_ids,
            vec![verified_peer_id.to_string()]
        );
        assert_eq!(receipt.verified_peer_count, 1);

        let receipt_sig_bytes: [u8; 64] = hex::decode(&receipt.receipt_signature_hex)
            .expect("receipt sig hex")
            .try_into()
            .expect("64 bytes");
        let receipt_transcript = build_browser_receipt_transcript(
            &receipt.relay_peer_id,
            &receipt.session_id,
            &receipt.client_did,
            &receipt.nonce,
            &receipt.active_transport,
            &receipt.verified_peer_ids,
            receipt.verified_peer_count,
            &receipt.server_time,
        );
        relay_vk
            .verify_strict(
                &receipt_transcript,
                &Ed25519Signature::from_bytes(&receipt_sig_bytes),
            )
            .expect("assinatura do recibo do omninode deve verificar");

        let _ = ws_stream.close(None).await;
        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
        assert_eq!(server.browser_ws_metrics_snapshot().invalid_route, 1);
    }

    #[test]
    fn browser_handshake_inbound_f01_rejects_unknown_fields_and_duplicate_keys_on_all_variants() {
        // 1. Hello com campo desconhecido.
        let hello_unknown = br#"{"type":"hello","protocolVersion":"arkhe-p2p-browser/1","clientRole":"browser-light-client","did":"did:key:z123","publicKeyHex":"00","extraField":true}"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(hello_unknown).is_err(),
            "hello com campo desconhecido deve falhar fechado"
        );

        // 2. Authenticate com campo desconhecido.
        let auth_unknown = br#"{"type":"authenticate","did":"did:key:z123","nonce":"aa","signatureHex":"bb","smuggled":1}"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(auth_unknown).is_err(),
            "authenticate com campo desconhecido deve falhar fechado"
        );

        // 3. SignedFrame com campo desconhecido.
        let frame_unknown = br#"{"type":"signed-frame","frameType":"ping","did":"did:key:z123","sessionId":"sess-1","sentAt":"2026-01-01T00:00:00Z","payloadBase64":"AA==","signatureHex":"bb","unexpected":42}"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(frame_unknown).is_err(),
            "signed-frame com campo desconhecido deve falhar fechado"
        );

        // 4. Chave duplicada (AACA F0.1) em Hello e SignedFrame.
        let hello_dup = br#"{"type":"hello","protocolVersion":"arkhe-p2p-browser/1","protocolVersion":"arkhe-p2p-browser/1","clientRole":"browser-light-client","did":"did:key:z123","publicKeyHex":"00"}"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(hello_dup).is_err(),
            "chave JSON duplicada em hello deve ser rejeitada (F0.1)"
        );

        let frame_dup = br#"{"type":"signed-frame","frameType":"ping","did":"did:key:z123","did":"did:key:z999","sessionId":"sess-1","sentAt":"2026-01-01T00:00:00Z","payloadBase64":"AA==","signatureHex":"bb"}"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(frame_dup).is_err(),
            "chave JSON duplicada em signed-frame deve ser rejeitada (F0.1)"
        );

        // 5. Trailing bytes (AACA F0.1).
        let trailing = br#"{"type":"authenticate","did":"did:key:z123","nonce":"aa","signatureHex":"bb"} trailing"#;
        assert!(
            from_strict_json_slice::<BrowserHandshakeInbound>(trailing).is_err(),
            "trailing bytes em JSON devem ser rejeitados (F0.1)"
        );
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_rejects_f01_duplicate_key_and_unknown_field_over_wire() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::empty()),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // Caso A: hello com chave duplicada F0.1.
        let (mut ws_dup, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect");
        let (_, client_pub, client_did) = make_client_did_and_kp();
        let pub_hex = hex::encode(client_pub);
        let dup_hello = format!(
            r#"{{"type":"hello","protocolVersion":"{BROWSER_HANDSHAKE_PROTOCOL_VERSION}","clientRole":"browser-light-client","did":"{client_did}","did":"{client_did}","publicKeyHex":"{pub_hex}"}}"#
        );
        ws_dup
            .send(WsMessage::Text(dup_hello.into()))
            .await
            .expect("send dup hello");
        expect_ws_error_and_close(&mut ws_dup, "INVALID_HELLO").await;

        // Caso B: signed-frame pós-auth com campo desconhecido.
        let (mut ws_authed, _kp, authed_did, receipt) = authenticate_browser_client(&ws_url).await;
        let unknown_signed_frame = serde_json::json!({
            "type": "signed-frame",
            "frameType": "gossip",
            "did": authed_did,
            "sessionId": receipt.session_id,
            "sentAt": "2026-01-01T00:00:00Z",
            "payloadBase64": "AA==",
            "signatureHex": "00",
            "extraField": "forged",
        });
        ws_authed
            .send(WsMessage::Text(unknown_signed_frame.to_string().into()))
            .await
            .expect("send unknown field signed-frame");
        expect_ws_error_and_close(&mut ws_authed, "INVALID_FRAME").await;

        let snap = server.browser_ws_metrics_snapshot();
        assert_eq!(snap.invalid_json, 2);

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_rejects_dos_frame_over_64kib_fail_closed() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::empty()),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // 1. Payload > 64 KiB antes do hello (bloqueado em accept_hdr_async_with_config).
        let (mut ws_dos_hs, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect");
        let oversized = "A".repeat(MAX_BROWSER_WS_FRAME_BYTES + 1024);
        ws_dos_hs
            .send(WsMessage::Text(oversized.clone().into()))
            .await
            .expect("send oversized handshake frame");
        let hs_res = tokio::time::timeout(Duration::from_secs(3), ws_dos_hs.next())
            .await
            .expect("timeout aguardando rejeição DoS 64 KiB");
        assert!(
            matches!(
                hs_res,
                None | Some(Ok(WsMessage::Close(_))) | Some(Ok(WsMessage::Text(_))) | Some(Err(_))
            ),
            "servidor deve rejeitar frame > 64 KiB"
        );

        // 2. Payload > 64 KiB pós-autenticação.
        let (mut ws_authed, _kp, _did, _receipt) = authenticate_browser_client(&ws_url).await;
        ws_authed
            .send(WsMessage::Text(oversized.into()))
            .await
            .expect("send oversized post-auth frame");
        let post_res = tokio::time::timeout(Duration::from_secs(3), ws_authed.next())
            .await
            .expect("timeout aguardando rejeição DoS 64 KiB pós-auth");
        assert!(
            matches!(
                post_res,
                None | Some(Ok(WsMessage::Close(_))) | Some(Ok(WsMessage::Text(_))) | Some(Err(_))
            ),
            "servidor deve encerrar conexão após frame > 64 KiB pós-auth"
        );

        // Aguarda propagação assíncrona dos contadores estruturados.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = server.browser_ws_metrics_snapshot();
        assert!(
            snap.frame_too_large >= 2,
            "esperado frame_too_large >= 2, obtido {snap:?}"
        );

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_enforces_semaphore_saturation_and_recovers_slot() {
        let guard_policy = P2pGuardPolicy {
            max_established_incoming: 2,
            max_established_total: 2,
            rate_limit_capacity: 64,
            ..P2pGuardPolicy::default()
        };
        let server = OmniNodeServer::with_libp2p(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            SemanticInferenceRouter::new(),
            OmniNodeConfig::default(),
            Arc::new(PeerAllowlist::empty()),
            guard_policy,
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        // Ocupa os 2 slots globais do semáforo com conexões autenticadas ativas.
        let (mut conn1, _, _, _) = authenticate_browser_client(&ws_url).await;
        let (mut conn2, _, _, _) = authenticate_browser_client(&ws_url).await;

        // A 3ª conexão simultânea deve ser rejeitada fail-closed por saturação do semáforo.
        let third_attempt = tokio_tungstenite::connect_async(&ws_url).await;
        assert!(
            third_attempt.is_err(),
            "3ª conexão simultânea deve falhar quando semáforo (cap=2) está saturado"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = server.browser_ws_metrics_snapshot();
        assert!(
            snap.connection_limit_saturated >= 1,
            "esperado connection_limit_saturated >= 1, obtido {snap:?}"
        );

        // Libera 1 slot e verifica que nova conexão volta a ser admitida.
        let _ = conn1.close(None).await;
        drop(conn1);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (mut conn3, _, _, _) = authenticate_browser_client(&ws_url).await;
        let _ = conn2.close(None).await;
        let _ = conn3.close(None).await;
        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_enforces_ip_rate_limit_from_guard_policy() {
        let guard_policy = P2pGuardPolicy {
            max_established_incoming: 16,
            max_established_total: 16,
            rate_limit_capacity: 2,
            rate_limit_refill_per_sec: 0.0,
            ..P2pGuardPolicy::default()
        };
        let server = OmniNodeServer::with_libp2p(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            SemanticInferenceRouter::new(),
            OmniNodeConfig::default(),
            Arc::new(PeerAllowlist::empty()),
            guard_policy,
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        let (mut c1, _, _, _) = authenticate_browser_client(&ws_url).await;
        let (mut c2, _, _, _) = authenticate_browser_client(&ws_url).await;

        // 3ª conexão do mesmo IP excede rate_limit_capacity=2 (refill=0.0).
        let third = tokio_tungstenite::connect_async(&ws_url).await;
        assert!(
            third.is_err(),
            "3ª conexão do mesmo IP deve ser rejeitada pelo rate limit do P2pGuardPolicy"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = server.browser_ws_metrics_snapshot();
        assert!(
            snap.rate_limited >= 1,
            "esperado rate_limited >= 1, obtido {snap:?}"
        );

        let _ = c1.close(None).await;
        let _ = c2.close(None).await;
        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_closes_fail_closed_on_binary_frame_post_auth() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::empty()),
        );
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server("127.0.0.1:0".parse().expect("loopback"))
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        let (mut ws_stream, _, _, _) = authenticate_browser_client(&ws_url).await;
        ws_stream
            .send(WsMessage::Binary(vec![0xde, 0xad, 0xbe, 0xef].into()))
            .await
            .expect("send binary frame post-auth");

        expect_ws_error_and_close(&mut ws_stream, "BINARY_FRAME_FORBIDDEN").await;

        let snap = server.browser_ws_metrics_snapshot();
        assert_eq!(snap.binary_frame, 1);

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }

    #[tokio::test]
    async fn browser_handshake_ws_server_closes_idle_authenticated_session_on_timeout() {
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::empty()),
        );
        let ws_config = BrowserWsConfig {
            max_frame_bytes: MAX_BROWSER_WS_FRAME_BYTES,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_millis(120),
            ..BrowserWsConfig::default()
        };
        let (ws_addr, shutdown_tx, ws_handle) = server
            .spawn_browser_handshake_ws_server_with_config(
                "127.0.0.1:0".parse().expect("loopback"),
                ws_config,
            )
            .await
            .expect("spawn browser ws server");
        let ws_url = format!("ws://{ws_addr}{BROWSER_HANDSHAKE_PATH}");

        let (mut ws_stream, _, _, _) = authenticate_browser_client(&ws_url).await;
        expect_ws_error_and_close(&mut ws_stream, "IDLE_TIMEOUT").await;

        let snap = server.browser_ws_metrics_snapshot();
        assert_eq!(snap.idle_timeout, 1);

        let _ = shutdown_tx.send(());
        let _ = ws_handle.await;
    }
}
