//! Contrato normativo e enforcement fail-closed do **Plano P3 (Privacidade & Overlay Gateways —
//! Tor `.onion` v3 e WireGuard)** e separação normativa de domínios de runtime
//! (**`I-06` / `P2P-AC13`, `P2P-AC14`, `P2P-AC15`, `P2P-AC28`**).
//!
//! # Regras Normativas
//! 1. **Separação de domínios (`I-06` / `P2P-AC28`):** apenas [`RuntimeDomain::PersistentService`]
//!    pode hospedar ou instanciar qualquer [`OverlayDaemonKind`]. Tentativas em
//!    [`RuntimeDomain::BrowserNode`] ou [`RuntimeDomain::ServerlessStateless`] falham fechado.
//! 2. **Política P3 fail-closed (`P2P-AC13..AC15`):**
//!    - [`PrivacyMode::Standard`] declara explicitamente que o IP é visível aos peers e relays
//!      STUN/TURN.
//!    - [`PrivacyMode::TorOnion`] e [`PrivacyMode::WireGuard`] exigem configuração validada e
//!      gateway dedicado saudável com circuito/handshake fresco. Se indisponível ou se houver
//!      tentativa de fallback para clearnet (`Standard`), a operação falha fechado imediatamente e
//!      emite evento auditável para o Plano `P6`.
//!    - [`RuntimeDomain::BrowserNode`] nunca pode afirmar Tor/WireGuard nativo no browser; só pode
//!      reportar modo privado ativo com sessão verificada através de um gateway P3 em
//!      [`RuntimeDomain::PersistentService`].

use crate::{hash_domain, Digest32};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use thiserror::Error;

/// Versão normativa da política do Plano P3 (Privacidade & Overlay Gateways).
pub const PRIVACY_OVERLAY_POLICY_VERSION: &str = "ARKHE-P3-PRIVACY-OVERLAY-v0.1";

/// Domínio criptográfico canônico para eventos auditáveis emitidos de `P3` para `P6`.
pub const PRIVACY_OVERLAY_AUDIT_DOMAIN: &str = "ARKHE:P3:PRIVACY-OVERLAY:v0.1:P6_AUDIT";

/// Domínio criptográfico canônico para digest de sessão privada verificada.
pub const PRIVACY_SESSION_DIGEST_DOMAIN: &str = "ARKHE:P3:PRIVACY-OVERLAY:v0.1:SESSION";

/// Aviso explícito de exposição de IP no modo `Standard` (`P2P-AC13`).
pub const STANDARD_IP_EXPOSURE_NOTICE: &str =
    "MODO STANDARD: endereço IP visível ao peer remoto e aos relays STUN/TURN (sem anonimato de rede)";

/// Aviso de privacidade para sessões verificadas via Tor `.onion` v3 (`P2P-AC14`).
pub const TOR_ONION_PRIVACY_NOTICE: &str =
    "MODO TOR_ONION: tráfego roteado exclusivamente por gateway Tor .onion v3 verificado (IP não exposto a clearnet/STUN/TURN)";

/// Aviso de privacidade para sessões verificadas via WireGuard (`P2P-AC15`).
pub const WIREGUARD_PRIVACY_NOTICE: &str =
    "MODO WIREGUARD: tráfego encapsulado exclusivamente por gateway WireGuard dedicado verificado sem rota clearnet não autorizada";

/// Comprimento exato do rótulo base32 de um endereço Tor `.onion` v3 (35 bytes = 56 chars base32).
pub const TOR_V3_ONION_LABEL_LEN: usize = 56;

/// Sufixo canônico de endereços Tor `.onion`.
pub const TOR_V3_ONION_SUFFIX: &str = ".onion";

/// Byte de versão normativo da especificação Tor Onion Service v3 (`rend-spec-v3.txt`).
pub const TOR_V3_VERSION_BYTE: u8 = 0x03;

/// Domínio de execução do runtime P2P Arkhe (`I-06` / `P2P-AC28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeDomain {
    /// Serviço persistente (daemon/container dedicado), único domínio autorizado a hospedar
    /// daemons de overlay e infraestrutura P2P.
    PersistentService,
    /// Nó executando em navegador (Web/WASM), proibido de hospedar daemons de overlay.
    BrowserNode,
    /// Função/worker serverless efêmero sem estado, proibido de hospedar daemons de overlay.
    ServerlessStateless,
}

impl RuntimeDomain {
    /// Retorna o rótulo canônico em `snake_case`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PersistentService => "persistent_service",
            Self::BrowserNode => "browser_node",
            Self::ServerlessStateless => "serverless_stateless",
        }
    }

    /// Retorna `true` somente quando o domínio tem permissão normativa para hospedar um
    /// [`OverlayDaemonKind`] (`I-06` / `P2P-AC28`).
    pub const fn can_host_overlay_daemon(&self) -> bool {
        matches!(self, Self::PersistentService)
    }
}

/// Tipos de daemons de overlay e infraestrutura P2P restritos a [`RuntimeDomain::PersistentService`]
/// (`I-06` / `P2P-AC28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayDaemonKind {
    TorGateway,
    WireGuardGateway,
    FullNodeDht,
    CircuitRelayV2,
    StunTurn,
    Warden,
}

impl OverlayDaemonKind {
    /// Retorna o rótulo canônico em `snake_case`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TorGateway => "tor_gateway",
            Self::WireGuardGateway => "wireguard_gateway",
            Self::FullNodeDht => "full_node_dht",
            Self::CircuitRelayV2 => "circuit_relay_v2",
            Self::StunTurn => "stun_turn",
            Self::Warden => "warden",
        }
    }
}

/// Modo de privacidade de rede do Plano P3 (`P2P-AC13`, `P2P-AC14`, `P2P-AC15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Modo padrão clearnet: **explicitamente marcado como IP visível ao peer e STUN/TURN**.
    Standard,
    /// Modo privado via gateway dedicado Tor `.onion` v3 (sem fallback para clearnet).
    TorOnion,
    /// Modo privado via gateway dedicado WireGuard (sem fallback para clearnet).
    WireGuard,
}

impl PrivacyMode {
    /// Retorna o rótulo canônico em `snake_case`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::TorOnion => "tor_onion",
            Self::WireGuard => "wireguard",
        }
    }

    /// Indica explicitamente se o endereço IP fica visível ao peer remoto e/ou relays STUN/TURN.
    pub const fn is_ip_visible_to_peer_or_relay(&self) -> bool {
        matches!(self, Self::Standard)
    }

    /// Indica se o modo exige um gateway de overlay dedicado e verificado em `PersistentService`.
    pub const fn requires_overlay_gateway(&self) -> bool {
        matches!(self, Self::TorOnion | Self::WireGuard)
    }

    /// Retorna o aviso normativo de exposição/proteção de IP correspondente ao modo.
    pub const fn ip_disclosure_notice(&self) -> &'static str {
        match self {
            Self::Standard => STANDARD_IP_EXPOSURE_NOTICE,
            Self::TorOnion => TOR_ONION_PRIVACY_NOTICE,
            Self::WireGuard => WIREGUARD_PRIVACY_NOTICE,
        }
    }
}

/// Política explícita de fallback informada pelo chamador ao requisitar uma sessão P3.
///
/// Em [`PrivacyMode::TorOnion`] e [`PrivacyMode::WireGuard`], [`FallbackPolicy::AttemptClearnetFallback`]
/// é sempre rejeitada de forma fail-closed (`ClearnetFallbackForbidden`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    /// Nunca degradar para clearnet (`Standard`) quando o overlay falhar.
    FailClosed,
    /// Tentativa explícita de fallback para clearnet — proibida em modos privados.
    AttemptClearnetFallback,
}

/// Configuração estrita de gateway Tor `.onion` v3 (`P2P-AC14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TorGatewayConfig {
    /// Identificador lógico do gateway dedicado em `PersistentService`.
    pub gateway_id: String,
    /// Endereço canônico Tor `.onion` v3 (56 chars base32 minúsculos + `.onion`, versão `0x03`).
    pub onion_address: String,
    /// Porta TCP do serviço `.onion` (obrigatório `> 0`).
    pub port: u16,
    /// Idade máxima aceita (em segundos) do circuito/handshake verificado (obrigatório `> 0`).
    pub max_circuit_age_secs: u64,
}

/// Configuração estrita de gateway WireGuard dedicado (`P2P-AC15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardGatewayConfig {
    /// Identificador lógico do gateway dedicado em `PersistentService`.
    pub gateway_id: String,
    /// Chave pública Curve25519 de 32 bytes do peer/gateway (não pode ser toda zero).
    pub peer_public_key: [u8; 32],
    /// Endpoint de rede do gateway WireGuard dedicado (IP específico e porta `> 0`).
    pub gateway_endpoint: SocketAddr,
    /// Lista de CIDRs autorizados no túnel; **proibida qualquer rota clearnet não autorizada**
    /// (ex.: `0.0.0.0/0`, `::/0` ou prefixos públicos fora de faixas privadas/overlay).
    pub allowed_ips: Vec<String>,
    /// Idade máxima aceita (em segundos) do último handshake WireGuard (obrigatório `> 0`).
    pub max_handshake_age_secs: u64,
}

/// Alvo de gateway informado na requisição de sessão do Plano P3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverlayGatewayTarget {
    /// Nenhum gateway de overlay (válido apenas para [`PrivacyMode::Standard`]).
    None,
    /// Gateway Tor `.onion` v3.
    Tor(TorGatewayConfig),
    /// Gateway WireGuard dedicado.
    WireGuard(WireGuardGatewayConfig),
}

/// Vínculo de sessão entre o domínio chamador e o gateway de overlay P3 (`I-06` / `P2P-AC28`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GatewaySessionBinding {
    /// Uso direto de daemon local — permitido **apenas** em [`RuntimeDomain::PersistentService`].
    NativeLocalDaemon,
    /// Sessão delegada e atestada através de um gateway P3 executando em
    /// [`RuntimeDomain::PersistentService`]. Obrigatório para [`RuntimeDomain::BrowserNode`] e
    /// [`RuntimeDomain::ServerlessStateless`] reportarem modo privado ativo.
    DelegatedPersistentGateway {
        gateway_domain: RuntimeDomain,
        session_token_digest: Digest32,
    },
}

/// Requisição de estabelecimento/verificação de sessão no Plano P3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacySessionRequest {
    pub caller_domain: RuntimeDomain,
    pub requested_mode: PrivacyMode,
    pub fallback_policy: FallbackPolicy,
    pub gateway_target: OverlayGatewayTarget,
    pub session_binding: Option<GatewaySessionBinding>,
}

/// Estado de saúde verificado retornado por [`OverlayGatewayHealthProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayHealthStatus {
    pub gateway_id: String,
    pub gateway_domain: RuntimeDomain,
    pub daemon_kind: OverlayDaemonKind,
    pub available: bool,
    pub circuit_verified: bool,
    pub last_handshake_at_secs: Option<u64>,
    pub session_attestation_digest: Option<Digest32>,
}

/// Sessão de privacidade P3 verificada e aprovada pelo enforcer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPrivacySession {
    pub caller_domain: RuntimeDomain,
    pub effective_mode: PrivacyMode,
    pub ip_visible_to_peer_or_relay: bool,
    pub ip_exposure_disclosure: String,
    pub gateway_id: Option<String>,
    pub hosted_by_domain: Option<RuntimeDomain>,
    pub is_delegated_gateway: bool,
    pub verified_at_secs: u64,
    pub session_digest: Digest32,
}

/// Classificação canônica dos eventos auditáveis emitidos de `P3` para o Plano `P6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrivacyAuditEventKind {
    DaemonHostingAllowed,
    DaemonHostingDenied,
    PrivacySessionEstablished,
    ClearnetFallbackBlocked,
    GatewayUnavailableRejected,
    StaleHandshakeRejected,
    UnverifiedCircuitRejected,
    UnverifiedBrowserSessionRejected,
    InvalidConfigRejected,
}

impl PrivacyAuditEventKind {
    /// Retorna o rótulo canônico em `SCREAMING_SNAKE_CASE`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DaemonHostingAllowed => "DAEMON_HOSTING_ALLOWED",
            Self::DaemonHostingDenied => "DAEMON_HOSTING_DENIED",
            Self::PrivacySessionEstablished => "PRIVACY_SESSION_ESTABLISHED",
            Self::ClearnetFallbackBlocked => "CLEARNET_FALLBACK_BLOCKED",
            Self::GatewayUnavailableRejected => "GATEWAY_UNAVAILABLE_REJECTED",
            Self::StaleHandshakeRejected => "STALE_HANDSHAKE_REJECTED",
            Self::UnverifiedCircuitRejected => "UNVERIFIED_CIRCUIT_REJECTED",
            Self::UnverifiedBrowserSessionRejected => "UNVERIFIED_BROWSER_SESSION_REJECTED",
            Self::InvalidConfigRejected => "INVALID_CONFIG_REJECTED",
        }
    }
}

/// Evento auditável determinístico emitido pelo Plano `P3` para ingestão pelo Plano `P6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyOverlayAuditEvent {
    pub policy_version: String,
    pub source_plane: String,
    pub target_plane: String,
    pub event_kind: PrivacyAuditEventKind,
    pub caller_domain: RuntimeDomain,
    pub requested_mode: Option<PrivacyMode>,
    pub daemon_kind: Option<OverlayDaemonKind>,
    pub gateway_id: Option<String>,
    pub occurred_at_secs: u64,
    pub fail_closed: bool,
    pub reason: String,
    pub event_digest: Digest32,
}

impl PrivacyOverlayAuditEvent {
    /// Calcula o digest canônico separado por domínio de um evento de auditoria `P3 -> P6`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_digest(
        event_kind: PrivacyAuditEventKind,
        caller_domain: RuntimeDomain,
        requested_mode: Option<PrivacyMode>,
        daemon_kind: Option<OverlayDaemonKind>,
        gateway_id: Option<&str>,
        occurred_at_secs: u64,
        fail_closed: bool,
        reason: &str,
    ) -> Digest32 {
        let payload = format!(
            "{}|P3|P6|{}|{}|{}|{}|{}|{}|{}|{}",
            PRIVACY_OVERLAY_POLICY_VERSION,
            event_kind.as_str(),
            caller_domain.as_str(),
            requested_mode.map_or("none", |m| m.as_str()),
            daemon_kind.map_or("none", |d| d.as_str()),
            gateway_id.unwrap_or("none"),
            occurred_at_secs,
            fail_closed,
            reason
        );
        hash_domain(PRIVACY_OVERLAY_AUDIT_DOMAIN, payload.as_bytes())
    }
}

/// Erros fail-closed do Plano P3 e da separação de domínios (`I-06`, `P2P-AC13..AC15`, `P2P-AC28`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PrivacyOverlayError {
    #[error(
        "FAIL_CLOSED: domínio '{}' não pode hospedar daemon de overlay '{}' (exigido persistent_service, I-06 / P2P-AC28)",
        domain.as_str(),
        daemon.as_str()
    )]
    OverlayDaemonForbiddenInDomain {
        domain: RuntimeDomain,
        daemon: OverlayDaemonKind,
    },

    #[error(
        "FAIL_CLOSED: fallback para clearnet (Standard) proibido no modo '{}': {reason} (P2P-AC13..AC15)",
        requested_mode.as_str()
    )]
    ClearnetFallbackForbidden {
        requested_mode: PrivacyMode,
        reason: String,
    },

    #[error(
        "FAIL_CLOSED: gateway dedicado '{}' indisponível para o modo '{}': {reason} (P2P-AC14..AC15)",
        gateway_id,
        mode.as_str()
    )]
    GatewayUnavailable {
        mode: PrivacyMode,
        gateway_id: String,
        reason: String,
    },

    #[error(
        "FAIL_CLOSED: handshake/circuito expirado ou inválido no gateway '{}' (modo '{}'): last={last_handshake_at_secs:?}, now={now_unix_secs}, max_age={max_age_secs}s",
        gateway_id,
        mode.as_str()
    )]
    StaleHandshake {
        mode: PrivacyMode,
        gateway_id: String,
        last_handshake_at_secs: Option<u64>,
        now_unix_secs: u64,
        max_age_secs: u64,
    },

    #[error(
        "FAIL_CLOSED: circuito/túnel não verificado no gateway '{}' para o modo '{}'",
        gateway_id,
        mode.as_str()
    )]
    UnverifiedCircuit {
        mode: PrivacyMode,
        gateway_id: String,
    },

    #[error(
        "FAIL_CLOSED: domínio '{}' não pode afirmar '{}' nativo (exige sessão verificada via gateway P3 em persistent_service, I-06 / P2P-AC28)",
        domain.as_str(),
        requested_mode.as_str()
    )]
    NativeOverlayForbiddenInDomain {
        domain: RuntimeDomain,
        requested_mode: PrivacyMode,
    },

    #[error(
        "FAIL_CLOSED: sessão delegada não verificada para '{}' no modo '{}': {reason}",
        domain.as_str(),
        requested_mode.as_str()
    )]
    UnverifiedGatewaySession {
        domain: RuntimeDomain,
        requested_mode: PrivacyMode,
        reason: String,
    },

    #[error("FAIL_CLOSED: configuração de TorGatewayConfig inválida: {reason} (P2P-AC14)")]
    InvalidTorConfig { reason: String },

    #[error("FAIL_CLOSED: configuração de WireGuardGatewayConfig inválida: {reason} (P2P-AC15)")]
    InvalidWireGuardConfig { reason: String },

    #[error(
        "FAIL_CLOSED: rota clearnet não autorizada em WireGuard allowed_ips: '{cidr}' (P2P-AC15)"
    )]
    UnauthorizedClearnetRoute { cidr: String },

    #[error(
        "FAIL_CLOSED: alvo de gateway incompatível com o modo solicitado '{}'",
        requested_mode.as_str()
    )]
    ModeTargetMismatch { requested_mode: PrivacyMode },
}

/// Sonda de saúde e verificação de circuito/handshake dos gateways P3 (Tor e WireGuard).
pub trait OverlayGatewayHealthProbe: Send + Sync {
    /// Consulta a saúde, disponibilidade e frescor de circuito de um gateway Tor `.onion` v3.
    fn probe_tor(
        &self,
        config: &TorGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError>;

    /// Consulta a saúde, disponibilidade e frescor de handshake de um gateway WireGuard dedicado.
    fn probe_wireguard(
        &self,
        config: &WireGuardGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError>;
}

/// Sumidouro auditável para eventos emitidos do Plano `P3` para o Plano `P6`.
pub trait PrivacyOverlayAuditSink: Send + Sync {
    /// Registra um evento auditável de decisão/bloqueio P3 no barramento P6.
    fn record_event(&self, event: PrivacyOverlayAuditEvent);
}
