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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

/// Aviso de privacidade para sessões verificadas via Tor `.onion` v3 sobre túnel WireGuard
/// (`P2P-AC14`/`P2P-AC15`).
pub const TOR_OVER_WIREGUARD_PRIVACY_NOTICE: &str =
    "MODO TOR_OVER_WIREGUARD: tráfego roteado exclusivamente por gateway Tor .onion v3 encapsulado em túnel WireGuard dedicado verificado (IP não exposto a clearnet/STUN/TURN)";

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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Modo padrão clearnet: **explicitamente marcado como IP visível ao peer e STUN/TURN**.
    #[default]
    Standard,
    /// Modo privado via gateway dedicado Tor `.onion` v3 (sem fallback para clearnet).
    TorOnion,
    /// Modo privado via gateway dedicado WireGuard (sem fallback para clearnet).
    WireGuard,
    /// Modo privado composto via gateway Tor `.onion` v3 encapsulado em túnel WireGuard dedicado
    /// (exige simultaneamente Tor e WireGuard saudáveis, sem fallback para clearnet).
    TorOverWireGuard,
}

impl PrivacyMode {
    /// Retorna o rótulo canônico em `snake_case`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::TorOnion => "tor_onion",
            Self::WireGuard => "wireguard",
            Self::TorOverWireGuard => "tor_over_wireguard",
        }
    }

    /// Indica explicitamente se o endereço IP fica visível ao peer remoto e/ou relays STUN/TURN.
    pub const fn is_ip_visible_to_peer_or_relay(&self) -> bool {
        matches!(self, Self::Standard)
    }

    /// Indica se o modo exige um gateway de overlay dedicado e verificado em `PersistentService`.
    pub const fn requires_overlay_gateway(&self) -> bool {
        matches!(
            self,
            Self::TorOnion | Self::WireGuard | Self::TorOverWireGuard
        )
    }

    /// Indica se o modo exige gateway/sidecar Tor saudável (`P2P-AC13`/`P2P-AC14`).
    pub const fn requires_tor(&self) -> bool {
        matches!(self, Self::TorOnion | Self::TorOverWireGuard)
    }

    /// Indica se o modo exige gateway/túnel WireGuard ativo (`P2P-AC15`).
    pub const fn requires_wireguard(&self) -> bool {
        matches!(self, Self::WireGuard | Self::TorOverWireGuard)
    }

    /// Indica se a discagem clearnet direta é permitida (apenas em `PrivacyMode::Standard`).
    pub const fn allows_direct_clearnet(&self) -> bool {
        matches!(self, Self::Standard)
    }

    /// Retorna o aviso normativo de exposição/proteção de IP correspondente ao modo.
    pub const fn ip_disclosure_notice(&self) -> &'static str {
        match self {
            Self::Standard => STANDARD_IP_EXPOSURE_NOTICE,
            Self::TorOnion => TOR_ONION_PRIVACY_NOTICE,
            Self::WireGuard => WIREGUARD_PRIVACY_NOTICE,
            Self::TorOverWireGuard => TOR_OVER_WIREGUARD_PRIVACY_NOTICE,
        }
    }
}

impl std::fmt::Display for PrivacyMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PrivacyMode {
    type Err = PrivacyOverlayError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "tor" | "tor_onion" | "tor-onion" | "tor_required" | "tor-required" | "tor_only"
            | "tor-only" => Ok(Self::TorOnion),
            "wireguard" | "wg" | "wireguard_required" | "wireguard-required" | "wireguard_only"
            | "wireguard-only" => Ok(Self::WireGuard),
            "tor_over_wireguard" | "tor-over-wireguard" | "tor_over_wg" | "tor-over-wg" => {
                Ok(Self::TorOverWireGuard)
            }
            other => Err(PrivacyOverlayError::InvalidTorConfig {
                reason: format!(
                    "PrivacyMode inválido ('{other}'): use standard, tor_onion, wireguard ou tor_over_wireguard"
                ),
            }),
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
    /// Gateway composto Tor `.onion` v3 encapsulado em túnel WireGuard dedicado.
    TorOverWireGuard {
        tor: TorGatewayConfig,
        wireguard: WireGuardGatewayConfig,
    },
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

/// Valida de forma fail-closed a separação normativa de domínios (`I-06` / `P2P-AC28`).
///
/// Qualquer tentativa de iniciar/instanciar um [`OverlayDaemonKind`] em
/// [`RuntimeDomain::BrowserNode`] ou [`RuntimeDomain::ServerlessStateless`] é rejeitada.
pub fn validate_daemon_hosting(
    domain: RuntimeDomain,
    daemon: OverlayDaemonKind,
) -> Result<(), PrivacyOverlayError> {
    if !domain.can_host_overlay_daemon() {
        return Err(PrivacyOverlayError::OverlayDaemonForbiddenInDomain { domain, daemon });
    }
    Ok(())
}

impl TorGatewayConfig {
    /// Valida estritamente a configuração do gateway Tor `.onion` v3 (`P2P-AC14`):
    /// - `gateway_id` não vazio e sem espaços nas bordas;
    /// - `onion_address` com sufixo `.onion`, rótulo base32 minúsculo `[a-z2-7]` de exatamente
    ///   56 caracteres e byte de versão v3 (`0x03`);
    /// - `port > 0` e `max_circuit_age_secs > 0`.
    pub fn validate(&self) -> Result<(), PrivacyOverlayError> {
        validate_gateway_id(&self.gateway_id, |reason| {
            PrivacyOverlayError::InvalidTorConfig { reason }
        })?;

        if self.port == 0 {
            return Err(PrivacyOverlayError::InvalidTorConfig {
                reason: "porta do serviço .onion deve ser maior que zero".to_string(),
            });
        }

        if self.max_circuit_age_secs == 0 {
            return Err(PrivacyOverlayError::InvalidTorConfig {
                reason: "max_circuit_age_secs deve ser maior que zero".to_string(),
            });
        }

        validate_tor_v3_onion_address(&self.onion_address)?;
        Ok(())
    }
}

impl WireGuardGatewayConfig {
    /// Valida estritamente a configuração do gateway WireGuard dedicado (`P2P-AC15`):
    /// - `gateway_id` não vazio;
    /// - `peer_public_key` de 32 bytes não pode ser toda-zero;
    /// - `gateway_endpoint` com porta `> 0`, IP específico (não `0.0.0.0`/`::`) e não multicast;
    /// - `allowed_ips` não vazio, contendo exclusivamente CIDRs válidos em faixas privadas/overlay
    ///   (rejeitando `0.0.0.0/0`, `::/0` e qualquer rota clearnet pública);
    /// - `max_handshake_age_secs > 0`.
    pub fn validate(&self) -> Result<(), PrivacyOverlayError> {
        validate_gateway_id(&self.gateway_id, |reason| {
            PrivacyOverlayError::InvalidWireGuardConfig { reason }
        })?;

        if self.peer_public_key == [0u8; 32] {
            return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                reason: "peer_public_key de 32 bytes não pode ser toda-zero".to_string(),
            });
        }

        if self.gateway_endpoint.port() == 0 {
            return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                reason: "porta do gateway_endpoint deve ser maior que zero".to_string(),
            });
        }

        let ip = self.gateway_endpoint.ip();
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                reason: format!("IP de gateway_endpoint inválido ou não dedicado: '{ip}'"),
            });
        }

        if self.max_handshake_age_secs == 0 {
            return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                reason: "max_handshake_age_secs deve ser maior que zero".to_string(),
            });
        }

        if self.allowed_ips.is_empty() {
            return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                reason: "allowed_ips não pode ser vazio".to_string(),
            });
        }

        for cidr in &self.allowed_ips {
            validate_overlay_cidr(cidr)?;
        }

        Ok(())
    }
}

/// Motor de enforcement fail-closed do Plano P3 (Privacidade & Overlay Gateways) e `I-06`.
///
/// Todas as decisões (aprovações e rejeições fail-closed) produzem eventos auditáveis canônicos
/// para o Plano `P6`, retidos no histórico interno e opcionalmente encaminhados a um
/// [`PrivacyOverlayAuditSink`].
pub struct PrivacyOverlayEnforcer<P: OverlayGatewayHealthProbe> {
    probe: P,
    audit_sink: Option<Box<dyn PrivacyOverlayAuditSink>>,
    audit_log: Vec<PrivacyOverlayAuditEvent>,
}

impl<P: OverlayGatewayHealthProbe> PrivacyOverlayEnforcer<P> {
    /// Cria um novo enforcer P3 apenas com log auditável em memória.
    pub fn new(probe: P) -> Self {
        Self {
            probe,
            audit_sink: None,
            audit_log: Vec::new(),
        }
    }

    /// Cria um novo enforcer P3 com encaminhamento síncrono dos eventos para um sink `P6`.
    pub fn with_audit_sink(probe: P, audit_sink: Box<dyn PrivacyOverlayAuditSink>) -> Self {
        Self {
            probe,
            audit_sink: Some(audit_sink),
            audit_log: Vec::new(),
        }
    }

    /// Retorna todos os eventos auditáveis emitidos para o Plano `P6` em ordem cronológica.
    pub fn audit_events(&self) -> &[PrivacyOverlayAuditEvent] {
        &self.audit_log
    }

    /// Enforça a separação normativa de domínios (`I-06` / `P2P-AC28`) antes de iniciar ou
    /// instanciar um [`OverlayDaemonKind`].
    pub fn enforce_daemon_hosting(
        &mut self,
        domain: RuntimeDomain,
        daemon: OverlayDaemonKind,
        now_unix_secs: u64,
    ) -> Result<(), PrivacyOverlayError> {
        match validate_daemon_hosting(domain, daemon) {
            Ok(()) => {
                self.emit_audit(
                    PrivacyAuditEventKind::DaemonHostingAllowed,
                    domain,
                    None,
                    Some(daemon),
                    None,
                    now_unix_secs,
                    false,
                    format!(
                        "daemon '{}' autorizado no domínio '{}'",
                        daemon.as_str(),
                        domain.as_str()
                    ),
                );
                Ok(())
            }
            Err(err) => {
                self.emit_audit(
                    PrivacyAuditEventKind::DaemonHostingDenied,
                    domain,
                    None,
                    Some(daemon),
                    None,
                    now_unix_secs,
                    true,
                    err.to_string(),
                );
                Err(err)
            }
        }
    }

    /// Enforça a política P3 fail-closed (`P2P-AC13..AC15`, `P2P-AC28`) para estabelecer ou
    /// reportar uma sessão de conectividade no modo solicitado.
    pub fn enforce_privacy_session(
        &mut self,
        request: &PrivacySessionRequest,
        now_unix_secs: u64,
    ) -> Result<VerifiedPrivacySession, PrivacyOverlayError> {
        if request.requested_mode == PrivacyMode::Standard {
            return self.enforce_standard_session(request, now_unix_secs);
        }

        // Em modos privados (TorOnion / WireGuard), qualquer política de fallback para clearnet
        // é rejeitada imediatamente em modo fail-closed.
        if request.fallback_policy == FallbackPolicy::AttemptClearnetFallback {
            let err = PrivacyOverlayError::ClearnetFallbackForbidden {
                requested_mode: request.requested_mode,
                reason: "política AttemptClearnetFallback proibida em modo privado".to_string(),
            };
            self.emit_audit(
                PrivacyAuditEventKind::ClearnetFallbackBlocked,
                request.caller_domain,
                Some(request.requested_mode),
                None,
                None,
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        // Verifica vínculo de domínio (`I-06` / `P2P-AC28`): BrowserNode e ServerlessStateless
        // nunca podem afirmar Tor/WireGuard nativo — exigem sessão delegada verificada em
        // `PersistentService`.
        let delegated_token = self.validate_session_binding(request, now_unix_secs)?;

        // Valida compatibilidade entre modo e configuração e executa a(s) sonda(s) de saúde.
        let (gateway_id, hosted_by_domain, audit_daemon) =
            match (request.requested_mode, &request.gateway_target) {
                (PrivacyMode::TorOnion, OverlayGatewayTarget::Tor(cfg)) => {
                    let status = self.validate_and_probe_tor(request, cfg, now_unix_secs)?;
                    self.verify_gateway_status(
                        request,
                        &cfg.gateway_id,
                        OverlayDaemonKind::TorGateway,
                        cfg.max_circuit_age_secs,
                        &status,
                        delegated_token,
                        now_unix_secs,
                    )?;
                    (
                        cfg.gateway_id.clone(),
                        status.gateway_domain,
                        Some(OverlayDaemonKind::TorGateway),
                    )
                }
                (PrivacyMode::WireGuard, OverlayGatewayTarget::WireGuard(cfg)) => {
                    let status = self.validate_and_probe_wireguard(request, cfg, now_unix_secs)?;
                    self.verify_gateway_status(
                        request,
                        &cfg.gateway_id,
                        OverlayDaemonKind::WireGuardGateway,
                        cfg.max_handshake_age_secs,
                        &status,
                        delegated_token,
                        now_unix_secs,
                    )?;
                    (
                        cfg.gateway_id.clone(),
                        status.gateway_domain,
                        Some(OverlayDaemonKind::WireGuardGateway),
                    )
                }
                (
                    PrivacyMode::TorOverWireGuard,
                    OverlayGatewayTarget::TorOverWireGuard { tor, wireguard },
                ) => {
                    let wg_status =
                        self.validate_and_probe_wireguard(request, wireguard, now_unix_secs)?;
                    self.verify_gateway_status(
                        request,
                        &wireguard.gateway_id,
                        OverlayDaemonKind::WireGuardGateway,
                        wireguard.max_handshake_age_secs,
                        &wg_status,
                        delegated_token,
                        now_unix_secs,
                    )?;

                    let tor_status = self.validate_and_probe_tor(request, tor, now_unix_secs)?;
                    self.verify_gateway_status(
                        request,
                        &tor.gateway_id,
                        OverlayDaemonKind::TorGateway,
                        tor.max_circuit_age_secs,
                        &tor_status,
                        delegated_token,
                        now_unix_secs,
                    )?;

                    (
                        format!("{}+{}", tor.gateway_id, wireguard.gateway_id),
                        tor_status.gateway_domain,
                        None,
                    )
                }
                (requested_mode, _) => {
                    let err = PrivacyOverlayError::ModeTargetMismatch { requested_mode };
                    self.emit_audit(
                        PrivacyAuditEventKind::InvalidConfigRejected,
                        request.caller_domain,
                        Some(requested_mode),
                        None,
                        None,
                        now_unix_secs,
                        true,
                        err.to_string(),
                    );
                    return Err(err);
                }
            };

        let is_delegated_gateway = delegated_token.is_some();
        let session_digest = compute_session_digest(
            request.caller_domain,
            request.requested_mode,
            Some(&gateway_id),
            Some(hosted_by_domain),
            is_delegated_gateway,
            now_unix_secs,
        );

        self.emit_audit(
            PrivacyAuditEventKind::PrivacySessionEstablished,
            request.caller_domain,
            Some(request.requested_mode),
            audit_daemon,
            Some(gateway_id.clone()),
            now_unix_secs,
            false,
            format!(
                "sessão '{}' verificada via gateway '{}' em '{}' (delegada={is_delegated_gateway})",
                request.requested_mode.as_str(),
                gateway_id,
                hosted_by_domain.as_str()
            ),
        );

        Ok(VerifiedPrivacySession {
            caller_domain: request.caller_domain,
            effective_mode: request.requested_mode,
            ip_visible_to_peer_or_relay: request.requested_mode.is_ip_visible_to_peer_or_relay(),
            ip_exposure_disclosure: request.requested_mode.ip_disclosure_notice().to_string(),
            gateway_id: Some(gateway_id),
            hosted_by_domain: Some(hosted_by_domain),
            is_delegated_gateway,
            verified_at_secs: now_unix_secs,
            session_digest,
        })
    }

    fn enforce_standard_session(
        &mut self,
        request: &PrivacySessionRequest,
        now_unix_secs: u64,
    ) -> Result<VerifiedPrivacySession, PrivacyOverlayError> {
        if !matches!(request.gateway_target, OverlayGatewayTarget::None) {
            let err = PrivacyOverlayError::ModeTargetMismatch {
                requested_mode: PrivacyMode::Standard,
            };
            self.emit_audit(
                PrivacyAuditEventKind::InvalidConfigRejected,
                request.caller_domain,
                Some(PrivacyMode::Standard),
                None,
                None,
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        let session_digest = compute_session_digest(
            request.caller_domain,
            PrivacyMode::Standard,
            None,
            None,
            false,
            now_unix_secs,
        );

        self.emit_audit(
            PrivacyAuditEventKind::PrivacySessionEstablished,
            request.caller_domain,
            Some(PrivacyMode::Standard),
            None,
            None,
            now_unix_secs,
            false,
            STANDARD_IP_EXPOSURE_NOTICE.to_string(),
        );

        Ok(VerifiedPrivacySession {
            caller_domain: request.caller_domain,
            effective_mode: PrivacyMode::Standard,
            ip_visible_to_peer_or_relay: true,
            ip_exposure_disclosure: STANDARD_IP_EXPOSURE_NOTICE.to_string(),
            gateway_id: None,
            hosted_by_domain: None,
            is_delegated_gateway: false,
            verified_at_secs: now_unix_secs,
            session_digest,
        })
    }

    fn validate_session_binding(
        &mut self,
        request: &PrivacySessionRequest,
        now_unix_secs: u64,
    ) -> Result<Option<Digest32>, PrivacyOverlayError> {
        match (&request.caller_domain, &request.session_binding) {
            (RuntimeDomain::PersistentService, None)
            | (RuntimeDomain::PersistentService, Some(GatewaySessionBinding::NativeLocalDaemon)) => {
                Ok(None)
            }
            (
                _,
                Some(GatewaySessionBinding::DelegatedPersistentGateway {
                    gateway_domain,
                    session_token_digest,
                }),
            ) => {
                if !gateway_domain.can_host_overlay_daemon() {
                    let err = PrivacyOverlayError::UnverifiedGatewaySession {
                        domain: request.caller_domain,
                        requested_mode: request.requested_mode,
                        reason: format!(
                            "gateway delegado deve residir em persistent_service, recebido '{}'",
                            gateway_domain.as_str()
                        ),
                    };
                    self.emit_audit(
                        PrivacyAuditEventKind::UnverifiedBrowserSessionRejected,
                        request.caller_domain,
                        Some(request.requested_mode),
                        None,
                        None,
                        now_unix_secs,
                        true,
                        err.to_string(),
                    );
                    return Err(err);
                }
                if *session_token_digest == Digest32::ZERO {
                    let err = PrivacyOverlayError::UnverifiedGatewaySession {
                        domain: request.caller_domain,
                        requested_mode: request.requested_mode,
                        reason: "session_token_digest não pode ser zero".to_string(),
                    };
                    self.emit_audit(
                        PrivacyAuditEventKind::UnverifiedBrowserSessionRejected,
                        request.caller_domain,
                        Some(request.requested_mode),
                        None,
                        None,
                        now_unix_secs,
                        true,
                        err.to_string(),
                    );
                    return Err(err);
                }
                Ok(Some(*session_token_digest))
            }
            (domain, None) | (domain, Some(GatewaySessionBinding::NativeLocalDaemon)) => {
                let err = PrivacyOverlayError::NativeOverlayForbiddenInDomain {
                    domain: *domain,
                    requested_mode: request.requested_mode,
                };
                self.emit_audit(
                    PrivacyAuditEventKind::UnverifiedBrowserSessionRejected,
                    *domain,
                    Some(request.requested_mode),
                    None,
                    None,
                    now_unix_secs,
                    true,
                    err.to_string(),
                );
                Err(err)
            }
        }
    }

    fn validate_and_probe_tor(
        &mut self,
        request: &PrivacySessionRequest,
        cfg: &TorGatewayConfig,
        now_unix_secs: u64,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        if let Err(err) = cfg.validate() {
            self.emit_audit(
                PrivacyAuditEventKind::InvalidConfigRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(OverlayDaemonKind::TorGateway),
                Some(cfg.gateway_id.clone()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }
        self.probe.probe_tor(cfg).inspect_err(|err| {
            self.emit_probe_error(
                request.caller_domain,
                request.requested_mode,
                OverlayDaemonKind::TorGateway,
                &cfg.gateway_id,
                now_unix_secs,
                err,
            );
        })
    }

    fn validate_and_probe_wireguard(
        &mut self,
        request: &PrivacySessionRequest,
        cfg: &WireGuardGatewayConfig,
        now_unix_secs: u64,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        if let Err(err) = cfg.validate() {
            self.emit_audit(
                PrivacyAuditEventKind::InvalidConfigRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(OverlayDaemonKind::WireGuardGateway),
                Some(cfg.gateway_id.clone()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }
        self.probe.probe_wireguard(cfg).inspect_err(|err| {
            self.emit_probe_error(
                request.caller_domain,
                request.requested_mode,
                OverlayDaemonKind::WireGuardGateway,
                &cfg.gateway_id,
                now_unix_secs,
                err,
            );
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_gateway_status(
        &mut self,
        request: &PrivacySessionRequest,
        gateway_id: &str,
        expected_daemon: OverlayDaemonKind,
        max_age_secs: u64,
        status: &GatewayHealthStatus,
        delegated_token: Option<Digest32>,
        now_unix_secs: u64,
    ) -> Result<(), PrivacyOverlayError> {
        // Garante que o gateway verificado pela sonda reside em `PersistentService`.
        if let Err(err) = validate_daemon_hosting(status.gateway_domain, expected_daemon) {
            self.emit_audit(
                PrivacyAuditEventKind::DaemonHostingDenied,
                status.gateway_domain,
                Some(request.requested_mode),
                Some(expected_daemon),
                Some(gateway_id.to_string()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        if status.gateway_id != gateway_id || status.daemon_kind != expected_daemon {
            let err = PrivacyOverlayError::GatewayUnavailable {
                mode: request.requested_mode,
                gateway_id: gateway_id.to_string(),
                reason: format!(
                    "identidade de gateway divergente na sonda (recebido '{}' / '{}')",
                    status.gateway_id,
                    status.daemon_kind.as_str()
                ),
            };
            self.emit_audit(
                PrivacyAuditEventKind::GatewayUnavailableRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(expected_daemon),
                Some(gateway_id.to_string()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        if !status.available {
            let err = PrivacyOverlayError::GatewayUnavailable {
                mode: request.requested_mode,
                gateway_id: gateway_id.to_string(),
                reason: "gateway dedicado reportou indisponibilidade (fallback clearnet bloqueado)"
                    .to_string(),
            };
            self.emit_audit(
                PrivacyAuditEventKind::GatewayUnavailableRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(expected_daemon),
                Some(gateway_id.to_string()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        if !status.circuit_verified {
            let err = PrivacyOverlayError::UnverifiedCircuit {
                mode: request.requested_mode,
                gateway_id: gateway_id.to_string(),
            };
            self.emit_audit(
                PrivacyAuditEventKind::UnverifiedCircuitRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(expected_daemon),
                Some(gateway_id.to_string()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        // Verifica frescor do handshake/circuito sem permitir timestamps futuros nem expirados.
        let is_fresh = match status.last_handshake_at_secs {
            Some(ts) if ts <= now_unix_secs => now_unix_secs - ts <= max_age_secs,
            _ => false,
        };
        if !is_fresh {
            let err = PrivacyOverlayError::StaleHandshake {
                mode: request.requested_mode,
                gateway_id: gateway_id.to_string(),
                last_handshake_at_secs: status.last_handshake_at_secs,
                now_unix_secs,
                max_age_secs,
            };
            self.emit_audit(
                PrivacyAuditEventKind::StaleHandshakeRejected,
                request.caller_domain,
                Some(request.requested_mode),
                Some(expected_daemon),
                Some(gateway_id.to_string()),
                now_unix_secs,
                true,
                err.to_string(),
            );
            return Err(err);
        }

        // Se a sessão for delegada (obrigatório em BrowserNode e ServerlessStateless), o gateway
        // deve atestar o mesmo digest de sessão apresentado pelo chamador.
        if let Some(expected_token) = delegated_token {
            if status.session_attestation_digest != Some(expected_token) {
                let err = PrivacyOverlayError::UnverifiedGatewaySession {
                    domain: request.caller_domain,
                    requested_mode: request.requested_mode,
                    reason: "digest de atestação da sessão delegada não confirmado pelo gateway P3"
                        .to_string(),
                };
                self.emit_audit(
                    PrivacyAuditEventKind::UnverifiedBrowserSessionRejected,
                    request.caller_domain,
                    Some(request.requested_mode),
                    Some(expected_daemon),
                    Some(gateway_id.to_string()),
                    now_unix_secs,
                    true,
                    err.to_string(),
                );
                return Err(err);
            }
        }

        Ok(())
    }

    fn emit_probe_error(
        &mut self,
        caller_domain: RuntimeDomain,
        mode: PrivacyMode,
        daemon: OverlayDaemonKind,
        gateway_id: &str,
        now_unix_secs: u64,
        err: &PrivacyOverlayError,
    ) {
        let kind = match err {
            PrivacyOverlayError::ClearnetFallbackForbidden { .. } => {
                PrivacyAuditEventKind::ClearnetFallbackBlocked
            }
            PrivacyOverlayError::StaleHandshake { .. } => {
                PrivacyAuditEventKind::StaleHandshakeRejected
            }
            PrivacyOverlayError::UnverifiedCircuit { .. } => {
                PrivacyAuditEventKind::UnverifiedCircuitRejected
            }
            _ => PrivacyAuditEventKind::GatewayUnavailableRejected,
        };
        self.emit_audit(
            kind,
            caller_domain,
            Some(mode),
            Some(daemon),
            Some(gateway_id.to_string()),
            now_unix_secs,
            true,
            err.to_string(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_audit(
        &mut self,
        event_kind: PrivacyAuditEventKind,
        caller_domain: RuntimeDomain,
        requested_mode: Option<PrivacyMode>,
        daemon_kind: Option<OverlayDaemonKind>,
        gateway_id: Option<String>,
        occurred_at_secs: u64,
        fail_closed: bool,
        reason: String,
    ) {
        let event_digest = PrivacyOverlayAuditEvent::compute_digest(
            event_kind,
            caller_domain,
            requested_mode,
            daemon_kind,
            gateway_id.as_deref(),
            occurred_at_secs,
            fail_closed,
            &reason,
        );
        let event = PrivacyOverlayAuditEvent {
            policy_version: PRIVACY_OVERLAY_POLICY_VERSION.to_string(),
            source_plane: "P3".to_string(),
            target_plane: "P6".to_string(),
            event_kind,
            caller_domain,
            requested_mode,
            daemon_kind,
            gateway_id,
            occurred_at_secs,
            fail_closed,
            reason,
            event_digest,
        };
        if let Some(sink) = &self.audit_sink {
            sink.record_event(event.clone());
        }
        self.audit_log.push(event);
    }
}

fn validate_gateway_id<F>(gateway_id: &str, mk_err: F) -> Result<(), PrivacyOverlayError>
where
    F: FnOnce(String) -> PrivacyOverlayError,
{
    if gateway_id.is_empty() || gateway_id.trim() != gateway_id {
        return Err(mk_err(
            "gateway_id deve ser não vazio e sem espaços nas bordas".to_string(),
        ));
    }
    if gateway_id.len() > 128 {
        return Err(mk_err(
            "gateway_id excede o limite máximo de 128 bytes".to_string(),
        ));
    }
    Ok(())
}

/// Valida endereço canônico Tor `.onion` v3 (`rend-spec-v3.txt`):
/// 56 caracteres base32 minúsculos `[a-z2-7]` + sufixo `.onion` + byte de versão `0x03`.
fn validate_tor_v3_onion_address(address: &str) -> Result<(), PrivacyOverlayError> {
    let label = address.strip_suffix(TOR_V3_ONION_SUFFIX).ok_or_else(|| {
        PrivacyOverlayError::InvalidTorConfig {
            reason: format!("endereço '{address}' deve terminar com '{TOR_V3_ONION_SUFFIX}'"),
        }
    })?;

    if label.len() != TOR_V3_ONION_LABEL_LEN {
        return Err(PrivacyOverlayError::InvalidTorConfig {
            reason: format!(
                "rótulo .onion v3 deve ter exatamente {TOR_V3_ONION_LABEL_LEN} caracteres base32, recebido {}",
                label.len()
            ),
        });
    }

    let bytes = label.as_bytes();
    for &b in bytes {
        if !matches!(b, b'a'..=b'z' | b'2'..=b'7') {
            return Err(PrivacyOverlayError::InvalidTorConfig {
                reason:
                    "endereço .onion v3 deve conter apenas caracteres base32 minúsculos [a-z2-7]"
                        .to_string(),
            });
        }
    }

    // Os 56 caracteres base32 codificam 280 bits = 35 bytes: PUBKEY(32) || CHECKSUM(2) || VERSION(1).
    // Os últimos 8 bits (byte 34, versão) ocupam os 3 bits menos significativos do caractere 54
    // (índice 54) seguidos pelos 5 bits do caractere 55 (índice 55).
    let high3 = base32_value(bytes[54]) & 0b0000_0111;
    let low5 = base32_value(bytes[55]);
    let version_byte = (high3 << 5) | low5;
    if version_byte != TOR_V3_VERSION_BYTE {
        return Err(PrivacyOverlayError::InvalidTorConfig {
            reason: format!(
                "byte de versão .onion inválido: esperado 0x{TOR_V3_VERSION_BYTE:02x}, encontrado 0x{version_byte:02x}"
            ),
        });
    }

    Ok(())
}

const fn base32_value(b: u8) -> u8 {
    match b {
        b'a'..=b'z' => b - b'a',
        b'2'..=b'7' => (b - b'2') + 26,
        _ => 0,
    }
}

/// Valida um CIDR em `WireGuardGatewayConfig::allowed_ips` e bloqueia qualquer rota clearnet
/// não autorizada (incluindo `0.0.0.0/0`, `::/0`, IPs públicos e supernets que escapem das
/// faixas privadas/overlay).
fn validate_overlay_cidr(cidr: &str) -> Result<(), PrivacyOverlayError> {
    let (ip_part, prefix_part) =
        cidr.split_once('/')
            .ok_or_else(|| PrivacyOverlayError::InvalidWireGuardConfig {
                reason: format!("CIDR inválido em allowed_ips (ausente '/'): '{cidr}'"),
            })?;

    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| PrivacyOverlayError::InvalidWireGuardConfig {
            reason: format!("endereço IP inválido em allowed_ips: '{cidr}'"),
        })?;

    let prefix: u8 =
        prefix_part
            .parse()
            .map_err(|_| PrivacyOverlayError::InvalidWireGuardConfig {
                reason: format!("comprimento de prefixo inválido em allowed_ips: '{cidr}'"),
            })?;

    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                    reason: format!("prefixo IPv4 fora do intervalo 0..=32: '{cidr}'"),
                });
            }
            if !is_ipv4_private_overlay_cidr(v4, prefix) {
                return Err(PrivacyOverlayError::UnauthorizedClearnetRoute {
                    cidr: cidr.to_string(),
                });
            }
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(PrivacyOverlayError::InvalidWireGuardConfig {
                    reason: format!("prefixo IPv6 fora do intervalo 0..=128: '{cidr}'"),
                });
            }
            if !is_ipv6_private_overlay_cidr(v6, prefix) {
                return Err(PrivacyOverlayError::UnauthorizedClearnetRoute {
                    cidr: cidr.to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Verifica se o CIDR IPv4 está estritamente contido em uma faixa privada/overlay autorizada:
/// - `10.0.0.0/8` (RFC 1918)
/// - `172.16.0.0/12` (RFC 1918)
/// - `192.168.0.0/16` (RFC 1918)
/// - `100.64.0.0/10` (RFC 6598 CGNAT / overlay VPN)
fn is_ipv4_private_overlay_cidr(ip: Ipv4Addr, prefix: u8) -> bool {
    let [a, b, _, _] = ip.octets();
    (a == 10 && prefix >= 8)
        || (a == 172 && (16..=31).contains(&b) && prefix >= 12)
        || (a == 192 && b == 168 && prefix >= 16)
        || (a == 100 && (64..=127).contains(&b) && prefix >= 10)
}

/// Verifica se o CIDR IPv6 está estritamente contido na faixa ULA privada `fc00::/7` (RFC 4193).
fn is_ipv6_private_overlay_cidr(ip: Ipv6Addr, prefix: u8) -> bool {
    let first_byte = ip.octets()[0];
    (first_byte & 0xfe) == 0xfc && prefix >= 7
}

fn compute_session_digest(
    caller_domain: RuntimeDomain,
    effective_mode: PrivacyMode,
    gateway_id: Option<&str>,
    hosted_by_domain: Option<RuntimeDomain>,
    is_delegated_gateway: bool,
    verified_at_secs: u64,
) -> Digest32 {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        PRIVACY_OVERLAY_POLICY_VERSION,
        caller_domain.as_str(),
        effective_mode.as_str(),
        gateway_id.unwrap_or("none"),
        hosted_by_domain.map_or("none", |d| d.as_str()),
        is_delegated_gateway,
        verified_at_secs
    );
    hash_domain(PRIVACY_SESSION_DIGEST_DOMAIN, payload.as_bytes())
}
