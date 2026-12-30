//! Contrato de política de transporte browser-compatível e anti-downgrade do `omninode` (`I-05`, `P2P-AC09..AC12`).
//!
//! Define a interface fail-closed [`BrowserTransportPolicy`], a enumeração canônica de rotas ativas
//! [`ActiveTransportRoute`] (`WebTransport`, `WebRTC` e `Circuit Relay v2` autenticado), o registro
//! explícito de modo NAT/relay sem *spoofing* ([`ExplicitNatRelayRecord`]) e a implementação estrita
//! [`StrictBrowserTransportPolicy`].

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::time::Duration;

use arkhe_p2p_guard::P2pGuardPolicy;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use libp2p_identity::PeerId;
use libp2p_relay as relay;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Duração máxima de cada circuito `Circuit Relay v2` servido pelo `omninode` (em segundos).
pub const DEFAULT_RELAY_MAX_CIRCUIT_DURATION_SECS: u64 = 120;

/// Limite mínimo de bytes por circuito `Circuit Relay v2` (4 MiB, alinhado a `MAX_REQUEST_BYTES`).
pub const DEFAULT_RELAY_MAX_CIRCUIT_BYTES: u64 = 4 * 1024 * 1024;

/// Constrói a configuração do servidor `Circuit Relay v2` (`libp2p-relay`) herdando
/// quotas diretamente da política [`P2pGuardPolicy`] de `arkhe-p2p-guard`.
pub fn relay_server_config_from_guard(policy: &P2pGuardPolicy) -> relay::Config {
    let max_reservations = (policy.max_established_incoming.max(1)) as usize;
    let max_reservations_per_peer = (policy.max_established_per_peer.max(1)) as usize;
    let max_circuits = (policy.max_established_total.max(1)) as usize;
    let max_circuits_per_peer = (policy.max_established_per_peer.max(1)) as usize;
    let per_peer_rate =
        NonZeroU32::new(policy.rate_limit_capacity.clamp(1, 1024)).unwrap_or(NonZeroU32::MIN);

    relay::Config {
        max_reservations,
        max_reservations_per_peer,
        max_circuits,
        max_circuits_per_peer,
        max_circuit_duration: Duration::from_secs(DEFAULT_RELAY_MAX_CIRCUIT_DURATION_SECS),
        max_circuit_bytes: DEFAULT_RELAY_MAX_CIRCUIT_BYTES,
        ..relay::Config::default()
    }
    .reservation_rate_per_peer(per_peer_rate, Duration::from_secs(60))
    .circuit_src_per_peer(per_peer_rate, Duration::from_secs(60))
}

/// Rota ativa de transporte browser-compatível observada no swarm do `omninode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActiveTransportRoute {
    /// Conexão direta sobre QUIC + WebTransport autenticada por hash de certificado (`/certhash/...`).
    DirectWebTransport,
    /// Conexão direta sobre WebRTC via sidecar experimental isolado (`/webrtc-direct/certhash/...`).
    DirectWebRtc,
    /// Conexão autenticada via `Circuit Relay v2` (`/p2p/<relay>/p2p-circuit/p2p/<destino>`).
    AuthenticatedCircuitRelayV2,
}

/// Estado de alcançabilidade NAT observado pelo `AutoNAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NatReachability {
    /// Alcançabilidade ainda não confirmada por sondas `AutoNAT`.
    Unknown,
    /// Nó diretamente alcançável em endereço público.
    Public,
    /// Nó atrás de NAT/firewall privado, exigindo relay autenticado ou upgrade via `DCUtR`.
    Private,
}

/// Modo explícito de NAT/relay registrado para uma conexão sem *spoofing*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatRelayMode {
    /// Alcançabilidade direta pública confirmada sem relay.
    PublicDirect,
    /// Tráfego explicitamente roteado via `Circuit Relay v2` autenticado pelo par `relay_peer`.
    PrivateRelayed { relay_peer: String },
    /// Conexão promovida de relay para rota direta via `DCUtR` (*hole punching*).
    DirectUpgradedViaDcutr,
}

/// Registro auditável e anti-*spoofing* da rota ativa e do modo NAT/relay de uma conexão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitNatRelayRecord {
    pub route: ActiveTransportRoute,
    pub nat_reachability: NatReachability,
    pub mode: NatRelayMode,
    pub observed_addr: String,
    pub relay_peer: Option<String>,
}

/// Erros fail-closed da política de transporte browser-compatível e anti-downgrade.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum BrowserTransportError {
    #[error("política de transporte browser-compatível inválida (fail-closed): {reason}")]
    InvalidPolicy { reason: String },

    #[error("transporte em plaintext rejeitado (fail-closed): {address}")]
    PlaintextTransportRejected { address: String },

    #[error(
        "Circuit Relay v2 sem autenticação mútua de PeerId rejeitado (fail-closed): {address}"
    )]
    UnauthenticatedCircuitRelayRejected { address: String },

    #[error("hash de certificado (/certhash/...) obrigatório ausente no endereço browser-compatível (fail-closed): {address}")]
    MissingCertificateHash { address: String },

    #[error("downgrade silencioso de transporte rejeitado (fail-closed): {from:?} -> {to:?}")]
    SilentDowngradeRejected {
        from: ActiveTransportRoute,
        to: ActiveTransportRoute,
    },

    #[error("rota de transporte fora da ordem declarada na política (fail-closed): {route:?}")]
    RouteNotAllowed { route: ActiveTransportRoute },

    #[error("tentativa de spoofing de modo NAT/relay rejeitada (fail-closed): rota alegada {claimed_route:?} incompatível com endereço observado '{observed_addr}'")]
    NatRelaySpoofingRejected {
        claimed_route: ActiveTransportRoute,
        observed_addr: String,
    },

    #[error("nenhum transporte browser-compatível suportado encontrado no endereço: {address}")]
    TransportNotSupported { address: String },
}

/// Contrato fail-closed de política de transporte browser-compatível (`I-05`, `P2P-AC09..AC12`).
pub trait BrowserTransportPolicy: Send + Sync {
    /// Ordem declarada de preferência de transporte (índice 0 = rota mais forte).
    fn declared_fallback_order(&self) -> &[ActiveTransportRoute];

    /// Indica se downgrade silencioso é permitido (políticas válidas devem retornar `false`).
    fn allow_silent_downgrade(&self) -> bool;

    /// Valida invariantes estruturais da política (fail-closed).
    fn validate_policy(&self) -> Result<(), BrowserTransportError>;

    /// Classifica um `Multiaddr` em uma [`ActiveTransportRoute`] rejeitando plaintext e relays não autenticados.
    fn classify_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError>;

    /// Valida um `Multiaddr` de discagem browser-compatível exigindo autenticação e `/certhash/...` quando aplicável.
    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError>;

    /// Valida transição de rota entre `current` e `candidate`, bloqueando downgrade silencioso.
    fn validate_route_transition(
        &self,
        current: ActiveTransportRoute,
        candidate: ActiveTransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), BrowserTransportError>;

    /// Registra o modo NAT/relay explícito validando coerência contra o endereço observado (anti-*spoofing*).
    fn verify_nat_relay_mode(
        &self,
        claimed_route: ActiveTransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, BrowserTransportError>;
}

/// Política padrão estrita de transporte browser-compatível:
/// `DirectWebTransport > DirectWebRtc > AuthenticatedCircuitRelayV2`,
/// sem plaintext, sem relay não autenticado e sem downgrade silencioso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictBrowserTransportPolicy {
    declared_order: Vec<ActiveTransportRoute>,
    allow_silent_downgrade: bool,
}

impl StrictBrowserTransportPolicy {
    /// Cria a política padrão estrita (`DirectWebTransport`, `DirectWebRtc`, `AuthenticatedCircuitRelayV2`).
    pub fn strict_default() -> Self {
        Self {
            declared_order: vec![
                ActiveTransportRoute::DirectWebTransport,
                ActiveTransportRoute::DirectWebRtc,
                ActiveTransportRoute::AuthenticatedCircuitRelayV2,
            ],
            allow_silent_downgrade: false,
        }
    }

    /// Cria uma política com ordem declarada customizada (validada em modo fail-closed).
    pub fn with_declared_order(
        declared_order: Vec<ActiveTransportRoute>,
    ) -> Result<Self, BrowserTransportError> {
        let policy = Self {
            declared_order,
            allow_silent_downgrade: false,
        };
        policy.validate_policy()?;
        Ok(policy)
    }

    /// Extrai o `PeerId` do nó relay quando o `Multiaddr` contém `/p2p/<relay>/p2p-circuit`.
    pub fn extract_relay_peer(addr: &Multiaddr) -> Option<PeerId> {
        let mut last_peer: Option<PeerId> = None;
        for proto in addr.iter() {
            match proto {
                Protocol::P2p(peer) => last_peer = Some(peer),
                Protocol::P2pCircuit => return last_peer,
                _ => {}
            }
        }
        None
    }

    fn contains_plaintext_protocol(addr: &Multiaddr) -> bool {
        addr.iter()
            .any(|proto| matches!(proto, Protocol::Ws(_) | Protocol::Http))
    }

    fn has_certhash(addr: &Multiaddr) -> bool {
        addr.iter()
            .any(|proto| matches!(proto, Protocol::Certhash(_)))
    }

    fn validate_circuit_relay_auth(addr: &Multiaddr) -> Result<PeerId, BrowserTransportError> {
        let mut seen_circuit = false;
        let mut relay_peer: Option<PeerId> = None;
        let mut target_peer: Option<PeerId> = None;

        for proto in addr.iter() {
            match proto {
                Protocol::P2p(peer) if !seen_circuit => relay_peer = Some(peer),
                Protocol::P2pCircuit => seen_circuit = true,
                Protocol::P2p(peer) if seen_circuit => target_peer = Some(peer),
                _ => {}
            }
        }

        match (seen_circuit, relay_peer, target_peer) {
            (true, Some(relay), Some(_target)) => Ok(relay),
            _ => Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected {
                address: addr.to_string(),
            }),
        }
    }
}

impl Default for StrictBrowserTransportPolicy {
    fn default() -> Self {
        Self::strict_default()
    }
}

impl BrowserTransportPolicy for StrictBrowserTransportPolicy {
    fn declared_fallback_order(&self) -> &[ActiveTransportRoute] {
        &self.declared_order
    }

    fn allow_silent_downgrade(&self) -> bool {
        self.allow_silent_downgrade
    }

    fn validate_policy(&self) -> Result<(), BrowserTransportError> {
        if self.declared_order.is_empty() {
            return Err(BrowserTransportError::InvalidPolicy {
                reason: "ordem declarada de rotas browser-compatíveis não pode ser vazia"
                    .to_string(),
            });
        }
        if self.allow_silent_downgrade {
            return Err(BrowserTransportError::InvalidPolicy {
                reason: "downgrade silencioso não pode ser habilitado".to_string(),
            });
        }
        let mut seen = HashSet::new();
        for &route in &self.declared_order {
            if !seen.insert(route) {
                return Err(BrowserTransportError::InvalidPolicy {
                    reason: format!("rota duplicada na ordem declarada: {route:?}"),
                });
            }
        }
        Ok(())
    }

    fn classify_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError> {
        self.validate_policy()?;

        if Self::contains_plaintext_protocol(addr) {
            return Err(BrowserTransportError::PlaintextTransportRejected {
                address: addr.to_string(),
            });
        }

        let has_circuit = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::P2pCircuit));
        if has_circuit {
            Self::validate_circuit_relay_auth(addr)?;
            return Ok(ActiveTransportRoute::AuthenticatedCircuitRelayV2);
        }

        let has_webtransport = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::WebTransport));
        let has_quic_v1 = addr.iter().any(|proto| matches!(proto, Protocol::QuicV1));
        if has_webtransport {
            if !has_quic_v1 {
                return Err(BrowserTransportError::TransportNotSupported {
                    address: addr.to_string(),
                });
            }
            if !Self::has_certhash(addr) {
                return Err(BrowserTransportError::MissingCertificateHash {
                    address: addr.to_string(),
                });
            }
            return Ok(ActiveTransportRoute::DirectWebTransport);
        }

        let has_webrtc_direct = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::WebRTCDirect));
        let has_webrtc = addr.iter().any(|proto| matches!(proto, Protocol::WebRTC));
        if has_webrtc_direct {
            if !Self::has_certhash(addr) {
                return Err(BrowserTransportError::MissingCertificateHash {
                    address: addr.to_string(),
                });
            }
            return Ok(ActiveTransportRoute::DirectWebRtc);
        }
        if has_webrtc {
            return Ok(ActiveTransportRoute::DirectWebRtc);
        }

        if has_quic_v1 && Self::has_certhash(addr) {
            return Ok(ActiveTransportRoute::DirectWebTransport);
        }

        Err(BrowserTransportError::TransportNotSupported {
            address: addr.to_string(),
        })
    }

    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError> {
        let route = self.classify_multiaddr(addr)?;
        if !self.declared_order.contains(&route) {
            return Err(BrowserTransportError::RouteNotAllowed { route });
        }
        Ok(route)
    }

    fn validate_route_transition(
        &self,
        current: ActiveTransportRoute,
        candidate: ActiveTransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), BrowserTransportError> {
        self.validate_policy()?;

        let current_rank = self
            .declared_order
            .iter()
            .position(|&r| r == current)
            .ok_or(BrowserTransportError::RouteNotAllowed { route: current })?;
        let candidate_rank = self
            .declared_order
            .iter()
            .position(|&r| r == candidate)
            .ok_or(BrowserTransportError::RouteNotAllowed { route: candidate })?;

        if candidate_rank > current_rank && !explicit_fallback_authorized {
            return Err(BrowserTransportError::SilentDowngradeRejected {
                from: current,
                to: candidate,
            });
        }
        Ok(())
    }

    fn verify_nat_relay_mode(
        &self,
        claimed_route: ActiveTransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, BrowserTransportError> {
        let observed_route = self.validate_dial_addr(observed_addr)?;
        if claimed_route != observed_route {
            return Err(BrowserTransportError::NatRelaySpoofingRejected {
                claimed_route,
                observed_addr: observed_addr.to_string(),
            });
        }

        let relay_peer = Self::extract_relay_peer(observed_addr).map(|peer| peer.to_string());
        let mode = match observed_route {
            ActiveTransportRoute::AuthenticatedCircuitRelayV2 => {
                let Some(relay) = relay_peer.clone() else {
                    return Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected {
                        address: observed_addr.to_string(),
                    });
                };
                NatRelayMode::PrivateRelayed { relay_peer: relay }
            }
            ActiveTransportRoute::DirectWebTransport | ActiveTransportRoute::DirectWebRtc => {
                if relay_peer.is_some() {
                    return Err(BrowserTransportError::NatRelaySpoofingRejected {
                        claimed_route,
                        observed_addr: observed_addr.to_string(),
                    });
                }
                match nat_reachability {
                    NatReachability::Private if upgraded_via_dcutr => {
                        NatRelayMode::DirectUpgradedViaDcutr
                    }
                    NatReachability::Private => {
                        return Err(BrowserTransportError::NatRelaySpoofingRejected {
                            claimed_route,
                            observed_addr: observed_addr.to_string(),
                        });
                    }
                    NatReachability::Public | NatReachability::Unknown => {
                        NatRelayMode::PublicDirect
                    }
                }
            }
        };

        Ok(ExplicitNatRelayRecord {
            route: observed_route,
            nat_reachability,
            mode,
            observed_addr: observed_addr.to_string(),
            relay_peer,
        })
    }
}

/// Status canônico de qualificação do sidecar experimental de ponte WebRTC.
///
/// Mantido explicitamente como `NOT_PRODUCTION_QUALIFIED` até a correção upstream
/// da cadeia transitiva `webrtc-dtls` -> `p256`/`p384` -> `crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`).
pub const WEBRTC_BRIDGE_QUALIFICATION_STATUS: &str = "NOT_PRODUCTION_QUALIFIED";

/// Qualificação operacional do sidecar opcional de ponte WebRTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebRtcBridgeQualification {
    /// Ponte experimental isolada fora do workspace raiz; proibida para produção
    /// enquanto persistir `RUSTSEC-2026-0387` na pilha `webrtc-dtls`.
    NotProductionQualified,
}

impl WebRtcBridgeQualification {
    /// Retorna a etiqueta normativa canônica (`NOT_PRODUCTION_QUALIFIED`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotProductionQualified => WEBRTC_BRIDGE_QUALIFICATION_STATUS,
        }
    }
}

/// Descritor de fronteira IPC exposto por um sidecar opcional de ponte WebRTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcBridgeEndpoint {
    /// Endereço IPC local (ex.: socket Unix ou loopback restrito) entre `omninode-service` e o sidecar.
    pub ipc_endpoint: String,
    /// `Multiaddr` WebRTC anunciado pelo sidecar (`/webrtc-direct/certhash/...`).
    pub advertised_multiaddr: String,
    /// Qualificação explícita do sidecar (`NOT_PRODUCTION_QUALIFIED`).
    pub qualification: WebRtcBridgeQualification,
}

/// Requisição IPC delimitada encaminhada do `omninode-service` ao sidecar WebRTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcBridgeForwardRequest {
    pub remote_peer_id: String,
    pub remote_multiaddr: String,
    pub payload_cbor: Vec<u8>,
}

/// Resposta IPC retornada pelo sidecar WebRTC ao `omninode-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcBridgeForwardResponse {
    pub payload_cbor: Vec<u8>,
}

/// Erros fail-closed da fronteira IPC com o sidecar experimental de ponte WebRTC.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum WebRtcBridgeError {
    #[error("sidecar experimental de ponte WebRTC indisponível (fail-closed): {reason}")]
    SidecarUnavailable { reason: String },

    #[error("ponte WebRTC não qualificada para produção ({status}): {reason}")]
    NotProductionQualified { status: String, reason: String },

    #[error("endereço WebRTC inválido na fronteira IPC do sidecar: {address}")]
    InvalidMultiaddr { address: String },

    #[error("falha de transporte IPC na ponte WebRTC: {reason}")]
    IpcTransportFailed { reason: String },
}

/// Contrato de fronteira (trait/IPC) entre `omninode-service` e um sidecar opcional de ponte WebRTC.
///
/// Mantém o núcleo do workspace independente de `libp2p-webrtc`, permitindo acoplar o sidecar
/// isolado em `p2p/experimental/webrtc-bridge/` somente em ambientes explicitamente autorizados.
pub trait WebRtcBridgeSidecar: Send + Sync {
    /// Retorna o endpoint IPC e o `Multiaddr` anunciado pelo sidecar, ou falha fechado se ausente.
    fn endpoint(&self) -> Result<WebRtcBridgeEndpoint, WebRtcBridgeError>;

    /// Retorna a qualificação operacional do sidecar (`NOT_PRODUCTION_QUALIFIED`).
    fn qualification(&self) -> WebRtcBridgeQualification {
        WebRtcBridgeQualification::NotProductionQualified
    }

    /// Valida que `addr` é uma rota `DirectWebRtc` autorizada por `policy` antes de encaminhar ao sidecar.
    fn validate_webrtc_dial(
        &self,
        addr: &Multiaddr,
        policy: &dyn BrowserTransportPolicy,
    ) -> Result<ActiveTransportRoute, BrowserTransportError> {
        let route = policy.validate_dial_addr(addr)?;
        if route != ActiveTransportRoute::DirectWebRtc {
            return Err(BrowserTransportError::TransportNotSupported {
                address: addr.to_string(),
            });
        }
        Ok(route)
    }

    /// Encaminha um frame CBOR RPC pelo canal IPC do sidecar WebRTC.
    fn forward_cbor_rpc(
        &self,
        request: WebRtcBridgeForwardRequest,
    ) -> Result<WebRtcBridgeForwardResponse, WebRtcBridgeError>;
}

/// Implementação padrão fail-closed usada no núcleo do `omninode-service` quando o sidecar
/// experimental `p2p/experimental/webrtc-bridge` não está anexado.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DisabledWebRtcBridgeSidecar;

impl WebRtcBridgeSidecar for DisabledWebRtcBridgeSidecar {
    fn endpoint(&self) -> Result<WebRtcBridgeEndpoint, WebRtcBridgeError> {
        Err(WebRtcBridgeError::SidecarUnavailable {
            reason: format!(
                "suporte WebRTC isolado em p2p/experimental/webrtc-bridge ({WEBRTC_BRIDGE_QUALIFICATION_STATUS}; RUSTSEC-2026-0387)"
            ),
        })
    }

    fn forward_cbor_rpc(
        &self,
        _request: WebRtcBridgeForwardRequest,
    ) -> Result<WebRtcBridgeForwardResponse, WebRtcBridgeError> {
        Err(WebRtcBridgeError::SidecarUnavailable {
            reason: format!(
                "encaminhamento RPC WebRTC indisponível sem sidecar isolado ({WEBRTC_BRIDGE_QUALIFICATION_STATUS})"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p_identity::Keypair;

    fn sample_peer_id() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    // Multihash SHA-256 (0x12, len=32, 32 bytes 0xAB) codificado em multibase base64url ('u').
    const SAMPLE_CERTHASH: &str = "uEiCrq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw";

    #[test]
    fn strict_policy_classifies_webtransport_webrtc_and_authenticated_relay() {
        let policy = StrictBrowserTransportPolicy::strict_default();
        let relay = sample_peer_id();
        let target = sample_peer_id();

        let wt: Multiaddr = format!(
            "/ip4/127.0.0.1/udp/4001/quic-v1/webtransport/certhash/{SAMPLE_CERTHASH}/p2p/{target}"
        )
        .parse()
        .expect("multiaddr WebTransport válido");
        assert_eq!(
            policy.validate_dial_addr(&wt).unwrap(),
            ActiveTransportRoute::DirectWebTransport
        );

        let webrtc: Multiaddr = format!(
            "/ip4/127.0.0.1/udp/4002/webrtc-direct/certhash/{SAMPLE_CERTHASH}/p2p/{target}"
        )
        .parse()
        .expect("multiaddr WebRTC válido");
        assert_eq!(
            policy.validate_dial_addr(&webrtc).unwrap(),
            ActiveTransportRoute::DirectWebRtc
        );

        let circuit: Multiaddr =
            format!("/ip4/127.0.0.1/tcp/4003/p2p/{relay}/p2p-circuit/p2p/{target}")
                .parse()
                .expect("multiaddr Circuit Relay v2 válido");
        assert_eq!(
            policy.validate_dial_addr(&circuit).unwrap(),
            ActiveTransportRoute::AuthenticatedCircuitRelayV2
        );
    }

    #[test]
    fn rejects_plaintext_unauthenticated_relay_and_missing_certhash_fail_closed() {
        let policy = StrictBrowserTransportPolicy::strict_default();
        let target = sample_peer_id();

        let ws: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/ws/p2p/{target}")
            .parse()
            .unwrap();
        assert!(matches!(
            policy.validate_dial_addr(&ws),
            Err(BrowserTransportError::PlaintextTransportRejected { .. })
        ));

        let unauth_circuit: Multiaddr = format!("/ip4/127.0.0.1/tcp/4003/p2p-circuit/p2p/{target}")
            .parse()
            .unwrap();
        assert!(matches!(
            policy.validate_dial_addr(&unauth_circuit),
            Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected { .. })
        ));

        let wt_no_cert: Multiaddr =
            format!("/ip4/127.0.0.1/udp/4001/quic-v1/webtransport/p2p/{target}")
                .parse()
                .unwrap();
        assert!(matches!(
            policy.validate_dial_addr(&wt_no_cert),
            Err(BrowserTransportError::MissingCertificateHash { .. })
        ));
    }

    #[test]
    fn rejects_silent_downgrade_and_allows_explicit_fallback_or_upgrade() {
        let policy = StrictBrowserTransportPolicy::strict_default();

        assert!(matches!(
            policy.validate_route_transition(
                ActiveTransportRoute::DirectWebTransport,
                ActiveTransportRoute::DirectWebRtc,
                false,
            ),
            Err(BrowserTransportError::SilentDowngradeRejected {
                from: ActiveTransportRoute::DirectWebTransport,
                to: ActiveTransportRoute::DirectWebRtc,
            })
        ));

        assert!(policy
            .validate_route_transition(
                ActiveTransportRoute::DirectWebTransport,
                ActiveTransportRoute::AuthenticatedCircuitRelayV2,
                true,
            )
            .is_ok());

        assert!(policy
            .validate_route_transition(
                ActiveTransportRoute::AuthenticatedCircuitRelayV2,
                ActiveTransportRoute::DirectWebRtc,
                false,
            )
            .is_ok());
    }

    #[test]
    fn rejects_nat_relay_spoofing_fail_closed() {
        let policy = StrictBrowserTransportPolicy::strict_default();
        let relay = sample_peer_id();
        let target = sample_peer_id();

        let relayed_addr: Multiaddr =
            format!("/ip4/127.0.0.1/tcp/4003/p2p/{relay}/p2p-circuit/p2p/{target}")
                .parse()
                .unwrap();

        assert!(matches!(
            policy.verify_nat_relay_mode(
                ActiveTransportRoute::DirectWebTransport,
                &relayed_addr,
                NatReachability::Private,
                false,
            ),
            Err(BrowserTransportError::NatRelaySpoofingRejected { .. })
        ));

        let record = policy
            .verify_nat_relay_mode(
                ActiveTransportRoute::AuthenticatedCircuitRelayV2,
                &relayed_addr,
                NatReachability::Private,
                false,
            )
            .expect("registro explícito de relay deve ser aceito");
        assert_eq!(
            record.mode,
            NatRelayMode::PrivateRelayed {
                relay_peer: relay.to_string(),
            }
        );
        assert_eq!(record.relay_peer, Some(relay.to_string()));
    }

    #[test]
    fn disabled_webrtc_bridge_sidecar_fails_closed_and_marks_not_production_qualified() {
        let sidecar = DisabledWebRtcBridgeSidecar;
        let policy = StrictBrowserTransportPolicy::strict_default();
        let target = sample_peer_id();

        assert_eq!(
            sidecar.qualification(),
            WebRtcBridgeQualification::NotProductionQualified
        );
        assert_eq!(
            sidecar.qualification().as_str(),
            WEBRTC_BRIDGE_QUALIFICATION_STATUS
        );
        assert!(matches!(
            sidecar.endpoint(),
            Err(WebRtcBridgeError::SidecarUnavailable { .. })
        ));
        assert!(matches!(
            sidecar.forward_cbor_rpc(WebRtcBridgeForwardRequest {
                remote_peer_id: target.to_string(),
                remote_multiaddr: format!(
                    "/ip4/127.0.0.1/udp/4002/webrtc-direct/certhash/{SAMPLE_CERTHASH}/p2p/{target}"
                ),
                payload_cbor: vec![0xa0],
            }),
            Err(WebRtcBridgeError::SidecarUnavailable { .. })
        ));

        let webrtc_addr: Multiaddr = format!(
            "/ip4/127.0.0.1/udp/4002/webrtc-direct/certhash/{SAMPLE_CERTHASH}/p2p/{target}"
        )
        .parse()
        .expect("multiaddr WebRTC válido");
        assert_eq!(
            sidecar.validate_webrtc_dial(&webrtc_addr, &policy).unwrap(),
            ActiveTransportRoute::DirectWebRtc
        );

        let plaintext_ws: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/ws/p2p/{target}")
            .parse()
            .expect("multiaddr ws válido");
        assert!(matches!(
            sidecar.validate_webrtc_dial(&plaintext_ws, &policy),
            Err(BrowserTransportError::PlaintextTransportRejected { .. })
        ));
    }
}
