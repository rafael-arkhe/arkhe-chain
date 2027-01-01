//! Contrato de rotas de transporte (`TransportRoute`), política anti-downgrade
//! fail-closed, identidade de `certhash` Ed25519 rotacionável e telemetria honesta
//! de rota ativa do `omninode` (P2 Onda 1: `P2P-AC09` + `P2P-AC11`).
//!
//! # Escopo em Duas Ondas (P2)
//! - **Onda 1 (ativa):** `WebTransport` (HTTP/3 sobre QUIC + TLS 1.3 com `certhash`
//!   Ed25519 rotacionável) e `Circuit Relay v2` autenticado (Noise + Yamux).
//! - **Onda 2 (programada):** `WebRTC` + `STUN/TURN` + `DCUtR` (`P2P-AC10`/`P2P-AC12`).
//!
//! # Invariantes de Segurança (fail-closed)
//! 1. **Fallback para plaintext é proibido:** nenhuma transição ou negociação pode
//!    rebaixar o canal para [`TransportRoute::Plaintext`].
//! 2. **Telemetria honesta:** conexões via [`TransportRoute::RelayedCircuitV2`] sempre
//!    expõem `is_relayed = true` no snapshot e nas métricas OpenTelemetry (consumo P6),
//!    nunca mascarando tráfego roteado via relay como conexão direta.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_core::Zeroizing;
use arkhe_p2p_guard::P2pGuardPolicy;
use libp2p_core::multiaddr::multihash::Multihash;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use libp2p_identity::PeerId;
use libp2p_relay as relay;
use opentelemetry::KeyValue;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::pqc_transport::{
    build_tls13_server_config, HybridIdentityKeyPair, HybridIdentityProof, PqcTransportPolicy,
    HYBRID_IDENTITY_ML_DSA_CONTEXT, TLS_HYBRID_KEM_GROUP_LABEL,
};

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

/// Código multicodec SHA-256 (`0x12`) conforme tabela multihash usada em `/certhash/...`.
pub const MULTIHASH_SHA2_256_CODE: u64 = 0x12;

/// Validade máxima permitida pela especificação W3C WebTransport (`serverCertificateHashes`):
/// 14 dias (1.209.600 segundos).
pub const MAX_WEBTRANSPORT_CERT_VALIDITY_SECS: u64 = 14 * 24 * 60 * 60;

/// Validade padrão adotada pelo `omninode` para certificados Ed25519 rotacionáveis (10 dias).
pub const DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS: u64 = 10 * 24 * 60 * 60;

/// Rota canônica de transporte negociada ou solicitada no `omninode` (fonte única P2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportRoute {
    /// Conexão direta browser/nó via `WebTransport` (QUIC + HTTP/3 + TLS 1.3 + `certhash` Ed25519).
    DirectWebTransport,
    /// Conexão direta browser/nó via `WebRTC` por sidecar experimental isolado (`/webrtc-direct/certhash/...`).
    DirectWebRtc,
    /// Conexão direta nó-a-nó via TCP + Noise + Yamux.
    DirectTcpNoise,
    /// Conexão roteada via `Circuit Relay v2` autenticado (`/p2p/<relay>/p2p-circuit/p2p/<destino>` + Noise + Yamux).
    RelayedCircuitV2,
    /// Transporte sem cifragem/autenticação (sempre bloqueado em modo fail-closed).
    Plaintext,
}

impl TransportRoute {
    /// Retorna `true` apenas para rotas criptograficamente autenticadas e cifradas.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        !matches!(self, Self::Plaintext)
    }

    /// Retorna `true` quando o tráfego atravessa um nó `Circuit Relay v2`.
    #[must_use]
    pub const fn is_relayed(self) -> bool {
        matches!(self, Self::RelayedCircuitV2)
    }

    /// Retorna `true` quando a rota é compatível com clientes de navegador.
    #[must_use]
    pub const fn is_browser_compatible(self) -> bool {
        matches!(
            self,
            Self::DirectWebTransport | Self::DirectWebRtc | Self::RelayedCircuitV2
        )
    }

    /// Rótulo estável para métricas OpenTelemetry, logs estruturados e telemetria P6.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::DirectWebTransport => "direct_webtransport",
            Self::DirectWebRtc => "direct_webrtc",
            Self::DirectTcpNoise => "direct_tcp_noise",
            Self::RelayedCircuitV2 => "relayed_circuit_v2",
            Self::Plaintext => "plaintext",
        }
    }

    /// Classifica um [`Multiaddr`] na sua [`TransportRoute`] correspondente.
    ///
    /// Se `authenticated == false`, classifica de forma fail-closed como
    /// [`TransportRoute::Plaintext`]. Endereços `/webtransport` sem `/quic-v1` e
    /// `/certhash` também falham fechado como [`TransportRoute::Plaintext`].
    #[must_use]
    pub fn classify_multiaddr(addr: &Multiaddr, authenticated: bool) -> Self {
        if !authenticated {
            return Self::Plaintext;
        }

        let mut has_circuit = false;
        let mut has_webtransport = false;
        let mut has_webrtc_direct = false;
        let mut has_webrtc = false;
        let mut has_quic_v1 = false;
        let mut has_certhash = false;
        let mut has_tcp = false;
        let mut has_plaintext_scheme = false;

        for proto in addr.iter() {
            match proto {
                Protocol::P2pCircuit => has_circuit = true,
                Protocol::WebTransport => has_webtransport = true,
                Protocol::WebRTCDirect => has_webrtc_direct = true,
                Protocol::WebRTC => has_webrtc = true,
                Protocol::QuicV1 => has_quic_v1 = true,
                Protocol::Certhash(_) => has_certhash = true,
                Protocol::Tcp(_) => has_tcp = true,
                Protocol::Http | Protocol::Ws(_) => has_plaintext_scheme = true,
                _ => {}
            }
        }

        if has_plaintext_scheme {
            return Self::Plaintext;
        }
        if has_circuit {
            return Self::RelayedCircuitV2;
        }
        if has_webtransport && has_quic_v1 && has_certhash {
            return Self::DirectWebTransport;
        }
        if (has_webrtc_direct && has_certhash) || has_webrtc {
            return Self::DirectWebRtc;
        }
        if has_tcp && !has_webtransport {
            return Self::DirectTcpNoise;
        }
        Self::Plaintext
    }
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
    pub route: TransportRoute,
    pub nat_reachability: NatReachability,
    pub mode: NatRelayMode,
    pub observed_addr: String,
    pub relay_peer: Option<String>,
}

/// Erros fail-closed emitidos pela política anti-downgrade e pelo contrato de transporte P2.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TransportSecurityError {
    #[error("política de transporte P2 inválida (fail-closed): {reason}")]
    InvalidPolicy { reason: String },

    #[error("fallback para transporte plaintext bloqueado (fail-closed): {reason}")]
    PlaintextFallbackForbidden { reason: String },

    #[error("downgrade de transporte bloqueado (fail-closed) de {from:?} para {to:?}: {reason}")]
    DowngradeForbidden {
        from: TransportRoute,
        to: TransportRoute,
        reason: String,
    },

    #[error("downgrade silencioso de transporte rejeitado (fail-closed): {from:?} -> {to:?}")]
    SilentDowngradeRejected {
        from: TransportRoute,
        to: TransportRoute,
    },

    #[error("rota de transporte fora da ordem declarada na política (fail-closed): {route:?}")]
    RouteNotAllowed { route: TransportRoute },

    #[error(
        "multiaddr WebTransport/WebRTC sem certhash SHA-256 obrigatório (fail-closed): {addr}"
    )]
    MissingCerthash { addr: String },

    #[error(
        "certhash WebTransport divergente ou obsoleto após rotação (esperado {expected}, recebido {actual})"
    )]
    StaleOrMismatchedCerthash { expected: String, actual: String },

    #[error("Circuit Relay v2 recusado sem autenticação de peer (fail-closed): {peer_id}")]
    RelayAuthenticationRequired { peer_id: String },

    #[error(
        "Circuit Relay v2 sem autenticação mútua de PeerId rejeitado (fail-closed): {address}"
    )]
    UnauthenticatedCircuitRelayRejected { address: String },

    #[error("fallback para Circuit Relay v2 desabilitado pela política de transporte")]
    RelayedFallbackDisabled,

    #[error(
        "validade do certificado WebTransport ({validity_secs}s) excede o máximo permitido ({max_secs}s / 14 dias)"
    )]
    CertificateValidityExceeded { validity_secs: u64, max_secs: u64 },

    #[error("tentativa de spoofing de modo NAT/relay rejeitada (fail-closed): rota alegada {claimed_route:?} incompatível com endereço observado '{observed_addr}'")]
    NatRelaySpoofingRejected {
        claimed_route: TransportRoute,
        observed_addr: String,
    },

    #[error("nenhum transporte suportado encontrado no endereço: {address}")]
    TransportNotSupported { address: String },

    #[error("recurso '{feature}' programado para a Onda 2 de P2 (WebRTC + STUN/TURN + DCUtR)")]
    Wave2NotEnabled { feature: &'static str },

    #[error("transporte híbrido PQC obrigatório rejeitou conexão (fail-closed): {reason}")]
    PqcHybridRequired { reason: String },
}

/// Trait canônico único de política de transporte e anti-downgrade P2 (`I-05`, `P2P-AC09..AC12`).
pub trait P2TransportPolicy: Send + Sync {
    /// Ordem declarada de preferência de transporte (índice 0 = rota mais forte).
    fn declared_fallback_order(&self) -> &[TransportRoute];

    /// Indica se downgrade silencioso é permitido (políticas válidas devem retornar `false`).
    fn allow_silent_downgrade(&self) -> bool;

    /// Valida invariantes estruturais da política (fail-closed).
    fn validate_policy(&self) -> Result<(), TransportSecurityError>;

    /// Valida se `route` é permitida pela política anti-downgrade (fail-closed).
    fn validate_route(&self, route: TransportRoute) -> Result<(), TransportSecurityError>;

    /// Classifica um `Multiaddr` em [`TransportRoute`] rejeitando plaintext e relays sem autenticação mútua.
    fn classify_dial_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<TransportRoute, TransportSecurityError>;

    /// Valida um `Multiaddr` de discagem exigindo autenticação, `/certhash/...` e adesão à ordem declarada.
    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<TransportRoute, TransportSecurityError>;

    /// Valida transição de rota entre `current` e `candidate`, bloqueando plaintext e downgrade silencioso.
    fn validate_route_transition(
        &self,
        current: TransportRoute,
        candidate: TransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), TransportSecurityError>;

    /// Registra o modo NAT/relay explícito validando coerência contra o endereço observado (anti-*spoofing*).
    fn verify_nat_relay_mode(
        &self,
        claimed_route: TransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, TransportSecurityError>;
}

/// Política anti-downgrade fail-closed aplicada a todas as rotas do `omninode`.
///
/// Por invariante de tipo, não existe flag para habilitar [`TransportRoute::Plaintext`]:
/// qualquer tentativa de fallback ou negociação em texto claro é sempre recusada.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportAntiDowngradePolicy {
    /// Ordem declarada de preferência de transporte (índice 0 = rota mais forte).
    pub declared_order: Vec<TransportRoute>,
    /// Permite fallback explícito e autenticado para [`TransportRoute::RelayedCircuitV2`].
    pub allow_relayed_fallback: bool,
    /// Permite downgrade silencioso (invariante fail-closed exige `false`).
    pub allow_silent_downgrade: bool,
    /// Exige presença de `/certhash/<sha256>` em rotas `WebTransport` e `WebRTC-Direct`.
    pub require_certhash_for_webtransport: bool,
    /// Exige autenticação de peer (Noise + `PeerAdmissionPolicy`) em conexões `Circuit Relay v2`.
    pub require_authenticated_relay: bool,
    /// Janela máxima de validade do certificado Ed25519 WebTransport (limitada a 14 dias).
    pub max_cert_validity_secs: u64,
    /// Política PQC híbrida (`X25519MLKEM768` no TLS 1.3 + prova `Ed25519 + ML-DSA-65`).
    #[serde(default)]
    pub pqc_policy: PqcTransportPolicy,
}

impl Default for TransportAntiDowngradePolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl TransportAntiDowngradePolicy {
    /// Política estrita padrão: plaintext sempre bloqueado, `certhash` obrigatório para
    /// `WebTransport`/`WebRTC-Direct`, sem downgrade silencioso e `Circuit Relay v2`
    /// autenticado permitido com telemetria honesta.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            declared_order: vec![
                TransportRoute::DirectWebTransport,
                TransportRoute::DirectWebRtc,
                TransportRoute::DirectTcpNoise,
                TransportRoute::RelayedCircuitV2,
            ],
            allow_relayed_fallback: true,
            allow_silent_downgrade: false,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }

    /// Política estrita para rotas browser-compatíveis:
    /// `DirectWebTransport > DirectWebRtc > RelayedCircuitV2`.
    #[must_use]
    pub fn browser_strict() -> Self {
        Self {
            declared_order: vec![
                TransportRoute::DirectWebTransport,
                TransportRoute::DirectWebRtc,
                TransportRoute::RelayedCircuitV2,
            ],
            allow_relayed_fallback: true,
            allow_silent_downgrade: false,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }

    /// Política que bloqueia inclusive fallback para relay (somente rotas diretas cifradas).
    #[must_use]
    pub fn direct_only() -> Self {
        Self {
            declared_order: vec![
                TransportRoute::DirectWebTransport,
                TransportRoute::DirectWebRtc,
                TransportRoute::DirectTcpNoise,
            ],
            allow_relayed_fallback: false,
            allow_silent_downgrade: false,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        }
    }

    /// Política estrita com exigência PQC híbrida (`pqc_strict`: `X25519MLKEM768` exclusivo no
    /// TLS 1.3 e prova de identidade híbrida `Ed25519 + ML-DSA-65` obrigatória).
    #[must_use]
    pub fn pqc_strict() -> Self {
        Self::strict().with_pqc_policy(PqcTransportPolicy::pqc_strict())
    }

    /// Configura a política PQC híbrida associada a esta política anti-downgrade.
    #[must_use]
    pub fn with_pqc_policy(mut self, pqc_policy: PqcTransportPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
    }

    /// Cria uma política com ordem declarada customizada (validada em modo fail-closed).
    pub fn with_declared_order(
        declared_order: Vec<TransportRoute>,
    ) -> Result<Self, TransportSecurityError> {
        let allow_relayed_fallback = declared_order.contains(&TransportRoute::RelayedCircuitV2);
        let policy = Self {
            declared_order,
            allow_relayed_fallback,
            allow_silent_downgrade: false,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
        };
        policy.validate_policy()?;
        Ok(policy)
    }

    /// Extrai o `PeerId` do nó relay quando o `Multiaddr` contém `/p2p/<relay>/p2p-circuit`.
    #[must_use]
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

    fn validate_circuit_relay_auth(addr: &Multiaddr) -> Result<PeerId, TransportSecurityError> {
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
            _ => Err(
                TransportSecurityError::UnauthenticatedCircuitRelayRejected {
                    address: addr.to_string(),
                },
            ),
        }
    }

    /// Valida se `route` é permitida pela política anti-downgrade (fail-closed).
    pub fn validate_route(&self, route: TransportRoute) -> Result<(), TransportSecurityError> {
        match route {
            TransportRoute::Plaintext => Err(TransportSecurityError::PlaintextFallbackForbidden {
                reason: "transporte não criptografado é proibido no omninode".to_string(),
            }),
            TransportRoute::RelayedCircuitV2 if !self.allow_relayed_fallback => {
                Err(TransportSecurityError::RelayedFallbackDisabled)
            }
            TransportRoute::DirectWebTransport
            | TransportRoute::DirectWebRtc
            | TransportRoute::DirectTcpNoise
            | TransportRoute::RelayedCircuitV2 => Ok(()),
        }
    }

    /// Valida transição ou fallback explícito entre uma rota `current` e uma rota `candidate`.
    ///
    /// Bloqueia qualquer rebaixamento para [`TransportRoute::Plaintext`] e rejeita
    /// transição para relay caso `allow_relayed_fallback == false`.
    pub fn validate_transition(
        &self,
        current: TransportRoute,
        candidate: TransportRoute,
    ) -> Result<(), TransportSecurityError> {
        if matches!(candidate, TransportRoute::Plaintext) {
            return Err(TransportSecurityError::DowngradeForbidden {
                from: current,
                to: candidate,
                reason: "downgrade para transporte plaintext é proibido (fail-closed)".to_string(),
            });
        }
        self.validate_route(candidate)
    }

    /// Classifica e valida um [`Multiaddr`] sob a política anti-downgrade.
    pub fn validate_multiaddr(
        &self,
        addr: &Multiaddr,
        authenticated: bool,
    ) -> Result<TransportRoute, TransportSecurityError> {
        if !authenticated {
            return Err(TransportSecurityError::PlaintextFallbackForbidden {
                reason: format!("multiaddr '{addr}' sem autenticação criptográfica"),
            });
        }

        let has_webtransport = addr.iter().any(|p| matches!(p, Protocol::WebTransport));
        let has_certhash = addr.iter().any(|p| matches!(p, Protocol::Certhash(_)));
        if has_webtransport && self.require_certhash_for_webtransport && !has_certhash {
            return Err(TransportSecurityError::MissingCerthash {
                addr: addr.to_string(),
            });
        }

        let route = TransportRoute::classify_multiaddr(addr, authenticated);
        self.validate_route(route)?;
        Ok(route)
    }

    /// Valida que a janela de validade de um certificado WebTransport respeita o limite
    /// de 14 dias da especificação W3C WebTransport.
    pub fn validate_cert_validity(&self, validity_secs: u64) -> Result<(), TransportSecurityError> {
        let cap = self
            .max_cert_validity_secs
            .min(MAX_WEBTRANSPORT_CERT_VALIDITY_SECS);
        if validity_secs == 0 || validity_secs > cap {
            return Err(TransportSecurityError::CertificateValidityExceeded {
                validity_secs,
                max_secs: cap,
            });
        }
        Ok(())
    }

    /// Valida em tempo constante que o `certhash` SHA-256 apresentado corresponde ao
    /// `certhash` ativo atual (rejeitando hashes obsoletos após rotação).
    pub fn validate_webtransport_certhash(
        &self,
        expected: &CerthashDigest,
        candidate: &CerthashDigest,
    ) -> Result<(), TransportSecurityError> {
        if !self.require_certhash_for_webtransport {
            return Ok(());
        }
        let mut diff = 0u8;
        for (a, b) in expected.as_bytes().iter().zip(candidate.as_bytes().iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(TransportSecurityError::StaleOrMismatchedCerthash {
                expected: expected.to_hex(),
                actual: candidate.to_hex(),
            });
        }
        Ok(())
    }

    /// Valida o [`WebTransportPqcEnvelope`] associando o `certhash`, o grupo KEM híbrido TLS 1.3
    /// e a prova de identidade híbrida `Ed25519 + ML-DSA-65` sob a política PQC ativa.
    pub fn validate_webtransport_pqc_envelope(
        &self,
        expected_certhash: &CerthashDigest,
        envelope: Option<&WebTransportPqcEnvelope>,
        expected_ed25519_pubkey: Option<&[u8; 32]>,
    ) -> Result<(), TransportSecurityError> {
        let Some(env) = envelope else {
            if self.pqc_policy.is_pqc_strict() || self.pqc_policy.require_hybrid_identity_proof {
                return Err(TransportSecurityError::PqcHybridRequired {
                    reason: "envelope híbrido PQC ausente na rota WebTransport sob pqc_strict"
                        .to_string(),
                });
            }
            return Ok(());
        };

        let expected_hex = expected_certhash.to_hex();
        if !env.certhash_hex.eq_ignore_ascii_case(&expected_hex) {
            return Err(TransportSecurityError::StaleOrMismatchedCerthash {
                expected: expected_hex,
                actual: env.certhash_hex.clone(),
            });
        }

        if (self.pqc_policy.is_pqc_strict() || self.pqc_policy.require_tls_hybrid_kem)
            && env.tls_kem_group != TLS_HYBRID_KEM_GROUP_LABEL
        {
            return Err(TransportSecurityError::PqcHybridRequired {
                reason: format!(
                    "grupo TLS KEM '{}' rejeitado sob pqc_strict (exigido {TLS_HYBRID_KEM_GROUP_LABEL})",
                    env.tls_kem_group
                ),
            });
        }

        let transcript = webtransport_pqc_envelope_transcript(
            &env.certhash_hex,
            env.generation,
            &env.tls_kem_group,
        );
        env.hybrid_identity_proof
            .verify(
                &transcript,
                HYBRID_IDENTITY_ML_DSA_CONTEXT,
                expected_ed25519_pubkey,
            )
            .map_err(|err| TransportSecurityError::PqcHybridRequired {
                reason: format!("prova híbrida WebTransport inválida (fail-closed): {err}"),
            })
    }
}

/// Envelope de vínculo criptográfico PQC para sessões `WebTransport` (TLS 1.3 + `X25519MLKEM768`
/// + prova de identidade híbrida `Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebTransportPqcEnvelope {
    pub certhash_hex: String,
    pub generation: u64,
    pub tls_kem_group: String,
    pub hybrid_identity_proof: HybridIdentityProof,
}

/// Constrói o transcript canônico assinado pela prova híbrida em [`WebTransportPqcEnvelope`].
#[must_use]
pub fn webtransport_pqc_envelope_transcript(
    certhash_hex: &str,
    generation: u64,
    tls_kem_group: &str,
) -> Vec<u8> {
    format!(
        "arkhe-omninode-webtransport-pqc-v1\ncerthash={certhash_hex}\ngeneration={generation}\ntls_kem_group={tls_kem_group}"
    )
    .into_bytes()
}

impl P2TransportPolicy for TransportAntiDowngradePolicy {
    fn declared_fallback_order(&self) -> &[TransportRoute] {
        &self.declared_order
    }

    fn allow_silent_downgrade(&self) -> bool {
        self.allow_silent_downgrade
    }

    fn validate_policy(&self) -> Result<(), TransportSecurityError> {
        if self.declared_order.is_empty() {
            return Err(TransportSecurityError::InvalidPolicy {
                reason: "ordem declarada de rotas P2 não pode ser vazia".to_string(),
            });
        }
        if self.allow_silent_downgrade {
            return Err(TransportSecurityError::InvalidPolicy {
                reason: "downgrade silencioso não pode ser habilitado".to_string(),
            });
        }
        let mut seen = HashSet::new();
        for &route in &self.declared_order {
            if matches!(route, TransportRoute::Plaintext) {
                return Err(TransportSecurityError::PlaintextFallbackForbidden {
                    reason: "Plaintext não pode constar na ordem declarada de rotas".to_string(),
                });
            }
            if !seen.insert(route) {
                return Err(TransportSecurityError::InvalidPolicy {
                    reason: format!("rota duplicada na ordem declarada: {route:?}"),
                });
            }
        }
        Ok(())
    }

    fn validate_route(&self, route: TransportRoute) -> Result<(), TransportSecurityError> {
        TransportAntiDowngradePolicy::validate_route(self, route)
    }

    fn classify_dial_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<TransportRoute, TransportSecurityError> {
        self.validate_policy()?;

        if Self::contains_plaintext_protocol(addr) {
            return Err(TransportSecurityError::PlaintextFallbackForbidden {
                reason: format!("transporte em plaintext rejeitado (fail-closed): {addr}"),
            });
        }

        let has_circuit = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::P2pCircuit));
        if has_circuit {
            Self::validate_circuit_relay_auth(addr)?;
            return Ok(TransportRoute::RelayedCircuitV2);
        }

        let has_webtransport = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::WebTransport));
        let has_quic_v1 = addr.iter().any(|proto| matches!(proto, Protocol::QuicV1));
        if has_webtransport {
            if !has_quic_v1 {
                return Err(TransportSecurityError::TransportNotSupported {
                    address: addr.to_string(),
                });
            }
            if self.require_certhash_for_webtransport && !Self::has_certhash(addr) {
                return Err(TransportSecurityError::MissingCerthash {
                    addr: addr.to_string(),
                });
            }
            return Ok(TransportRoute::DirectWebTransport);
        }

        let has_webrtc_direct = addr
            .iter()
            .any(|proto| matches!(proto, Protocol::WebRTCDirect));
        let has_webrtc = addr.iter().any(|proto| matches!(proto, Protocol::WebRTC));
        if has_webrtc_direct {
            if self.require_certhash_for_webtransport && !Self::has_certhash(addr) {
                return Err(TransportSecurityError::MissingCerthash {
                    addr: addr.to_string(),
                });
            }
            return Ok(TransportRoute::DirectWebRtc);
        }
        if has_webrtc {
            return Ok(TransportRoute::DirectWebRtc);
        }

        if has_quic_v1 && Self::has_certhash(addr) {
            return Ok(TransportRoute::DirectWebTransport);
        }

        Err(TransportSecurityError::TransportNotSupported {
            address: addr.to_string(),
        })
    }

    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<TransportRoute, TransportSecurityError> {
        let route = self.classify_dial_multiaddr(addr)?;
        self.validate_route(route)?;
        if !self.declared_order.contains(&route) {
            return Err(TransportSecurityError::RouteNotAllowed { route });
        }
        Ok(route)
    }

    fn validate_route_transition(
        &self,
        current: TransportRoute,
        candidate: TransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), TransportSecurityError> {
        self.validate_policy()?;

        if matches!(candidate, TransportRoute::Plaintext) {
            return Err(TransportSecurityError::DowngradeForbidden {
                from: current,
                to: candidate,
                reason: "downgrade para transporte plaintext é proibido (fail-closed)".to_string(),
            });
        }
        self.validate_route(candidate)?;

        let current_rank = self
            .declared_order
            .iter()
            .position(|&r| r == current)
            .ok_or(TransportSecurityError::RouteNotAllowed { route: current })?;
        let candidate_rank = self
            .declared_order
            .iter()
            .position(|&r| r == candidate)
            .ok_or(TransportSecurityError::RouteNotAllowed { route: candidate })?;

        if candidate_rank > current_rank && !explicit_fallback_authorized {
            return Err(TransportSecurityError::SilentDowngradeRejected {
                from: current,
                to: candidate,
            });
        }
        Ok(())
    }

    fn verify_nat_relay_mode(
        &self,
        claimed_route: TransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, TransportSecurityError> {
        let observed_route = self.validate_dial_addr(observed_addr)?;
        if claimed_route != observed_route {
            return Err(TransportSecurityError::NatRelaySpoofingRejected {
                claimed_route,
                observed_addr: observed_addr.to_string(),
            });
        }

        let relay_peer = Self::extract_relay_peer(observed_addr).map(|peer| peer.to_string());
        let mode = match observed_route {
            TransportRoute::RelayedCircuitV2 => {
                let Some(relay) = relay_peer.clone() else {
                    return Err(
                        TransportSecurityError::UnauthenticatedCircuitRelayRejected {
                            address: observed_addr.to_string(),
                        },
                    );
                };
                NatRelayMode::PrivateRelayed { relay_peer: relay }
            }
            TransportRoute::DirectWebTransport
            | TransportRoute::DirectWebRtc
            | TransportRoute::DirectTcpNoise => {
                if relay_peer.is_some() {
                    return Err(TransportSecurityError::NatRelaySpoofingRejected {
                        claimed_route,
                        observed_addr: observed_addr.to_string(),
                    });
                }
                match nat_reachability {
                    NatReachability::Private if upgraded_via_dcutr => {
                        NatRelayMode::DirectUpgradedViaDcutr
                    }
                    NatReachability::Private => {
                        return Err(TransportSecurityError::NatRelaySpoofingRejected {
                            claimed_route,
                            observed_addr: observed_addr.to_string(),
                        });
                    }
                    NatReachability::Public | NatReachability::Unknown => {
                        NatRelayMode::PublicDirect
                    }
                }
            }
            TransportRoute::Plaintext => {
                return Err(TransportSecurityError::PlaintextFallbackForbidden {
                    reason: "Plaintext não pode ser registrado em ExplicitNatRelayRecord"
                        .to_string(),
                });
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

/// Digest SHA-256 de 32 bytes usado como `certhash` WebTransport (`serverCertificateHashes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CerthashDigest([u8; 32]);

impl CerthashDigest {
    /// Constrói um [`CerthashDigest`] a partir dos 32 bytes brutos do SHA-256 do certificado DER.
    #[must_use]
    pub const fn from_sha256(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Calcula o [`CerthashDigest`] (SHA-256) diretamente a partir dos bytes DER de um certificado X.509.
    #[must_use]
    pub fn from_cert_der(cert_der: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(cert_der).into();
        Self(digest)
    }

    /// Retorna os 32 bytes brutos do digest SHA-256.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Codifica o digest em hexadecimal minúsculo (64 caracteres).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Converte o digest para o segmento [`Protocol::Certhash`] (`multihash` SHA-256 `0x12`)
    /// usado em multiaddrs `libp2p` `/webtransport/certhash/...`.
    #[must_use]
    pub fn to_multiaddr_protocol(&self) -> Protocol<'static> {
        let mh = Multihash::<64>::wrap(MULTIHASH_SHA2_256_CODE, &self.0)
            .expect("digest SHA-256 de 32 bytes cabe em Multihash<64>");
        Protocol::Certhash(mh)
    }
}

/// Certificado X.509 autoassinado **Ed25519** rotacionável para o listener `WebTransport`
/// do `omninode`, limitado estritamente à janela máxima de 14 dias da especificação W3C.
pub struct Ed25519WebTransportCert {
    generation: u64,
    cert_der: Vec<u8>,
    key_der: Zeroizing<Vec<u8>>,
    certhash: CerthashDigest,
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
}

impl Ed25519WebTransportCert {
    /// Gera um novo certificado autoassinado Ed25519 com validade validada pela
    /// [`TransportAntiDowngradePolicy`] (`<= 14 dias`).
    pub fn generate(
        validity_secs: u64,
        policy: &TransportAntiDowngradePolicy,
    ) -> Result<Self, TransportSecurityError> {
        policy.validate_cert_validity(validity_secs)?;
        Self::build_generation(1, validity_secs)
    }

    /// Rotaciona o certificado Ed25519 gerando um novo par de chaves e novo `certhash`,
    /// incrementando a geração e invalidando imediatamente o `certhash` anterior.
    pub fn rotate(
        &mut self,
        validity_secs: u64,
        policy: &TransportAntiDowngradePolicy,
    ) -> Result<CerthashDigest, TransportSecurityError> {
        policy.validate_cert_validity(validity_secs)?;
        let next_gen = self.generation.saturating_add(1);
        let rotated = Self::build_generation(next_gen, validity_secs)?;
        let new_hash = rotated.certhash;
        *self = rotated;
        Ok(new_hash)
    }

    fn build_generation(
        generation: u64,
        validity_secs: u64,
    ) -> Result<Self, TransportSecurityError> {
        let now = SystemTime::now();
        let created_at_unix_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let expires_at_unix_secs = created_at_unix_secs.saturating_add(validity_secs);

        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|err| {
            TransportSecurityError::PlaintextFallbackForbidden {
                reason: format!(
                    "falha ao gerar chave Ed25519 para certificado WebTransport: {err}"
                ),
            }
        })?;

        let mut params = rcgen::CertificateParams::new(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ])
        .map_err(|err| TransportSecurityError::PlaintextFallbackForbidden {
            reason: format!("falha ao configurar SANs do certificado WebTransport: {err}"),
        })?;
        params.not_before = (now - Duration::from_secs(60)).into();
        params.not_after = (now + Duration::from_secs(validity_secs)).into();

        let cert = params.self_signed(&key_pair).map_err(|err| {
            TransportSecurityError::PlaintextFallbackForbidden {
                reason: format!("falha ao assinar certificado Ed25519 WebTransport: {err}"),
            }
        })?;

        let cert_der = cert.der().to_vec();
        let key_der = Zeroizing::new(key_pair.serialize_der());
        let certhash = CerthashDigest::from_cert_der(&cert_der);

        Ok(Self {
            generation,
            cert_der,
            key_der,
            certhash,
            created_at_unix_secs,
            expires_at_unix_secs,
        })
    }

    /// Geração monotônica atual do certificado Ed25519 (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// `certhash` SHA-256 atual correspondente ao certificado DER.
    #[must_use]
    pub const fn certhash(&self) -> CerthashDigest {
        self.certhash
    }

    /// Timestamp Unix de emissão do certificado atual.
    #[must_use]
    pub const fn created_at_unix_secs(&self) -> u64 {
        self.created_at_unix_secs
    }

    /// Timestamp Unix de expiração do certificado atual.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Constrói a identidade TLS (`wtransport::Identity`) para o endpoint servidor QUIC/HTTP3.
    pub fn to_wtransport_identity(&self) -> io::Result<wtransport::Identity> {
        let cert = wtransport::tls::Certificate::from_der(self.cert_der.clone())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        let chain = wtransport::tls::CertificateChain::single(cert);
        let key = wtransport::tls::PrivateKey::from_der_pkcs8(self.key_der.to_vec());
        Ok(wtransport::Identity::new(chain, key))
    }

    /// Constrói o [`rustls::ServerConfig`] TLS 1.3 com KEM híbrido (`X25519MLKEM768` via
    /// `aws_lc_rs`) e ALPN `h3` para o listener `WebTransport`.
    pub fn build_rustls_server_config(
        &self,
        pqc_policy: &PqcTransportPolicy,
    ) -> io::Result<rustls::ServerConfig> {
        let cert_chain = vec![CertificateDer::from(self.cert_der.clone())];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.to_vec()));
        build_tls13_server_config(
            cert_chain,
            private_key,
            vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()],
            pqc_policy,
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
    }

    /// Emite um [`WebTransportPqcEnvelope`] vinculando o `certhash`, geração e grupo TLS 1.3
    /// `X25519MLKEM768` à prova de identidade híbrida `Ed25519 + ML-DSA-65`.
    pub fn issue_pqc_envelope(
        &self,
        hybrid_identity: &HybridIdentityKeyPair,
    ) -> Result<WebTransportPqcEnvelope, TransportSecurityError> {
        let certhash_hex = self.certhash.to_hex();
        let tls_kem_group = TLS_HYBRID_KEM_GROUP_LABEL.to_string();
        let transcript =
            webtransport_pqc_envelope_transcript(&certhash_hex, self.generation, &tls_kem_group);
        let hybrid_identity_proof = hybrid_identity
            .sign_proof(&transcript, HYBRID_IDENTITY_ML_DSA_CONTEXT)
            .map_err(|err| TransportSecurityError::PqcHybridRequired {
                reason: format!("falha ao assinar envelope híbrido WebTransport: {err}"),
            })?;
        Ok(WebTransportPqcEnvelope {
            certhash_hex,
            generation: self.generation,
            tls_kem_group,
            hybrid_identity_proof,
        })
    }

    /// Constrói o [`Multiaddr`] canônico `libp2p` WebTransport contendo `/quic-v1/webtransport/certhash/.../p2p/<peer_id>`.
    #[must_use]
    pub fn webtransport_multiaddr(&self, udp_addr: SocketAddr, peer_id: PeerId) -> Multiaddr {
        let mut addr = Multiaddr::empty();
        match udp_addr.ip() {
            IpAddr::V4(ip) => addr.push(Protocol::Ip4(ip)),
            IpAddr::V6(ip) => addr.push(Protocol::Ip6(ip)),
        }
        addr.push(Protocol::Udp(udp_addr.port()));
        addr.push(Protocol::QuicV1);
        addr.push(Protocol::WebTransport);
        addr.push(self.certhash.to_multiaddr_protocol());
        addr.push(Protocol::P2p(peer_id));
        addr
    }
}

/// Estado explícito das duas ondas de entrega do marco P2 no `omninode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportWaveStatus {
    /// Onda 1 (`P2P-AC09` + `P2P-AC11`): `WebTransport` (certhash Ed25519) + `Circuit Relay v2`.
    pub wave1_webtransport_relay_v2_enabled: bool,
    /// Onda 2 (`P2P-AC10` + `P2P-AC12`): `WebRTC` + `STUN/TURN` + `DCUtR` programada.
    pub wave2_webrtc_stun_turn_dcutr_scheduled: bool,
}

impl Default for TransportWaveStatus {
    fn default() -> Self {
        Self {
            wave1_webtransport_relay_v2_enabled: true,
            wave2_webrtc_stun_turn_dcutr_scheduled: true,
        }
    }
}

/// Snapshot determinístico de telemetria honesta de rota ativa (pronto para consumo em P6).
///
/// # Garantia de Honestidade
/// `is_relayed` é sempre `true` quando a rota ativa ou qualquer conexão ativa usa
/// [`TransportRoute::RelayedCircuitV2`]. O modo `Relayed` nunca é ocultado.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTelemetrySnapshot {
    /// Última rota ativa observada (ou `None` se ainda sem conexões).
    pub active_route: Option<TransportRoute>,
    /// `true` sempre que houver conexão ativa via `Circuit Relay v2` ou a rota ativa for `Relayed`.
    pub is_relayed: bool,
    /// Total acumulado de conexões aceitas via `WebTransport`.
    pub direct_webtransport_connections: u64,
    /// Total acumulado de conexões aceitas via `TCP + Noise + Yamux`.
    pub direct_tcp_noise_connections: u64,
    /// Total acumulado de conexões aceitas via `Circuit Relay v2` autenticado.
    pub relayed_circuit_v2_connections: u64,
    /// Total de tentativas bloqueadas fail-closed de fallback para `Plaintext`.
    pub rejected_plaintext_attempts: u64,
    /// Total de tentativas bloqueadas fail-closed de downgrade ou `certhash` inválido.
    pub rejected_downgrade_attempts: u64,
    /// Geração atual do certificado Ed25519 rotacionável de `WebTransport`.
    pub certhash_generation: u64,
    /// Hex SHA-256 do `certhash` Ed25519 atualmente publicado, se WebTransport estiver ativo.
    pub current_certhash_hex: Option<String>,
    /// Mapa determinístico `PeerId -> TransportRoute` das conexões ativas.
    pub active_peer_routes: BTreeMap<String, TransportRoute>,
    /// Estado das ondas P2 (Onda 1 ativa, Onda 2 programada).
    pub wave_status: TransportWaveStatus,
}

#[derive(Default)]
struct RouteTrackerState {
    active_route: Option<TransportRoute>,
    direct_webtransport_connections: u64,
    direct_tcp_noise_connections: u64,
    relayed_circuit_v2_connections: u64,
    rejected_plaintext_attempts: u64,
    rejected_downgrade_attempts: u64,
    certhash_generation: u64,
    current_certhash_hex: Option<String>,
    active_peer_routes: BTreeMap<String, TransportRoute>,
}

/// Rastreador concorrente de telemetria honesta de rota ativa do `omninode`.
#[derive(Default)]
pub struct ActiveRouteTracker {
    state: RwLock<RouteTrackerState>,
}

impl ActiveRouteTracker {
    /// Cria um novo rastreador de rotas sem conexões registradas.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra a ativação ou rotação de um `certhash` Ed25519 de `WebTransport`.
    pub fn record_certhash_rotation(&self, generation: u64, digest: &CerthashDigest) {
        if let Ok(mut guard) = self.state.write() {
            guard.certhash_generation = generation;
            guard.current_certhash_hex = Some(digest.to_hex());
        }
        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.transport.certhash_rotations")
            .with_description("Total de rotações de certificado Ed25519 WebTransport no OmniNode")
            .build()
            .add(
                1,
                &[KeyValue::new("transport.route", "direct_webtransport")],
            );
    }

    /// Registra uma conexão autenticada estabelecida na rota informada.
    ///
    /// Caso uma chamada tente registrar [`TransportRoute::Plaintext`], o evento é
    /// contabilizado como rejeição fail-closed e nunca promovido a rota ativa.
    pub fn record_connection(&self, peer_id: &PeerId, route: TransportRoute) {
        if !route.is_encrypted() {
            self.record_plaintext_rejection("tentativa de registrar conexão plaintext");
            return;
        }

        if let Ok(mut guard) = self.state.write() {
            guard.active_route = Some(route);
            guard.active_peer_routes.insert(peer_id.to_string(), route);
            match route {
                TransportRoute::DirectWebTransport => {
                    guard.direct_webtransport_connections =
                        guard.direct_webtransport_connections.saturating_add(1);
                }
                TransportRoute::DirectWebRtc | TransportRoute::DirectTcpNoise => {
                    guard.direct_tcp_noise_connections =
                        guard.direct_tcp_noise_connections.saturating_add(1);
                }
                TransportRoute::RelayedCircuitV2 => {
                    guard.relayed_circuit_v2_connections =
                        guard.relayed_circuit_v2_connections.saturating_add(1);
                }
                TransportRoute::Plaintext => {}
            }
        }

        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.transport.connections")
            .with_description("Conexões autenticadas por rota de transporte no OmniNode")
            .build()
            .add(
                1,
                &[
                    KeyValue::new("transport.route", route.as_label()),
                    KeyValue::new("transport.relayed", route.is_relayed()),
                ],
            );

        tracing::info!(
            service = "omninode",
            peer_id = %peer_id,
            transport_route = %route.as_label(),
            relayed = route.is_relayed(),
            "Rota de transporte autenticada registrada na telemetria do OmniNode"
        );
    }

    /// Remove um peer encerrado do mapa de rotas ativas.
    pub fn record_disconnection(&self, peer_id: &PeerId) {
        if let Ok(mut guard) = self.state.write() {
            guard.active_peer_routes.remove(&peer_id.to_string());
        }
    }

    /// Contabiliza uma tentativa de fallback para `Plaintext` bloqueada em modo fail-closed.
    pub fn record_plaintext_rejection(&self, reason: &str) {
        if let Ok(mut guard) = self.state.write() {
            guard.rejected_plaintext_attempts = guard.rejected_plaintext_attempts.saturating_add(1);
        }
        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.transport.security_rejections")
            .with_description("Rejeições fail-closed de segurança de transporte no OmniNode")
            .build()
            .add(
                1,
                &[KeyValue::new("rejection.reason", "plaintext_fallback")],
            );
        tracing::warn!(
            service = "omninode",
            reason = %reason,
            "Tentativa de fallback para plaintext rejeitada (fail-closed)"
        );
    }

    /// Contabiliza uma tentativa de downgrade ou `certhash` inválido bloqueada em modo fail-closed.
    pub fn record_downgrade_rejection(&self, reason: &str) {
        if let Ok(mut guard) = self.state.write() {
            guard.rejected_downgrade_attempts = guard.rejected_downgrade_attempts.saturating_add(1);
        }
        arkhe_telemetry::meter("omninode")
            .u64_counter("omninode.transport.security_rejections")
            .with_description("Rejeições fail-closed de segurança de transporte no OmniNode")
            .build()
            .add(1, &[KeyValue::new("rejection.reason", "downgrade")]);
        tracing::warn!(
            service = "omninode",
            reason = %reason,
            "Tentativa de downgrade de transporte ou certhash inválido rejeitada (fail-closed)"
        );
    }

    /// Retorna um snapshot imutável e determinístico da telemetria de rota ativa.
    #[must_use]
    pub fn snapshot(&self) -> RouteTelemetrySnapshot {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let any_relayed_peer = guard
            .active_peer_routes
            .values()
            .any(|route| route.is_relayed());
        let is_relayed =
            any_relayed_peer || guard.active_route.is_some_and(TransportRoute::is_relayed);

        RouteTelemetrySnapshot {
            active_route: guard.active_route,
            is_relayed,
            direct_webtransport_connections: guard.direct_webtransport_connections,
            direct_tcp_noise_connections: guard.direct_tcp_noise_connections,
            relayed_circuit_v2_connections: guard.relayed_circuit_v2_connections,
            rejected_plaintext_attempts: guard.rejected_plaintext_attempts,
            rejected_downgrade_attempts: guard.rejected_downgrade_attempts,
            certhash_generation: guard.certhash_generation,
            current_certhash_hex: guard.current_certhash_hex.clone(),
            active_peer_routes: guard.active_peer_routes.clone(),
            wave_status: TransportWaveStatus::default(),
        }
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
    #[must_use]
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
        policy: &dyn P2TransportPolicy,
    ) -> Result<TransportRoute, TransportSecurityError> {
        let route = policy.validate_dial_addr(addr)?;
        if route != TransportRoute::DirectWebRtc {
            return Err(TransportSecurityError::TransportNotSupported {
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

    #[test]
    fn policy_rejects_plaintext_route_and_downgrade_fail_closed() {
        let policy = TransportAntiDowngradePolicy::strict();

        let err = policy
            .validate_route(TransportRoute::Plaintext)
            .expect_err("plaintext deve falhar fechado");
        assert!(matches!(
            err,
            TransportSecurityError::PlaintextFallbackForbidden { .. }
        ));

        let downgrade = policy
            .validate_transition(
                TransportRoute::DirectWebTransport,
                TransportRoute::Plaintext,
            )
            .expect_err("downgrade de WebTransport para plaintext deve falhar fechado");
        assert!(matches!(
            downgrade,
            TransportSecurityError::DowngradeForbidden {
                from: TransportRoute::DirectWebTransport,
                to: TransportRoute::Plaintext,
                ..
            }
        ));

        assert!(policy
            .validate_transition(
                TransportRoute::DirectWebTransport,
                TransportRoute::RelayedCircuitV2
            )
            .is_ok());

        let direct_only = TransportAntiDowngradePolicy::direct_only();
        assert_eq!(
            direct_only.validate_route(TransportRoute::RelayedCircuitV2),
            Err(TransportSecurityError::RelayedFallbackDisabled)
        );
    }

    #[test]
    fn policy_validates_multiaddr_classification_and_requires_certhash() {
        let policy = TransportAntiDowngradePolicy::strict();
        let digest = CerthashDigest::from_sha256([0xAB; 32]);

        let wt_without_certhash: Multiaddr = "/ip4/127.0.0.1/udp/9003/quic-v1/webtransport"
            .parse()
            .unwrap();
        assert!(matches!(
            policy.validate_multiaddr(&wt_without_certhash, true),
            Err(TransportSecurityError::MissingCerthash { .. })
        ));

        let mut wt_with_certhash = wt_without_certhash.clone();
        wt_with_certhash.push(digest.to_multiaddr_protocol());
        assert_eq!(
            policy.validate_multiaddr(&wt_with_certhash, true),
            Ok(TransportRoute::DirectWebTransport)
        );

        let relay_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9001/p2p-circuit".parse().unwrap();
        assert_eq!(
            policy.validate_multiaddr(&relay_addr, true),
            Ok(TransportRoute::RelayedCircuitV2)
        );

        let tcp_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9001".parse().unwrap();
        assert_eq!(
            policy.validate_multiaddr(&tcp_addr, true),
            Ok(TransportRoute::DirectTcpNoise)
        );
        assert!(matches!(
            policy.validate_multiaddr(&tcp_addr, false),
            Err(TransportSecurityError::PlaintextFallbackForbidden { .. })
        ));

        let ws_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9001/ws".parse().unwrap();
        assert!(matches!(
            policy.validate_multiaddr(&ws_addr, true),
            Err(TransportSecurityError::PlaintextFallbackForbidden { .. })
        ));
    }

    #[test]
    fn certhash_validation_and_validity_cap_are_enforced() {
        let policy = TransportAntiDowngradePolicy::strict();
        let current = CerthashDigest::from_sha256([0x11; 32]);
        let stale = CerthashDigest::from_sha256([0x22; 32]);

        assert!(policy
            .validate_webtransport_certhash(&current, &current)
            .is_ok());
        assert!(matches!(
            policy.validate_webtransport_certhash(&current, &stale),
            Err(TransportSecurityError::StaleOrMismatchedCerthash { .. })
        ));

        assert!(policy
            .validate_cert_validity(DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS)
            .is_ok());
        assert!(matches!(
            policy.validate_cert_validity(MAX_WEBTRANSPORT_CERT_VALIDITY_SECS + 1),
            Err(TransportSecurityError::CertificateValidityExceeded { .. })
        ));
        assert!(matches!(
            policy.validate_cert_validity(0),
            Err(TransportSecurityError::CertificateValidityExceeded { .. })
        ));
    }

    #[test]
    fn active_route_tracker_never_hides_relayed_mode_and_blocks_plaintext() {
        let tracker = ActiveRouteTracker::new();
        let peer_direct = Keypair::generate_ed25519().public().to_peer_id();
        let peer_relayed = Keypair::generate_ed25519().public().to_peer_id();

        tracker.record_connection(&peer_direct, TransportRoute::DirectWebTransport);
        let snap1 = tracker.snapshot();
        assert_eq!(snap1.active_route, Some(TransportRoute::DirectWebTransport));
        assert!(!snap1.is_relayed);
        assert_eq!(snap1.direct_webtransport_connections, 1);

        tracker.record_connection(&peer_relayed, TransportRoute::RelayedCircuitV2);
        let snap2 = tracker.snapshot();
        assert_eq!(snap2.active_route, Some(TransportRoute::RelayedCircuitV2));
        assert!(snap2.is_relayed, "telemetria não pode ocultar modo Relayed");
        assert_eq!(snap2.relayed_circuit_v2_connections, 1);

        // Mesmo após nova conexão direta, enquanto houver peer relayed ativo, is_relayed permanece true.
        tracker.record_connection(&peer_direct, TransportRoute::DirectTcpNoise);
        let snap3 = tracker.snapshot();
        assert!(
            snap3.is_relayed,
            "is_relayed deve permanecer true enquanto existir conexão Circuit Relay v2 ativa"
        );

        // Tentativa de registrar plaintext incrementa rejeição e não substitui rota ativa.
        tracker.record_connection(&peer_direct, TransportRoute::Plaintext);
        let snap4 = tracker.snapshot();
        assert_eq!(snap4.rejected_plaintext_attempts, 1);
        assert_ne!(snap4.active_route, Some(TransportRoute::Plaintext));
    }

    #[test]
    fn disabled_webrtc_bridge_sidecar_fails_closed_and_marks_not_production_qualified() {
        const SAMPLE_CERTHASH: &str = "uEiCrq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw";
        let sidecar = DisabledWebRtcBridgeSidecar;
        let policy = TransportAntiDowngradePolicy::browser_strict();
        let target = Keypair::generate_ed25519().public().to_peer_id();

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
            TransportRoute::DirectWebRtc
        );

        let plaintext_ws: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/ws/p2p/{target}")
            .parse()
            .expect("multiaddr ws válido");
        assert!(matches!(
            sidecar.validate_webrtc_dial(&plaintext_ws, &policy),
            Err(TransportSecurityError::PlaintextFallbackForbidden { .. })
        ));
    }
}
