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

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_core::Zeroizing;
use libp2p_core::multiaddr::multihash::Multihash;
use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use libp2p_identity::PeerId;
use opentelemetry::KeyValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Código multicodec SHA-256 (`0x12`) conforme tabela multihash usada em `/certhash/...`.
pub const MULTIHASH_SHA2_256_CODE: u64 = 0x12;

/// Validade máxima permitida pela especificação W3C WebTransport (`serverCertificateHashes`):
/// 14 dias (1.209.600 segundos).
pub const MAX_WEBTRANSPORT_CERT_VALIDITY_SECS: u64 = 14 * 24 * 60 * 60;

/// Validade padrão adotada pelo `omninode` para certificados Ed25519 rotacionáveis (10 dias).
pub const DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS: u64 = 10 * 24 * 60 * 60;

/// Rota efetiva de transporte negociada ou solicitada no `omninode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportRoute {
    /// Conexão direta browser/nó via `WebTransport` (QUIC + HTTP/3 + TLS 1.3 + `certhash` Ed25519).
    DirectWebTransport,
    /// Conexão direta nó-a-nó via TCP + Noise + Yamux.
    DirectTcpNoise,
    /// Conexão roteada via `Circuit Relay v2` autenticado (`/p2p-circuit` + Noise + Yamux).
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

    /// Retorna `true` quando a rota é compatível com clientes de navegador na Onda 1.
    #[must_use]
    pub const fn is_browser_compatible(self) -> bool {
        matches!(self, Self::DirectWebTransport | Self::RelayedCircuitV2)
    }

    /// Rótulo estável para métricas OpenTelemetry, logs estruturados e telemetria P6.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::DirectWebTransport => "direct_webtransport",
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
        let mut has_quic_v1 = false;
        let mut has_certhash = false;
        let mut has_tcp = false;
        let mut has_plaintext_scheme = false;

        for proto in addr.iter() {
            match proto {
                Protocol::P2pCircuit => has_circuit = true,
                Protocol::WebTransport => has_webtransport = true,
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
        if has_tcp && !has_webtransport {
            return Self::DirectTcpNoise;
        }
        Self::Plaintext
    }
}

/// Erros fail-closed emitidos pela política anti-downgrade e pelo contrato de transporte P2.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TransportSecurityError {
    #[error("fallback para transporte plaintext bloqueado (fail-closed): {reason}")]
    PlaintextFallbackForbidden { reason: String },

    #[error("downgrade de transporte bloqueado (fail-closed) de {from:?} para {to:?}: {reason}")]
    DowngradeForbidden {
        from: TransportRoute,
        to: TransportRoute,
        reason: String,
    },

    #[error("multiaddr WebTransport sem certhash SHA-256 obrigatório (fail-closed): {addr}")]
    MissingCerthash { addr: String },

    #[error(
        "certhash WebTransport divergente ou obsoleto após rotação (esperado {expected}, recebido {actual})"
    )]
    StaleOrMismatchedCerthash { expected: String, actual: String },

    #[error("Circuit Relay v2 recusado sem autenticação de peer (fail-closed): {peer_id}")]
    RelayAuthenticationRequired { peer_id: String },

    #[error("fallback para Circuit Relay v2 desabilitado pela política de transporte")]
    RelayedFallbackDisabled,

    #[error(
        "validade do certificado WebTransport ({validity_secs}s) excede o máximo permitido ({max_secs}s / 14 dias)"
    )]
    CertificateValidityExceeded { validity_secs: u64, max_secs: u64 },

    #[error("recurso '{feature}' programado para a Onda 2 de P2 (WebRTC + STUN/TURN + DCUtR)")]
    Wave2NotEnabled { feature: &'static str },
}

/// Política anti-downgrade fail-closed aplicada a todas as rotas do `omninode`.
///
/// Por invariante de tipo, não existe flag para habilitar [`TransportRoute::Plaintext`]:
/// qualquer tentativa de fallback ou negociação em texto claro é sempre recusada.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportAntiDowngradePolicy {
    /// Permite fallback explícito e autenticado para [`TransportRoute::RelayedCircuitV2`].
    pub allow_relayed_fallback: bool,
    /// Exige presença de `/certhash/<sha256>` em rotas `WebTransport`.
    pub require_certhash_for_webtransport: bool,
    /// Exige autenticação de peer (Noise + `PeerAdmissionPolicy`) em conexões `Circuit Relay v2`.
    pub require_authenticated_relay: bool,
    /// Janela máxima de validade do certificado Ed25519 WebTransport (limitada a 14 dias).
    pub max_cert_validity_secs: u64,
}

impl Default for TransportAntiDowngradePolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl TransportAntiDowngradePolicy {
    /// Política estrita padrão da Onda 1: plaintext sempre bloqueado, `certhash`
    /// obrigatório para `WebTransport` e `Circuit Relay v2` autenticado permitido com
    /// telemetria honesta.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_relayed_fallback: true,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
        }
    }

    /// Política que bloqueia inclusive fallback para relay (somente rotas diretas cifradas).
    #[must_use]
    pub const fn direct_only() -> Self {
        Self {
            allow_relayed_fallback: false,
            require_certhash_for_webtransport: true,
            require_authenticated_relay: true,
            max_cert_validity_secs: DEFAULT_WEBTRANSPORT_CERT_VALIDITY_SECS,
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
            | TransportRoute::DirectTcpNoise
            | TransportRoute::RelayedCircuitV2 => Ok(()),
        }
    }

    /// Valida transição ou fallback entre uma rota `current` e uma rota `candidate`.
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
                TransportRoute::DirectTcpNoise => {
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
}
