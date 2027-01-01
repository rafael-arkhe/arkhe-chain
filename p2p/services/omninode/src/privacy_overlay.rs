//! Contrato de gateways de overlay de privacidade em Domínio B (`omninode-service`).
//!
//! Define a política fail-closed anti-vazamento (`I-06`, `P2P-AC13..AC15`) para
//! roteamento P2P sobre `Tor/Onion` (via SOCKS5/Arti local com resolução DNS remota)
//! e `WireGuard` (peer-to-peer autenticado por chave pública Curve25519), com proibição
//! explícita de execução em runtimes stateless (ex.: Vercel).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use arkhe_core::privacy_overlay::{
    FallbackPolicy, GatewayHealthStatus, GatewaySessionBinding, OverlayDaemonKind,
    OverlayGatewayHealthProbe, OverlayGatewayTarget, PrivacyAuditEventKind, PrivacyMode,
    PrivacyOverlayAuditEvent, PrivacyOverlayAuditSink, PrivacyOverlayEnforcer, PrivacyOverlayError,
    PrivacySessionRequest, RuntimeDomain, TorGatewayConfig, VerifiedPrivacySession,
    WireGuardGatewayConfig,
};
use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

use crate::pqc_transport::{
    derive_wireguard_pq_psk, PqcTransportPolicy, WireGuardPqcPsk, ENV_OMNINODE_PQC_STRICT,
};

/// Variáveis de ambiente que identificam runtimes stateless proibidos para Domínio B.
pub const PROHIBITED_STATELESS_ENV_VARS: &[&str] = &[
    "VERCEL",
    "VERCEL_ENV",
    "VERCEL_URL",
    "VERCEL_REGION",
    "AWS_LAMBDA_FUNCTION_NAME",
];

/// Endereço Tor `.onion` v3 sintético de referência local para sondas de sidecar SOCKS5
/// quando o chamador não informa um serviço oculto específico (56 chars base32 + byte versão 0x03).
const DEFAULT_LOCAL_TOR_V3_ONION: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion";

/// Idade máxima padrão aceita para circuito/handshake nas validações do enforcer P3.
const DEFAULT_MAX_OVERLAY_HANDSHAKE_AGE_SECS: u64 = 300;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Determina o [`RuntimeDomain`] atual do processo para enforcement via [`PrivacyOverlayEnforcer`].
pub fn detect_runtime_domain() -> RuntimeDomain {
    if ensure_domain_b_runtime().is_ok() {
        RuntimeDomain::PersistentService
    } else {
        RuntimeDomain::ServerlessStateless
    }
}

/// Adaptador de [`OverlayGatewayHealthProbe`] alimentado pelo resultado real das sondas de sidecar.
struct SidecarCoreHealthProbe {
    tor_status: Option<GatewayHealthStatus>,
    wg_status: Option<GatewayHealthStatus>,
}

impl OverlayGatewayHealthProbe for SidecarCoreHealthProbe {
    fn probe_tor(
        &self,
        config: &TorGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        self.tor_status
            .clone()
            .ok_or_else(|| PrivacyOverlayError::GatewayUnavailable {
                mode: PrivacyMode::TorOnion,
                gateway_id: config.gateway_id.clone(),
                reason: "status de sonda Tor ausente no adaptador de sidecar".to_string(),
            })
    }

    fn probe_wireguard(
        &self,
        config: &WireGuardGatewayConfig,
    ) -> Result<GatewayHealthStatus, PrivacyOverlayError> {
        self.wg_status
            .clone()
            .ok_or_else(|| PrivacyOverlayError::GatewayUnavailable {
                mode: PrivacyMode::WireGuard,
                gateway_id: config.gateway_id.clone(),
                reason: "status de sonda WireGuard ausente no adaptador de sidecar".to_string(),
            })
    }
}

/// Estado de saúde verificável de um gateway de overlay de privacidade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OverlayHealth {
    /// Overlay operacional e pronto para encaminhar conexões.
    Healthy { overlay: String, detail: String },
    /// Overlay degradado; política fail-closed bloqueia novos dials em modos estritos.
    Degraded { overlay: String, reason: String },
    /// Overlay indisponível; qualquer tentativa de dial deve falhar fechado sem fallback clearnet.
    Unavailable { overlay: String, reason: String },
}

impl OverlayHealth {
    /// Retorna `true` somente quando o overlay está integralmente saudável.
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy { .. })
    }
}

/// Chave pública Curve25519 (32 bytes) de um par autenticado em `WireGuard`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WireGuardPeerPublicKey(pub [u8; 32]);

impl WireGuardPeerPublicKey {
    /// Decodifica uma chave pública `WireGuard` a partir de 64 caracteres hexadecimais.
    pub fn from_hex(raw: &str) -> Result<Self, OverlayDialError> {
        let bytes = hex::decode(raw.trim()).map_err(|err| {
            OverlayDialError::InvalidConfig(format!(
                "chave pública WireGuard em hex inválida: {err}"
            ))
        })?;
        if bytes.len() != 32 {
            return Err(OverlayDialError::InvalidConfig(format!(
                "chave pública WireGuard deve ter 32 bytes, obtido {} bytes",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// Serializa a chave pública em hexadecimal minúsculo.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Comparação em tempo constante entre duas chaves públicas de 32 bytes.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl fmt::Debug for WireGuardPeerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireGuardPeerPublicKey({})", self.to_hex())
    }
}

impl fmt::Display for WireGuardPeerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Endereço de destino normalizado para o [`OverlayDialer`] sem resolução DNS local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayTarget {
    /// Destino por nome DNS (preservado como texto bruto para resolução remota via proxy Tor).
    HostPort { host: String, port: u16 },
    /// Destino de serviço oculto Tor v3 (`<56 chars base32>.onion`).
    OnionV3 { address: String, port: u16 },
    /// Destino por endereço IP e porta literais.
    Socket(SocketAddr),
    /// Destino peer-to-peer `WireGuard` autenticado por chave pública Curve25519.
    WireGuardPeer {
        public_key: WireGuardPeerPublicKey,
        port: u16,
    },
}

impl OverlayTarget {
    /// Converte um [`Multiaddr`] em [`OverlayTarget`] sem disparar resolução DNS local.
    pub fn from_multiaddr(addr: &Multiaddr) -> Result<Self, OverlayDialError> {
        let mut host: Option<String> = None;
        let mut ip: Option<std::net::IpAddr> = None;
        let mut port: Option<u16> = None;

        for proto in addr.iter() {
            match proto {
                Protocol::Ip4(v4) => ip = Some(std::net::IpAddr::V4(v4)),
                Protocol::Ip6(v6) => ip = Some(std::net::IpAddr::V6(v6)),
                Protocol::Dns(name)
                | Protocol::Dns4(name)
                | Protocol::Dns6(name)
                | Protocol::Dnsaddr(name) => {
                    host = Some(name.into_owned());
                }
                Protocol::Tcp(p) => port = Some(p),
                Protocol::Onion3(onion) => {
                    let onion_port = onion.port();
                    let rendered = Protocol::Onion3(onion).to_string();
                    let raw = rendered.strip_prefix("/onion3/").unwrap_or(&rendered);
                    let host_part = raw.split(':').next().unwrap_or_default();
                    let onion_host = if host_part.ends_with(".onion") {
                        host_part.to_string()
                    } else {
                        format!("{host_part}.onion")
                    };
                    return Ok(Self::OnionV3 {
                        address: onion_host,
                        port: onion_port,
                    });
                }
                Protocol::P2p(_) => {}
                _ => {}
            }
        }

        let target_port = port.ok_or_else(|| {
            OverlayDialError::InvalidTarget(format!(
                "Multiaddr '{addr}' não contém porta TCP válida"
            ))
        })?;

        if let Some(hostname) = host {
            if hostname.is_empty() || hostname.len() > 255 {
                return Err(OverlayDialError::InvalidTarget(format!(
                    "hostname inválido em Multiaddr '{addr}'"
                )));
            }
            if hostname.to_ascii_lowercase().ends_with(".onion") {
                return Ok(Self::OnionV3 {
                    address: hostname,
                    port: target_port,
                });
            }
            return Ok(Self::HostPort {
                host: hostname,
                port: target_port,
            });
        }

        if let Some(ip_addr) = ip {
            return Ok(Self::Socket(SocketAddr::new(ip_addr, target_port)));
        }

        Err(OverlayDialError::InvalidTarget(format!(
            "Multiaddr '{addr}' não contém host, IP ou endereço onion3"
        )))
    }
}

impl fmt::Display for OverlayTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostPort { host, port } => write!(f, "{host}:{port}"),
            Self::OnionV3 { address, port } => write!(f, "{address}:{port}"),
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::WireGuardPeer { public_key, port } => write!(f, "wg://{public_key}:{port}"),
        }
    }
}

/// Erros fail-closed do contrato de overlay de privacidade (`I-06`, `P2P-AC13..AC15`).
#[derive(Debug, Error)]
pub enum OverlayDialError {
    /// Gateway de overlay indisponível (daemon Tor/Arti ou túnel WireGuard fora do ar).
    #[error("FAIL_CLOSED: overlay '{overlay}' indisponível: {reason}")]
    OverlayUnavailable { overlay: String, reason: String },

    /// Tentativa de fallback para clearnet bloqueada pela política anti-vazamento (`I-06`).
    #[error("FAIL_CLOSED: fallback clearnet bloqueado em modo {mode} para '{target}': {reason}")]
    ClearnetLeakBlocked {
        mode: PrivacyMode,
        target: String,
        reason: String,
    },

    /// Execução bloqueada em runtime stateless proibido (ex.: Vercel / Edge / Lambda).
    #[error(
        "FAIL_CLOSED: overlay de privacidade em Domínio B é proibido em runtime stateless (variável '{runtime_var}' detectada)"
    )]
    StatelessRuntimeProhibited { runtime_var: String },

    /// Par `WireGuard` ausente da lista de chaves públicas autenticadas ou destino sem chave.
    #[error("FAIL_CLOSED: par WireGuard não autenticado rejeitado ('{peer_key_hex}')")]
    UnauthenticatedWireGuardPeer { peer_key_hex: String },

    /// Resolução DNS local bloqueada em modo `TorRequired` para evitar vazamento de consultas.
    #[error("FAIL_CLOSED: resolução DNS local bloqueada sob modo TorRequired para '{host}'")]
    LocalDnsLeakBlocked { host: String },

    /// Perda de túnel ou interface `WireGuard` inativa durante ou antes do dial.
    #[error("FAIL_CLOSED: túnel WireGuard '{interface}' perdido ou inativo: {reason}")]
    TunnelLost { interface: String, reason: String },

    /// Destino de conexão malformado ou incompatível com o protocolo esperado.
    #[error("destino de overlay inválido: {0}")]
    InvalidTarget(String),

    /// Configuração de overlay inválida.
    #[error("configuração de overlay inválida: {0}")]
    InvalidConfig(String),

    /// Erro de E/S subjacente.
    #[error("erro de E/S no overlay de privacidade: {0}")]
    Io(#[from] std::io::Error),

    /// Túnel `WireGuard` sem `PresharedKey` pós-quântica (PQ-PSK) sob `pqc_strict`.
    #[error(
        "FAIL_CLOSED: túnel WireGuard sem PQ-PSK pós-quântica (ML-KEM-1024) rejeitado sob pqc_strict para par '{peer_key_hex}'"
    )]
    MissingPqcPsk { peer_key_hex: String },
}

/// Garante que o gateway de privacidade está executando em Domínio B (daemon/serviço com estado),
/// bloqueando em modo fail-closed runtimes stateless como Vercel ou Edge Functions.
pub fn ensure_domain_b_runtime() -> Result<(), OverlayDialError> {
    ensure_domain_b_runtime_with_lookup(|key| std::env::var(key).ok())
}

/// Versão testável de [`ensure_domain_b_runtime`] com função de leitura de ambiente injetável.
pub fn ensure_domain_b_runtime_with_lookup<F>(lookup: F) -> Result<(), OverlayDialError>
where
    F: Fn(&str) -> Option<String>,
{
    for &var_name in PROHIBITED_STATELESS_ENV_VARS {
        if let Some(val) = lookup(var_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false") {
                return Err(OverlayDialError::StatelessRuntimeProhibited {
                    runtime_var: var_name.to_string(),
                });
            }
        }
    }
    if let Some(next_runtime) = lookup("NEXT_RUNTIME") {
        if next_runtime.trim().eq_ignore_ascii_case("edge") {
            return Err(OverlayDialError::StatelessRuntimeProhibited {
                runtime_var: "NEXT_RUNTIME=edge".to_string(),
            });
        }
    }
    Ok(())
}

/// Conexão estabelecida através de um [`OverlayDialer`], acompanhada de sinal opcional
/// de queda de túnel (`tunnel_alive`) para interrupção imediata sem fallback clearnet.
pub struct OverlayConnection {
    stream: TcpStream,
    mode: PrivacyMode,
    tunnel_alive: Option<watch::Receiver<bool>>,
}

impl OverlayConnection {
    /// Cria uma nova conexão de overlay sobre um `TcpStream` já autenticado pelo gateway.
    pub fn new(
        stream: TcpStream,
        mode: PrivacyMode,
        tunnel_alive: Option<watch::Receiver<bool>>,
    ) -> Self {
        Self {
            stream,
            mode,
            tunnel_alive,
        }
    }

    /// Retorna o modo de privacidade sob o qual esta conexão foi estabelecida.
    pub fn mode(&self) -> PrivacyMode {
        self.mode
    }

    /// Retorna `true` se o túnel associado ainda está ativo (ou se não há monitor de túnel).
    pub fn is_tunnel_alive(&self) -> bool {
        self.tunnel_alive
            .as_ref()
            .map(|rx| *rx.borrow())
            .unwrap_or(true)
    }

    /// Consome a conexão retornando o `TcpStream` subjacente e o receptor de vida do túnel.
    pub fn into_parts(self) -> (TcpStream, Option<watch::Receiver<bool>>) {
        (self.stream, self.tunnel_alive)
    }

    /// Referência mutável ao `TcpStream` subjacente.
    pub fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }
}

/// Interface polimórfica fail-closed para discagem de conexões em Domínio B.
pub trait OverlayDialer: Send + Sync {
    /// Retorna o modo de privacidade aplicado por este dialer.
    fn privacy_mode(&self) -> PrivacyMode;

    /// Sonda o estado de saúde atual do overlay (`Healthy`, `Degraded` ou `Unavailable`).
    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>>;

    /// Estabelece uma conexão ao `target` respeitando estritamente o modo de privacidade.
    ///
    /// Em modos `TorRequired` e `WireGuardRequired`, falhas do overlay devem retornar erro
    /// fail-closed (`OverlayUnavailable`, `ClearnetLeakBlocked`, `TunnelLost` ou
    /// `UnauthenticatedWireGuardPeer`) sem jamais recorrer à clearnet.
    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>;

    /// Política explícita de resolução DNS local: proibida sob `TorRequired`.
    fn guard_local_dns(&self, host: &str) -> Result<(), OverlayDialError> {
        if self.privacy_mode().requires_tor() {
            return Err(OverlayDialError::LocalDnsLeakBlocked {
                host: host.to_string(),
            });
        }
        Ok(())
    }
}

/// Dialer fail-closed padrão utilizado quando nenhum adaptador concreto foi configurado
/// para um modo restrito (`TorRequired` ou `WireGuardRequired`).
#[derive(Clone, Debug)]
pub struct FailClosedUnconfiguredDialer {
    mode: PrivacyMode,
}

impl FailClosedUnconfiguredDialer {
    /// Cria um dialer fail-closed para o `mode` informado.
    pub fn new(mode: PrivacyMode) -> Self {
        Self { mode }
    }
}

impl OverlayDialer for FailClosedUnconfiguredDialer {
    fn privacy_mode(&self) -> PrivacyMode {
        self.mode
    }

    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>> {
        let overlay = self.mode.to_string();
        Box::pin(async move {
            OverlayHealth::Unavailable {
                overlay,
                reason: "adaptador de overlay não configurado (fail-closed)".to_string(),
            }
        })
    }

    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>
    {
        let mode = self.mode;
        let target_str = target.to_string();
        Box::pin(async move {
            ensure_domain_b_runtime()?;
            Err(OverlayDialError::ClearnetLeakBlocked {
                mode,
                target: target_str,
                reason: "adaptador de overlay não configurado; discagem clearnet bloqueada"
                    .to_string(),
            })
        })
    }
}

/// Timeout padrão de discagem para gateways de overlay de privacidade.
pub const DEFAULT_OVERLAY_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Dialer TCP direto usado exclusivamente em [`PrivacyMode::Standard`].
#[derive(Clone, Debug)]
pub struct DirectClearnetDialer {
    dial_timeout: Duration,
}

impl Default for DirectClearnetDialer {
    fn default() -> Self {
        Self::new(DEFAULT_OVERLAY_DIAL_TIMEOUT)
    }
}

impl DirectClearnetDialer {
    /// Cria um dialer direto padrão com timeout explícito.
    pub fn new(dial_timeout: Duration) -> Self {
        Self { dial_timeout }
    }
}

impl OverlayDialer for DirectClearnetDialer {
    fn privacy_mode(&self) -> PrivacyMode {
        PrivacyMode::Standard
    }

    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>> {
        Box::pin(async move {
            match ensure_domain_b_runtime() {
                Ok(()) => OverlayHealth::Healthy {
                    overlay: "standard".to_string(),
                    detail: "transporte TCP direto autorizado em Domínio B".to_string(),
                },
                Err(err) => OverlayHealth::Unavailable {
                    overlay: "standard".to_string(),
                    reason: err.to_string(),
                },
            }
        })
    }

    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>
    {
        let timeout = self.dial_timeout;
        Box::pin(async move {
            ensure_domain_b_runtime()?;
            let stream = match target {
                OverlayTarget::Socket(addr) => {
                    tokio::time::timeout(timeout, TcpStream::connect(*addr))
                        .await
                        .map_err(|_| {
                            OverlayDialError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("tempo limite excedido ao conectar a {addr}"),
                            ))
                        })??
                }
                OverlayTarget::HostPort { host, port } => {
                    tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), *port)))
                        .await
                        .map_err(|_| {
                            OverlayDialError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("tempo limite excedido ao conectar a {host}:{port}"),
                            ))
                        })??
                }
                OverlayTarget::OnionV3 { .. } => {
                    return Err(OverlayDialError::InvalidTarget(
                        "endereços .onion exigem PrivacyMode::TorRequired".to_string(),
                    ));
                }
                OverlayTarget::WireGuardPeer { .. } => {
                    return Err(OverlayDialError::InvalidTarget(
                        "pares WireGuard exigem PrivacyMode::WireGuardRequired".to_string(),
                    ));
                }
            };
            Ok(OverlayConnection::new(stream, PrivacyMode::Standard, None))
        })
    }
}

/// Configuração do adaptador `Tor/SOCKS5` (Arti ou Tor daemon local).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorSocks5Config {
    /// Endereço loopback do proxy SOCKS5 local (ex.: `127.0.0.1:9050`).
    pub proxy_addr: SocketAddr,
    /// Timeout máximo de handshake SOCKS5 e estabelecimento de circuito.
    pub dial_timeout: Duration,
}

impl TorSocks5Config {
    /// Cria uma configuração validada exigindo proxy SOCKS5 em endereço loopback.
    pub fn new(proxy_addr: SocketAddr, dial_timeout: Duration) -> Result<Self, OverlayDialError> {
        if !proxy_addr.ip().is_loopback() {
            return Err(OverlayDialError::InvalidConfig(format!(
                "proxy Tor/SOCKS5 deve escutar em loopback (127.0.0.1 ou ::1), obtido {proxy_addr}"
            )));
        }
        Ok(Self {
            proxy_addr,
            dial_timeout,
        })
    }
}

impl Default for TorSocks5Config {
    fn default() -> Self {
        Self {
            proxy_addr: SocketAddr::from(([127, 0, 0, 1], 9050)),
            dial_timeout: DEFAULT_OVERLAY_DIAL_TIMEOUT,
        }
    }
}

/// Adaptador `Tor/Onion` sobre RFC 1928 SOCKS5 com resolução DNS estritamente remota
/// (`ATYP=0x03 DOMAINNAME`) e bloqueio fail-closed contra fallback clearnet (`I-06`, `P2P-AC13`).
#[derive(Clone, Debug)]
pub struct TorSocks5Dialer {
    config: TorSocks5Config,
}

impl TorSocks5Dialer {
    /// Cria um novo dialer `Tor/SOCKS5` a partir da configuração validada.
    pub fn new(config: TorSocks5Config) -> Self {
        Self { config }
    }

    /// Retorna o endereço loopback do proxy SOCKS5 configurado.
    pub fn proxy_addr(&self) -> SocketAddr {
        self.config.proxy_addr
    }

    async fn socks5_greeting(stream: &mut TcpStream) -> Result<(), OverlayDialError> {
        // RFC 1928: VER=0x05, NMETHODS=0x01, METHOD=0x00 (sem autenticação em loopback local).
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 || resp[1] != 0x00 {
            return Err(OverlayDialError::OverlayUnavailable {
                overlay: "tor_socks5".to_string(),
                reason: format!(
                    "handshake SOCKS5 rejeitado pelo proxy (ver=0x{:02x}, method=0x{:02x})",
                    resp[0], resp[1]
                ),
            });
        }
        Ok(())
    }

    async fn socks5_connect(
        stream: &mut TcpStream,
        target: &OverlayTarget,
    ) -> Result<(), OverlayDialError> {
        let mut req = Vec::with_capacity(64);
        // VER=0x05, CMD=0x01 (CONNECT), RSV=0x00
        req.extend_from_slice(&[0x05, 0x01, 0x00]);

        match target {
            OverlayTarget::HostPort { host, port } => {
                let host_bytes = host.as_bytes();
                if host_bytes.is_empty() || host_bytes.len() > 255 {
                    return Err(OverlayDialError::InvalidTarget(format!(
                        "hostname fora dos limites RFC 1928 (1..=255 bytes): '{host}'"
                    )));
                }
                // ATYP=0x03 (DOMAINNAME): resolução DNS 100% remota no proxy Tor/Arti.
                req.push(0x03);
                req.push(host_bytes.len() as u8);
                req.extend_from_slice(host_bytes);
                req.extend_from_slice(&port.to_be_bytes());
            }
            OverlayTarget::OnionV3 { address, port } => {
                let onion_bytes = address.as_bytes();
                if onion_bytes.is_empty() || onion_bytes.len() > 255 {
                    return Err(OverlayDialError::InvalidTarget(format!(
                        "endereço .onion fora dos limites RFC 1928: '{address}'"
                    )));
                }
                // ATYP=0x03 (DOMAINNAME): serviço oculto resolvido exclusivamente na rede Tor.
                req.push(0x03);
                req.push(onion_bytes.len() as u8);
                req.extend_from_slice(onion_bytes);
                req.extend_from_slice(&port.to_be_bytes());
            }
            OverlayTarget::Socket(SocketAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.ip().octets());
                req.extend_from_slice(&v4.port().to_be_bytes());
            }
            OverlayTarget::Socket(SocketAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.ip().octets());
                req.extend_from_slice(&v6.port().to_be_bytes());
            }
            OverlayTarget::WireGuardPeer { .. } => {
                return Err(OverlayDialError::InvalidTarget(
                    "alvo WireGuardPeer não é compatível com TorSocks5Dialer".to_string(),
                ));
            }
        }

        stream.write_all(&req).await?;

        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;
        if header[0] != 0x05 {
            return Err(OverlayDialError::OverlayUnavailable {
                overlay: "tor_socks5".to_string(),
                reason: format!("versão SOCKS5 inválida na resposta: 0x{:02x}", header[0]),
            });
        }
        if header[1] != 0x00 {
            return Err(OverlayDialError::OverlayUnavailable {
                overlay: "tor_socks5".to_string(),
                reason: format!(
                    "proxy Tor/SOCKS5 recusou CONNECT (código REP=0x{:02x})",
                    header[1]
                ),
            });
        }

        // Consome BND.ADDR + BND.PORT conforme ATYP da resposta RFC 1928.
        match header[3] {
            0x01 => {
                let mut discard = [0u8; 6];
                stream.read_exact(&mut discard).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut discard = vec![0u8; (len[0] as usize) + 2];
                stream.read_exact(&mut discard).await?;
            }
            0x04 => {
                let mut discard = [0u8; 18];
                stream.read_exact(&mut discard).await?;
            }
            other => {
                return Err(OverlayDialError::OverlayUnavailable {
                    overlay: "tor_socks5".to_string(),
                    reason: format!("ATYP desconhecido na resposta SOCKS5: 0x{other:02x}"),
                });
            }
        }

        Ok(())
    }
}

impl OverlayDialer for TorSocks5Dialer {
    fn privacy_mode(&self) -> PrivacyMode {
        PrivacyMode::TorOnion
    }

    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>> {
        let proxy_addr = self.config.proxy_addr;
        let timeout = self.config.dial_timeout;
        Box::pin(async move {
            if let Err(err) = ensure_domain_b_runtime() {
                return OverlayHealth::Unavailable {
                    overlay: "tor_socks5".to_string(),
                    reason: err.to_string(),
                };
            }
            let probe = tokio::time::timeout(timeout, async {
                let mut stream = TcpStream::connect(proxy_addr).await?;
                Self::socks5_greeting(&mut stream).await
            })
            .await;
            match probe {
                Ok(Ok(())) => OverlayHealth::Healthy {
                    overlay: "tor_socks5".to_string(),
                    detail: format!("proxy Tor/SOCKS5 ativo em {proxy_addr}"),
                },
                Ok(Err(err)) => OverlayHealth::Unavailable {
                    overlay: "tor_socks5".to_string(),
                    reason: err.to_string(),
                },
                Err(_) => OverlayHealth::Unavailable {
                    overlay: "tor_socks5".to_string(),
                    reason: format!("timeout ao sondar proxy Tor/SOCKS5 em {proxy_addr}"),
                },
            }
        })
    }

    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>
    {
        let proxy_addr = self.config.proxy_addr;
        let timeout = self.config.dial_timeout;
        Box::pin(async move {
            ensure_domain_b_runtime()?;

            if matches!(target, OverlayTarget::WireGuardPeer { .. }) {
                return Err(OverlayDialError::InvalidTarget(
                    "alvo WireGuardPeer não pode ser discado via TorRequired".to_string(),
                ));
            }

            let connect_res = tokio::time::timeout(timeout, TcpStream::connect(proxy_addr)).await;
            let mut stream = match connect_res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    tracing::warn!(
                        service = "omninode",
                        overlay = "tor_socks5",
                        proxy_addr = %proxy_addr,
                        target = %target,
                        error = %err,
                        "Proxy Tor/SOCKS5 indisponível; fallback clearnet bloqueado (fail-closed)"
                    );
                    return Err(OverlayDialError::ClearnetLeakBlocked {
                        mode: PrivacyMode::TorOnion,
                        target: target.to_string(),
                        reason: format!("proxy Tor/SOCKS5 em {proxy_addr} indisponível: {err}"),
                    });
                }
                Err(_) => {
                    return Err(OverlayDialError::ClearnetLeakBlocked {
                        mode: PrivacyMode::TorOnion,
                        target: target.to_string(),
                        reason: format!("timeout ao conectar ao proxy Tor/SOCKS5 em {proxy_addr}"),
                    });
                }
            };

            let handshake = tokio::time::timeout(timeout, async {
                Self::socks5_greeting(&mut stream).await?;
                Self::socks5_connect(&mut stream, target).await
            })
            .await;

            match handshake {
                Ok(Ok(())) => Ok(OverlayConnection::new(stream, PrivacyMode::TorOnion, None)),
                Ok(Err(err)) => Err(OverlayDialError::ClearnetLeakBlocked {
                    mode: PrivacyMode::TorOnion,
                    target: target.to_string(),
                    reason: err.to_string(),
                }),
                Err(_) => Err(OverlayDialError::ClearnetLeakBlocked {
                    mode: PrivacyMode::TorOnion,
                    target: target.to_string(),
                    reason: "timeout durante handshake/CONNECT SOCKS5".to_string(),
                }),
            }
        })
    }
}

/// Sonda de estado de interface/túnel `WireGuard` para detecção determinística de queda.
pub trait WireGuardTunnelProbe: Send + Sync {
    /// Nome da interface `WireGuard` (ex.: `wg0`).
    fn interface_name(&self) -> &str;

    /// Retorna `true` somente se a interface e o túnel `WireGuard` estiverem ativos.
    fn is_tunnel_active(&self) -> bool;

    /// Inscreve-se em notificações de atividade do túnel para corte imediato em queda.
    fn subscribe_liveness(&self) -> watch::Receiver<bool>;
}

/// Sonda real em Linux via `/sys/class/net/<iface>/operstate` para interfaces `WireGuard`.
pub struct LinuxWireGuardInterfaceProbe {
    interface_name: String,
    sysfs_base: PathBuf,
    liveness_tx: watch::Sender<bool>,
}

impl LinuxWireGuardInterfaceProbe {
    /// Cria uma sonda para a interface `WireGuard` especificada em `/sys/class/net`.
    pub fn new(interface_name: impl Into<String>) -> Self {
        Self::with_sysfs_base(interface_name, PathBuf::from("/sys/class/net"))
    }

    /// Cria uma sonda com diretório sysfs customizado (útil para verificação determinística).
    pub fn with_sysfs_base(interface_name: impl Into<String>, sysfs_base: PathBuf) -> Self {
        let interface_name = interface_name.into();
        let active = Self::read_operstate(&sysfs_base, &interface_name);
        let (liveness_tx, _) = watch::channel(active);
        Self {
            interface_name,
            sysfs_base,
            liveness_tx,
        }
    }

    fn read_operstate(sysfs_base: &std::path::Path, interface_name: &str) -> bool {
        let operstate_path = sysfs_base.join(interface_name).join("operstate");
        let Ok(raw) = std::fs::read_to_string(operstate_path) else {
            return false;
        };
        let state = raw.trim().to_ascii_lowercase();
        // Interfaces WireGuard L3 em Linux reportam "unknown" quando UP (sem carrier Ethernet) ou "up".
        if state == "up" {
            return true;
        }
        if state == "unknown" {
            let flags_path = sysfs_base.join(interface_name).join("flags");
            if let Ok(flags_raw) = std::fs::read_to_string(flags_path) {
                let trimmed = flags_raw.trim().trim_start_matches("0x");
                if let Ok(flags) = u32::from_str_radix(trimmed, 16) {
                    // IFF_UP = 0x1
                    return (flags & 0x1) != 0;
                }
            }
            return true;
        }
        false
    }

    /// Atualiza o canal de vivacidade consultando o estado atual em sysfs.
    pub fn refresh(&self) -> bool {
        let active = Self::read_operstate(&self.sysfs_base, &self.interface_name);
        let _ = self.liveness_tx.send(active);
        active
    }
}

impl WireGuardTunnelProbe for LinuxWireGuardInterfaceProbe {
    fn interface_name(&self) -> &str {
        &self.interface_name
    }

    fn is_tunnel_active(&self) -> bool {
        self.refresh()
    }

    fn subscribe_liveness(&self) -> watch::Receiver<bool> {
        let _ = self.refresh();
        self.liveness_tx.subscribe()
    }
}

/// Sonda determinística de túnel `WireGuard` para testes e controle explícito de queda.
pub struct ControllableWireGuardTunnel {
    interface_name: String,
    liveness_tx: watch::Sender<bool>,
}

impl ControllableWireGuardTunnel {
    /// Cria uma sonda determinística com estado inicial `initially_active`.
    pub fn new(interface_name: impl Into<String>, initially_active: bool) -> Self {
        let (liveness_tx, _) = watch::channel(initially_active);
        Self {
            interface_name: interface_name.into(),
            liveness_tx,
        }
    }

    /// Alterna o estado do túnel, notificando imediatamente todas as conexões ativas.
    pub fn set_active(&self, active: bool) {
        let _ = self.liveness_tx.send(active);
    }
}

impl WireGuardTunnelProbe for ControllableWireGuardTunnel {
    fn interface_name(&self) -> &str {
        &self.interface_name
    }

    fn is_tunnel_active(&self) -> bool {
        *self.liveness_tx.borrow()
    }

    fn subscribe_liveness(&self) -> watch::Receiver<bool> {
        self.liveness_tx.subscribe()
    }
}

/// Par autorizado em `WireGuard`, vinculando chave pública Curve25519 ao endpoint interno do túnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardPeerEntry {
    pub public_key: WireGuardPeerPublicKey,
    pub tunnel_endpoint: SocketAddr,
}

/// Configuração do adaptador `WireGuard` peer-to-peer com suporte a `PresharedKey`
/// pós-quântica (PQ-PSK derivada de `ML-KEM-1024`) e enforcement *fail-closed* sob `pqc_strict`.
#[derive(Clone, Debug)]
pub struct WireGuardOverlayConfig {
    pub interface_name: String,
    pub peers: Vec<WireGuardPeerEntry>,
    pub dial_timeout: Duration,
    pub pqc_policy: PqcTransportPolicy,
    peer_pqc_psks: HashMap<WireGuardPeerPublicKey, WireGuardPqcPsk>,
}

impl WireGuardOverlayConfig {
    /// Cria uma configuração validada para o overlay `WireGuard`.
    pub fn new(
        interface_name: impl Into<String>,
        peers: Vec<WireGuardPeerEntry>,
        dial_timeout: Duration,
    ) -> Result<Self, OverlayDialError> {
        let interface_name = interface_name.into();
        if interface_name.trim().is_empty() {
            return Err(OverlayDialError::InvalidConfig(
                "nome da interface WireGuard não pode ser vazio".to_string(),
            ));
        }
        Ok(Self {
            interface_name,
            peers,
            dial_timeout,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
            peer_pqc_psks: HashMap::new(),
        })
    }

    /// Define a política PQC (`HybridPreferred` ou `PqcStrict`) aplicada aos túneis `WireGuard`.
    #[must_use]
    pub fn with_pqc_policy(mut self, pqc_policy: PqcTransportPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
    }

    /// Anexa uma [`WireGuardPqcPsk`] pré-derivada a um par `WireGuard` autenticado.
    #[must_use]
    pub fn with_peer_pqc_psk(
        mut self,
        peer_key: WireGuardPeerPublicKey,
        psk: WireGuardPqcPsk,
    ) -> Self {
        self.peer_pqc_psks.insert(peer_key, psk);
        self
    }

    /// Deriva deterministicamente uma [`WireGuardPqcPsk`] a partir do segredo compartilhado
    /// `ML-KEM-1024` (via BLAKE3 com separação de domínio) e a vincula ao `remote_pubkey`.
    pub fn derive_and_attach_peer_psk(
        &mut self,
        local_pubkey: &WireGuardPeerPublicKey,
        remote_pubkey: &WireGuardPeerPublicKey,
        ml_kem_1024_shared_secret: &[u8; 32],
        context_label: &[u8],
    ) -> Result<WireGuardPqcPsk, OverlayDialError> {
        let psk = derive_wireguard_pq_psk(
            ml_kem_1024_shared_secret,
            &local_pubkey.0,
            &remote_pubkey.0,
            context_label,
        )
        .map_err(|err| OverlayDialError::InvalidConfig(err.to_string()))?;
        self.peer_pqc_psks.insert(*remote_pubkey, psk.clone());
        Ok(psk)
    }

    /// Consulta a [`WireGuardPqcPsk`] configurada para `peer_key`, se presente.
    #[must_use]
    pub fn peer_pqc_psk(&self, peer_key: &WireGuardPeerPublicKey) -> Option<&WireGuardPqcPsk> {
        self.peer_pqc_psks
            .iter()
            .find(|(k, _)| k.ct_eq(peer_key))
            .map(|(_, v)| v)
    }
}

/// Adaptador `WireGuard` peer-to-peer autenticado por chave pública Curve25519 com
/// bloqueio fail-closed contra pares não autenticados e queda de túnel (`I-06`, `P2P-AC14`).
pub struct WireGuardOverlayDialer {
    config: WireGuardOverlayConfig,
    tunnel_probe: Arc<dyn WireGuardTunnelProbe>,
}

impl WireGuardOverlayDialer {
    /// Cria um novo dialer `WireGuard` associado à sonda de túnel informada.
    pub fn new(
        config: WireGuardOverlayConfig,
        tunnel_probe: Arc<dyn WireGuardTunnelProbe>,
    ) -> Self {
        Self {
            config,
            tunnel_probe,
        }
    }

    fn find_authenticated_peer(
        &self,
        candidate: &WireGuardPeerPublicKey,
    ) -> Option<&WireGuardPeerEntry> {
        self.config
            .peers
            .iter()
            .find(|entry| entry.public_key.ct_eq(candidate))
    }
}

impl OverlayDialer for WireGuardOverlayDialer {
    fn privacy_mode(&self) -> PrivacyMode {
        PrivacyMode::WireGuard
    }

    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>> {
        let iface = self.tunnel_probe.interface_name().to_string();
        let peer_count = self.config.peers.len();
        Box::pin(async move {
            if let Err(err) = ensure_domain_b_runtime() {
                return OverlayHealth::Unavailable {
                    overlay: format!("wireguard:{iface}"),
                    reason: err.to_string(),
                };
            }
            if peer_count == 0 {
                return OverlayHealth::Unavailable {
                    overlay: format!("wireguard:{iface}"),
                    reason: "nenhum par WireGuard autenticado configurado (fail-closed)"
                        .to_string(),
                };
            }
            if self.tunnel_probe.is_tunnel_active() {
                OverlayHealth::Healthy {
                    overlay: format!("wireguard:{iface}"),
                    detail: format!("túnel WireGuard '{iface}' ativo com {peer_count} par(es)"),
                }
            } else {
                OverlayHealth::Unavailable {
                    overlay: format!("wireguard:{iface}"),
                    reason: format!("túnel WireGuard '{iface}' inativo ou perdido"),
                }
            }
        })
    }

    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>
    {
        let timeout = self.config.dial_timeout;
        Box::pin(async move {
            ensure_domain_b_runtime()?;

            let (public_key, requested_port) = match target {
                OverlayTarget::WireGuardPeer { public_key, port } => (public_key, *port),
                other => {
                    tracing::warn!(
                        service = "omninode",
                        overlay = "wireguard",
                        target = %other,
                        "Destino sem chave pública WireGuard rejeitado (fail-closed)"
                    );
                    return Err(OverlayDialError::UnauthenticatedWireGuardPeer {
                        peer_key_hex: format!("ausente:{other}"),
                    });
                }
            };

            let Some(peer_entry) = self.find_authenticated_peer(public_key) else {
                tracing::warn!(
                    service = "omninode",
                    overlay = "wireguard",
                    peer_key = %public_key,
                    "Par WireGuard fora da lista autenticada rejeitado (fail-closed)"
                );
                return Err(OverlayDialError::UnauthenticatedWireGuardPeer {
                    peer_key_hex: public_key.to_hex(),
                });
            };

            if (self.config.pqc_policy.is_pqc_strict()
                || self.config.pqc_policy.require_wireguard_pqc_psk)
                && self.config.peer_pqc_psk(public_key).is_none()
            {
                tracing::warn!(
                    service = "omninode",
                    overlay = "wireguard",
                    peer_key = %public_key,
                    "Túnel WireGuard sem PQ-PSK pós-quântica (ML-KEM-1024) rejeitado sob pqc_strict (fail-closed)"
                );
                return Err(OverlayDialError::MissingPqcPsk {
                    peer_key_hex: public_key.to_hex(),
                });
            }

            let iface = self.tunnel_probe.interface_name().to_string();
            if !self.tunnel_probe.is_tunnel_active() {
                tracing::warn!(
                    service = "omninode",
                    overlay = "wireguard",
                    interface = %iface,
                    peer_key = %public_key,
                    "Túnel WireGuard inativo; fallback clearnet bloqueado (fail-closed)"
                );
                return Err(OverlayDialError::TunnelLost {
                    interface: iface,
                    reason: "túnel WireGuard inativo; fallback clearnet bloqueado".to_string(),
                });
            }

            let tunnel_alive = self.tunnel_probe.subscribe_liveness();
            let dial_port = if requested_port == 0 {
                peer_entry.tunnel_endpoint.port()
            } else {
                requested_port
            };
            let endpoint = SocketAddr::new(peer_entry.tunnel_endpoint.ip(), dial_port);

            let stream = tokio::time::timeout(timeout, TcpStream::connect(endpoint))
                .await
                .map_err(|_| OverlayDialError::TunnelLost {
                    interface: iface.clone(),
                    reason: format!("timeout ao discar endpoint WireGuard {endpoint}"),
                })?
                .map_err(|err| OverlayDialError::TunnelLost {
                    interface: iface.clone(),
                    reason: format!("falha ao conectar no endpoint WireGuard {endpoint}: {err}"),
                })?;

            // Revalida vivacidade do túnel após o connect para eliminar corrida TOCTOU.
            if !*tunnel_alive.borrow() {
                drop(stream);
                return Err(OverlayDialError::TunnelLost {
                    interface: iface,
                    reason: "túnel WireGuard caiu durante estabelecimento da conexão".to_string(),
                });
            }

            Ok(OverlayConnection::new(
                stream,
                PrivacyMode::WireGuard,
                Some(tunnel_alive),
            ))
        })
    }
}

/// Dialer polimórfico unificado do `omninode` que despacha conforme [`PrivacyMode`].
pub enum PolymorphicOverlayDialer {
    Standard(DirectClearnetDialer),
    TorRequired(TorSocks5Dialer),
    WireGuardRequired(WireGuardOverlayDialer),
}

impl PolymorphicOverlayDialer {
    /// Constrói o dialer padrão (TCP direto em Domínio B).
    pub fn standard() -> Self {
        Self::Standard(DirectClearnetDialer::default())
    }

    /// Constrói o dialer estrito `Tor/SOCKS5` com resolução DNS remota.
    pub fn tor_required(config: TorSocks5Config) -> Self {
        Self::TorRequired(TorSocks5Dialer::new(config))
    }

    /// Constrói o dialer estrito `WireGuard` autenticado por chave pública.
    pub fn wireguard_required(
        config: WireGuardOverlayConfig,
        tunnel_probe: Arc<dyn WireGuardTunnelProbe>,
    ) -> Self {
        Self::WireGuardRequired(WireGuardOverlayDialer::new(config, tunnel_probe))
    }
}

impl OverlayDialer for PolymorphicOverlayDialer {
    fn privacy_mode(&self) -> PrivacyMode {
        match self {
            Self::Standard(d) => d.privacy_mode(),
            Self::TorRequired(d) => d.privacy_mode(),
            Self::WireGuardRequired(d) => d.privacy_mode(),
        }
    }

    fn health(&self) -> Pin<Box<dyn Future<Output = OverlayHealth> + Send + '_>> {
        match self {
            Self::Standard(d) => d.health(),
            Self::TorRequired(d) => d.health(),
            Self::WireGuardRequired(d) => d.health(),
        }
    }

    fn dial<'a>(
        &'a self,
        target: &'a OverlayTarget,
    ) -> Pin<Box<dyn Future<Output = Result<OverlayConnection, OverlayDialError>> + Send + 'a>>
    {
        match self {
            Self::Standard(d) => d.dial(target),
            Self::TorRequired(d) => d.dial(target),
            Self::WireGuardRequired(d) => d.dial(target),
        }
    }
}

/// Cria uma ponte TCP efêmera em `127.0.0.1:0` para acoplar uma [`OverlayConnection`]
/// já autenticada ao transporte `libp2p_tcp`, encerrando imediatamente o túnel se o
/// sinal `tunnel_alive` transitar para `false`.
pub async fn bridge_overlay_connection_to_loopback(
    conn: OverlayConnection,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(SocketAddr::from((IpAddr::from([127, 0, 0, 1]), 0))).await?;
    let local_addr = listener.local_addr()?;
    let (mut remote_stream, mut tunnel_alive) = conn.into_parts();

    let handle = tokio::spawn(async move {
        let Ok((mut local_stream, _)) = listener.accept().await else {
            return;
        };
        if let Some(ref mut rx) = tunnel_alive {
            if !*rx.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut local_stream, &mut remote_stream) => {}
                _ = async {
                    while *rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => {
                    // Queda de túnel: encerra imediatamente ambos os sockets sem fallback.
                    let _ = local_stream.shutdown().await;
                    let _ = remote_stream.shutdown().await;
                }
            }
        } else {
            let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut remote_stream).await;
        }
    });

    Ok((local_addr, handle))
}

// ----------------------------------------------------------------------------
// Verificador de saúde de sidecars Tor/WireGuard em Domínio B (I-06, P2P-AC13..AC15)
// ----------------------------------------------------------------------------

/// Tempo limite padrão aplicado às sondas de saúde do sidecar de privacidade (2 segundos).
pub const DEFAULT_OVERLAY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Endereço loopback padrão do proxy SOCKS5 exposto pelo sidecar oficial `tor` em Domínio B.
pub const DEFAULT_TOR_SOCKS_ADDR: &str = "127.0.0.1:9050";

/// Nome padrão da interface gerenciada pelo sidecar oficial `wireguard` em Domínio B.
pub const DEFAULT_WIREGUARD_INTERFACE: &str = "wg0";

/// Erros fail-closed do verificador de saúde do túnel e bloqueio anti-vazamento clearnet.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OverlayError {
    #[error("política de overlay de privacidade inválida (fail-closed): {0}")]
    InvalidPolicy(String),
    #[error(
        "fallback clearnet é proibido em modo de privacidade '{mode}' (invariante I-06 / fail-closed)"
    )]
    ClearnetFallbackForbidden { mode: PrivacyMode },
    #[error("endereço do sidecar Tor '{addr}' deve ser loopback (127.0.0.1 ou ::1)")]
    NonLoopbackSidecar { addr: SocketAddr },
    #[error("sidecar Tor inacessível em '{addr}' (fail-closed): {reason}")]
    TorSidecarUnreachable { addr: SocketAddr, reason: String },
    #[error("interface WireGuard '{interface}' ausente no host/namespace (fail-closed)")]
    WireGuardInterfaceAbsent { interface: String },
    #[error("interface WireGuard '{interface}' não está ativa (estado='{state}', fail-closed)")]
    WireGuardInterfaceDown { interface: String, state: String },
    #[error(
        "discagem clearnet bloqueada em modo '{mode}' para destino '{target}' (fail-closed): {reason}"
    )]
    ClearnetDialBlocked {
        mode: PrivacyMode,
        target: String,
        reason: String,
    },
    #[error(
        "interface WireGuard '{interface}' sem PQ-PSK pós-quântica (ML-KEM-1024) rejeitada sob pqc_strict (fail-closed)"
    )]
    MissingPqcPsk { interface: String },
}

impl From<OverlayError> for io::Error {
    fn from(err: OverlayError) -> Self {
        let kind = match &err {
            OverlayError::InvalidPolicy(_) | OverlayError::NonLoopbackSidecar { .. } => {
                io::ErrorKind::InvalidInput
            }
            OverlayError::ClearnetFallbackForbidden { .. }
            | OverlayError::ClearnetDialBlocked { .. }
            | OverlayError::MissingPqcPsk { .. } => io::ErrorKind::PermissionDenied,
            OverlayError::TorSidecarUnreachable { .. }
            | OverlayError::WireGuardInterfaceAbsent { .. }
            | OverlayError::WireGuardInterfaceDown { .. } => io::ErrorKind::ConnectionRefused,
        };
        io::Error::new(kind, err.to_string())
    }
}

/// Estado observado pela sonda [`OverlayProbe`] para o overlay de privacidade ativo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarOverlayHealth {
    /// Modo de privacidade avaliado.
    pub mode: PrivacyMode,
    /// `Some(true)` quando o sidecar Tor respondeu ao handshake SOCKS5; `None` se não exigido.
    pub tor_reachable: Option<bool>,
    /// `Some(true)` quando a interface WireGuard foi confirmada ativa; `None` se não exigida.
    pub wireguard_up: Option<bool>,
    /// `true` quando qualquer fallback clearnet está estritamente bloqueado (`I-06`).
    pub clearnet_blocked: bool,
}

impl SidecarOverlayHealth {
    /// Retorna `true` somente quando todos os túneis exigidos pelo modo estão saudáveis
    /// e o bloqueio de fallback clearnet está coerente com a política.
    pub fn is_healthy(&self) -> bool {
        let tor_ok = !self.mode.requires_tor() || self.tor_reachable == Some(true);
        let wg_ok = !self.mode.requires_wireguard() || self.wireguard_up == Some(true);
        let clearnet_ok = self.mode.allows_direct_clearnet() || self.clearnet_blocked;
        tor_ok && wg_ok && clearnet_ok
    }
}

/// Política declarativa fail-closed para acoplamento do `omninode` aos sidecars `tor` e `wireguard`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyOverlayPolicy {
    pub mode: PrivacyMode,
    pub tor_socks_addr: Option<SocketAddr>,
    pub wireguard_interface: Option<String>,
    pub probe_timeout: Duration,
    /// Deve permanecer `false` para qualquer `mode != PrivacyMode::Standard` (`I-06`).
    pub allow_clearnet_fallback: bool,
    /// Política PQC aplicada aos túneis WireGuard (`HybridPreferred` ou `PqcStrict`).
    #[serde(default)]
    pub pqc_policy: PqcTransportPolicy,
    /// Indica se a `PresharedKey` pós-quântica (ML-KEM-1024) está configurada no túnel WireGuard.
    #[serde(default)]
    pub wireguard_pqc_psk_configured: bool,
}

impl Default for PrivacyOverlayPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl PrivacyOverlayPolicy {
    /// Cria política padrão (`PrivacyMode::Standard`), sem exigência de sidecars de Domínio B.
    pub fn standard() -> Self {
        Self {
            mode: PrivacyMode::Standard,
            tor_socks_addr: None,
            wireguard_interface: None,
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: true,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
            wireguard_pqc_psk_configured: false,
        }
    }

    /// Cria política `TorOnion` apontando para o proxy SOCKS5 em loopback do sidecar Tor.
    pub fn tor_only(tor_socks_addr: SocketAddr) -> Self {
        Self {
            mode: PrivacyMode::TorOnion,
            tor_socks_addr: Some(tor_socks_addr),
            wireguard_interface: None,
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
            wireguard_pqc_psk_configured: false,
        }
    }

    /// Cria política `WireGuard` exigindo a interface WireGuard especificada ativa.
    pub fn wireguard_only(interface: impl Into<String>) -> Self {
        Self {
            mode: PrivacyMode::WireGuard,
            tor_socks_addr: None,
            wireguard_interface: Some(interface.into()),
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
            wireguard_pqc_psk_configured: false,
        }
    }

    /// Cria política composta `TorOverWireGuard` exigindo simultaneamente proxy SOCKS5 Tor em
    /// loopback e interface WireGuard ativa (`I-06`, `P2P-AC14`/`P2P-AC15`).
    pub fn tor_over_wireguard(tor_socks_addr: SocketAddr, interface: impl Into<String>) -> Self {
        Self {
            mode: PrivacyMode::TorOverWireGuard,
            tor_socks_addr: Some(tor_socks_addr),
            wireguard_interface: Some(interface.into()),
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
            pqc_policy: PqcTransportPolicy::hybrid_preferred(),
            wireguard_pqc_psk_configured: false,
        }
    }

    /// Ajusta o timeout aplicado à sonda de saúde do sidecar.
    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    /// Define a política PQC (`HybridPreferred` ou `PqcStrict`) aplicada ao overlay.
    #[must_use]
    pub fn with_pqc_policy(mut self, pqc_policy: PqcTransportPolicy) -> Self {
        self.pqc_policy = pqc_policy;
        self
    }

    /// Sinaliza que o túnel WireGuard possui `PresharedKey` derivada de `ML-KEM-1024`.
    #[must_use]
    pub fn with_wireguard_pqc_psk(mut self, configured: bool) -> Self {
        self.wireguard_pqc_psk_configured = configured;
        self
    }

    fn build_tor_core_config_and_status(
        &self,
        caller_domain: RuntimeDomain,
        gateway_available: bool,
        now_unix_secs: u64,
    ) -> (TorGatewayConfig, GatewayHealthStatus) {
        let port = self.tor_socks_addr.map(|a| a.port()).unwrap_or(9050);
        let gateway_id = format!("omninode-tor-sidecar-{port}");
        let cfg = TorGatewayConfig {
            gateway_id: gateway_id.clone(),
            onion_address: DEFAULT_LOCAL_TOR_V3_ONION.to_string(),
            port,
            max_circuit_age_secs: DEFAULT_MAX_OVERLAY_HANDSHAKE_AGE_SECS,
        };
        let status = GatewayHealthStatus {
            gateway_id,
            gateway_domain: caller_domain,
            daemon_kind: OverlayDaemonKind::TorGateway,
            available: gateway_available,
            circuit_verified: gateway_available,
            last_handshake_at_secs: gateway_available.then_some(now_unix_secs),
            session_attestation_digest: None,
        };
        (cfg, status)
    }

    fn build_wireguard_core_config_and_status(
        &self,
        caller_domain: RuntimeDomain,
        gateway_available: bool,
        now_unix_secs: u64,
    ) -> (WireGuardGatewayConfig, GatewayHealthStatus) {
        let iface = self
            .wireguard_interface
            .clone()
            .unwrap_or_else(|| DEFAULT_WIREGUARD_INTERFACE.to_string());
        let gateway_id = format!("omninode-wg-{iface}");
        let cfg = WireGuardGatewayConfig {
            gateway_id: gateway_id.clone(),
            peer_public_key: [0x11u8; 32],
            gateway_endpoint: SocketAddr::from(([10, 66, 0, 1], 51820)),
            allowed_ips: vec!["10.66.0.0/24".to_string()],
            max_handshake_age_secs: DEFAULT_MAX_OVERLAY_HANDSHAKE_AGE_SECS,
        };
        let status = GatewayHealthStatus {
            gateway_id,
            gateway_domain: caller_domain,
            daemon_kind: OverlayDaemonKind::WireGuardGateway,
            available: gateway_available,
            circuit_verified: gateway_available,
            last_handshake_at_secs: gateway_available.then_some(now_unix_secs),
            session_attestation_digest: None,
        };
        (cfg, status)
    }

    /// Constrói a requisição normativa P3 (`PrivacySessionRequest`) e o `GatewayHealthStatus`
    /// para delegação direta ao [`PrivacyOverlayEnforcer`] de `arkhe-p2p-core`.
    pub fn enforce_with_core_enforcer(
        &self,
        caller_domain: RuntimeDomain,
        gateway_available: bool,
        now_unix_secs: u64,
    ) -> Result<(VerifiedPrivacySession, Vec<PrivacyOverlayAuditEvent>), PrivacyOverlayError> {
        let fallback_policy = if self.allow_clearnet_fallback {
            FallbackPolicy::AttemptClearnetFallback
        } else {
            FallbackPolicy::FailClosed
        };

        let (gateway_target, session_binding, probe, required_daemons): (
            OverlayGatewayTarget,
            Option<GatewaySessionBinding>,
            SidecarCoreHealthProbe,
            Vec<OverlayDaemonKind>,
        ) = match self.mode {
            PrivacyMode::Standard => (
                OverlayGatewayTarget::None,
                None,
                SidecarCoreHealthProbe {
                    tor_status: None,
                    wg_status: None,
                },
                Vec::new(),
            ),
            PrivacyMode::TorOnion => {
                let (cfg, status) = self.build_tor_core_config_and_status(
                    caller_domain,
                    gateway_available,
                    now_unix_secs,
                );
                (
                    OverlayGatewayTarget::Tor(cfg),
                    Some(GatewaySessionBinding::NativeLocalDaemon),
                    SidecarCoreHealthProbe {
                        tor_status: Some(status),
                        wg_status: None,
                    },
                    vec![OverlayDaemonKind::TorGateway],
                )
            }
            PrivacyMode::WireGuard => {
                let (cfg, status) = self.build_wireguard_core_config_and_status(
                    caller_domain,
                    gateway_available,
                    now_unix_secs,
                );
                (
                    OverlayGatewayTarget::WireGuard(cfg),
                    Some(GatewaySessionBinding::NativeLocalDaemon),
                    SidecarCoreHealthProbe {
                        tor_status: None,
                        wg_status: Some(status),
                    },
                    vec![OverlayDaemonKind::WireGuardGateway],
                )
            }
            PrivacyMode::TorOverWireGuard => {
                let (tor_cfg, tor_status) = self.build_tor_core_config_and_status(
                    caller_domain,
                    gateway_available,
                    now_unix_secs,
                );
                let (wg_cfg, wg_status) = self.build_wireguard_core_config_and_status(
                    caller_domain,
                    gateway_available,
                    now_unix_secs,
                );
                (
                    OverlayGatewayTarget::TorOverWireGuard {
                        tor: tor_cfg,
                        wireguard: wg_cfg,
                    },
                    Some(GatewaySessionBinding::NativeLocalDaemon),
                    SidecarCoreHealthProbe {
                        tor_status: Some(tor_status),
                        wg_status: Some(wg_status),
                    },
                    vec![
                        OverlayDaemonKind::WireGuardGateway,
                        OverlayDaemonKind::TorGateway,
                    ],
                )
            }
        };

        let mut enforcer = PrivacyOverlayEnforcer::new(probe);
        for daemon in required_daemons {
            enforcer.enforce_daemon_hosting(caller_domain, daemon, now_unix_secs)?;
        }

        let request = PrivacySessionRequest {
            caller_domain,
            requested_mode: self.mode,
            fallback_policy,
            gateway_target,
            session_binding,
        };
        let session = enforcer.enforce_privacy_session(&request, now_unix_secs)?;
        let audit_events = enforcer.audit_events().to_vec();
        Ok((session, audit_events))
    }

    /// Valida invariantes estruturais e fail-closed (`I-06`, `P2P-AC13..AC15`) delegando
    /// diretamente ao [`PrivacyOverlayEnforcer`] de `arkhe-p2p-core`.
    pub fn validate(&self) -> Result<(), OverlayError> {
        if self.probe_timeout.is_zero() {
            return Err(OverlayError::InvalidPolicy(
                "probe_timeout deve ser maior que zero".to_string(),
            ));
        }

        if self.mode.requires_tor() {
            let Some(addr) = self.tor_socks_addr else {
                return Err(OverlayError::InvalidPolicy(format!(
                    "modo '{}' exige tor_socks_addr configurado em loopback",
                    self.mode
                )));
            };
            if !addr.ip().is_loopback() {
                return Err(OverlayError::NonLoopbackSidecar { addr });
            }
            if addr.port() == 0 {
                return Err(OverlayError::InvalidPolicy(
                    "tor_socks_addr deve informar uma porta TCP diferente de 0".to_string(),
                ));
            }
        }

        if self.mode.requires_wireguard() {
            let Some(ref iface) = self.wireguard_interface else {
                return Err(OverlayError::InvalidPolicy(format!(
                    "modo '{}' exige wireguard_interface configurado",
                    self.mode
                )));
            };
            validate_interface_name(iface)?;
            if (self.pqc_policy.is_pqc_strict() || self.pqc_policy.require_wireguard_pqc_psk)
                && !self.wireguard_pqc_psk_configured
            {
                return Err(OverlayError::MissingPqcPsk {
                    interface: iface.clone(),
                });
            }
        }

        self.enforce_with_core_enforcer(detect_runtime_domain(), true, current_unix_secs())
            .map(|_| ())
            .map_err(|err| map_core_error(self.mode, err))
    }

    /// Avalia, em modo fail-closed, se a discagem para `target` é permitida dado `health`,
    /// enforçando a sessão via [`PrivacyOverlayEnforcer`].
    pub fn ensure_dial_permitted(
        &self,
        target: &Multiaddr,
        health: &SidecarOverlayHealth,
    ) -> Result<(), OverlayError> {
        self.validate()?;
        if self.mode == PrivacyMode::Standard {
            return Ok(());
        }
        let healthy = health.is_healthy() && health.mode == self.mode;
        self.enforce_with_core_enforcer(detect_runtime_domain(), healthy, current_unix_secs())
            .map_err(|err| OverlayError::ClearnetDialBlocked {
                mode: self.mode,
                target: target.to_string(),
                reason: err.to_string(),
            })?;

        if self.mode.requires_tor() && is_direct_clearnet_multiaddr(target) {
            return Err(OverlayError::ClearnetDialBlocked {
                mode: self.mode,
                target: target.to_string(),
                reason: "destino clearnet direto rejeitado em modo Tor (exige .onion ou ponte loopback do sidecar)".to_string(),
            });
        }

        Ok(())
    }

    /// Carrega a política de overlay de privacidade a partir de variáveis de ambiente do processo.
    pub fn from_env() -> Result<Self, OverlayError> {
        Self::from_env_with_lookup(|key| std::env::var(key))
    }

    /// Versão determinística de [`Self::from_env`] com função de leitura de ambiente injetável.
    pub fn from_env_with_lookup<F>(lookup: F) -> Result<Self, OverlayError>
    where
        F: Fn(&str) -> Result<String, std::env::VarError>,
    {
        let mode = match lookup("OMNINODE_PRIVACY_MODE") {
            Ok(raw) => PrivacyMode::from_str(&raw)
                .map_err(|err| OverlayError::InvalidPolicy(err.to_string()))?,
            Err(std::env::VarError::NotPresent) => PrivacyMode::Standard,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(
                    "OMNINODE_PRIVACY_MODE contém bytes UTF-8 inválidos".to_string(),
                ));
            }
        };

        let probe_timeout = match lookup("OMNINODE_OVERLAY_PROBE_TIMEOUT_MS") {
            Ok(raw) if !raw.trim().is_empty() => {
                let ms: u64 = raw.trim().parse().map_err(|err| {
                    OverlayError::InvalidPolicy(format!(
                        "OMNINODE_OVERLAY_PROBE_TIMEOUT_MS inválido ('{}'): {err}",
                        raw.trim()
                    ))
                })?;
                Duration::from_millis(ms)
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => DEFAULT_OVERLAY_PROBE_TIMEOUT,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(
                    "OMNINODE_OVERLAY_PROBE_TIMEOUT_MS contém bytes UTF-8 inválidos".to_string(),
                ));
            }
        };

        let allow_clearnet_fallback = match lookup("OMNINODE_ALLOW_CLEARNET_FALLBACK") {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" => mode == PrivacyMode::Standard,
                "false" | "0" => false,
                "true" | "1" => true,
                other => {
                    return Err(OverlayError::InvalidPolicy(format!(
                        "OMNINODE_ALLOW_CLEARNET_FALLBACK inválido ('{other}'): use true/false ou 1/0"
                    )));
                }
            },
            Err(std::env::VarError::NotPresent) => mode == PrivacyMode::Standard,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(
                    "OMNINODE_ALLOW_CLEARNET_FALLBACK contém bytes UTF-8 inválidos".to_string(),
                ));
            }
        };

        let tor_socks_addr = if mode.requires_tor() {
            let raw = match lookup("OMNINODE_TOR_SOCKS_ADDR") {
                Ok(v) if !v.trim().is_empty() => v,
                Ok(_) | Err(std::env::VarError::NotPresent) => DEFAULT_TOR_SOCKS_ADDR.to_string(),
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(OverlayError::InvalidPolicy(
                        "OMNINODE_TOR_SOCKS_ADDR contém bytes UTF-8 inválidos".to_string(),
                    ));
                }
            };
            let parsed: SocketAddr = raw.trim().parse().map_err(|err| {
                OverlayError::InvalidPolicy(format!(
                    "OMNINODE_TOR_SOCKS_ADDR inválido ('{}'): {err}",
                    raw.trim()
                ))
            })?;
            Some(parsed)
        } else {
            None
        };

        let wireguard_interface = if mode.requires_wireguard() {
            let raw = match lookup("OMNINODE_WG_INTERFACE") {
                Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
                Ok(_) | Err(std::env::VarError::NotPresent) => {
                    DEFAULT_WIREGUARD_INTERFACE.to_string()
                }
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(OverlayError::InvalidPolicy(
                        "OMNINODE_WG_INTERFACE contém bytes UTF-8 inválidos".to_string(),
                    ));
                }
            };
            Some(raw)
        } else {
            None
        };

        let pqc_policy = match lookup(ENV_OMNINODE_PQC_STRICT) {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "false" | "0" => PqcTransportPolicy::hybrid_preferred(),
                "true" | "1" => PqcTransportPolicy::pqc_strict(),
                other => {
                    return Err(OverlayError::InvalidPolicy(format!(
                        "{ENV_OMNINODE_PQC_STRICT} inválido ('{other}'): use true/false ou 1/0"
                    )));
                }
            },
            Err(std::env::VarError::NotPresent) => PqcTransportPolicy::hybrid_preferred(),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(format!(
                    "{ENV_OMNINODE_PQC_STRICT} contém bytes UTF-8 inválidos"
                )));
            }
        };

        let wireguard_pqc_psk_configured = match lookup("OMNINODE_WG_PQC_PSK_CONFIGURED") {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "false" | "0" => false,
                "true" | "1" => true,
                other => {
                    return Err(OverlayError::InvalidPolicy(format!(
                        "OMNINODE_WG_PQC_PSK_CONFIGURED inválido ('{other}'): use true/false ou 1/0"
                    )));
                }
            },
            Err(std::env::VarError::NotPresent) => false,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(
                    "OMNINODE_WG_PQC_PSK_CONFIGURED contém bytes UTF-8 inválidos".to_string(),
                ));
            }
        };

        let policy = Self {
            mode,
            tor_socks_addr,
            wireguard_interface,
            probe_timeout,
            allow_clearnet_fallback,
            pqc_policy,
            wireguard_pqc_psk_configured,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Futuro retornado por [`OverlayProbe::probe`].
pub type ProbeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SidecarOverlayHealth, OverlayError>> + Send + 'a>>;

/// Interface de sonda fail-closed para verificação de saúde dos sidecars Tor e WireGuard.
pub trait OverlayProbe: Send + Sync {
    /// Verifica se o túnel exigido por `policy` está saudável e pronto para tráfego.
    fn probe<'a>(&'a self, policy: &'a PrivacyOverlayPolicy) -> ProbeFuture<'a>;
}

fn validate_interface_name(iface: &str) -> Result<(), OverlayError> {
    if iface.is_empty() || iface.len() > 15 {
        return Err(OverlayError::InvalidPolicy(format!(
            "wireguard_interface '{iface}' deve ter entre 1 e 15 caracteres (IFNAMSIZ)"
        )));
    }
    if iface.contains("..")
        || !iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(OverlayError::InvalidPolicy(format!(
            "wireguard_interface '{iface}' contém caracteres inválidos"
        )));
    }
    Ok(())
}

/// Retorna `true` se `addr` aponta para um destino clearnet direto (IP não-loopback ou DNS não-`.onion`).
pub fn is_direct_clearnet_multiaddr(addr: &Multiaddr) -> bool {
    let mut has_onion = false;
    let mut has_clearnet_host = false;

    for proto in addr.iter() {
        match proto {
            Protocol::Onion3(_) | Protocol::Onion(_, _) => {
                has_onion = true;
            }
            Protocol::Ip4(ip) if !ip.is_loopback() => {
                has_clearnet_host = true;
            }
            Protocol::Ip6(ip) if !ip.is_loopback() => {
                has_clearnet_host = true;
            }
            Protocol::Dns(host)
            | Protocol::Dns4(host)
            | Protocol::Dns6(host)
            | Protocol::Dnsaddr(host) => {
                if host.ends_with(".onion") {
                    has_onion = true;
                } else {
                    has_clearnet_host = true;
                }
            }
            _ => {}
        }
    }

    !has_onion && has_clearnet_host
}

/// Diretório padrão do kernel Linux contendo metadados das interfaces de rede.
pub const DEFAULT_SYS_NET_ROOT: &str = "/sys/class/net";

/// Flag Linux `IFF_UP` (`0x1`) em `/sys/class/net/<iface>/flags`.
const LINUX_IFF_UP: u32 = 0x1;

/// Sonda concreta fail-closed que consulta o sidecar Tor (SOCKS5 em loopback) e a
/// interface WireGuard (`/sys/class/net/<iface>/{operstate,flags}`) em Domínio B.
#[derive(Clone, Debug)]
pub struct SidecarOverlayProbe {
    sys_net_root: PathBuf,
}

impl Default for SidecarOverlayProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl SidecarOverlayProbe {
    /// Cria a sonda utilizando `/sys/class/net` para inspeção de interfaces WireGuard.
    pub fn new() -> Self {
        Self {
            sys_net_root: PathBuf::from(DEFAULT_SYS_NET_ROOT),
        }
    }

    /// Cria a sonda apontando para um diretório sysfs customizado (útil para testes herméticos).
    pub fn with_sys_net_root(sys_net_root: impl Into<PathBuf>) -> Self {
        Self {
            sys_net_root: sys_net_root.into(),
        }
    }

    /// Retorna o diretório base utilizado para inspecionar interfaces WireGuard.
    pub fn sys_net_root(&self) -> &Path {
        &self.sys_net_root
    }
}

async fn probe_tor_socks5(addr: SocketAddr, timeout: Duration) -> Result<(), OverlayError> {
    if !addr.ip().is_loopback() {
        return Err(OverlayError::NonLoopbackSidecar { addr });
    }

    let handshake =
        async move {
            let mut stream = TcpStream::connect(addr).await.map_err(|err| {
                OverlayError::TorSidecarUnreachable {
                    addr,
                    reason: format!("falha ao conectar via TCP ao sidecar Tor: {err}"),
                }
            })?;

            // Saudação SOCKS5 (RFC 1928): versão 5, 1 método de autenticação, NO AUTH (0x00).
            stream.write_all(&[0x05, 0x01, 0x00]).await.map_err(|err| {
                OverlayError::TorSidecarUnreachable {
                    addr,
                    reason: format!("falha ao enviar saudação SOCKS5 ao sidecar Tor: {err}"),
                }
            })?;

            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await.map_err(|err| {
                OverlayError::TorSidecarUnreachable {
                    addr,
                    reason: format!("falha ao ler resposta SOCKS5 do sidecar Tor: {err}"),
                }
            })?;

            if reply != [0x05, 0x00] {
                return Err(OverlayError::TorSidecarUnreachable {
                    addr,
                    reason: format!(
                        "resposta SOCKS5 inesperada do sidecar Tor: [{:#04x}, {:#04x}]",
                        reply[0], reply[1]
                    ),
                });
            }

            Ok(())
        };

    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| OverlayError::TorSidecarUnreachable {
            addr,
            reason: format!(
                "tempo limite de {}ms excedido na sonda SOCKS5",
                timeout.as_millis()
            ),
        })?
}

fn probe_wireguard_interface(sys_net_root: &Path, iface: &str) -> Result<(), OverlayError> {
    let iface_dir = sys_net_root.join(iface);
    if !iface_dir.is_dir() {
        return Err(OverlayError::WireGuardInterfaceAbsent {
            interface: iface.to_string(),
        });
    }

    let operstate_path = iface_dir.join("operstate");
    let raw_state = std::fs::read_to_string(&operstate_path).map_err(|err| {
        OverlayError::WireGuardInterfaceDown {
            interface: iface.to_string(),
            state: format!("operstate ilegível ({err})"),
        }
    })?;
    let state = raw_state.trim().to_ascii_lowercase();

    if state == "up" {
        return Ok(());
    }

    // Interfaces WireGuard no Linux frequentemente reportam operstate="unknown" quando ativas;
    // nesse caso validamos o bit IFF_UP (0x1) em /sys/class/net/<iface>/flags.
    if state == "unknown" {
        let flags_path = iface_dir.join("flags");
        if let Ok(raw_flags) = std::fs::read_to_string(&flags_path) {
            let trimmed = raw_flags.trim();
            let parsed = if let Some(hex_str) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u32::from_str_radix(hex_str, 16).ok()
            } else {
                trimmed.parse::<u32>().ok()
            };
            if let Some(flags) = parsed {
                if (flags & LINUX_IFF_UP) != 0 {
                    return Ok(());
                }
            }
        }
    }

    Err(OverlayError::WireGuardInterfaceDown {
        interface: iface.to_string(),
        state,
    })
}

fn map_core_error(mode: PrivacyMode, err: PrivacyOverlayError) -> OverlayError {
    match err {
        PrivacyOverlayError::ClearnetFallbackForbidden { .. } => {
            OverlayError::ClearnetFallbackForbidden { mode }
        }
        other => OverlayError::InvalidPolicy(other.to_string()),
    }
}

impl OverlayProbe for SidecarOverlayProbe {
    fn probe<'a>(&'a self, policy: &'a PrivacyOverlayPolicy) -> ProbeFuture<'a> {
        Box::pin(async move {
            policy.validate()?;

            if policy.mode == PrivacyMode::Standard {
                let _ = policy
                    .enforce_with_core_enforcer(detect_runtime_domain(), true, current_unix_secs())
                    .map_err(|err| map_core_error(policy.mode, err))?;
                return Ok(SidecarOverlayHealth {
                    mode: PrivacyMode::Standard,
                    tor_reachable: None,
                    wireguard_up: None,
                    clearnet_blocked: false,
                });
            }

            let wireguard_up = if policy.mode.requires_wireguard() {
                let iface = policy.wireguard_interface.as_deref().ok_or_else(|| {
                    OverlayError::InvalidPolicy(
                        "wireguard_interface ausente após validação".to_string(),
                    )
                })?;
                probe_wireguard_interface(&self.sys_net_root, iface)?;
                Some(true)
            } else {
                None
            };

            let tor_reachable = if policy.mode.requires_tor() {
                let addr = policy.tor_socks_addr.ok_or_else(|| {
                    OverlayError::InvalidPolicy("tor_socks_addr ausente após validação".to_string())
                })?;
                probe_tor_socks5(addr, policy.probe_timeout).await?;
                Some(true)
            } else {
                None
            };

            let gateway_available = (!policy.mode.requires_tor() || tor_reachable == Some(true))
                && (!policy.mode.requires_wireguard() || wireguard_up == Some(true));
            let (session, _) = policy
                .enforce_with_core_enforcer(
                    detect_runtime_domain(),
                    gateway_available,
                    current_unix_secs(),
                )
                .map_err(|err| map_core_error(policy.mode, err))?;

            Ok(SidecarOverlayHealth {
                mode: session.effective_mode,
                tor_reachable,
                wireguard_up,
                clearnet_blocked: !session.ip_visible_to_peer_or_relay,
            })
        })
    }
}

/// Intervalo padrão (em segundos) do watchdog periódico de overlay de privacidade.
pub const DEFAULT_OVERLAY_WATCHDOG_SECS: u64 = 15;

/// Controle de ciclo de vida do watchdog periódico de overlay de privacidade (`I-06`).
pub struct OverlayWatchdog {
    /// Canal de cancelamento cooperativo enviado durante encerramento normal do daemon.
    pub cancel_tx: oneshot::Sender<()>,
    /// Sinal fail-closed disparado quando a sonda detecta perda do sidecar Tor/WireGuard após o boot.
    pub shutdown_rx: oneshot::Receiver<OverlayError>,
    /// Handle da tarefa assíncrona do watchdog.
    pub handle: tokio::task::JoinHandle<()>,
}

/// Inicia um watchdog periódico fail-closed que reexecuta `probe.probe(&policy)` enquanto
/// `policy.mode != PrivacyMode::Standard`, disparando `shutdown_rx` caso o sidecar Tor ou
/// a interface WireGuard caia ou degrade após o boot.
///
/// Retorna `None` quando `policy.mode == PrivacyMode::Standard`.
pub fn spawn_overlay_watchdog(
    policy: PrivacyOverlayPolicy,
    probe: Arc<dyn OverlayProbe>,
    interval: Duration,
) -> Option<OverlayWatchdog> {
    if policy.mode == PrivacyMode::Standard {
        return None;
    }

    let effective_interval = interval.max(Duration::from_millis(1));
    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<OverlayError>();

    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(effective_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consome o tick imediato inicial; a sonda já foi validada no boot.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    tracing::info!(
                        service = "omninode",
                        privacy_mode = %policy.mode,
                        "Watchdog periódico de overlay de privacidade encerrado com segurança"
                    );
                    break;
                }
                _ = ticker.tick() => {
                    let probe_res = tokio::select! {
                        _ = &mut cancel_rx => {
                            tracing::info!(
                                service = "omninode",
                                privacy_mode = %policy.mode,
                                "Watchdog periódico de overlay de privacidade cancelado durante sonda"
                            );
                            break;
                        }
                        res = probe.probe(&policy) => res,
                    };

                    match probe_res {
                        Ok(health) if health.is_healthy() && health.mode == policy.mode => {
                            tracing::debug!(
                                service = "omninode",
                                privacy_mode = %policy.mode,
                                tor_reachable = ?health.tor_reachable,
                                wireguard_up = ?health.wireguard_up,
                                "Sonda periódica de overlay de privacidade saudável"
                            );
                        }
                        Ok(degraded) => {
                            let err = OverlayError::InvalidPolicy(format!(
                                "overlay '{}' degradado ou incoerente após o boot (mode={}, tor={:?}, wg={:?}, clearnet_blocked={})",
                                policy.mode,
                                degraded.mode,
                                degraded.tor_reachable,
                                degraded.wireguard_up,
                                degraded.clearnet_blocked,
                            ));
                            tracing::error!(
                                service = "omninode",
                                privacy_mode = %policy.mode,
                                error = %err,
                                "Watchdog de overlay detectou degradação do sidecar após o boot (fail-closed)"
                            );
                            let _ = shutdown_tx.send(err);
                            break;
                        }
                        Err(err) => {
                            tracing::error!(
                                service = "omninode",
                                privacy_mode = %policy.mode,
                                error = %err,
                                "Watchdog de overlay detectou queda do sidecar Tor/WireGuard após o boot (fail-closed)"
                            );
                            let _ = shutdown_tx.send(err);
                            break;
                        }
                    }
                }
            }
        }
    });

    Some(OverlayWatchdog {
        cancel_tx,
        shutdown_rx,
        handle,
    })
}
