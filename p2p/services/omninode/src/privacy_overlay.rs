//! Contrato de gateways de overlay de privacidade em Domínio B (`omninode-service`).
//!
//! Define a política fail-closed anti-vazamento (`I-06`, `P2P-AC13..AC15`) para
//! roteamento P2P sobre `Tor/Onion` (via SOCKS5/Arti local com resolução DNS remota)
//! e `WireGuard` (peer-to-peer autenticado por chave pública Curve25519), com proibição
//! explícita de execução em runtimes stateless (ex.: Vercel).

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;

use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::watch;

/// Variáveis de ambiente que identificam runtimes stateless proibidos para Domínio B.
pub const PROHIBITED_STATELESS_ENV_VARS: &[&str] = &[
    "VERCEL",
    "VERCEL_ENV",
    "VERCEL_URL",
    "VERCEL_REGION",
    "AWS_LAMBDA_FUNCTION_NAME",
];

/// Modo de operação de privacidade de transporte do `omninode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Modo padrão de transporte TCP direto (sem túnel de privacidade obrigatório).
    #[default]
    Standard,
    /// Exige roteamento exclusivo via proxy `Tor/SOCKS5` local com resolução DNS remota.
    /// Qualquer indisponibilidade do proxy bloqueia o dial sem fallback para clearnet.
    TorRequired,
    /// Exige túnel `WireGuard` peer-to-peer autenticado por chave pública e interface ativa.
    /// Pares não autenticados ou perda do túnel bloqueiam o dial sem fallback para clearnet.
    WireGuardRequired,
}

impl fmt::Display for PrivacyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => f.write_str("standard"),
            Self::TorRequired => f.write_str("tor_required"),
            Self::WireGuardRequired => f.write_str("wireguard_required"),
        }
    }
}

impl FromStr for PrivacyMode {
    type Err = OverlayDialError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "tor" | "tor_required" | "tor-required" => Ok(Self::TorRequired),
            "wireguard" | "wireguard_required" | "wireguard-required" | "wg" => {
                Ok(Self::WireGuardRequired)
            }
            other => Err(OverlayDialError::InvalidConfig(format!(
                "OMNINODE_PRIVACY_MODE inválido ('{other}'): use standard, tor_required ou wireguard_required"
            ))),
        }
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
        if self.privacy_mode() == PrivacyMode::TorRequired {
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
