//! Contrato fail-closed de overlay de privacidade (sidecars Tor e WireGuard em Domínio B)
//! para o `omninode-service` (`I-06`, `P2P-AC13..AC15`).
//!
//! Este módulo declara a política [`PrivacyOverlayPolicy`] e a interface de sonda
//! [`OverlayProbe`], garantindo que nenhum fallback para clearnet ocorra quando
//! `PrivacyMode != PrivacyMode::Standard`.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::time::Duration;

use libp2p_core::multiaddr::Protocol;
use libp2p_core::Multiaddr;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Tempo limite padrão aplicado às sondas de saúde do sidecar de privacidade (2 segundos).
pub const DEFAULT_OVERLAY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Endereço loopback padrão do proxy SOCKS5 exposto pelo sidecar oficial `tor` em Domínio B.
pub const DEFAULT_TOR_SOCKS_ADDR: &str = "127.0.0.1:9050";

/// Nome padrão da interface gerenciada pelo sidecar oficial `wireguard` em Domínio B.
pub const DEFAULT_WIREGUARD_INTERFACE: &str = "wg0";

/// Modo operacional de privacidade de transporte do `omninode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Modo padrão (Domínio A / desenvolvimento local): discagem TCP direta permitida.
    #[default]
    Standard,
    /// Domínio B: exige sidecar Tor local saudável via SOCKS5 e bloqueia fallback clearnet.
    TorOnly,
    /// Domínio B: exige interface WireGuard ativa e bloqueia fallback clearnet se ausente/inativa.
    WireGuardOnly,
    /// Domínio B: exige simultaneamente interface WireGuard ativa e sidecar Tor saudável.
    TorOverWireGuard,
}

impl PrivacyMode {
    /// Indica se o modo exige sidecar Tor saudável (`P2P-AC13`).
    pub const fn requires_tor(self) -> bool {
        matches!(self, Self::TorOnly | Self::TorOverWireGuard)
    }

    /// Indica se o modo exige interface WireGuard ativa (`P2P-AC14`).
    pub const fn requires_wireguard(self) -> bool {
        matches!(self, Self::WireGuardOnly | Self::TorOverWireGuard)
    }

    /// Indica se a discagem clearnet direta é permitida (apenas em `PrivacyMode::Standard`).
    pub const fn allows_direct_clearnet(self) -> bool {
        matches!(self, Self::Standard)
    }
}

impl fmt::Display for PrivacyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => f.write_str("standard"),
            Self::TorOnly => f.write_str("tor_only"),
            Self::WireGuardOnly => f.write_str("wireguard_only"),
            Self::TorOverWireGuard => f.write_str("tor_over_wireguard"),
        }
    }
}

impl FromStr for PrivacyMode {
    type Err = OverlayError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "tor" | "tor_only" | "tor-only" => Ok(Self::TorOnly),
            "wg" | "wireguard" | "wireguard_only" | "wireguard-only" => Ok(Self::WireGuardOnly),
            "tor_over_wireguard" | "tor-over-wireguard" | "tor+wg" | "tor+wireguard" => {
                Ok(Self::TorOverWireGuard)
            }
            other => Err(OverlayError::InvalidPolicy(format!(
                "OMNINODE_PRIVACY_MODE inválido ('{other}'): use standard, tor_only, wireguard_only ou tor_over_wireguard"
            ))),
        }
    }
}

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
}

impl From<OverlayError> for io::Error {
    fn from(err: OverlayError) -> Self {
        let kind = match &err {
            OverlayError::InvalidPolicy(_) | OverlayError::NonLoopbackSidecar { .. } => {
                io::ErrorKind::InvalidInput
            }
            OverlayError::ClearnetFallbackForbidden { .. }
            | OverlayError::ClearnetDialBlocked { .. } => io::ErrorKind::PermissionDenied,
            OverlayError::TorSidecarUnreachable { .. }
            | OverlayError::WireGuardInterfaceAbsent { .. }
            | OverlayError::WireGuardInterfaceDown { .. } => io::ErrorKind::ConnectionRefused,
        };
        io::Error::new(kind, err.to_string())
    }
}

/// Estado observado pela sonda [`OverlayProbe`] para o overlay de privacidade ativo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayHealth {
    /// Modo de privacidade avaliado.
    pub mode: PrivacyMode,
    /// `Some(true)` quando o sidecar Tor respondeu ao handshake SOCKS5; `None` se não exigido.
    pub tor_reachable: Option<bool>,
    /// `Some(true)` quando a interface WireGuard foi confirmada ativa; `None` se não exigida.
    pub wireguard_up: Option<bool>,
    /// `true` quando qualquer fallback clearnet está estritamente bloqueado (`I-06`).
    pub clearnet_blocked: bool,
}

impl OverlayHealth {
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
        }
    }

    /// Cria política `TorOnly` apontando para o proxy SOCKS5 em loopback do sidecar Tor.
    pub fn tor_only(tor_socks_addr: SocketAddr) -> Self {
        Self {
            mode: PrivacyMode::TorOnly,
            tor_socks_addr: Some(tor_socks_addr),
            wireguard_interface: None,
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
        }
    }

    /// Cria política `WireGuardOnly` exigindo a interface WireGuard especificada ativa.
    pub fn wireguard_only(interface: impl Into<String>) -> Self {
        Self {
            mode: PrivacyMode::WireGuardOnly,
            tor_socks_addr: None,
            wireguard_interface: Some(interface.into()),
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
        }
    }

    /// Cria política `TorOverWireGuard` exigindo interface WireGuard ativa e sidecar Tor saudável.
    pub fn tor_over_wireguard(tor_socks_addr: SocketAddr, interface: impl Into<String>) -> Self {
        Self {
            mode: PrivacyMode::TorOverWireGuard,
            tor_socks_addr: Some(tor_socks_addr),
            wireguard_interface: Some(interface.into()),
            probe_timeout: DEFAULT_OVERLAY_PROBE_TIMEOUT,
            allow_clearnet_fallback: false,
        }
    }

    /// Ajusta o timeout aplicado à sonda de saúde do sidecar.
    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    /// Valida invariantes estruturais e fail-closed (`I-06`, `P2P-AC13..AC15`) da política.
    pub fn validate(&self) -> Result<(), OverlayError> {
        if self.probe_timeout.is_zero() {
            return Err(OverlayError::InvalidPolicy(
                "probe_timeout deve ser maior que zero".to_string(),
            ));
        }

        if self.mode != PrivacyMode::Standard && self.allow_clearnet_fallback {
            return Err(OverlayError::ClearnetFallbackForbidden { mode: self.mode });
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
        }

        Ok(())
    }

    /// Avalia, em modo fail-closed, se a discagem para `target` é permitida dado `health`.
    pub fn ensure_dial_permitted(
        &self,
        target: &Multiaddr,
        health: &OverlayHealth,
    ) -> Result<(), OverlayError> {
        self.validate()?;
        if self.mode == PrivacyMode::Standard {
            return Ok(());
        }
        if !health.is_healthy() || health.mode != self.mode {
            return Err(OverlayError::ClearnetDialBlocked {
                mode: self.mode,
                target: target.to_string(),
                reason: "estado de saúde do overlay de privacidade indisponível ou divergente"
                    .to_string(),
            });
        }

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
        let mode = match std::env::var("OMNINODE_PRIVACY_MODE") {
            Ok(raw) => PrivacyMode::from_str(&raw)?,
            Err(std::env::VarError::NotPresent) => PrivacyMode::Standard,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(OverlayError::InvalidPolicy(
                    "OMNINODE_PRIVACY_MODE contém bytes UTF-8 inválidos".to_string(),
                ));
            }
        };

        let probe_timeout = match std::env::var("OMNINODE_OVERLAY_PROBE_TIMEOUT_MS") {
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

        let allow_clearnet_fallback = match std::env::var("OMNINODE_ALLOW_CLEARNET_FALLBACK") {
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
            let raw = match std::env::var("OMNINODE_TOR_SOCKS_ADDR") {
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
            let raw = match std::env::var("OMNINODE_WG_INTERFACE") {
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

        let policy = Self {
            mode,
            tor_socks_addr,
            wireguard_interface,
            probe_timeout,
            allow_clearnet_fallback,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Futuro retornado por [`OverlayProbe::probe`].
pub type ProbeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OverlayHealth, OverlayError>> + Send + 'a>>;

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

impl OverlayProbe for SidecarOverlayProbe {
    fn probe<'a>(&'a self, policy: &'a PrivacyOverlayPolicy) -> ProbeFuture<'a> {
        Box::pin(async move {
            policy.validate()?;

            if policy.mode == PrivacyMode::Standard {
                return Ok(OverlayHealth {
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

            Ok(OverlayHealth {
                mode: policy.mode,
                tor_reachable,
                wireguard_up,
                clearnet_blocked: true,
            })
        })
    }
}
