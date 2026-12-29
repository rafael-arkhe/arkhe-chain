//! Política canônica de egresso HTTP fail-closed contra SSRF e DNS rebinding.
//!
//! Compartilhada entre `arkhe-ask`, `arkhe-custody` e demais consumidores do workspace
//! para garantir validação uniforme de IPs de saída e resolução DNS segura.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Política canônica de validação de URLs de egresso HTTP/HTTPS anti-SSRF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressUrlPolicy {
    /// Permite esquema `http://` em texto claro para hosts de loopback explícitos.
    pub allow_loopback_http: bool,
    /// Permite apenas hosts de loopback (rejeita hosts públicos e privados).
    pub loopback_only: bool,
    /// Permite query string (`?`) e fragmento (`#`) na URL base.
    pub allow_query_and_fragment: bool,
}

impl EgressUrlPolicy {
    /// Política estrita para sidecars locais em loopback (`http://` somente loopback, sem query/fragmento).
    pub const LOOPBACK_SIDECAR: Self = Self {
        allow_loopback_http: true,
        loopback_only: true,
        allow_query_and_fragment: false,
    };

    /// Política para endpoints HTTPS públicos ou loopback HTTP local (ex.: cross-encoder / remote signer).
    pub const HTTPS_OR_LOOPBACK_HTTP: Self = Self {
        allow_loopback_http: true,
        loopback_only: false,
        allow_query_and_fragment: true,
    };

    /// Política estrita somente HTTPS sem query ou fragmento (ex.: endpoint base AWS KMS).
    pub const STRICT_HTTPS_NO_QUERY: Self = Self {
        allow_loopback_http: false,
        loopback_only: false,
        allow_query_and_fragment: false,
    };
}

/// Erros fail-closed de validação de endpoint HTTP/RPC contra SSRF.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error("endpoint HTTP/RPC vazio ou contendo caracteres de controle inválidos")]
    EmptyOrControlChars,
    #[error("URL de endpoint HTTP/RPC inválida: {0}")]
    InvalidUrl(String),
    #[error("URL de endpoint HTTP/RPC não pode conter credenciais (userinfo)")]
    UserInfoForbidden,
    #[error("esquema de URL não permitido para egresso HTTP/RPC: {0}")]
    UnsupportedScheme(String),
    #[error("URL de endpoint HTTP/RPC sem host válido")]
    MissingHost,
    #[error("host de metadata bloqueado por política anti-SSRF: {0}")]
    ForbiddenMetadataHost(String),
    #[error("host loopback bloqueado em modo estrito por política anti-SSRF: {0}")]
    ForbiddenLoopbackHost(String),
    #[error("{0}")]
    ForbiddenIp(String),
    #[error("HTTP em texto claro só é permitido para loopback explícito: {0}")]
    CleartextNonLoopback(String),
    #[error("falha na resolução DNS de egresso: {0}")]
    DnsResolution(String),
    #[error("falha na conexão TCP de egresso: {0}")]
    TcpConnect(String),
}

/// Retorna `true` se o hostname normalizado (minúsculo, sem ponto final) corresponde
/// a um endpoint conhecido de metadata de nuvem.
pub fn is_metadata_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
    )
}

/// Retorna `true` se o endereço IP é loopback (incluindo IPv4 mapeado em IPv6 `::ffff:127.0.0.0/104`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// Valida um endereço IP de saída contra SSRF (fail-closed).
///
/// Rejeita sempre (mesmo quando `allow_loopback == true`):
/// - endereços não especificados (`0.0.0.0`, `::`), broadcast e multicast;
/// - endereços link-local e metadata de nuvem (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`);
/// - redes privadas RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`),
///   faixas reservadas (`240.0.0.0/4`) e IPv6 ULA (`fc00::/7`);
/// - equivalentes IPv4 mapeados em IPv6 (`::ffff:...`).
///
/// Quando `allow_loopback == false` (modo estrito/produção), também rejeita loopback
/// (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`).
pub fn validate_outbound_ip(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return Err(format!("IP não roteável bloqueado por SSRF: {v4}"));
            }
            if v4.is_link_local() {
                return Err(format!("IP link-local/metadata bloqueado por SSRF: {v4}"));
            }
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            let is_reserved = octets[0] >= 240;
            if v4.is_private() || is_cgnat || is_reserved {
                return Err(format!("IP privado/RFC1918 bloqueado por SSRF: {v4}"));
            }
            if !allow_loopback && v4.is_loopback() {
                return Err(format!("IP loopback bloqueado em produção por SSRF: {v4}"));
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_outbound_ip(IpAddr::V4(mapped), allow_loopback);
            }
            let segs = v6.segments();
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
                && (segs[6] != 0 || segs[7] > 1);
            if is_v4_compatible {
                let compat_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return validate_outbound_ip(IpAddr::V4(compat_v4), allow_loopback);
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(format!("IPv6 não roteável bloqueado por SSRF: {v6}"));
            }
            let seg0 = segs[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_aws_ec2_metadata = v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if is_link_local || is_aws_ec2_metadata {
                return Err(format!("IPv6 link-local/metadata bloqueado por SSRF: {v6}"));
            }
            if is_ula {
                return Err(format!("IPv6 privado (ULA) bloqueado por SSRF: {v6}"));
            }
            if !allow_loopback && v6.is_loopback() {
                return Err(format!(
                    "IPv6 loopback bloqueado em produção por SSRF: {v6}"
                ));
            }
        }
    }
    Ok(())
}

/// Resolvedor DNS fail-closed canônico para egresso HTTP no workspace `arkhe-chain`.
///
/// Rejeita IPs privados, loopback (quando `allow_loopback == false`), link-local e
/// endereços de metadata no momento da resolução DNS, mitigando ataques de DNS rebinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeEgressResolver {
    allow_loopback: bool,
}

impl SafeEgressResolver {
    /// Cria um resolvedor DNS de egresso seguro.
    pub const fn new(allow_loopback: bool) -> Self {
        Self { allow_loopback }
    }

    /// Indica se endereços de loopback locais são permitidos (apenas dev/teste).
    pub const fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Valida todos os `SocketAddr` retornados por resolução DNS (fail-closed).
    ///
    /// Rejeita a resposta inteira se a lista estiver vazia ou se qualquer endereço
    /// violar a política de saída.
    pub fn validate_addrs(&self, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
        if addrs.is_empty() {
            return Err("resolução DNS não retornou endereços válidos".into());
        }
        for addr in &addrs {
            validate_outbound_ip(addr.ip(), self.allow_loopback)?;
        }
        Ok(addrs)
    }
}

#[cfg(feature = "egress")]
impl reqwest::dns::Resolve for SafeEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
            if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("host de metadata bloqueado na resolução DNS: {host_lower}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !resolver.allow_loopback
                && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
            {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("host loopback bloqueado na resolução DNS: {host_lower}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
            let resolved: Vec<SocketAddr> = if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect()
            };

            let validated = resolver.validate_addrs(resolved).map_err(|msg| {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    msg,
                )) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let addrs: reqwest::dns::Addrs = Box::new(validated.into_iter());
            Ok(addrs)
        })
    }
}

/// Valida um endpoint HTTP/RPC de saída com política fail-closed anti-SSRF.
///
/// Rejeita sempre:
/// - strings vazias ou com caracteres de controle ASCII (`\r`, `\n`, `\0`, etc.);
/// - URLs malformadas ou com credenciais `userinfo` (`user:pass@`);
/// - esquemas diferentes de `https` e `http` (sendo `http` permitido apenas em loopback
///   quando `allow_loopback == true`);
/// - hostnames conhecidos de metadata de nuvem ([`is_metadata_hostname`]);
/// - endereços IP literais bloqueados por [`validate_outbound_ip`] (RFC1918, CGNAT, ULA,
///   link-local, IMDS IPv6 `fd00:ec2::254`, não roteáveis e loopback quando `!allow_loopback`).
#[cfg(feature = "egress")]
pub fn validate_rpc_or_http_endpoint(
    raw: &str,
    allow_loopback: bool,
) -> Result<reqwest::Url, EgressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EgressError::EmptyOrControlChars);
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|err| EgressError::InvalidUrl(err.to_string()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(EgressError::UserInfoForbidden);
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(EgressError::UnsupportedScheme(scheme.to_string()));
    }
    let host = parsed.host_str().ok_or(EgressError::MissingHost)?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(EgressError::MissingHost);
    }
    if is_metadata_hostname(&host_lower) {
        return Err(EgressError::ForbiddenMetadataHost(host_lower));
    }
    let is_localhost = host_lower == "localhost" || host_lower.ends_with(".localhost");
    if !allow_loopback && is_localhost {
        return Err(EgressError::ForbiddenLoopbackHost(host_lower));
    }

    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    let parsed_ip = ip_candidate.parse::<IpAddr>().ok();
    if let Some(ip) = parsed_ip {
        validate_outbound_ip(ip, allow_loopback).map_err(EgressError::ForbiddenIp)?;
    }

    let is_loopback = is_localhost || parsed_ip.is_some_and(is_loopback_ip);
    if scheme == "http" && (!allow_loopback || !is_loopback) {
        return Err(EgressError::CleartextNonLoopback(host_lower));
    }

    Ok(parsed)
}

/// Resolve `host:port` com política fail-closed anti-SSRF/DNS rebinding via [`SafeEgressResolver`]
/// e [`validate_outbound_ip`], conectando-se diretamente a um dos `SocketAddr` validados.
#[cfg(feature = "egress")]
pub async fn connect_validated_tcp(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<tokio::net::TcpStream, EgressError> {
    if host.is_empty() || host.trim() != host || host.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EgressError::EmptyOrControlChars);
    }
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(EgressError::MissingHost);
    }
    if is_metadata_hostname(&host_lower) {
        return Err(EgressError::ForbiddenMetadataHost(host_lower));
    }
    if !allow_loopback && (host_lower == "localhost" || host_lower.ends_with(".localhost")) {
        return Err(EgressError::ForbiddenLoopbackHost(host_lower));
    }

    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    let resolved: Vec<SocketAddr> = if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| EgressError::DnsResolution(err.to_string()))?
            .collect()
    };

    let validated = SafeEgressResolver::new(allow_loopback)
        .validate_addrs(resolved)
        .map_err(EgressError::ForbiddenIp)?;

    let mut last_err: Option<std::io::Error> = None;
    for addr in validated {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }

    Err(EgressError::TcpConnect(
        last_err
            .map(|err| err.to_string())
            .unwrap_or_else(|| "nenhum endereço validado disponível".into()),
    ))
}

/// Retorna um [`reqwest::ClientBuilder`] endurecido canônico do workspace `arkhe-chain`.
///
/// Aplica sempre:
/// - `reqwest::redirect::Policy::none()` (impede redirecionamentos para redes internas/metadata);
/// - `.no_proxy()` (impede desvio por variáveis `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`);
/// - `connect_timeout` limitado a `timeout`;
/// - `timeout` total explícito;
/// - [`SafeEgressResolver`] via `.dns_resolver(...)` para mitigação fail-closed de SSRF e DNS rebinding.
#[cfg(feature = "egress")]
pub fn hardened_http_client_builder(
    timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    allow_loopback: bool,
) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(connect_timeout.min(timeout))
        .timeout(timeout)
        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(allow_loopback)))
}

/// Retorna um [`reqwest::blocking::ClientBuilder`] endurecido canônico do workspace `arkhe-chain`.
///
/// Aplica sempre:
/// - `reqwest::redirect::Policy::none()` (impede redirecionamentos para redes internas/metadata);
/// - `.no_proxy()` (impede desvio por variáveis `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`);
/// - `connect_timeout` limitado a `timeout`;
/// - `timeout` total explícito;
/// - [`SafeEgressResolver`] via `.dns_resolver(...)` para mitigação fail-closed de SSRF e DNS rebinding.
#[cfg(feature = "egress-blocking")]
pub fn hardened_blocking_http_client_builder(
    timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    allow_loopback: bool,
) -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(connect_timeout.min(timeout))
        .timeout(timeout)
        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(allow_loopback)))
}

/// Constrói o `reqwest::blocking::Client` endurecido canônico do workspace `arkhe-chain`.
#[cfg(feature = "egress-blocking")]
pub fn build_hardened_blocking_http_client(
    timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    allow_loopback: bool,
) -> Result<reqwest::blocking::Client, reqwest::Error> {
    hardened_blocking_http_client_builder(timeout, connect_timeout, allow_loopback).build()
}

/// Constrói o `reqwest::Client` endurecido canônico do workspace `arkhe-chain`.
///
/// Aplica sempre:
/// - `reqwest::redirect::Policy::none()` (impede redirecionamentos para redes internas/metadata);
/// - `connect_timeout` limitado a `timeout`;
/// - `timeout` total explícito;
/// - [`SafeEgressResolver`] via `.dns_resolver(...)` para mitigação fail-closed de SSRF e DNS rebinding.
#[cfg(feature = "egress")]
pub fn build_hardened_http_client(
    timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    allow_loopback: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    build_hardened_http_client_with_root_ca(timeout, connect_timeout, allow_loopback, None)
}

/// Variante de [`build_hardened_http_client`] que permite registrar um certificado raiz
/// TLS adicional (PEM/DER), preservando integralmente todos os controles anti-SSRF.
#[cfg(feature = "egress")]
pub fn build_hardened_http_client_with_root_ca(
    timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    allow_loopback: bool,
    root_ca: Option<reqwest::Certificate>,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = hardened_http_client_builder(timeout, connect_timeout, allow_loopback);
    if let Some(cert) = root_ca {
        builder = builder.add_root_certificate(cert);
    }
    builder.build()
}

#[cfg(feature = "egress-ureq")]
impl ureq::unversioned::resolver::Resolver for SafeEgressResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let authority = uri.authority().ok_or_else(|| {
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "URI sem authority válida na resolução DNS",
            ))
        })?;
        if authority.as_str().contains('@') {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "credenciais (userinfo) bloqueadas na resolução DNS",
            )));
        }
        let host_lower = authority.host().trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("host de metadata bloqueado na resolução DNS: {host_lower}"),
            )));
        }
        if !self.allow_loopback && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
        {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("host loopback bloqueado na resolução DNS: {host_lower}"),
            )));
        }

        let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
            validate_outbound_ip(ip, self.allow_loopback).map_err(|msg| {
                ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    msg,
                ))
            })?;
        }

        let resolved = ureq::unversioned::resolver::DefaultResolver::default()
            .resolve(uri, config, timeout)?;
        let validated = self
            .validate_addrs(resolved.into_iter().copied().collect())
            .map_err(|msg| {
                ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    msg,
                ))
            })?;
        let mut out = self.empty();
        for addr in validated {
            out.push(addr);
        }
        Ok(out)
    }
}

/// Valida uma URL HTTP/HTTPS para clientes `ureq` com a mesma política fail-closed anti-SSRF
/// de [`validate_rpc_or_http_endpoint`].
#[cfg(feature = "egress-ureq")]
pub fn validate_ureq_endpoint(
    raw: &str,
    allow_loopback: bool,
) -> Result<ureq::http::Uri, EgressError> {
    if raw.is_empty() || raw.trim() != raw || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EgressError::EmptyOrControlChars);
    }
    let uri = raw
        .parse::<ureq::http::Uri>()
        .map_err(|err| EgressError::InvalidUrl(err.to_string()))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| EgressError::UnsupportedScheme(String::new()))?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(EgressError::UnsupportedScheme(scheme.to_string()));
    }
    let authority = uri.authority().ok_or(EgressError::MissingHost)?;
    if authority.as_str().contains('@') {
        return Err(EgressError::UserInfoForbidden);
    }
    let host_lower = authority.host().trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(EgressError::MissingHost);
    }
    if is_metadata_hostname(&host_lower) {
        return Err(EgressError::ForbiddenMetadataHost(host_lower));
    }
    let is_localhost = host_lower == "localhost" || host_lower.ends_with(".localhost");
    if !allow_loopback && is_localhost {
        return Err(EgressError::ForbiddenLoopbackHost(host_lower));
    }
    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    let parsed_ip = ip_candidate.parse::<IpAddr>().ok();
    if let Some(ip) = parsed_ip {
        validate_outbound_ip(ip, allow_loopback).map_err(EgressError::ForbiddenIp)?;
    }
    let is_loopback = is_localhost || parsed_ip.is_some_and(is_loopback_ip);
    if scheme.eq_ignore_ascii_case("http") && (!allow_loopback || !is_loopback) {
        return Err(EgressError::CleartextNonLoopback(host_lower));
    }
    Ok(uri)
}

/// Constrói um [`ureq::Agent`] acoplado ao [`SafeEgressResolver`] canônico do workspace.
#[cfg(feature = "egress-ureq")]
pub fn build_hardened_ureq_agent(
    config: ureq::config::Config,
    allow_loopback: bool,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        SafeEgressResolver::new(allow_loopback),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_outbound_ip_blocks_private_metadata_and_loopback() {
        for always_blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "240.0.0.1",
            "224.0.0.1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = always_blocked.parse().unwrap();
            assert!(
                validate_outbound_ip(ip, false).is_err(),
                "modo estrito deve rejeitar {always_blocked}"
            );
            assert!(
                validate_outbound_ip(ip, true).is_err(),
                "mesmo com allow_loopback=true deve rejeitar {always_blocked}"
            );
        }

        for loopback in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            assert!(
                validate_outbound_ip(ip, false).is_err(),
                "modo estrito deve rejeitar loopback {loopback}"
            );
            assert!(
                validate_outbound_ip(ip, true).is_ok(),
                "modo dev/teste deve permitir loopback {loopback}"
            );
        }

        assert!(validate_outbound_ip("93.184.216.34".parse().unwrap(), false).is_ok());
    }

    #[test]
    fn safe_egress_resolver_rejects_empty_and_mixed_rebinding_lists() {
        let resolver = SafeEgressResolver::new(false);
        assert!(resolver.validate_addrs(vec![]).is_err());
        assert!(resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "169.254.169.254:80".parse().unwrap(),
            ])
            .is_err());
        assert!(resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "10.0.0.1:80".parse().unwrap(),
            ])
            .is_err());
        assert!(resolver
            .validate_addrs(vec!["93.184.216.34:443".parse().unwrap()])
            .is_ok());
    }

    #[cfg(feature = "egress")]
    #[tokio::test]
    async fn build_hardened_http_client_enforces_loopback_policy_and_blocks_metadata() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }
        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let keys = [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ];
                let saved = keys
                    .iter()
                    .map(|&k| (k, std::env::var(k).ok()))
                    .collect::<Vec<_>>();
                for &k in &keys {
                    std::env::set_var(k, proxy_url);
                }
                Self { saved }
            }
        }
        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_bg = Arc::clone(&proxy_hits);
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = proxy_listener.accept().await {
                proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy",
                    )
                    .await;
            }
        });
        let _proxy_env = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        let strict =
            build_hardened_http_client(Duration::from_secs(2), Duration::from_secs(1), false)
                .unwrap();
        assert!(
            strict
                .get(format!("http://localhost:{}/", addr.port()))
                .send()
                .await
                .is_err(),
            "build_hardened_http_client(allow_loopback=false) deve bloquear localhost via SafeEgressResolver mesmo com HTTP_PROXY"
        );
        assert!(
            strict
                .get("http://metadata.google.internal/")
                .send()
                .await
                .is_err(),
            "build_hardened_http_client deve bloquear host de metadata via SafeEgressResolver mesmo com HTTP_PROXY/HTTPS_PROXY"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HTTP_PROXY/HTTPS_PROXY não deve desviar requisições do SafeEgressResolver"
        );

        let loopback_allowed =
            build_hardened_http_client(Duration::from_secs(2), Duration::from_secs(1), true)
                .unwrap();
        let resp = loopback_allowed
            .get(format!("http://{addr}/"))
            .send()
            .await
            .expect(
                "build_hardened_http_client(allow_loopback=true) deve permitir loopback direto",
            );
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.text().await.unwrap(),
            "ok",
            "requisição em loopback deve ir ao destino direto e não ao proxy"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "nenhuma requisição deve ser desviada para HTTP_PROXY/HTTPS_PROXY"
        );
        proxy_task.abort();
    }

    #[cfg(feature = "egress")]
    #[test]
    fn validate_rpc_or_http_endpoint_enforces_scheme_userinfo_ssrf_and_loopback() {
        for ok_https in [
            "https://rpc.example.com",
            "https://rpc.example.com:8545/v1",
            "https://93.184.216.34/rpc",
        ] {
            assert!(
                validate_rpc_or_http_endpoint(ok_https, false).is_ok(),
                "HTTPS público deve ser aceito em modo estrito: {ok_https}"
            );
            assert!(
                validate_rpc_or_http_endpoint(ok_https, true).is_ok(),
                "HTTPS público deve ser aceito com loopback habilitado: {ok_https}"
            );
        }

        for always_blocked in [
            "",
            "   ",
            "ftp://rpc.example.com",
            "ftp://127.0.0.1:8545",
            "http://rpc.example.com",
            "https://user:pass@rpc.example.com",
            "http://user:pass@127.0.0.1:8545",
            "http://127.0.0.1:8545/path\r\nX-Injected: 1",
            "http://10.0.0.1:8545",
            "https://10.0.0.1",
            "https://172.16.0.1/rpc",
            "https://192.168.1.1/rpc",
            "https://100.64.0.1",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://[fe80::1]:8545",
            "https://[fe80::1]/rpc",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://[::ffff:169.254.169.254]/rpc",
            "https://[::ffff:10.0.0.1]:8545",
            "https://[::169.254.169.254]/rpc",
            "https://0.0.0.0/rpc",
            "https://[::]/rpc",
            "https://metadata.google.internal/rpc",
            "https://metadata.aws.internal/rpc",
        ] {
            assert!(
                validate_rpc_or_http_endpoint(always_blocked, false).is_err(),
                "modo estrito deve rejeitar {always_blocked}"
            );
            assert!(
                validate_rpc_or_http_endpoint(always_blocked, true).is_err(),
                "mesmo com allow_loopback=true deve rejeitar {always_blocked}"
            );
        }

        for loopback in [
            "http://127.0.0.1:8545",
            "http://localhost:8545/rpc",
            "http://sub.localhost:8545/rpc",
            "http://[::1]:8545",
            "https://127.0.0.1:8545",
            "https://localhost:8545",
        ] {
            assert!(
                validate_rpc_or_http_endpoint(loopback, false).is_err(),
                "modo estrito deve rejeitar loopback {loopback}"
            );
            assert!(
                validate_rpc_or_http_endpoint(loopback, true).is_ok(),
                "allow_loopback=true deve aceitar loopback {loopback}"
            );
        }
    }

    #[cfg(feature = "egress")]
    #[tokio::test]
    async fn connect_validated_tcp_rejects_loopback_imds_private_and_accepts_allowed_loopback() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        assert!(
            matches!(
                connect_validated_tcp("127.0.0.1", addr.port(), false).await,
                Err(EgressError::ForbiddenIp(_))
            ),
            "connect_validated_tcp deve rejeitar 127.0.0.1 quando allow_loopback=false"
        );
        assert!(
            matches!(
                connect_validated_tcp("localhost", addr.port(), false).await,
                Err(EgressError::ForbiddenLoopbackHost(_))
            ),
            "connect_validated_tcp deve rejeitar localhost quando allow_loopback=false"
        );

        for always_blocked in ["169.254.169.254", "10.0.0.1", "::ffff:169.254.169.254"] {
            assert!(
                matches!(
                    connect_validated_tcp(always_blocked, 80, false).await,
                    Err(EgressError::ForbiddenIp(_))
                ),
                "connect_validated_tcp(allow_loopback=false) deve rejeitar {always_blocked}"
            );
            assert!(
                matches!(
                    connect_validated_tcp(always_blocked, 80, true).await,
                    Err(EgressError::ForbiddenIp(_))
                ),
                "connect_validated_tcp(allow_loopback=true) ainda deve rejeitar {always_blocked}"
            );
        }

        assert!(
            matches!(
                connect_validated_tcp("metadata.google.internal", 80, true).await,
                Err(EgressError::ForbiddenMetadataHost(_))
            ),
            "connect_validated_tcp deve rejeitar host de metadata mesmo com allow_loopback=true"
        );

        let stream = connect_validated_tcp("127.0.0.1", addr.port(), true)
            .await
            .expect("connect_validated_tcp deve conectar em 127.0.0.1 quando allow_loopback=true");
        assert_eq!(stream.peer_addr().unwrap(), addr);
    }
}
