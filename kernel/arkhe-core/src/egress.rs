//! Política canônica de egresso HTTP fail-closed contra SSRF e DNS rebinding.
//!
//! Compartilhada entre `arkhe-ask`, `arkhe-custody` e demais consumidores do workspace
//! para garantir validação uniforme de IPs de saída e resolução DNS segura.

use std::net::{IpAddr, SocketAddr};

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
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(format!("IPv6 não roteável bloqueado por SSRF: {v6}"));
            }
            let seg0 = v6.segments()[0];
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
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout.min(timeout))
        .timeout(timeout)
        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(allow_loopback)))
        .build()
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
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
            "build_hardened_http_client(allow_loopback=false) deve bloquear localhost via SafeEgressResolver"
        );
        assert!(
            strict
                .get("http://metadata.google.internal/")
                .send()
                .await
                .is_err(),
            "build_hardened_http_client deve bloquear host de metadata via SafeEgressResolver"
        );

        let loopback_allowed =
            build_hardened_http_client(Duration::from_secs(2), Duration::from_secs(1), true)
                .unwrap();
        let resp = loopback_allowed
            .get(format!("http://{addr}/"))
            .send()
            .await
            .expect("build_hardened_http_client(allow_loopback=true) deve permitir loopback");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }
}
