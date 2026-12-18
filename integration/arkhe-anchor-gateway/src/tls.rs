//! Terminação TLS/mTLS nativa via `tokio-rustls` e `rustls` (`aws_lc_rs`).
//!
//! Valida certificados cliente X.509 com `WebPkiClientVerifier` e propaga apenas
//! a identidade verificada criptograficamente (`VerifiedClientIdentity`) como
//! extensão de requisição Axum — nunca a partir de cabeçalhos HTTP.

use crate::server::VerifiedClientIdentity;
use axum::body::Body;
use axum::Router;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::future::Future;
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Variável de ambiente para cadeia de certificados PEM do servidor (conteúdo PEM ou caminho).
pub const ENV_TLS_CERT_PEM: &str = "ARKHE_ANCHOR_TLS_CERT_PEM";
/// Variável de ambiente para chave privada PEM do servidor (conteúdo PEM ou caminho).
pub const ENV_TLS_KEY_PEM: &str = "ARKHE_ANCHOR_TLS_KEY_PEM";
/// Variável de ambiente para CA raiz PEM de verificação de certificados cliente mTLS.
pub const ENV_MTLS_CLIENT_CA_PEM: &str = "ARKHE_ANCHOR_MTLS_CLIENT_CA_PEM";
/// Variável de ambiente opcional para listener loopback exclusivo de sondas `/healthz` e `/readyz`.
pub const ENV_HEALTH_BIND: &str = "ARKHE_ANCHOR_HEALTH_BIND";

/// Erros fail-closed de configuração ou execução TLS/mTLS do gateway.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("FAIL_CLOSED: GATEWAY_TLS_CONFIG: {0}")]
    Config(String),
    #[error("FAIL_CLOSED: GATEWAY_TLS_IO: {0}")]
    Io(String),
    #[error("FAIL_CLOSED: GATEWAY_TLS_CERT: {0}")]
    Certificate(String),
    #[error("FAIL_CLOSED: GATEWAY_TLS_RUSTLS: {0}")]
    Rustls(String),
}

/// Configuração de terminação TLS/mTLS do `arkhe-anchor-gateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Cadeia de certificados do servidor em PEM inline ou caminho de arquivo.
    pub cert_pem: String,
    /// Chave privada do servidor em PEM inline ou caminho de arquivo.
    pub key_pem: String,
    /// CA(s) raiz para verificação de certificado cliente mTLS (PEM inline ou caminho).
    pub client_ca_pem: Option<String>,
    /// Quando `true`, exige certificado cliente válido no handshake TLS.
    /// Quando `false` com `client_ca_pem` definido, permite conexões sem certificado
    /// cliente (ex.: modo híbrido Bearer + mTLS), mas ainda rejeita certificados inválidos.
    pub require_client_cert: bool,
}

/// Resolve e valida (fail-closed) a configuração TLS/mTLS a partir das variáveis de ambiente.
pub fn resolve_tls_config_from_env(
    bearer_tokens: &[String],
    allowed_mtls_subjects: &[String],
) -> Result<Option<TlsConfig>, TlsError> {
    resolve_tls_config_from_lookup(bearer_tokens, allowed_mtls_subjects, |k| {
        std::env::var(k).ok()
    })
}

/// Resolve e valida (fail-closed) a configuração TLS/mTLS usando uma função de leitura customizada.
pub fn resolve_tls_config_from_lookup<F>(
    bearer_tokens: &[String],
    allowed_mtls_subjects: &[String],
    mut lookup: F,
) -> Result<Option<TlsConfig>, TlsError>
where
    F: FnMut(&str) -> Option<String>,
{
    let read_non_empty = |lookup: &mut F, key: &str| -> Option<String> {
        lookup(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let cert_pem = read_non_empty(&mut lookup, ENV_TLS_CERT_PEM);
    let key_pem = read_non_empty(&mut lookup, ENV_TLS_KEY_PEM);
    let client_ca_pem = read_non_empty(&mut lookup, ENV_MTLS_CLIENT_CA_PEM);

    if !allowed_mtls_subjects.is_empty() {
        let cert_pem = cert_pem.ok_or_else(|| {
            TlsError::Config(format!(
                "ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS exige {ENV_TLS_CERT_PEM} configurado"
            ))
        })?;
        let key_pem = key_pem.ok_or_else(|| {
            TlsError::Config(format!(
                "ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS exige {ENV_TLS_KEY_PEM} configurado"
            ))
        })?;
        let client_ca_pem = client_ca_pem.ok_or_else(|| {
            TlsError::Config(format!(
                "ARKHE_ANCHOR_GATEWAY_MTLS_SUBJECTS exige {ENV_MTLS_CLIENT_CA_PEM} configurado"
            ))
        })?;

        return Ok(Some(TlsConfig {
            cert_pem,
            key_pem,
            client_ca_pem: Some(client_ca_pem),
            require_client_cert: bearer_tokens.is_empty(),
        }));
    }

    match (cert_pem, key_pem, client_ca_pem) {
        (None, None, None) => Ok(None),
        (Some(cert_pem), Some(key_pem), client_ca_pem) => Ok(Some(TlsConfig {
            cert_pem,
            key_pem,
            client_ca_pem,
            require_client_cert: false,
        })),
        _ => Err(TlsError::Config(format!(
            "configuração TLS parcial inválida: forneça ambos {ENV_TLS_CERT_PEM} e {ENV_TLS_KEY_PEM}"
        ))),
    }
}

/// Valida o endereço opcional de sondas de saúde (`ARKHE_ANCHOR_HEALTH_BIND`), exigindo loopback.
pub fn validate_health_bind(raw: Option<&str>) -> Result<Option<SocketAddr>, TlsError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let addr: SocketAddr = value.parse().map_err(|err| {
        TlsError::Config(format!("{ENV_HEALTH_BIND} inválido ('{value}'): {err}"))
    })?;
    if !addr.ip().is_loopback() {
        return Err(TlsError::Config(format!(
            "{ENV_HEALTH_BIND} deve escutar exclusivamente em loopback (127.0.0.1 ou ::1), recebido '{addr}'"
        )));
    }
    Ok(Some(addr))
}

fn load_pem_bytes(value: &str, label: &str) -> Result<Vec<u8>, TlsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TlsError::Config(format!("{label} vazio")));
    }
    if trimmed.contains("-----BEGIN ") {
        Ok(trimmed.as_bytes().to_vec())
    } else {
        std::fs::read(trimmed)
            .map_err(|err| TlsError::Io(format!("falha ao ler {label} em '{trimmed}': {err}")))
    }
}

fn parse_certs(pem_bytes: &[u8], label: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut reader = BufReader::new(pem_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            TlsError::Certificate(format!("PEM de certificado inválido em {label}: {err}"))
        })?;
    if certs.is_empty() {
        return Err(TlsError::Certificate(format!(
            "nenhum certificado X.509 encontrado em {label}"
        )));
    }
    Ok(certs)
}

fn parse_private_key(pem_bytes: &[u8], label: &str) -> Result<PrivateKeyDer<'static>, TlsError> {
    let mut reader = BufReader::new(pem_bytes);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|err| {
            TlsError::Certificate(format!("chave privada PEM inválida em {label}: {err}"))
        })?
        .ok_or_else(|| {
            TlsError::Certificate(format!("nenhuma chave privada encontrada em {label}"))
        })
}

/// Constrói o `tokio_rustls::TlsAcceptor` com `rustls` (`aws_lc_rs`) e `WebPkiClientVerifier`.
pub fn build_tls_acceptor(config: &TlsConfig) -> Result<TlsAcceptor, TlsError> {
    let cert_bytes = load_pem_bytes(&config.cert_pem, ENV_TLS_CERT_PEM)?;
    let key_bytes = load_pem_bytes(&config.key_pem, ENV_TLS_KEY_PEM)?;
    let cert_chain = parse_certs(&cert_bytes, ENV_TLS_CERT_PEM)?;
    let private_key = parse_private_key(&key_bytes, ENV_TLS_KEY_PEM)?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::Rustls(format!("versões TLS inválidas: {err}")))?;

    let mut server_config = if let Some(ca_pem) = &config.client_ca_pem {
        let ca_bytes = load_pem_bytes(ca_pem, ENV_MTLS_CLIENT_CA_PEM)?;
        let ca_certs = parse_certs(&ca_bytes, ENV_MTLS_CLIENT_CA_PEM)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert).map_err(|err| {
                TlsError::Certificate(format!(
                    "CA cliente inválida em {ENV_MTLS_CLIENT_CA_PEM}: {err}"
                ))
            })?;
        }
        let verifier_builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
        let verifier = if config.require_client_cert {
            verifier_builder.build()
        } else {
            verifier_builder.allow_unauthenticated().build()
        }
        .map_err(|err| {
            TlsError::Rustls(format!("falha ao construir WebPkiClientVerifier: {err}"))
        })?;

        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| {
                TlsError::Rustls(format!("certificado/chave do servidor inválidos: {err}"))
            })?
    } else {
        if config.require_client_cert {
            return Err(TlsError::Config(format!(
                "require_client_cert exige {ENV_MTLS_CLIENT_CA_PEM} configurado"
            )));
        }
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| {
                TlsError::Rustls(format!("certificado/chave do servidor inválidos: {err}"))
            })?
    };

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Extrai o Distinguished Name (DN) verificado do certificado cliente X.509 DER.
pub fn extract_verified_client_identity(
    cert_der: &[u8],
) -> Result<VerifiedClientIdentity, TlsError> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|err| {
        TlsError::Certificate(format!(
            "falha ao decodificar certificado cliente X.509: {err}"
        ))
    })?;
    let subject = cert.subject().to_string();
    if subject.trim().is_empty() {
        return Err(TlsError::Certificate(
            "certificado cliente X.509 possui Subject DN vazio".into(),
        ));
    }
    Ok(VerifiedClientIdentity::from_verified_subject(subject))
}

/// Serve o roteador Axum sobre TLS/mTLS nativo com injeção de `VerifiedClientIdentity`
/// e desligamento gracioso das conexões em voo.
pub async fn serve_tls<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let graceful = Arc::new(GracefulShutdown::new());
    tokio::pin!(shutdown);

    loop {
        let (tcp_stream, peer_addr) = tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        tracing::warn!("erro ao aceitar conexão TCP: {err}");
                        continue;
                    }
                }
            }
        };

        let acceptor = acceptor.clone();
        let app = app.clone();
        let graceful = Arc::clone(&graceful);

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp_stream).await {
                Ok(stream) => stream,
                Err(err) => {
                    tracing::warn!("handshake TLS rejeitado de {peer_addr}: {err}");
                    return;
                }
            };

            let peer_identity = match tls_stream.get_ref().1.peer_certificates() {
                Some([leaf, ..]) => match extract_verified_client_identity(leaf.as_ref()) {
                    Ok(identity) => Some(identity),
                    Err(err) => {
                        tracing::warn!(
                            "certificado cliente rejeitado após handshake de {peer_addr}: {err}"
                        );
                        return;
                    }
                },
                _ => None,
            };

            let io = TokioIo::new(tls_stream);
            let service = service_fn(move |req: Request<Incoming>| {
                let router = app.clone();
                let identity = peer_identity.clone();
                async move {
                    let mut axum_req = req.map(Body::new);
                    if let Some(id) = identity {
                        axum_req.extensions_mut().insert(id);
                    }
                    router.oneshot(axum_req).await
                }
            });

            let builder = AutoBuilder::new(TokioExecutor::new());
            let conn = builder.serve_connection(io, service);
            let fut = graceful.watch(conn.into_owned());
            if let Err(err) = fut.await {
                tracing::debug!("conexão HTTPS encerrada ({peer_addr}): {err}");
            }
        });
    }

    match Arc::try_unwrap(graceful) {
        Ok(g) => g.shutdown().await,
        Err(arc) => {
            // Aguarda brevemente tarefas em andamento caso ainda existam referências.
            drop(arc);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn resolve_tls_config_fails_closed_when_mtls_subjects_set_without_client_ca() {
        let env_map = HashMap::from([
            (ENV_TLS_CERT_PEM, "-----BEGIN CERTIFICATE-----\n..."),
            (ENV_TLS_KEY_PEM, "-----BEGIN PRIVATE KEY-----\n..."),
        ]);
        let err = resolve_tls_config_from_lookup(&[], &["CN=arkhe-test-client".to_string()], |k| {
            env_map.get(k).map(|v| (*v).to_string())
        })
        .unwrap_err();
        assert!(err.to_string().contains(ENV_MTLS_CLIENT_CA_PEM));
    }

    #[test]
    fn resolve_tls_config_allows_bearer_only_without_tls_env() {
        let cfg = resolve_tls_config_from_lookup(&["token-1".to_string()], &[], |_| None)
            .expect("bearer-only sem TLS deve ser permitido");
        assert!(cfg.is_none());
    }

    #[test]
    fn resolve_tls_config_requires_client_cert_only_when_no_bearer_tokens() {
        let env_map = HashMap::from([
            (ENV_TLS_CERT_PEM, "cert"),
            (ENV_TLS_KEY_PEM, "key"),
            (ENV_MTLS_CLIENT_CA_PEM, "ca"),
        ]);
        let mtls_only =
            resolve_tls_config_from_lookup(&[], &["CN=arkhe-test-client".to_string()], |k| {
                env_map.get(k).map(|v| (*v).to_string())
            })
            .unwrap()
            .unwrap();
        assert!(mtls_only.require_client_cert);

        let hybrid = resolve_tls_config_from_lookup(
            &["bearer-1".to_string()],
            &["CN=arkhe-test-client".to_string()],
            |k| env_map.get(k).map(|v| (*v).to_string()),
        )
        .unwrap()
        .unwrap();
        assert!(!hybrid.require_client_cert);
    }

    #[test]
    fn validate_health_bind_rejects_non_loopback() {
        assert!(validate_health_bind(Some("127.0.0.1:8089")).is_ok());
        assert!(validate_health_bind(Some("[::1]:8089")).is_ok());
        assert!(validate_health_bind(Some("0.0.0.0:8089")).is_err());
        assert!(validate_health_bind(None).unwrap().is_none());
    }
}
