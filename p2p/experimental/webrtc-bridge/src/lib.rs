//! Sidecar experimental isolado de ponte WebRTC (`libp2p-webrtc 0.9.0-alpha`) para o `omninode`.
//!
//! **AVISO NORMATIVO (`NOT_PRODUCTION_QUALIFIED`):** este pacote permanece explicitamente excluído
//! do workspace Cargo raiz (`[workspace.exclude]` em `Cargo.toml`) até a correção upstream da
//! cadeia transitiva `libp2p-webrtc -> webrtc -> webrtc-dtls -> p256/p384 -> crypto-bigint 0.5.5`
//! (`RUSTSEC-2026-0387`). Não deve ser habilitado em produção.

use std::io;

use libp2p_core::muxing::StreamMuxerBox;
use libp2p_core::transport::Boxed;
use libp2p_core::Transport;
use libp2p_identity::{Keypair, PeerId};
use libp2p_webrtc as webrtc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Etiqueta normativa obrigatória indicando que a ponte WebRTC não está qualificada para produção.
pub const QUALIFICATION_STATUS: &str = "NOT_PRODUCTION_QUALIFIED";

/// Aviso de segurança upstream que mantém este crate isolado fora do `Cargo.lock` raiz.
pub const BLOCKING_ADVISORY: &str = "RUSTSEC-2026-0387";

/// Variável de ambiente exigida para autorizar execução explícita em ambiente experimental.
pub const EXPERIMENTAL_OPT_IN_ENV: &str = "ARKHE_ALLOW_EXPERIMENTAL_WEBRTC_BRIDGE";

/// Erros fail-closed da ponte experimental WebRTC.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ExperimentalWebRtcBridgeError {
    #[error(
        "ponte WebRTC experimental recusada em modo fail-closed ({qualification}; {advisory}): \
         defina {opt_in_env}=1 apenas em ambiente de laboratório não-produtivo"
    )]
    NotProductionQualified {
        qualification: &'static str,
        advisory: &'static str,
        opt_in_env: &'static str,
    },

    #[error("endpoint IPC da ponte WebRTC inválido ou vazio")]
    InvalidIpcEndpoint,
}

/// Configuração de inicialização do sidecar experimental de ponte WebRTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalWebRtcBridgeConfig {
    /// Endereço IPC local compartilhado com `omninode-service`.
    pub ipc_endpoint: String,
    /// Confirmação explícita de uso não-produtivo (`NOT_PRODUCTION_QUALIFIED`).
    pub allow_not_production_qualified: bool,
}

impl ExperimentalWebRtcBridgeConfig {
    /// Valida a configuração em modo fail-closed, bloqueando execução sem opt-in explícito.
    pub fn validate(&self) -> Result<(), ExperimentalWebRtcBridgeError> {
        if !self.allow_not_production_qualified {
            return Err(ExperimentalWebRtcBridgeError::NotProductionQualified {
                qualification: QUALIFICATION_STATUS,
                advisory: BLOCKING_ADVISORY,
                opt_in_env: EXPERIMENTAL_OPT_IN_ENV,
            });
        }
        if self.ipc_endpoint.trim().is_empty() {
            return Err(ExperimentalWebRtcBridgeError::InvalidIpcEndpoint);
        }
        Ok(())
    }
}

/// Constrói o transporte `libp2p-webrtc` isolado para testes laboratoriais do sidecar.
///
/// Requer `config.validate()` em modo fail-closed antes de instanciar o transporte `webrtc-dtls`.
pub fn build_experimental_webrtc_transport(
    identity: &Keypair,
    config: &ExperimentalWebRtcBridgeConfig,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, io::Error> {
    config
        .validate()
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let webrtc_cert = webrtc::tokio::Certificate::generate(&mut rand::thread_rng())
        .map_err(|err| io::Error::other(format!("falha ao gerar certificado WebRTC: {err}")))?;
    let webrtc_transport = webrtc::tokio::Transport::new(identity.clone(), webrtc_cert)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed();

    Ok(webrtc_transport)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_execution_without_explicit_not_production_qualified_opt_in() {
        let identity = Keypair::generate_ed25519();
        let cfg = ExperimentalWebRtcBridgeConfig {
            ipc_endpoint: "unix:///tmp/arkhe-webrtc-bridge.sock".to_string(),
            allow_not_production_qualified: false,
        };
        assert_eq!(QUALIFICATION_STATUS, "NOT_PRODUCTION_QUALIFIED");
        assert_eq!(BLOCKING_ADVISORY, "RUSTSEC-2026-0387");
        let err = build_experimental_webrtc_transport(&identity, &cfg)
            .err()
            .expect("deve falhar fechado sem opt-in explícito");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("NOT_PRODUCTION_QUALIFIED"));
    }

    #[test]
    fn builds_isolated_webrtc_transport_when_explicitly_opted_in() {
        let identity = Keypair::generate_ed25519();
        let cfg = ExperimentalWebRtcBridgeConfig {
            ipc_endpoint: "unix:///tmp/arkhe-webrtc-bridge.sock".to_string(),
            allow_not_production_qualified: true,
        };
        let transport = build_experimental_webrtc_transport(&identity, &cfg);
        assert!(
            transport.is_ok(),
            "transporte WebRTC isolado deve inicializar com opt-in experimental explícito"
        );
    }
}
