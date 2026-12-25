//! Cliente IPC fail-closed do `arkhe-runtime` para o serviço verificador isolado
//! (`arkhe-attestation-daemon`).
//!
//! Este cliente nunca tem acesso à chave privada Ed25519 do serviço verificador;
//! ele apenas submete artefatos imutáveis via Unix domain socket e recebe um pacote
//! [`SignedConstitutionalAttestation`] ou falha fechado em caso de indisponibilidade.

use std::path::{Path, PathBuf};

use arkhe_attestation_daemon::{
    send_ipc_command, AttestationIpcCommand, AttestationRequest, ThirdPartyAttestationHeader,
    WindowClosingAlert,
};
use arkhe_kernel::SignedConstitutionalAttestation;
use ed25519_dalek::VerifyingKey;
use thiserror::Error;

/// Resultado estruturado da requisição de atestação constitucional ao
/// `arkhe-attestation-daemon`, preservando o pacote assinado Ed25519 e o eventual
/// alerta `WINDOW_CLOSING` (`COMP-G4`) emitido em modo não-bloqueante.
#[derive(Debug, Clone)]
pub struct AttestationOutcome {
    /// Pacote constitucional assinado com Ed25519 pelo verificador isolado.
    pub attestation: SignedConstitutionalAttestation,
    /// Alerta `WINDOW_CLOSING` (`COMP-G4`) quando P&D crítico de governança de compute
    /// está atrasado frente à concentração de fabricação (`block_on_window_closing = false`).
    pub window_closing_alert: Option<WindowClosingAlert>,
}

/// Erros fail-closed de comunicação com o `arkhe-attestation-daemon`.
#[derive(Debug, Error)]
pub enum AttestationClientError {
    #[error("FAIL_CLOSED: serviço verificador de atestação indisponível: {0}")]
    Unavailable(String),
    #[error("FAIL_CLOSED: serviço verificador rejeitou a atestação: {0}")]
    Rejected(String),
    #[error("FAIL_CLOSED: chave pública Ed25519 inválida retornada pelo verificador: {0}")]
    InvalidPublicKey(String),
}

/// Cliente para requisitar atestações constitucionais assinadas fora do processo.
#[derive(Debug, Clone)]
pub struct AttestationClient {
    socket_path: PathBuf,
}

impl AttestationClient {
    /// Constrói um cliente apontando para o Unix domain socket do `arkhe-attestation-daemon`.
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    /// Obtém a chave pública Ed25519 do serviço verificador isolado (nunca a chave privada).
    pub async fn fetch_verifying_key(&self) -> Result<VerifyingKey, AttestationClientError> {
        let resp = send_ipc_command(&self.socket_path, &AttestationIpcCommand::GetPublicKey)
            .await
            .map_err(AttestationClientError::Unavailable)?;
        if !resp.ok {
            return Err(AttestationClientError::Rejected(resp.error.unwrap_or_else(
                || "falha ao obter chave pública do verificador".into(),
            )));
        }
        let hex_key = resp.verifying_key_hex.ok_or_else(|| {
            AttestationClientError::InvalidPublicKey("verifying_key_hex ausente".into())
        })?;
        let raw = hex::decode(hex_key.trim())
            .map_err(|e| AttestationClientError::InvalidPublicKey(e.to_string()))?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            AttestationClientError::InvalidPublicKey("chave pública deve ter 32 bytes".into())
        })?;
        VerifyingKey::from_bytes(&arr)
            .map_err(|e| AttestationClientError::InvalidPublicKey(e.to_string()))
    }

    /// Submete artefatos imutáveis ao serviço verificador isolado e retorna o resultado
    /// [`AttestationOutcome`] contendo o pacote [`SignedConstitutionalAttestation`] assinado
    /// com Ed25519 e o eventual alerta [`WindowClosingAlert`] (`COMP-G4`).
    ///
    /// Em caso de queda, timeout ou recusa do serviço, falha fechado sem fallback.
    pub async fn request_attestation(
        &self,
        request: AttestationRequest,
        third_party_header: ThirdPartyAttestationHeader,
    ) -> Result<AttestationOutcome, AttestationClientError> {
        let policy_version_digest = request.policy.policy_digest;
        let resp = send_ipc_command(
            &self.socket_path,
            &AttestationIpcCommand::Attest {
                request: Box::new(request),
                third_party_header: Some(third_party_header),
                policy_version_digest,
            },
        )
        .await
        .map_err(AttestationClientError::Unavailable)?;
        if !resp.ok {
            return Err(AttestationClientError::Rejected(
                resp.error
                    .unwrap_or_else(|| "serviço verificador recusou atestação".into()),
            ));
        }
        let attestation = resp.attestation.ok_or_else(|| {
            AttestationClientError::Unavailable(
                "resposta sem pacote SignedConstitutionalAttestation".into(),
            )
        })?;
        Ok(AttestationOutcome {
            attestation,
            window_closing_alert: resp.window_closing_alert,
        })
    }
}
