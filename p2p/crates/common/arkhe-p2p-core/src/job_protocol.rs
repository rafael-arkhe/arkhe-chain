//! Contrato normativo do protocolo **`ARKHE-JOB-PROTOCOL-v0.1`** (Fase 1, Loop `QxJMbpE1lR0`).
//!
//! Define a máquina de estados normativa, tipos de dados, traits de verificação/Warden e erros
//! fail-closed para os invariantes `I-09`, `I-10`, `I-12` e `I-15` (`P2P-AC19`, `P2P-AC20`,
//! `P2P-AC21`, `P2P-AC27`), incluindo a semântica estrita **`ACK != STOPPED`**.
//!
//! Fluxo normativo:
//! `DISCOVER -> NEGOTIATE -> CHECK_ADDRESS -> CALL_TOKEN -> DISPATCH -> VERIFY_RECEIPT -> SETTLE | QUARANTINE | HALT`

use crate::{hash_domain, Digest32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão normativa do protocolo de jobs P2P Arkhe.
pub const ARKHE_JOB_PROTOCOL_VERSION: &str = "ARKHE-JOB-PROTOCOL-v0.1";

/// Domínio criptográfico canônico para assinatura de `CallToken`.
pub const CALL_TOKEN_SIGNING_DOMAIN: &str = "ARKHE:JOB-PROTOCOL:v0.1:CALL_TOKEN";

/// Domínio criptográfico canônico para assinatura de `JobReceipt`.
pub const JOB_RECEIPT_SIGNING_DOMAIN: &str = "ARKHE:JOB-PROTOCOL:v0.1:JOB_RECEIPT";

/// Domínio criptográfico canônico para assinatura de prova de término do worker (`STOPPED`).
pub const WORKER_TERMINATION_SIGNING_DOMAIN: &str = "ARKHE:JOB-PROTOCOL:v0.1:WORKER_TERMINATION";

/// Estados normativos da máquina de estados `ARKHE-JOB-PROTOCOL-v0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobState {
    Discover,
    Negotiate,
    CheckAddress,
    CallToken,
    Dispatch,
    VerifyReceipt,
    Settled,
    Quarantine,
    Halt,
}

impl JobState {
    /// Retorna o rótulo normativo em `SCREAMING_SNAKE_CASE`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Discover => "DISCOVER",
            Self::Negotiate => "NEGOTIATE",
            Self::CheckAddress => "CHECK_ADDRESS",
            Self::CallToken => "CALL_TOKEN",
            Self::Dispatch => "DISPATCH",
            Self::VerifyReceipt => "VERIFY_RECEIPT",
            Self::Settled => "SETTLED",
            Self::Quarantine => "QUARANTINE",
            Self::Halt => "HALT",
        }
    }
}

/// Prova verificável exigida para concluir a transição para `STOPPED` (`I-15`, `P2P-AC27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StopConfirmation {
    /// Prova assinada criptograficamente pelo worker confirmando encerramento efetivo.
    SignedWorkerTermination(WorkerTerminationProof),
    /// Expiração confirmada do lease do `CallToken` acompanhada de evidência de isolamento.
    LeaseExpiredWithIsolationConfirmed {
        lease_expires_at: u64,
        confirmed_at: u64,
        isolation_evidence_digest: Digest32,
    },
}

/// Submáquina explícita de parada com semântica estrita **`ACK != STOPPED`** (`I-15`, `P2P-AC27`).
///
/// - `HaltRequested` -> `HaltAck` -> `Stopped`.
/// - Receber `HaltAck` do worker **nunca** equivale a `Stopped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum HaltState {
    /// Nenhuma parada solicitada para o job.
    None,
    /// Parada solicitada (`HALT_REQUESTED`); revogação persistida em WAL quando houver token.
    HaltRequested { requested_at: u64, reason: String },
    /// Worker acusou recebimento da parada (`HALT_ACK`); **ainda não é `STOPPED`**.
    HaltAck {
        requested_at: u64,
        acked_at: u64,
        worker_did: String,
        reason: String,
    },
    /// Parada concluída (`STOPPED`) com revogação persistida em WAL e confirmação verificada.
    Stopped {
        requested_at: u64,
        stopped_at: u64,
        revocation_persisted_at: u64,
        confirmation: StopConfirmation,
        reason: String,
    },
}

impl HaltState {
    /// Retorna `true` somente quando a parada atingiu o estado terminal verificado `STOPPED`.
    pub const fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped { .. })
    }

    /// Retorna `true` quando há uma solicitação de parada ativa ou concluída.
    pub const fn is_halted(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Descritor canônico de um job P2P na fase `DISCOVER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobDescriptor {
    pub job_id: String,
    pub requester_did: String,
    pub provider_did: String,
    pub provider_address: String,
    pub scope_digest: Digest32,
    pub lease_ttl_secs: u64,
}

/// Evidência fail-closed produzida pela etapa `CHECK_ADDRESS` (`I-09`, `P2P-AC19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressCheckEvidence {
    pub job_id: String,
    pub provider_did: String,
    pub provider_address: String,
    pub checked_at: u64,
    pub evidence_digest: Digest32,
}

/// Token de chamada de uso único emitido em `CALL_TOKEN` (`I-09`, `P2P-AC19..AC20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallToken {
    pub token_id: String,
    pub job_id: String,
    pub provider_did: String,
    pub scope_digest: Digest32,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub issuer_id: String,
    pub issuer_signature_hex: String,
}

impl CallToken {
    /// Calcula o digest canônico de assinatura (com separação de domínio) sobre os campos
    /// vinculantes do `CallToken`.
    pub fn signing_digest(&self) -> Digest32 {
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.token_id,
            self.job_id,
            self.provider_did,
            self.scope_digest.to_hex(),
            self.nonce,
            self.issued_at,
            self.expires_at,
            self.issuer_id
        );
        hash_domain(CALL_TOKEN_SIGNING_DOMAIN, payload.as_bytes())
    }
}

/// Recibo verificável de execução retornado pelo provedor em `VERIFY_RECEIPT` (`I-10`, `P2P-AC21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobReceipt {
    pub receipt_id: String,
    pub job_id: String,
    pub token_id: String,
    pub provider_did: String,
    pub scope_digest: Digest32,
    pub result_digest: Digest32,
    pub issued_at: u64,
    pub provider_signature_hex: String,
}

impl JobReceipt {
    /// Calcula o digest canônico de assinatura (com separação de domínio) do recibo de job.
    pub fn signing_digest(&self) -> Digest32 {
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.receipt_id,
            self.job_id,
            self.token_id,
            self.provider_did,
            self.scope_digest.to_hex(),
            self.result_digest.to_hex(),
            self.issued_at
        );
        hash_domain(JOB_RECEIPT_SIGNING_DOMAIN, payload.as_bytes())
    }
}

/// Prova assinada pelo worker atestando término efetivo da execução (`I-15`, `P2P-AC27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerTerminationProof {
    pub job_id: String,
    pub token_id: String,
    pub worker_did: String,
    pub terminated_at: u64,
    pub signature_hex: String,
}

impl WorkerTerminationProof {
    /// Calcula o digest canônico de assinatura (com separação de domínio) da prova de término.
    pub fn signing_digest(&self) -> Digest32 {
        let payload = format!(
            "{}|{}|{}|{}",
            self.job_id, self.token_id, self.worker_did, self.terminated_at
        );
        hash_domain(WORKER_TERMINATION_SIGNING_DOMAIN, payload.as_bytes())
    }
}

/// Registro durável de revogação de `call_token` persistido em WAL (`revoked_grants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedTokenRecord {
    pub token_id: String,
    pub principal: String,
    pub reason: String,
    pub revoked_at: u64,
    pub epoch: u64,
}

/// Registro completo do ciclo de vida de um job no motor `ARKHE-JOB-PROTOCOL-v0.1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub descriptor: JobDescriptor,
    pub state: JobState,
    pub halt_state: HaltState,
    pub address_check: Option<AddressCheckEvidence>,
    pub call_token: Option<CallToken>,
    pub receipt: Option<JobReceipt>,
    pub revocation_persisted_at: Option<u64>,
}

impl JobRecord {
    /// Retorna `true` somente se o job estiver no estado terminal verificado `STOPPED`.
    pub const fn is_stopped(&self) -> bool {
        self.halt_state.is_stopped()
    }
}

/// Erros fail-closed do núcleo `ARKHE-JOB-PROTOCOL-v0.1`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JobProtocolError {
    #[error("FAIL_CLOSED: campo obrigatório inválido ou vazio: {field}")]
    InvalidField { field: &'static str },

    #[error("FAIL_CLOSED: job '{job_id}' já registrado")]
    DuplicateJob { job_id: String },

    #[error("FAIL_CLOSED: job '{job_id}' não encontrado")]
    JobNotFound { job_id: String },

    #[error(
        "FAIL_CLOSED: transição inválida para job '{job_id}': esperado {expected}, atual {actual}"
    )]
    InvalidTransition {
        job_id: String,
        expected: &'static str,
        actual: &'static str,
    },

    #[error("FAIL_CLOSED: CHECK_ADDRESS obrigatório antes de CALL_TOKEN/DISPATCH para job '{job_id}' (I-09)")]
    MissingAddressCheck { job_id: String },

    #[error("FAIL_CLOSED: validação CHECK_ADDRESS falhou para job '{job_id}': {reason}")]
    AddressCheckRejected { job_id: String, reason: String },

    #[error("FAIL_CLOSED: provedor '{provider_did}' está em QUARANTINE")]
    ProviderQuarantined { provider_did: String },

    #[error("FAIL_CLOSED: call_token ausente ou inválido para job '{job_id}': {reason}")]
    InvalidCallToken { job_id: String, reason: String },

    #[error("FAIL_CLOSED: replay de call_token/nonce detectado ('{token_id}') (I-09)")]
    CallTokenReplay { token_id: String },

    #[error("FAIL_CLOSED: call_token '{token_id}' expirado ou fora da janela temporal (now={now}, issued_at={issued_at}, expires_at={expires_at})")]
    CallTokenExpired {
        token_id: String,
        now: u64,
        issued_at: u64,
        expires_at: u64,
    },

    #[error("FAIL_CLOSED: call_token '{token_id}' revogado no WAL (revoked_grants) (I-15)")]
    TokenRevoked { token_id: String },

    #[error("FAIL_CLOSED: Warden em estado halted=1 bloqueia emissão/despacho: {reason} (I-12)")]
    WardenHalted { reason: String },

    #[error("FAIL_CLOSED: Warden indisponível; parada fail-closed acionada: {reason} (I-12)")]
    WardenUnavailable { reason: String },

    #[error("FAIL_CLOSED: recibo rejeitado para job '{job_id}' (provedor '{provider_did}' movido para QUARANTINE): {reason} (I-10)")]
    ReceiptRejectedProviderQuarantined {
        job_id: String,
        provider_did: String,
        reason: String,
    },

    #[error("FAIL_CLOSED: não é possível transicionar para STOPPED sem revogação persistida em WAL para token '{token_id}' (I-15)")]
    RevocationNotPersisted { token_id: String },

    #[error("FAIL_CLOSED: prova de término ou expiração de lease insuficiente para STOPPED no job '{job_id}': {reason} (I-15)")]
    StopConfirmationRejected { job_id: String, reason: String },

    #[error("FAIL_CLOSED: erro de persistência WAL de revogações: {reason}")]
    WalPersistence { reason: String },
}

/// Trait de validação fail-closed da etapa `CHECK_ADDRESS` (`I-09`, `P2P-AC19`).
pub trait AddressChecker: Send + Sync {
    /// Verifica endereço, DID e alcançabilidade/política do provedor antes de `CALL_TOKEN`.
    fn check_address(
        &self,
        descriptor: &JobDescriptor,
        now_unix: u64,
    ) -> Result<AddressCheckEvidence, JobProtocolError>;
}

/// Trait de acoplamento fail-closed com o `arkhe-warden` e o WAL append-only `revoked_grants`
/// (`I-12`, `I-15`).
pub trait WardenGate: Send + Sync {
    /// Consulta `W1` (`CheckGrant`): falha fechado com [`JobProtocolError::WardenHalted`],
    /// [`JobProtocolError::WardenUnavailable`] ou [`JobProtocolError::TokenRevoked`].
    fn check_warden_allowance(
        &self,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError>;

    /// Persiste revogação irreversível (`W2` / `revoked_grants` WAL) de um `call_token`.
    fn persist_token_revocation(
        &self,
        token_id: &str,
        principal: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<RevokedTokenRecord, JobProtocolError>;

    /// Verifica de forma durável no WAL (`revoked_grants`) se o `token_id` está revogado.
    fn is_token_revoked(&self, token_id: &str) -> Result<bool, JobProtocolError>;

    /// Aciona parada global no Warden (`W3` `EngageHalt`) quando detectada violação crítica.
    fn engage_warden_halt(&self, reason: &str) -> Result<(), JobProtocolError>;
}

/// Trait de emissão e verificação criptográfica de `CallToken` de uso único (`I-09`).
pub trait CallTokenSigner: Send + Sync {
    /// Emite um `CallToken` assinado vinculando `job_id`, `provider_did`, `scope_digest`, `nonce` e lease.
    fn issue_token(
        &self,
        descriptor: &JobDescriptor,
        nonce: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<CallToken, JobProtocolError>;

    /// Verifica assinatura e vínculo do emissor de um `CallToken`.
    fn verify_token(&self, token: &CallToken) -> Result<(), JobProtocolError>;
}

/// Trait de verificação independente de recibos de execução e provas de término (`I-10`, `I-15`).
pub trait JobReceiptVerifier: Send + Sync {
    /// Valida de forma independente assinatura, digest, `job_id`, `token_id` e janela temporal.
    fn verify_receipt(
        &self,
        receipt: &JobReceipt,
        expected_token: &CallToken,
        now_unix: u64,
    ) -> Result<(), JobProtocolError>;

    /// Valida a assinatura criptográfica de uma [`WorkerTerminationProof`] para transição a `STOPPED`.
    fn verify_termination_proof(
        &self,
        proof: &WorkerTerminationProof,
        expected_token: &CallToken,
    ) -> Result<(), JobProtocolError>;
}
