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

/// Código canônico fail-closed para revogação detectada no momento do aceite (`ADV-SA-04`).
pub const ERR_REVOKED_AT_USE: &str = "REVOKED_AT_USE";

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

    #[error("FAIL_CLOSED: REVOKED_AT_USE: credencial '{subject}' revogada na W3C Bitstring Status List no momento do aceite ({reason}) (ADV-SA-04)")]
    RevokedAtUse { subject: String, reason: String },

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
    /// [`JobProtocolError::WardenUnavailable`], [`JobProtocolError::TokenRevoked`] ou
    /// [`JobProtocolError::ProviderQuarantined`] quando o `principal` estiver em quarentena no
    /// `arkhe-warden` (`P4-R3` / `ADV-SA-06`).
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

/// Motor executável fail-closed do protocolo **`ARKHE-JOB-PROTOCOL-v0.1`**.
///
/// Garante:
/// - `I-09` (`P2P-AC19..AC20`): `CHECK_ADDRESS -> CALL_TOKEN -> DISPATCH` vinculante e uso único;
/// - `I-10` (`P2P-AC21`): verificação independente de `JobReceipt` com quarentena do provedor em falha;
/// - `I-12`: bloqueio imediato de emissão/despacho sob Warden `halted=1` ou indisponível;
/// - `I-15` (`P2P-AC27`): semântica estrita `ACK != STOPPED` com revogação persistida em WAL.
pub struct JobProtocolEngine<A, W, S, V>
where
    A: AddressChecker,
    W: WardenGate,
    S: CallTokenSigner,
    V: JobReceiptVerifier,
{
    address_checker: A,
    warden: W,
    token_signer: S,
    receipt_verifier: V,
    jobs: std::collections::BTreeMap<String, JobRecord>,
    issued_token_ids: std::collections::BTreeSet<String>,
    used_nonces: std::collections::BTreeSet<String>,
    consumed_token_ids: std::collections::BTreeSet<String>,
    settled_receipt_ids: std::collections::BTreeSet<String>,
    quarantined_providers: std::collections::BTreeSet<String>,
    global_halted: bool,
    global_halt_reason: Option<String>,
}

impl<A, W, S, V> JobProtocolEngine<A, W, S, V>
where
    A: AddressChecker,
    W: WardenGate,
    S: CallTokenSigner,
    V: JobReceiptVerifier,
{
    /// Cria uma nova instância do motor `ARKHE-JOB-PROTOCOL-v0.1`.
    pub fn new(address_checker: A, warden: W, token_signer: S, receipt_verifier: V) -> Self {
        Self {
            address_checker,
            warden,
            token_signer,
            receipt_verifier,
            jobs: std::collections::BTreeMap::new(),
            issued_token_ids: std::collections::BTreeSet::new(),
            used_nonces: std::collections::BTreeSet::new(),
            consumed_token_ids: std::collections::BTreeSet::new(),
            settled_receipt_ids: std::collections::BTreeSet::new(),
            quarantined_providers: std::collections::BTreeSet::new(),
            global_halted: false,
            global_halt_reason: None,
        }
    }

    /// Retorna referência ao registro atual do job, se existir.
    pub fn job(&self, job_id: &str) -> Option<&JobRecord> {
        self.jobs.get(job_id)
    }

    /// Retorna `true` se o provedor estiver em `QUARANTINE`.
    pub fn is_provider_quarantined(&self, provider_did: &str) -> bool {
        self.quarantined_providers.contains(provider_did)
    }

    /// Retorna `true` se o latch global fail-closed de halt estiver ativo.
    pub fn is_global_halted(&self) -> bool {
        self.global_halted
    }

    /// Retorna o motivo do latch global de halt, se ativo.
    pub fn global_halt_reason(&self) -> Option<&str> {
        self.global_halt_reason.as_deref()
    }

    /// Acesso somente-leitura ao adaptador `WardenGate`.
    pub fn warden(&self) -> &W {
        &self.warden
    }

    fn latch_global_halt(&mut self, job_id: Option<&str>, reason: String, now_unix: u64) {
        self.global_halted = true;
        self.global_halt_reason = Some(reason.clone());
        if let Some(id) = job_id {
            if let Some(job) = self.jobs.get_mut(id) {
                job.state = JobState::Halt;
                if !job.halt_state.is_halted() {
                    job.halt_state = HaltState::HaltRequested {
                        requested_at: now_unix,
                        reason,
                    };
                }
            }
        }
    }

    fn ensure_warden_allows(
        &mut self,
        job_id: &str,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        if self.global_halted {
            let reason = self
                .global_halt_reason
                .clone()
                .unwrap_or_else(|| "latch global de parada ativo".to_string());
            self.latch_global_halt(Some(job_id), reason.clone(), now_unix);
            return Err(JobProtocolError::WardenHalted { reason });
        }

        match self
            .warden
            .check_warden_allowance(grant_id, principal, action, scope, now_unix)
        {
            Ok(()) => Ok(()),
            Err(err @ JobProtocolError::WardenHalted { .. })
            | Err(err @ JobProtocolError::WardenUnavailable { .. }) => {
                self.latch_global_halt(Some(job_id), err.to_string(), now_unix);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Etapa 1 (`DISCOVER`): registra um novo job em estado inicial `JobState::Discover`.
    pub fn discover(&mut self, descriptor: JobDescriptor) -> Result<&JobRecord, JobProtocolError> {
        if descriptor.job_id.trim().is_empty() {
            return Err(JobProtocolError::InvalidField { field: "job_id" });
        }
        if descriptor.requester_did.trim().is_empty() {
            return Err(JobProtocolError::InvalidField {
                field: "requester_did",
            });
        }
        if descriptor.provider_did.trim().is_empty() {
            return Err(JobProtocolError::InvalidField {
                field: "provider_did",
            });
        }
        if descriptor.provider_address.trim().is_empty() {
            return Err(JobProtocolError::InvalidField {
                field: "provider_address",
            });
        }
        if descriptor.scope_digest == Digest32::ZERO {
            return Err(JobProtocolError::InvalidField {
                field: "scope_digest",
            });
        }
        if descriptor.lease_ttl_secs == 0 {
            return Err(JobProtocolError::InvalidField {
                field: "lease_ttl_secs",
            });
        }
        if self
            .quarantined_providers
            .contains(&descriptor.provider_did)
        {
            return Err(JobProtocolError::ProviderQuarantined {
                provider_did: descriptor.provider_did,
            });
        }
        if self.jobs.contains_key(&descriptor.job_id) {
            return Err(JobProtocolError::DuplicateJob {
                job_id: descriptor.job_id,
            });
        }

        let job_id = descriptor.job_id.clone();
        self.jobs.insert(
            job_id.clone(),
            JobRecord {
                descriptor,
                state: JobState::Discover,
                halt_state: HaltState::None,
                address_check: None,
                call_token: None,
                receipt: None,
                revocation_persisted_at: None,
            },
        );
        self.jobs
            .get(&job_id)
            .ok_or(JobProtocolError::JobNotFound { job_id })
    }

    /// Etapa 2 (`NEGOTIATE`): avança `DISCOVER -> NEGOTIATE`.
    pub fn negotiate(&mut self, job_id: &str) -> Result<&JobRecord, JobProtocolError> {
        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        if job.state != JobState::Discover {
            return Err(JobProtocolError::InvalidTransition {
                job_id: job_id.to_owned(),
                expected: JobState::Discover.as_str(),
                actual: job.state.as_str(),
            });
        }
        job.state = JobState::Negotiate;
        Ok(job)
    }

    /// Etapa 3 (`CHECK_ADDRESS`): valida o endereço/identidade do provedor de forma fail-closed
    /// (`I-09`, `P2P-AC19`).
    pub fn check_address(
        &mut self,
        job_id: &str,
        now_unix: u64,
    ) -> Result<&AddressCheckEvidence, JobProtocolError> {
        let descriptor = {
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| JobProtocolError::JobNotFound {
                    job_id: job_id.to_owned(),
                })?;
            if job.state != JobState::Negotiate {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: JobState::Negotiate.as_str(),
                    actual: job.state.as_str(),
                });
            }
            if self
                .quarantined_providers
                .contains(&job.descriptor.provider_did)
            {
                return Err(JobProtocolError::ProviderQuarantined {
                    provider_did: job.descriptor.provider_did.clone(),
                });
            }
            job.descriptor.clone()
        };

        let evidence = self.address_checker.check_address(&descriptor, now_unix)?;
        if evidence.job_id != descriptor.job_id
            || evidence.provider_did != descriptor.provider_did
            || evidence.provider_address != descriptor.provider_address
            || evidence.evidence_digest == Digest32::ZERO
        {
            return Err(JobProtocolError::AddressCheckRejected {
                job_id: descriptor.job_id,
                reason: "evidência CHECK_ADDRESS incompatível com o descritor do job".to_string(),
            });
        }

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.address_check = Some(evidence);
        job.state = JobState::CheckAddress;
        job.address_check
            .as_ref()
            .ok_or_else(|| JobProtocolError::MissingAddressCheck {
                job_id: job_id.to_owned(),
            })
    }

    /// Etapa 4 (`CALL_TOKEN`): emite um `CallToken` de uso único vinculado a `CHECK_ADDRESS`
    /// e protegido pelo `WardenGate` (`I-09`, `I-12`, `P2P-AC19..AC20`).
    pub fn issue_call_token(
        &mut self,
        job_id: &str,
        nonce: &str,
        now_unix: u64,
    ) -> Result<CallToken, JobProtocolError> {
        if nonce.trim().is_empty() {
            return Err(JobProtocolError::InvalidField { field: "nonce" });
        }

        let descriptor = {
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| JobProtocolError::JobNotFound {
                    job_id: job_id.to_owned(),
                })?;
            if job.address_check.is_none() {
                return Err(JobProtocolError::MissingAddressCheck {
                    job_id: job_id.to_owned(),
                });
            }
            if job.state != JobState::CheckAddress {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: JobState::CheckAddress.as_str(),
                    actual: job.state.as_str(),
                });
            }
            if self
                .quarantined_providers
                .contains(&job.descriptor.provider_did)
            {
                return Err(JobProtocolError::ProviderQuarantined {
                    provider_did: job.descriptor.provider_did.clone(),
                });
            }
            job.descriptor.clone()
        };

        let grant_id = format!("job-token-issue:{job_id}:{nonce}");
        self.ensure_warden_allows(
            job_id,
            &grant_id,
            &descriptor.requester_did,
            "arkhe.job.issue_call_token",
            &descriptor.scope_digest.to_hex(),
            now_unix,
        )?;

        if self.used_nonces.contains(nonce) {
            return Err(JobProtocolError::CallTokenReplay {
                token_id: format!("nonce:{nonce}"),
            });
        }

        let expires_at = now_unix.saturating_add(descriptor.lease_ttl_secs);
        let token = self
            .token_signer
            .issue_token(&descriptor, nonce, now_unix, expires_at)?;

        if token.token_id.trim().is_empty()
            || token.job_id != descriptor.job_id
            || token.provider_did != descriptor.provider_did
            || token.scope_digest != descriptor.scope_digest
            || token.nonce != nonce
            || token.expires_at <= token.issued_at
        {
            return Err(JobProtocolError::InvalidCallToken {
                job_id: descriptor.job_id,
                reason: "call_token emitido não satisfaz invariantes de vínculo".to_string(),
            });
        }
        if self.issued_token_ids.contains(&token.token_id) {
            return Err(JobProtocolError::CallTokenReplay {
                token_id: token.token_id,
            });
        }
        if self.warden.is_token_revoked(&token.token_id)? {
            return Err(JobProtocolError::TokenRevoked {
                token_id: token.token_id,
            });
        }
        self.token_signer.verify_token(&token)?;

        self.used_nonces.insert(nonce.to_owned());
        self.issued_token_ids.insert(token.token_id.clone());

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.call_token = Some(token.clone());
        job.state = JobState::CallToken;
        Ok(token)
    }

    /// Etapa 5 (`DISPATCH`): consome o `CallToken` de uso único e autoriza despacho fail-closed
    /// (`I-09`, `I-12`, `P2P-AC19..AC20`).
    pub fn dispatch(
        &mut self,
        job_id: &str,
        presented_token: &CallToken,
        now_unix: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        let (descriptor, expected_token) = {
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| JobProtocolError::JobNotFound {
                    job_id: job_id.to_owned(),
                })?;
            if job.address_check.is_none() {
                return Err(JobProtocolError::MissingAddressCheck {
                    job_id: job_id.to_owned(),
                });
            }
            if self.consumed_token_ids.contains(&presented_token.token_id) {
                return Err(JobProtocolError::CallTokenReplay {
                    token_id: presented_token.token_id.clone(),
                });
            }
            if job.state != JobState::CallToken {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: JobState::CallToken.as_str(),
                    actual: job.state.as_str(),
                });
            }
            let expected =
                job.call_token
                    .clone()
                    .ok_or_else(|| JobProtocolError::InvalidCallToken {
                        job_id: job_id.to_owned(),
                        reason: "nenhum call_token emitido para este job".to_string(),
                    })?;
            (job.descriptor.clone(), expected)
        };

        self.ensure_warden_allows(
            job_id,
            &presented_token.token_id,
            &descriptor.provider_did,
            "arkhe.job.dispatch",
            &descriptor.scope_digest.to_hex(),
            now_unix,
        )?;

        if self.warden.is_token_revoked(&presented_token.token_id)? {
            return Err(JobProtocolError::TokenRevoked {
                token_id: presented_token.token_id.clone(),
            });
        }

        if presented_token != &expected_token {
            return Err(JobProtocolError::InvalidCallToken {
                job_id: job_id.to_owned(),
                reason: "call_token apresentado diverge do token emitido".to_string(),
            });
        }

        self.token_signer.verify_token(presented_token)?;

        if now_unix < presented_token.issued_at || now_unix >= presented_token.expires_at {
            return Err(JobProtocolError::CallTokenExpired {
                token_id: presented_token.token_id.clone(),
                now: now_unix,
                issued_at: presented_token.issued_at,
                expires_at: presented_token.expires_at,
            });
        }

        self.consumed_token_ids
            .insert(presented_token.token_id.clone());

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.state = JobState::Dispatch;
        Ok(job)
    }

    /// Etapas 6–7 (`VERIFY_RECEIPT -> SETTLED | QUARANTINE`): valida de forma independente o
    /// `JobReceipt` contra assinatura, digest, `job_id`, `token_id`, janela temporal, revogação WAL
    /// e anti-replay (`I-10`, `I-15`, `P2P-AC21`, `P2P-AC27`).
    ///
    /// Recibo forjado, repetido ou fora de lease rejeita liquidação e transiciona o provedor
    /// para `QUARANTINE`.
    pub fn verify_receipt_and_settle(
        &mut self,
        job_id: &str,
        receipt: JobReceipt,
        now_unix: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        // (I-15) Qualquer resultado/liquidação com token revogado no WAL é rejeitado imediatamente.
        if self.warden.is_token_revoked(&receipt.token_id)? {
            return Err(JobProtocolError::TokenRevoked {
                token_id: receipt.token_id,
            });
        }

        let (provider_did, expected_token, current_state, is_halted) = {
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| JobProtocolError::JobNotFound {
                    job_id: job_id.to_owned(),
                })?;
            (
                job.descriptor.provider_did.clone(),
                job.call_token.clone(),
                job.state,
                job.halt_state.is_halted(),
            )
        };

        // Rejeita qualquer resultado tardio quando o job já entrou em HALT (HALT_REQUESTED / HALT_ACK / STOPPED).
        if is_halted || current_state == JobState::Halt {
            let token_id = expected_token
                .as_ref()
                .map(|t| t.token_id.clone())
                .unwrap_or_else(|| receipt.token_id.clone());
            return Err(JobProtocolError::TokenRevoked { token_id });
        }

        // Replay de recibo já liquidado sempre quarentena o provedor (I-10).
        if self.settled_receipt_ids.contains(&receipt.receipt_id) {
            return Err(self.quarantine_job_and_provider(
                job_id,
                &provider_did,
                format!("replay de recibo '{}' detectado", receipt.receipt_id),
            ));
        }

        if current_state != JobState::Dispatch {
            return Err(JobProtocolError::InvalidTransition {
                job_id: job_id.to_owned(),
                expected: JobState::Dispatch.as_str(),
                actual: current_state.as_str(),
            });
        }

        let expected_token = match expected_token {
            Some(tok) => tok,
            None => {
                return Err(self.quarantine_job_and_provider(
                    job_id,
                    &provider_did,
                    "job em DISPATCH sem call_token associado".to_string(),
                ));
            }
        };

        // Transição explícita para VERIFY_RECEIPT antes da verificação independente.
        if let Some(job) = self.jobs.get_mut(job_id) {
            job.state = JobState::VerifyReceipt;
        }

        if let Err(reason) = Self::check_receipt_bindings(&receipt, &expected_token, now_unix) {
            return Err(self.quarantine_job_and_provider(job_id, &provider_did, reason));
        }

        if let Err(err) = self
            .receipt_verifier
            .verify_receipt(&receipt, &expected_token, now_unix)
        {
            return Err(self.quarantine_job_and_provider(job_id, &provider_did, err.to_string()));
        }

        self.settled_receipt_ids.insert(receipt.receipt_id.clone());
        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.receipt = Some(receipt);
        job.state = JobState::Settled;
        Ok(job)
    }

    fn check_receipt_bindings(
        receipt: &JobReceipt,
        expected_token: &CallToken,
        now_unix: u64,
    ) -> Result<(), String> {
        if receipt.receipt_id.trim().is_empty() {
            return Err("receipt_id vazio".to_string());
        }
        if receipt.job_id != expected_token.job_id {
            return Err(format!(
                "job_id divergente: esperado '{}', recebido '{}'",
                expected_token.job_id, receipt.job_id
            ));
        }
        if receipt.token_id != expected_token.token_id {
            return Err(format!(
                "token_id divergente: esperado '{}', recebido '{}'",
                expected_token.token_id, receipt.token_id
            ));
        }
        if receipt.provider_did != expected_token.provider_did {
            return Err(format!(
                "provider_did divergente: esperado '{}', recebido '{}'",
                expected_token.provider_did, receipt.provider_did
            ));
        }
        if receipt.scope_digest != expected_token.scope_digest {
            return Err("scope_digest divergente do call_token".to_string());
        }
        if receipt.result_digest == Digest32::ZERO {
            return Err("result_digest não pode ser nulo".to_string());
        }
        if receipt.issued_at < expected_token.issued_at
            || receipt.issued_at > expected_token.expires_at
            || now_unix > expected_token.expires_at
        {
            return Err(format!(
                "recibo fora da janela temporal do lease (issued_at={}, now={}, janela={}..={})",
                receipt.issued_at, now_unix, expected_token.issued_at, expected_token.expires_at
            ));
        }
        Ok(())
    }

    fn quarantine_job_and_provider(
        &mut self,
        job_id: &str,
        provider_did: &str,
        reason: String,
    ) -> JobProtocolError {
        self.quarantined_providers.insert(provider_did.to_owned());
        if let Some(job) = self.jobs.get_mut(job_id) {
            job.state = JobState::Quarantine;
        }
        JobProtocolError::ReceiptRejectedProviderQuarantined {
            job_id: job_id.to_owned(),
            provider_did: provider_did.to_owned(),
            reason,
        }
    }

    /// Parada Fase 1 (`HALT_REQUESTED`): solicita parada do job e persiste a revogação do
    /// `call_token` no WAL (`revoked_grants`) quando um token foi emitido (`I-15`, `P2P-AC27`).
    pub fn request_halt(
        &mut self,
        job_id: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        if reason.trim().is_empty() {
            return Err(JobProtocolError::InvalidField { field: "reason" });
        }

        let (token_to_revoke, principal) = {
            let job = self
                .jobs
                .get(job_id)
                .ok_or_else(|| JobProtocolError::JobNotFound {
                    job_id: job_id.to_owned(),
                })?;
            if job.state == JobState::Settled {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: "estado não liquidado",
                    actual: job.state.as_str(),
                });
            }
            (
                job.call_token.as_ref().map(|t| t.token_id.clone()),
                job.descriptor.provider_did.clone(),
            )
        };

        let revocation_ts = if let Some(token_id) = token_to_revoke {
            let record = self
                .warden
                .persist_token_revocation(&token_id, &principal, reason, now_unix)?;
            Some(record.revoked_at)
        } else {
            None
        };

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.state = JobState::Halt;
        job.revocation_persisted_at = revocation_ts;
        job.halt_state = HaltState::HaltRequested {
            requested_at: now_unix,
            reason: reason.to_owned(),
        };
        Ok(job)
    }

    /// Parada Fase 2 (`HALT_ACK`): registra o recebimento do `HALT_ACK` do worker.
    ///
    /// **Invariante `I-15` (`ACK != STOPPED`):** esta transição **nunca** leva o job a `STOPPED`.
    pub fn record_halt_ack(
        &mut self,
        job_id: &str,
        worker_did: &str,
        acked_at: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        if job.state != JobState::Halt {
            return Err(JobProtocolError::InvalidTransition {
                job_id: job_id.to_owned(),
                expected: JobState::Halt.as_str(),
                actual: job.state.as_str(),
            });
        }
        if worker_did != job.descriptor.provider_did {
            return Err(JobProtocolError::InvalidField {
                field: "worker_did",
            });
        }
        let (requested_at, reason) = match &job.halt_state {
            HaltState::HaltRequested {
                requested_at,
                reason,
            } => (*requested_at, reason.clone()),
            _ => {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: "HALT_REQUESTED",
                    actual: "estado de parada incompatível com HALT_ACK",
                });
            }
        };

        // Explicitamente transiciona apenas para HALT_ACK (NUNCA para STOPPED).
        job.halt_state = HaltState::HaltAck {
            requested_at,
            acked_at,
            worker_did: worker_did.to_owned(),
            reason,
        };
        Ok(job)
    }

    /// Parada Fase 3a (`STOPPED` via prova assinada de término do worker) (`I-15`, `P2P-AC27`).
    ///
    /// Exige simultaneamente:
    /// (a) revogação do `call_token` persistida no WAL (`revoked_grants`),
    /// (b) assinatura verificada da [`WorkerTerminationProof`].
    pub fn confirm_stopped_with_worker_proof(
        &mut self,
        job_id: &str,
        proof: WorkerTerminationProof,
        now_unix: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        let (expected_token, requested_at, reason, revocation_persisted_at) =
            self.prepare_stop_transition(job_id)?;

        if proof.job_id != expected_token.job_id
            || proof.token_id != expected_token.token_id
            || proof.worker_did != expected_token.provider_did
        {
            return Err(JobProtocolError::StopConfirmationRejected {
                job_id: job_id.to_owned(),
                reason: "prova de término do worker diverge do job/token/worker".to_string(),
            });
        }

        self.receipt_verifier
            .verify_termination_proof(&proof, &expected_token)
            .map_err(|e| JobProtocolError::StopConfirmationRejected {
                job_id: job_id.to_owned(),
                reason: e.to_string(),
            })?;

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.halt_state = HaltState::Stopped {
            requested_at,
            stopped_at: now_unix,
            revocation_persisted_at,
            confirmation: StopConfirmation::SignedWorkerTermination(proof),
            reason,
        };
        Ok(job)
    }

    /// Parada Fase 3b (`STOPPED` via expiração de lease com isolamento confirmado) (`I-15`, `P2P-AC27`).
    pub fn confirm_stopped_with_lease_expiry(
        &mut self,
        job_id: &str,
        isolation_evidence_digest: Digest32,
        now_unix: u64,
    ) -> Result<&JobRecord, JobProtocolError> {
        let (expected_token, requested_at, reason, revocation_persisted_at) =
            self.prepare_stop_transition(job_id)?;

        if now_unix < expected_token.expires_at {
            return Err(JobProtocolError::StopConfirmationRejected {
                job_id: job_id.to_owned(),
                reason: format!(
                    "lease ainda ativo (now={now_unix} < expires_at={})",
                    expected_token.expires_at
                ),
            });
        }
        if isolation_evidence_digest == Digest32::ZERO {
            return Err(JobProtocolError::StopConfirmationRejected {
                job_id: job_id.to_owned(),
                reason: "evidência de isolamento não pode ser nula".to_string(),
            });
        }

        let job = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        job.halt_state = HaltState::Stopped {
            requested_at,
            stopped_at: now_unix,
            revocation_persisted_at,
            confirmation: StopConfirmation::LeaseExpiredWithIsolationConfirmed {
                lease_expires_at: expected_token.expires_at,
                confirmed_at: now_unix,
                isolation_evidence_digest,
            },
            reason,
        };
        Ok(job)
    }

    fn prepare_stop_transition(
        &self,
        job_id: &str,
    ) -> Result<(CallToken, u64, String, u64), JobProtocolError> {
        let job = self
            .jobs
            .get(job_id)
            .ok_or_else(|| JobProtocolError::JobNotFound {
                job_id: job_id.to_owned(),
            })?;
        if job.state != JobState::Halt {
            return Err(JobProtocolError::InvalidTransition {
                job_id: job_id.to_owned(),
                expected: JobState::Halt.as_str(),
                actual: job.state.as_str(),
            });
        }
        let (requested_at, reason) = match &job.halt_state {
            HaltState::HaltRequested {
                requested_at,
                reason,
            }
            | HaltState::HaltAck {
                requested_at,
                reason,
                ..
            } => (*requested_at, reason.clone()),
            _ => {
                return Err(JobProtocolError::InvalidTransition {
                    job_id: job_id.to_owned(),
                    expected: "HALT_REQUESTED ou HALT_ACK",
                    actual: "estado incompatível com confirmação de STOPPED",
                });
            }
        };

        let expected_token =
            job.call_token
                .clone()
                .ok_or_else(|| JobProtocolError::StopConfirmationRejected {
                    job_id: job_id.to_owned(),
                    reason: "nenhum call_token associado ao job para comprovar revogação WAL"
                        .to_string(),
                })?;

        // Verifica durabilidade real da revogação no WAL (revoked_grants).
        let revoked = self.warden.is_token_revoked(&expected_token.token_id)?;
        let Some(revocation_persisted_at) = job.revocation_persisted_at else {
            return Err(JobProtocolError::RevocationNotPersisted {
                token_id: expected_token.token_id,
            });
        };
        if !revoked {
            return Err(JobProtocolError::RevocationNotPersisted {
                token_id: expected_token.token_id,
            });
        }

        Ok((
            expected_token,
            requested_at,
            reason,
            revocation_persisted_at,
        ))
    }
}
