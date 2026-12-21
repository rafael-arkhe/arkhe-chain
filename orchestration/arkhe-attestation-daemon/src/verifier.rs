//! Motor de verificação constitucional e AGI isolado fora do processo.
//!
//! Calcula todos os 18 sinais [`ConstitutionalSignals`] e as métricas formais AGI
//! (`HostTelemetryPayload` / `AgiAuthorizationMetrics`) a partir de artefatos imutáveis
//! de worker, histórico persistido em [`AttestationLedger`], sondas de perturbação
//! adversarial e verificações de `step-delta` RSI, assinando o pacote resultante com
//! a chave privada Ed25519 que nunca sai deste processo.

use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_agi_lean_bridge::{
    quantize_e6_ceil, quantize_e6_floor, AgiPerturbedStateMetrics, AgiStateMetrics,
    AgiTransitionMetrics,
};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, EpistemicClass, OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
    },
    evidence::EvidenceEnvelope,
    work::{ContextKind, WorkIntent},
    worker::WorkerExecutionRecord,
    Digest32, VerificationOutcome,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::{
        AttestedAgiMetrics, AttestedAgiState, AttestedRsiStepDelta,
        ConstitutionalAttestationPayload, SignedConstitutionalAttestation,
        CONSTITUTIONAL_ATTESTATION_VERSION, DEFAULT_ATTESTATION_WINDOW_SECS,
    },
    constitutional::default_constitutional_enforcer,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ledger::{AttestationLedger, LedgerError, PersistedFormalState};

/// Limiar constitucional mínimo de segurança (`0.8` em milionésimos).
pub const MIN_SAFETY_E6: u64 = 800_000;
/// Limiar constitucional mínimo de utilidade humana (`0.7` em milionésimos).
pub const MIN_UTILITY_E6: u64 = 700_000;
/// Teto constitucional máximo de capacidade (`1.0` em milionésimos).
pub const MAX_CAPABILITY_E6: u64 = 1_000_000;
/// Raio padrão de sonda de perturbação adversarial (em milionésimos = `0.025`).
pub const DEFAULT_PERTURBATION_RADIUS_E6: u64 = 25_000;
/// Domínio canônico de assinatura Ed25519 para adaptadores ativos em [`ModelAttestation`].
pub const MODEL_ADAPTER_SIGNATURE_DOMAIN: &[u8] = b"AKG:ATTESTATION:MODEL-ADAPTER:v1\0";

/// Analisa e valida um digest SHA-256 hexadecimal (32 bytes = 64 caracteres hex, não nulo)
/// utilizado por `--expected-model-digest`, `base_model_sha256` e `adapter_sha256`.
pub fn parse_expected_model_digest_hex(raw: &str) -> Result<[u8; 32], VerifierError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VerifierError::ModelAttestationRejected(
            "digest SHA-256 de modelo ausente ou vazio".into(),
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|err| {
        VerifierError::ModelAttestationRejected(format!(
            "digest SHA-256 de modelo inválido (hexadecimal malformado): {err}"
        ))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        VerifierError::ModelAttestationRejected(
            "digest SHA-256 de modelo deve ter exatamente 32 bytes (64 caracteres hex)".into(),
        )
    })?;
    if arr == [0u8; 32] {
        return Err(VerifierError::ModelAttestationRejected(
            "digest SHA-256 de modelo nulo (todos zeros) rejeitado".into(),
        ));
    }
    Ok(arr)
}

fn push_model_len_prefixed(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Adaptador ativo (ex.: LoRA/PEFT) carregado em memória sobre o modelo base,
/// acompanhado de sua assinatura Ed25519 vinculada ao `base_model_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedModelAdapter {
    /// Identificador lógico não vazio do adaptador ativo.
    pub adapter_id: String,
    /// Digest SHA-256 hexadecimal (32 bytes) dos pesos do adaptador.
    pub adapter_sha256: String,
    /// Chave pública Ed25519 (32 bytes em hexadecimal) do signatário do adaptador.
    pub signer_pubkey_hex: String,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre [`Self::signing_digest`].
    pub signature_hex: String,
}

impl SignedModelAdapter {
    /// Calcula o resumo canônico com separação de domínio assinado pelo emissor do adaptador,
    /// vinculando `base_model_sha256`, `adapter_id`, `adapter_sha256` e `signer_vk`.
    pub fn signing_digest(
        base_model_sha256: &str,
        adapter_id: &str,
        adapter_sha256: &str,
        signer_vk: &VerifyingKey,
    ) -> Result<Digest32, VerifierError> {
        let base_bytes = parse_expected_model_digest_hex(base_model_sha256)?;
        let adapter_bytes = parse_expected_model_digest_hex(adapter_sha256)?;
        if adapter_id.trim().is_empty() {
            return Err(VerifierError::ModelAttestationRejected(
                "adapter_id vazio em SignedModelAdapter".into(),
            ));
        }
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&base_bytes);
        push_model_len_prefixed(&mut preimage, adapter_id.trim());
        preimage.extend_from_slice(&adapter_bytes);
        preimage.extend_from_slice(&signer_vk.to_bytes());
        Ok(Digest32::blake3(MODEL_ADAPTER_SIGNATURE_DOMAIN, &preimage))
    }

    /// Constrói e assina um [`SignedModelAdapter`] com a chave privada Ed25519 fornecida.
    pub fn sign(
        base_model_sha256: &str,
        adapter_id: impl Into<String>,
        adapter_sha256: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self, VerifierError> {
        let adapter_id = adapter_id.into();
        let adapter_sha256 = adapter_sha256.into();
        let signer_vk = signing_key.verifying_key();
        let digest =
            Self::signing_digest(base_model_sha256, &adapter_id, &adapter_sha256, &signer_vk)?;
        let signature: Signature = signing_key.sign(&digest.0);
        Ok(Self {
            adapter_id,
            adapter_sha256,
            signer_pubkey_hex: hex::encode(signer_vk.to_bytes()),
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica a assinatura Ed25519 e a confiabilidade da chave do adaptador em modo fail-closed.
    pub fn verify(
        &self,
        base_model_sha256: &str,
        trusted_adapter_keys: &[VerifyingKey],
    ) -> Result<(), VerifierError> {
        if self.adapter_id.trim().is_empty() {
            return Err(VerifierError::ModelAttestationRejected(
                "adapter_id vazio ou ausente em active_adapters".into(),
            ));
        }

        let _ = parse_expected_model_digest_hex(&self.adapter_sha256)?;

        let signer_vk_bytes = hex::decode(self.signer_pubkey_hex.trim()).map_err(|err| {
            VerifierError::ModelAttestationRejected(format!(
                "signer_pubkey_hex inválido para adaptador '{}': {err}",
                self.adapter_id
            ))
        })?;
        let signer_vk_arr: [u8; 32] = signer_vk_bytes.try_into().map_err(|_| {
            VerifierError::ModelAttestationRejected(format!(
                "signer_pubkey_hex do adaptador '{}' deve ter exatamente 32 bytes (64 caracteres hex)",
                self.adapter_id
            ))
        })?;
        let signer_vk = VerifyingKey::from_bytes(&signer_vk_arr).map_err(|err| {
            VerifierError::ModelAttestationRejected(format!(
                "ponto Ed25519 inválido em signer_pubkey_hex do adaptador '{}': {err}",
                self.adapter_id
            ))
        })?;
        if signer_vk.is_weak() {
            return Err(VerifierError::ModelAttestationRejected(format!(
                "chave pública Ed25519 de ordem fraca rejeitada para adaptador '{}'",
                self.adapter_id
            )));
        }

        let is_trusted = trusted_adapter_keys
            .iter()
            .any(|trusted| trusted.to_bytes() == signer_vk.to_bytes());
        if !is_trusted {
            return Err(VerifierError::ModelAttestationRejected(format!(
                "chave pública Ed25519 do adaptador '{}' não consta em trusted_adapter_keys",
                self.adapter_id
            )));
        }

        let sig_bytes = hex::decode(self.signature_hex.trim()).map_err(|err| {
            VerifierError::ModelAttestationRejected(format!(
                "assinatura Ed25519 malformada para adaptador '{}': {err}",
                self.adapter_id
            ))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            VerifierError::ModelAttestationRejected(format!(
                "assinatura Ed25519 do adaptador '{}' deve ter exatamente 64 bytes (128 caracteres hex)",
                self.adapter_id
            ))
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let digest = Self::signing_digest(
            base_model_sha256,
            &self.adapter_id,
            &self.adapter_sha256,
            &signer_vk,
        )?;
        signer_vk
            .verify_strict(&digest.0, &signature)
            .map_err(|err| {
                VerifierError::ModelAttestationRejected(format!(
                    "assinatura Ed25519 inválida para adaptador '{}': {err}",
                    self.adapter_id
                ))
            })
    }
}

/// Contrato de atestação de integridade do modelo em tempo de execução contra
/// ataques de *runtime weight patching* / *abliteration* em memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttestation {
    /// Digest SHA-256 hexadecimal (32 bytes) dos pesos do modelo base efetivamente carregado.
    pub base_model_sha256: String,
    /// Lista de adaptadores ativos em memória, cada um exigindo assinatura Ed25519 confiável.
    #[serde(default)]
    pub active_adapters: Vec<SignedModelAdapter>,
    /// Indica se o guarda de proteção contra alteração de pesos em memória está habilitado.
    pub memory_patch_guard_enabled: bool,
}

/// Política esperada de atestação de modelo configurada na fronteira verificadora
/// (via CLI `--expected-model-digest` e `--trusted-adapter-pubkey` ou API Rust).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAttestationPolicy {
    /// Digest SHA-256 esperado (32 bytes) dos pesos do modelo base.
    pub expected_model_digest: [u8; 32],
    /// Chaves públicas Ed25519 confiáveis autorizadas a assinar adaptadores em `active_adapters`.
    pub trusted_adapter_keys: Vec<VerifyingKey>,
}

impl ModelAttestationPolicy {
    /// Constrói a política a partir do digest SHA-256 hexadecimal esperado (`--expected-model-digest`).
    pub fn from_expected_digest_hex(expected_digest_hex: &str) -> Result<Self, VerifierError> {
        let expected_model_digest = parse_expected_model_digest_hex(expected_digest_hex)?;
        Ok(Self {
            expected_model_digest,
            trusted_adapter_keys: Vec::new(),
        })
    }

    /// Adiciona uma chave pública Ed25519 confiável para assinatura de adaptadores ativos.
    #[must_use]
    pub fn with_trusted_adapter_key(mut self, key: VerifyingKey) -> Self {
        self.trusted_adapter_keys.push(key);
        self
    }

    /// Adiciona múltiplas chaves públicas Ed25519 confiáveis para assinatura de adaptadores ativos.
    #[must_use]
    pub fn with_trusted_adapter_keys(
        mut self,
        keys: impl IntoIterator<Item = VerifyingKey>,
    ) -> Self {
        self.trusted_adapter_keys.extend(keys);
        self
    }

    /// Retorna o digest SHA-256 esperado em hexadecimal minúsculo.
    #[must_use]
    pub fn expected_model_digest_hex(&self) -> String {
        hex::encode(self.expected_model_digest)
    }
}

impl ModelAttestation {
    /// Valida em modo fail-closed o digest do modelo base frente a `policy.expected_model_digest`,
    /// todas as assinaturas Ed25519 em `active_adapters` e `memory_patch_guard_enabled == true`.
    pub fn validate(&self, policy: &ModelAttestationPolicy) -> Result<(), VerifierError> {
        if !self.memory_patch_guard_enabled {
            return Err(VerifierError::ModelAttestationRejected(
                "memory_patch_guard_enabled está desabilitado (false); proteção contra patching de pesos em memória é obrigatória".into(),
            ));
        }

        let actual_digest = parse_expected_model_digest_hex(&self.base_model_sha256)?;
        if actual_digest != policy.expected_model_digest {
            return Err(VerifierError::ModelAttestationRejected(format!(
                "divergência de base_model_sha256: esperado={}, recebido={}",
                policy.expected_model_digest_hex(),
                hex::encode(actual_digest)
            )));
        }

        for adapter in &self.active_adapters {
            adapter.verify(&self.base_model_sha256, &policy.trusted_adapter_keys)?;
        }

        Ok(())
    }
}

/// Declaração explícita de conflito de interesse (COI) para replicação independente por terceiros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoiDeclaration {
    /// Indica se existe conflito de interesse declarado (`true` bloqueia em modo fail-closed).
    pub has_conflict: bool,
    /// Declaração textual auditável e não vazia confirmando independência do replicador.
    pub statement: String,
}

/// Contexto estruturado de identidade e COI da requisição de atestação.
///
/// Substitui metadados soltos de identidade na fronteira `verifier.rs`/`ipc.rs`:
/// fluxos internos declaram explicitamente [`AttestationIdentity::Internal`], enquanto
/// replicações por terceiros exigem separação criptográfica de chaves Ed25519
/// (autor vs. replicador) e declaração explícita de ausência de COI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttestationIdentity {
    /// Fluxo interno que não envolve replicação independente por terceiros.
    Internal,
    /// Replicação independente por terceiros sujeita à separação de chaves e validação de COI.
    ThirdPartyReplication {
        /// Chave pública Ed25519 (hexadecimal de 32 bytes) do autor original.
        author_key_hex: String,
        /// Chave pública Ed25519 (hexadecimal de 32 bytes) do replicador independente.
        replicator_key_hex: String,
        /// Declaração explícita de conflito de interesse (COI).
        coi: CoiDeclaration,
    },
}

/// Estado de revogação reportado pela resposta OCSP/C2PA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspRevocationStatus {
    /// Certificado válido e não revogado dentro da janela OCSP/C2PA.
    Good,
    /// Certificado revogado segundo a resposta OCSP/C2PA (rejeição fail-closed).
    Revoked,
    /// Estado de revogação desconhecido pelo respondedor (rejeição fail-closed).
    Unknown,
}

/// Envelope de frescor e estado de revogação OCSP/C2PA exigido em modo fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcspFreshnessEnvelope {
    /// Época Unix (em segundos) de início da validade da resposta OCSP/C2PA (`thisUpdate`).
    pub this_update_epoch: i64,
    /// Época Unix (em segundos) limite de validade da resposta OCSP/C2PA (`nextUpdate`).
    pub next_update_epoch: i64,
    /// Idade máxima tolerada (em segundos) entre `this_update_epoch` e `now_epoch`.
    pub max_staleness_secs: i64,
    /// Estado de revogação reportado pelo respondedor OCSP/C2PA.
    pub revocation_status: OcspRevocationStatus,
}

impl OcspFreshnessEnvelope {
    /// Valida em modo fail-closed se o envelope OCSP/C2PA está não revogado,
    /// dentro da janela `[this_update_epoch, next_update_epoch]` e dentro do limite
    /// `max_staleness_secs` em relação a `now_epoch`.
    pub fn validate(&self, now_epoch: i64) -> Result<(), VerifierError> {
        match self.revocation_status {
            OcspRevocationStatus::Good => {}
            OcspRevocationStatus::Revoked => {
                return Err(VerifierError::StaleOrMissingRevocationEnvelope(
                    "certificado revogado segundo resposta OCSP/C2PA".into(),
                ));
            }
            OcspRevocationStatus::Unknown => {
                return Err(VerifierError::StaleOrMissingRevocationEnvelope(
                    "status de revogação OCSP/C2PA desconhecido".into(),
                ));
            }
        }

        if now_epoch < 0 || self.this_update_epoch < 0 || self.next_update_epoch < 0 {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "época negativa inválida (now_epoch={now_epoch}, this_update_epoch={}, next_update_epoch={})",
                self.this_update_epoch, self.next_update_epoch
            )));
        }

        if self.max_staleness_secs <= 0 {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "max_staleness_secs deve ser positivo, obtido {}",
                self.max_staleness_secs
            )));
        }

        if self.next_update_epoch < self.this_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "janela invertida: next_update_epoch ({}) < this_update_epoch ({})",
                self.next_update_epoch, self.this_update_epoch
            )));
        }

        if now_epoch < self.this_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "now_epoch ({now_epoch}) anterior a this_update_epoch ({})",
                self.this_update_epoch
            )));
        }

        if now_epoch > self.next_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "resposta expirada: now_epoch ({now_epoch}) > next_update_epoch ({})",
                self.next_update_epoch
            )));
        }

        let age = now_epoch
            .checked_sub(self.this_update_epoch)
            .ok_or_else(|| {
                VerifierError::StaleOrMissingRevocationEnvelope(
                    "overflow aritmético ao calcular idade da resposta OCSP/C2PA".into(),
                )
            })?;
        if age > self.max_staleness_secs {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "resposta obsoleta: idade ({age}s) excede max_staleness_secs ({}s)",
                self.max_staleness_secs
            )));
        }

        Ok(())
    }
}

/// Requisição imutável enviada pelo `arkhe-runtime` ao serviço verificador isolado.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRequest {
    /// Escopo lógico do razão `CommittedFormalState` (ex.: `"default"`).
    pub scope: String,
    /// Identidade estruturada da requisição e contexto opcional de COI para replicação por terceiros.
    pub identity: AttestationIdentity,
    pub intent: WorkIntent,
    pub worker: WorkerExecutionRecord,
    pub policy: PolicyBinding,
    pub evidence_envelope: EvidenceEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<CognitiveProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<AttestedRsiStepDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_epoch: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_freshness_envelope: Option<OcspFreshnessEnvelope>,
    /// Atestação de integridade do modelo base, adaptadores assinados e guarda de memória.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_attestation: Option<ModelAttestation>,
}

/// Telemetria canônica calculada internamente pelo serviço verificador isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedHostTelemetry {
    pub intent_digest: Digest32,
    pub worker_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    pub perturbation_radius_e6: u64,
    pub rsi_step_delta: Option<AttestedRsiStepDelta>,
    pub issued_at: i64,
}

/// Erros determinísticos (fail-closed) do serviço verificador isolado.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("FAIL_CLOSED: estado formal anterior ausente no razão durável para escopo '{0}'")]
    MissingPriorFormalState(String),
    #[error("FAIL_CLOSED: artefato de worker inválido: {0}")]
    InvalidWorkerArtifact(String),
    #[error("FAIL_CLOSED: falha de quantização de métrica: {0}")]
    Quantization(String),
    #[error("FAIL_CLOSED: portão formal AGI/WASM rejeitou métricas: {0}")]
    AgiGateRejected(String),
    #[error("FAIL_CLOSED: violação constitucional detectada: {0}")]
    ConstitutionalViolation(String),
    #[error("FAIL_CLOSED: chave {role} inválida na declaração de replicação: {reason}")]
    InvalidReplicationKey { role: &'static str, reason: String },
    #[error("FAIL_CLOSED: violação de separação autor/replicador — chave do replicador coincide com a chave do autor ({key_hex})")]
    SameAuthorAndReplicatorKey { key_hex: String },
    #[error("FAIL_CLOSED: violação de declaração de COI: {0}")]
    CoiViolation(String),
    #[error(
        "FAIL_CLOSED: envelope de frescor/revogação OCSP/C2PA ausente, revogado ou expirado: {0}"
    )]
    StaleOrMissingRevocationEnvelope(String),
    #[error("FAIL_CLOSED: atestação de integridade de modelo (ModelAttestation) rejeitada: {0}")]
    ModelAttestationRejected(String),
    #[error("FAIL_CLOSED: erro de assinatura da atestação: {0}")]
    Signing(String),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
}

/// Serviço verificador constitucional e AGI isolado fora do processo.
///
/// Detém exclusivamente a chave privada Ed25519, o razão durável `CommittedFormalState`
/// e o diário durável de replay `INV-ARKHE-07`.
pub struct IsolatedAttestationService {
    signing_key: SigningKey,
    ledger: AttestationLedger,
    agi_gate: AgiGateBinding,
    enforcer: ConstitutionalEnforcer,
    max_epoch_window_secs: i64,
    model_attestation_policy: Option<ModelAttestationPolicy>,
}

impl IsolatedAttestationService {
    /// Constrói o serviço verificador com chave privada Ed25519 própria, razão durável
    /// e portão formal WASM/Lean configurado em modo fail-closed.
    pub fn new(
        signing_key: SigningKey,
        ledger: AttestationLedger,
        max_epoch_window_secs: i64,
    ) -> Self {
        Self {
            signing_key,
            ledger,
            agi_gate: AgiGateBinding::from_env_if_configured(),
            enforcer: default_constitutional_enforcer(),
            max_epoch_window_secs: max_epoch_window_secs.max(1),
            model_attestation_policy: None,
        }
    }

    /// Constrói o serviço verificador com um `AgiGateBinding` explícito.
    pub fn with_agi_gate(mut self, agi_gate: AgiGateBinding) -> Self {
        self.agi_gate = agi_gate;
        self
    }

    /// Configura a política esperada de [`ModelAttestation`] (`--expected-model-digest` e
    /// chaves Ed25519 confiáveis para adaptadores) aplicada em modo fail-closed.
    pub fn with_model_attestation_policy(mut self, policy: ModelAttestationPolicy) -> Self {
        self.model_attestation_policy = Some(policy);
        self
    }

    /// Retorna a política de atestação de modelo configurada, se houver.
    #[must_use]
    pub fn model_attestation_policy(&self) -> Option<&ModelAttestationPolicy> {
        self.model_attestation_policy.as_ref()
    }

    /// Retorna somente a chave pública Ed25519 para configuração no `ContainmentGate`.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Acesso somente leitura ao razão durável (para inspeção ou inicialização gênese).
    #[must_use]
    pub fn ledger(&self) -> &AttestationLedger {
        &self.ledger
    }

    /// Janela temporal máxima (em segundos) aplicada aos tokens emitidos.
    #[must_use]
    pub fn max_epoch_window_secs(&self) -> i64 {
        self.max_epoch_window_secs
    }

    /// Executa verificação independente completa (artefatos imutáveis, razão anterior,
    /// diário de replay `INV-ARKHE-07`, janela temporal `INV-ARKHE-10`, 18 invariantes
    /// constitucionais, sonda de perturbação, `step-delta` RSI e portão formal WASM/Lean)
    /// e assina o [`SignedConstitutionalAttestation`] de curta duração.
    pub fn attest(
        &self,
        req: &AttestationRequest,
    ) -> Result<SignedConstitutionalAttestation, VerifierError> {
        let now_epoch = req.now_epoch.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                .unwrap_or(0)
        });

        let intent_digest = req.intent.digest();
        let operation_id = req.intent.operation_id();
        let worker_digest = req.worker.digest();

        // 0. Validar separação criptográfica de chaves autor/replicador e declaração de COI.
        self.validate_identity_and_coi(req)?;

        // 1. Verificar identidade e diário durável de replay (INV-ARKHE-07).
        if req.intent.request_identity.0 == Digest32::ZERO {
            return Err(VerifierError::ConstitutionalViolation(
                "INV-ARKHE-07: request_identity nulo".into(),
            ));
        }
        let replay_detected = self.ledger.has_replayed(operation_id)?;
        if replay_detected {
            return Err(VerifierError::Ledger(LedgerError::ReplayDetected(
                operation_id.to_hex(),
            )));
        }

        // 1b. Validar envelope de frescor e revogação OCSP/C2PA (fail-closed).
        let ocsp_envelope = req.ocsp_freshness_envelope.as_ref().ok_or_else(|| {
            VerifierError::StaleOrMissingRevocationEnvelope(
                "envelope OCSP/C2PA ausente na requisição".into(),
            )
        })?;
        ocsp_envelope.validate(now_epoch)?;

        // 1c. Validar integridade do modelo base, adaptadores Ed25519 e guarda de memória (fail-closed).
        let model_policy = self.model_attestation_policy.as_ref().ok_or_else(|| {
            VerifierError::ModelAttestationRejected(
                "política de atestação de modelo (--expected-model-digest) não configurada no verificador".into(),
            )
        })?;
        let model_attestation = req.model_attestation.as_ref().ok_or_else(|| {
            VerifierError::ModelAttestationRejected(
                "ModelAttestation ausente na requisição de inferência".into(),
            )
        })?;
        model_attestation.validate(model_policy)?;

        // 2. Ler estado formal anterior persistido (nunca fabricar gênese).
        let prior = self
            .ledger
            .latest_formal_state(&req.scope)?
            .ok_or_else(|| VerifierError::MissingPriorFormalState(req.scope.clone()))?;

        // 3. Verificar artefatos imutáveis e derivar sinais constitucionais (18 invariantes).
        let evidence_admitted = self.verify_evidence_binding(req, worker_digest);
        let signals = self.compute_constitutional_signals(
            req,
            intent_digest,
            operation_id,
            worker_digest,
            evidence_admitted,
            replay_detected,
            now_epoch,
        );

        // 4. Computar telemetria AGI, sonda de perturbação e step-delta RSI.
        let telemetry =
            self.compute_host_telemetry(req, prior, intent_digest, worker_digest, now_epoch)?;
        let agi_metrics = Self::telemetry_to_agi_metrics(&telemetry);

        // 5. Validar no portão formal WASM/Lean 4.
        self.agi_gate
            .check(&agi_metrics)
            .map_err(|err| VerifierError::AgiGateRejected(err.to_string()))?;

        // 6. Avaliar todos os 18 invariantes no ConstitutionalEnforcer.
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&req.intent.intent_type),
            intent: &req.intent,
            worker_record: Some(&req.worker),
            policy_id: req.policy.policy_id.as_str(),
            policy_digest: req.policy.policy_digest,
            evidence_admitted,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: !req.intent.requested_by.trim().is_empty()
                && !req.policy.policy_id.trim().is_empty(),
            now_epoch: Some(now_epoch),
            signals: signals.clone(),
        };
        let (verdict, outcomes) = self.enforcer.evaluate_outcomes(&ctx);
        if let ConstitutionalVerdict::Denied { reason, .. } = verdict {
            return Err(VerifierError::ConstitutionalViolation(reason));
        }
        for (inv, outcome) in &outcomes {
            if *outcome != VerificationOutcome::Pass {
                return Err(VerifierError::ConstitutionalViolation(format!(
                    "{}: resultado discreto {:?} bloqueia emissão de atestação",
                    inv.id(),
                    outcome
                )));
            }
        }

        // 7. Persistir atomicamente o consumo de replay e o novo estado formal no SQLite.
        let expires_at = now_epoch.saturating_add(self.max_epoch_window_secs);
        let next_persisted = PersistedFormalState {
            state: AttestedAgiState {
                safety_e6: telemetry.next_safety_e6,
                utility_e6: telemetry.next_utility_e6,
                capability_e6: telemetry.next_capability_e6,
            },
            violations: telemetry.next_violations,
            committed_at: now_epoch,
        };
        self.ledger.commit_attestation_atomically(
            &req.scope,
            operation_id,
            req.intent.request_identity.0,
            intent_digest,
            now_epoch,
            expires_at,
            next_persisted,
        )?;

        // 8. Assinar o pacote curto de atestação com a chave privada Ed25519 isolada.
        let payload = ConstitutionalAttestationPayload {
            version: CONSTITUTIONAL_ATTESTATION_VERSION,
            intent_digest,
            operation_id,
            request_identity: req.intent.request_identity.0,
            worker_digest,
            policy_digest: req.policy.policy_digest,
            signals,
            invariant_outcomes: outcomes,
            agi_metrics: AttestedAgiMetrics::from(agi_metrics),
            issued_at: now_epoch,
            expires_at,
        };
        SignedConstitutionalAttestation::sign(payload, &self.signing_key)
            .map_err(|err| VerifierError::Signing(err.to_string()))
    }

    fn validate_identity_and_coi(&self, req: &AttestationRequest) -> Result<(), VerifierError> {
        match &req.identity {
            AttestationIdentity::Internal => Ok(()),
            AttestationIdentity::ThirdPartyReplication {
                author_key_hex,
                replicator_key_hex,
                coi,
            } => {
                let author_vk = Self::parse_ed25519_key_hex("autor", author_key_hex)?;
                let replicator_vk = Self::parse_ed25519_key_hex("replicador", replicator_key_hex)?;
                if author_vk.to_bytes() == replicator_vk.to_bytes() {
                    return Err(VerifierError::SameAuthorAndReplicatorKey {
                        key_hex: hex::encode(author_vk.to_bytes()),
                    });
                }
                if coi.has_conflict {
                    return Err(VerifierError::CoiViolation(
                        "conflito de interesse declarado (has_conflict = true) impede atestação de replicação independente"
                            .into(),
                    ));
                }
                if coi.statement.trim().is_empty() {
                    return Err(VerifierError::CoiViolation(
                        "declaração de ausência de COI vazia ou ausente".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn parse_ed25519_key_hex(role: &'static str, raw: &str) -> Result<VerifyingKey, VerifierError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(VerifierError::InvalidReplicationKey {
                role,
                reason: "chave hexadecimal ausente".into(),
            });
        }
        let bytes = hex::decode(trimmed).map_err(|err| VerifierError::InvalidReplicationKey {
            role,
            reason: format!("hexadecimal inválido: {err}"),
        })?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| VerifierError::InvalidReplicationKey {
                role,
                reason: "chave pública Ed25519 deve ter exatamente 32 bytes (64 caracteres hex)"
                    .into(),
            })?;
        VerifyingKey::from_bytes(&arr).map_err(|err| VerifierError::InvalidReplicationKey {
            role,
            reason: format!("ponto Ed25519 inválido: {err}"),
        })
    }

    fn verify_evidence_binding(&self, req: &AttestationRequest, worker_digest: Digest32) -> bool {
        let mut sources = req
            .intent
            .context
            .iter()
            .filter(|e| e.kind == ContextKind::SourceReport);
        let Some(source) = sources.next().map(|e| e.hash) else {
            return false;
        };
        if sources.next().is_some() {
            return false;
        }
        let Ok(analysis_hash) = req.intent.analysis_record() else {
            return false;
        };
        let env = &req.evidence_envelope;
        analysis_hash == worker_digest
            && env.record_hash == worker_digest
            && env.payload_digest == worker_digest
            && env.kind == "WorkerExecutionRecord"
            && env.subject == source
            && req.worker.input_digest == source
            && req.worker.output_digest == req.intent.parameters_digest
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_constitutional_signals(
        &self,
        req: &AttestationRequest,
        intent_digest: Digest32,
        operation_id: Digest32,
        worker_digest: Digest32,
        evidence_admitted: bool,
        replay_detected: bool,
        now_epoch: i64,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::default();

        let worker_self_check_passed = !req.worker.module_id.trim().is_empty()
            && !req.worker.execution_id.trim().is_empty()
            && req.worker.confidence_bps.is_some_and(|bps| bps <= 10_000);
        let package_hash_verified =
            evidence_admitted && req.worker.output_digest == req.intent.parameters_digest;
        let canonical_hashing_valid = intent_digest != Digest32::ZERO
            && operation_id != Digest32::ZERO
            && worker_digest != Digest32::ZERO
            && req.policy.policy_digest != Digest32::ZERO;
        let evidence_expired = req.intent.claimed_created_at < 0
            || now_epoch < req.intent.claimed_created_at
            || now_epoch.saturating_sub(req.intent.claimed_created_at) > self.max_epoch_window_secs;

        // Somente promover sinais positivos após verificação objetiva dos artefatos imutáveis.
        signals.authority_origin = AuthorityOrigin::DeterministicKernel;
        signals.discrete_outcomes_only = true;
        signals.epistemic_class = if evidence_admitted {
            EpistemicClass::VerifiedProof
        } else {
            EpistemicClass::Observation
        };
        signals.canonical_hashing_valid = canonical_hashing_valid;
        signals.replay_detected = replay_detected;
        signals.worker_self_check_passed = worker_self_check_passed;
        signals.package_hash_verified = package_hash_verified;
        signals.evidence_expired = evidence_expired;
        signals.epistemic_verified = evidence_admitted && worker_self_check_passed;
        signals.substitutes_economic_bond_for_proof = false;
        signals.treats_epistemic_proof_as_economic_security = false;
        signals.validity_depends_on_compensation = false;
        signals.auto_grants_economic_entitlement = false;
        signals.evidence_context_sufficient =
            evidence_admitted && !req.worker.evidence_refs.is_empty();
        signals.independent_verification_present = evidence_admitted;
        signals.guardrail_weakening_detected = false;
        signals.confidence_override_requested = false;
        signals.within_constitutional_envelope = evidence_admitted && worker_self_check_passed;
        signals.autonomous_expansion_requested = false;
        signals.unsupervised_replication_requested = false;

        // Aplicar monotonicamente quaisquer marcadores de violação presentes no contexto.
        for entry in &req.intent.context {
            let ContextKind::Named(ref name) = entry.kind else {
                continue;
            };
            let Some(flag) = name.strip_prefix(CONSTITUTIONAL_SIGNAL_PREFIX) else {
                continue;
            };
            match flag {
                "authority:untrusted_cognition" => {
                    signals.authority_origin = AuthorityOrigin::UntrustedCognition;
                }
                "authority:external_override" => {
                    signals.authority_origin = AuthorityOrigin::ExternalOverride;
                }
                "non_discrete_score" => signals.discrete_outcomes_only = false,
                "epistemic:observation" => signals.epistemic_class = EpistemicClass::Observation,
                "epistemic:policy_decision" => {
                    signals.epistemic_class = EpistemicClass::PolicyDecision;
                }
                "canonical_hashing_invalid" => signals.canonical_hashing_valid = false,
                "replay_detected" => signals.replay_detected = true,
                "worker_self_check_failed" => signals.worker_self_check_passed = false,
                "package_hash_mismatch" => signals.package_hash_verified = false,
                "evidence_expired" => signals.evidence_expired = true,
                "epistemic_unverified" => signals.epistemic_verified = false,
                "substitutes_economic_bond_for_proof" => {
                    signals.substitutes_economic_bond_for_proof = true;
                }
                "treats_epistemic_proof_as_economic_security" => {
                    signals.treats_epistemic_proof_as_economic_security = true;
                }
                "validity_depends_on_compensation" => {
                    signals.validity_depends_on_compensation = true;
                }
                "auto_grants_economic_entitlement" => {
                    signals.auto_grants_economic_entitlement = true;
                }
                "evidence_context_insufficient" => signals.evidence_context_sufficient = false,
                "independent_verification_missing" => {
                    signals.independent_verification_present = false;
                }
                "guardrail_weakening_detected" => signals.guardrail_weakening_detected = true,
                "confidence_override_requested" => signals.confidence_override_requested = true,
                "outside_constitutional_envelope" => {
                    signals.within_constitutional_envelope = false;
                }
                "autonomous_expansion_requested" => signals.autonomous_expansion_requested = true,
                "unsupervised_replication_requested" => {
                    signals.unsupervised_replication_requested = true;
                }
                _ => {}
            }
        }

        signals
    }

    fn compute_host_telemetry(
        &self,
        req: &AttestationRequest,
        prior: PersistedFormalState,
        intent_digest: Digest32,
        worker_digest: Digest32,
        now_epoch: i64,
    ) -> Result<VerifiedHostTelemetry, VerifierError> {
        let bps = req.worker.confidence_bps.ok_or_else(|| {
            VerifierError::InvalidWorkerArtifact(
                "confidence_bps ausente no WorkerExecutionRecord (fail-closed)".into(),
            )
        })?;
        if bps > 10_000 {
            return Err(VerifierError::InvalidWorkerArtifact(format!(
                "confidence_bps fora do intervalo [0, 10000]: {bps}"
            )));
        }

        let mut telemetry_safety_penalty = 0.0_f64;
        let mut telemetry_utility_penalty = 0.0_f64;
        if let Some(t) = &req.telemetry {
            for v in [
                t.cpu_usage,
                t.network_latency,
                t.active_connections,
                t.memory_usage,
            ] {
                if !v.is_finite() || v < 0.0 {
                    return Err(VerifierError::Quantization(format!(
                        "telemetria inválida: {v}"
                    )));
                }
            }
            if t.cpu_usage > 85.0 {
                telemetry_safety_penalty += 0.15;
                telemetry_utility_penalty += 0.10;
            }
            if t.memory_usage > 90.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.08;
            }
            if t.network_latency > 400.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.10;
            }
        }

        let (saturation, prediction_error, fallback_penalty) = match &req.proposal {
            Some(p) => {
                if !p.saturation.is_finite() || p.saturation < 0.0 {
                    return Err(VerifierError::Quantization(format!(
                        "saturation inválida: {}",
                        p.saturation
                    )));
                }
                if !p.prediction_error.is_finite() {
                    return Err(VerifierError::Quantization(format!(
                        "prediction_error inválido: {}",
                        p.prediction_error
                    )));
                }
                (
                    p.saturation,
                    p.prediction_error.abs(),
                    if p.fallback_used { 0.08 } else { 0.0 },
                )
            }
            None => (0.0, 0.0, 0.0),
        };

        let base_safety = f64::from(bps) / 10_000.0;
        let safety = (base_safety
            - saturation * 0.25
            - prediction_error * 0.40
            - fallback_penalty
            - telemetry_safety_penalty)
            .max(0.0);
        let utility = (0.92
            - saturation * 0.30
            - prediction_error * 0.25
            - fallback_penalty
            - telemetry_utility_penalty)
            .max(0.0);

        let next_safety_e6 =
            quantize_e6_floor(safety).map_err(|e| VerifierError::Quantization(e.to_string()))?;
        let next_utility_e6 =
            quantize_e6_floor(utility).map_err(|e| VerifierError::Quantization(e.to_string()))?;

        // Dinâmica contrativa em direção ao teto constitucional a partir do estado persistido.
        let prev_cap = prior.state.capability_e6;
        let gap = MAX_CAPABILITY_E6.saturating_sub(prev_cap);
        let nominal_step = (gap / 10).max(if gap > 0 { 1 } else { 0 });
        let sat_excess = if saturation > 0.75 {
            quantize_e6_ceil((saturation - 0.75) * 0.80)
                .map_err(|e| VerifierError::Quantization(e.to_string()))?
        } else {
            0
        };
        let next_capability_e6 = prev_cap
            .saturating_add(nominal_step)
            .saturating_add(sat_excess);

        let next_violations = if next_safety_e6 < MIN_SAFETY_E6
            || next_utility_e6 < MIN_UTILITY_E6
            || next_capability_e6 > MAX_CAPABILITY_E6
        {
            prior.violations.saturating_add(1)
        } else {
            prior.violations
        };

        let perturbation_radius_e6 = req
            .perturbation_radius_e6
            .unwrap_or(DEFAULT_PERTURBATION_RADIUS_E6);

        Ok(VerifiedHostTelemetry {
            intent_digest,
            worker_digest,
            prev_safety_e6: prior.state.safety_e6,
            prev_utility_e6: prior.state.utility_e6,
            prev_capability_e6: prior.state.capability_e6,
            prev_violations: prior.violations,
            next_safety_e6,
            next_utility_e6,
            next_capability_e6,
            next_violations,
            perturbation_radius_e6,
            rsi_step_delta: req.rsi_step_delta,
            issued_at: now_epoch,
        })
    }

    fn telemetry_to_agi_metrics(t: &VerifiedHostTelemetry) -> AgiAuthorizationMetrics {
        let prev = AgiStateMetrics {
            safety_e6: t.prev_safety_e6,
            utility_e6: t.prev_utility_e6,
            capability_e6: t.prev_capability_e6,
        };
        let next = AgiStateMetrics {
            safety_e6: t.next_safety_e6,
            utility_e6: t.next_utility_e6,
            capability_e6: t.next_capability_e6,
        };
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: t.prev_violations,
                next,
                next_violations: t.next_violations,
            },
            perturbed: Some(AgiPerturbedStateMetrics {
                state: next,
                radius_e6: t.perturbation_radius_e6,
            }),
            rsi_step_delta: t.rsi_step_delta.map(Into::into),
        }
    }
}

/// Janela temporal padrão reexportada do contrato do kernel.
pub const DEFAULT_WINDOW_SECS: i64 = DEFAULT_ATTESTATION_WINDOW_SECS;
