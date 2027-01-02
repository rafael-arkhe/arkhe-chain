//! Contrato canônico `AgiProtocolDispatchEnvelope` (`P9 -> P8 -> P7-HLC -> P6`) e
//! verificador *fail-closed* (`AgiProtocolVerifier::verify_chain`).
//!
//! Esquema JSON 100% compatível com `arkhe-usf::contracts` (`arkhe-os`), enforçando:
//! - `P8` (`AOS-IDENTITY-BINDING-001` v0.4): `binding_lifecycle_state == VERIFIED_IN_SCOPE`,
//!   `grants_arkhe_authority == false`, escopo fechado sem vínculos universais ou curingas,
//!   referência válida a `AOS-AUTH-001` (`UNVERIFIED_IDENTITY_SCOPE`).
//! - `P7-HLC` (`AOS-CAUSALITY-001`): `trace_correlation_implies_causal_order == false`,
//!   HLC estritamente monotônico com deriva física limitada, `causal_frontier_ref` válido
//!   e `causal_parent_event_ids` não vazio (`CAUSAL_FRONTIER_BROKEN`).
//! - `P6` (`AOS-INTENT-001` v0.4): derivação determinística de `K_idem`, *generation fencing*
//!   monotônico (`generation_epoch >= min_generation`), `allow_stale_generation == false`,
//!   outbox atômico com `durable_fsync_confirmed == true` e `redefines_effect_states == false`
//!   (`INTENT_FENCE_STALE`).
//! - Trava normativa: `FREEZE = NOT_AUTHORIZED` (`USF_FREEZE_GATE_CODE`) e
//!   `require_human_boundary == true`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Versão fechada do contrato `AOS-IDENTITY-BINDING-001` (`P8` / `UCF-M04`).
pub const AOS_IDENTITY_BINDING_SCHEMA_VERSION: &str = "aos.ucf.identity-binding.v0.1";
/// Identificador normativo do contrato de vinculação de identidade (`P8`).
pub const AOS_IDENTITY_BINDING_CONTRACT_ID: &str = "AOS-IDENTITY-BINDING-001";
/// Versão fechada do contrato `AOS-CAUSALITY-001` (`P7-HLC` / `UCF-M07`).
pub const AOS_CAUSALITY_SCHEMA_VERSION: &str = "aos.ucf.causality.v0.1";
/// Identificador normativo do contrato de causalidade distribuída e HLC (`P7-HLC`).
pub const AOS_CAUSALITY_CONTRACT_ID: &str = "AOS-CAUSALITY-001";
/// Versão fechada do contrato `AOS-INTENT-001` (`P6` / `UCF-M17`).
pub const AOS_INTENT_SCHEMA_VERSION: &str = "aos.ucf.intent.v0.1";
/// Identificador normativo do contrato de intenção durável e outbox (`P6`).
pub const AOS_INTENT_CONTRACT_ID: &str = "AOS-INTENT-001";
/// Separador de domínio canônico para derivação determinística de `K_idem` (`AOS-INTENT-001` / `UCF-M17`).
pub const AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR: &str = "ARKHE/AOS-INTENT/K_IDEM/v1";
/// `$id` imutável do contrato central `AOS-AUTH-001`.
pub const AOS_CORE_AUTH_CONTRACT_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
/// `$id` imutável do contrato central `AOS-EFFECT-001`.
pub const AOS_CORE_EFFECT_CONTRACT_ID: &str =
    "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
/// `$id` imutável do contrato central `AOS-RECOVERY-001`.
pub const AOS_CORE_RECOVERY_CONTRACT_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";
/// Trava normativa imutável: `FREEZE = NOT_AUTHORIZED`.
pub const USF_FREEZE_GATE_CODE: &str = "NOT_AUTHORIZED";

/// Códigos canônicos de rejeição *fail-closed* para o `AgiProtocolDispatchEnvelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgiProtocolRejectionCode {
    /// Falha de identidade/escopo (`P8` / `P9` / `FREEZE`): envelope ausente, estado fora de
    /// `VERIFIED_IN_SCOPE`, vínculo universal, autoridade forjada ou divergência de escopo.
    UnverifiedIdentityScope,
    /// Falha causal (`P7-HLC`): HLC regressivo/estagnado, deriva física excessiva,
    /// `causal_parent_event_ids` vazio ou `causal_frontier_ref` inválido.
    CausalFrontierBroken,
    /// Falha de intenção ou *generation fencing* (`P6`): `generation_epoch` obsoleta,
    /// `K_idem` divergente/conflitante ou outbox sem `durable_fsync_confirmed`.
    IntentFenceStale,
    /// Falha de vinculação de ator autenticado (`P8`): `canonical_agent_id` do envelope
    /// diverge do ator autenticado esperado (`requested_by` / `state.actor`).
    ActorIdentityMismatch,
}

impl AgiProtocolRejectionCode {
    /// Retorna a representação canônica em `SCREAMING_SNAKE_CASE`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedIdentityScope => "UNVERIFIED_IDENTITY_SCOPE",
            Self::CausalFrontierBroken => "CAUSAL_FRONTIER_BROKEN",
            Self::IntentFenceStale => "INTENT_FENCE_STALE",
            Self::ActorIdentityMismatch => "ACTOR_IDENTITY_MISMATCH",
        }
    }
}

impl fmt::Display for AgiProtocolRejectionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erro estruturado *fail-closed* retornado por [`AgiProtocolVerifier::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("FAIL_CLOSED [{code}]: {detail}")]
pub struct AgiProtocolError {
    pub code: AgiProtocolRejectionCode,
    pub detail: String,
}

impl AgiProtocolError {
    #[must_use]
    pub fn new(code: AgiProtocolRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub const fn code(&self) -> AgiProtocolRejectionCode {
        self.code
    }
}

/// Referências imutáveis por `$id` aos contratos centrais do Arkhe-OS (`AUTH`/`EFFECT`/`RECOVERY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImmutableCoreContractRefs {
    pub auth_contract_id: String,
    pub effect_contract_id: String,
    pub recovery_contract_id: String,
}

impl ImmutableCoreContractRefs {
    /// Retorna as referências imutáveis canônicas aos contratos centrais `AUTH`, `EFFECT` e `RECOVERY`.
    #[must_use]
    pub fn canonical() -> Self {
        Self {
            auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
            effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
            recovery_contract_id: AOS_CORE_RECOVERY_CONTRACT_ID.to_string(),
        }
    }

    fn validate_fail_closed(
        &self,
        plane: &str,
        code: AgiProtocolRejectionCode,
    ) -> Result<(), AgiProtocolError> {
        if self.auth_contract_id != AOS_CORE_AUTH_CONTRACT_ID
            || self.effect_contract_id != AOS_CORE_EFFECT_CONTRACT_ID
            || self.recovery_contract_id != AOS_CORE_RECOVERY_CONTRACT_ID
        {
            return Err(AgiProtocolError::new(
                code,
                format!(
                    "{plane}: immutable_contract_refs diverge dos $id canônicos de AOS-AUTH/EFFECT/RECOVERY-001"
                ),
            ));
        }
        Ok(())
    }
}

/// Ciclo de vida fechado de verificação de identidade federada (`P8` / `UCF-M04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityLifecycleState {
    Declared,
    Observed,
    Authenticated,
    Bound,
    VerifiedInScope,
    Revoked,
    Unknown,
}

/// Escopo fechado de vinculação de identidade no plano P8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityBindingScopeKind {
    Scoped,
    Universal,
}

/// Restrição de escopo fechada do registro `AOS-IDENTITY-BINDING-001` (`P8` / `T-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityBindingScope {
    pub scope_kind: IdentityBindingScopeKind,
    pub scope_id: String,
    pub allowed_target_resources: Vec<String>,
}

/// Tipos suportados de identidade de protocolo em `AOS-IDENTITY-BINDING-001` (`P8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolIdentityType {
    SpiffeX509Svid,
    Did,
    Ucan,
    Libp2pPeerId,
    KeyThumbprint,
}

/// Declaração individual de identidade externa vinculada ao agente (`P8` / `UCF-M04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolIdentityClaim {
    pub identity_type: ProtocolIdentityType,
    pub identity_value: String,
    pub verification_method: String,
    pub claim_issuer: String,
    pub trust_domain: String,
    pub validity_not_before_utc: String,
    pub validity_not_after_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
}

/// Referência imutável a uma decisão/token emitido por `AOS-AUTH-001` (`UCF-I01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthTokenReference {
    pub auth_contract_id: String,
    pub auth_decision_id: String,
    pub auth_capability_id: String,
    pub auth_decision_digest: String,
}

/// Registro normativo canônico `AOS-IDENTITY-BINDING-001` (`P8` — Identity & Attestation Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosIdentityBindingRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub binding_id: String,
    pub canonical_agent_id: String,
    pub protocol_identities: Vec<ProtocolIdentityClaim>,
    pub binding_lifecycle_state: IdentityLifecycleState,
    pub grants_arkhe_authority: bool,
    pub authority_token_ref: Option<AuthTokenReference>,
    #[serde(default)]
    pub workload_attestation_ref: Option<String>,
    #[serde(default)]
    pub device_attestation_ref: Option<String>,
    pub key_possession_proof_ref: String,
    pub binding_policy_id: String,
    pub binding_policy_version: String,
    pub binding_revocation_epoch: u64,
    pub issued_at_utc: String,
    pub expires_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_scope: Option<IdentityBindingScope>,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

impl AosIdentityBindingRecord {
    /// Retorna `true` somente quando o estado de verificação é `VERIFIED_IN_SCOPE`.
    #[must_use]
    pub const fn is_verified_in_scope(&self) -> bool {
        matches!(
            self.binding_lifecycle_state,
            IdentityLifecycleState::VerifiedInScope
        )
    }
}

/// Componentes determinísticos do Hybrid Logical Clock (`P7-HLC` / `UCF-M07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridLogicalClock {
    pub hlc_physical_ms: u64,
    pub hlc_logical_counter: u64,
    pub hlc_node_id: String,
    pub max_physical_drift_ms: u64,
}

/// Referência imutável à fronteira causal do domínio de consistência (`P7-HLC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalFrontierRef {
    pub frontier_id: String,
    pub frontier_digest: String,
    pub replica_count: u64,
}

/// Base formal de ordenação causal admitida por `AOS-CAUSALITY-001` (`UCF-I13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CausalOrderBasis {
    HlcAndParents,
    CausalFrontier,
    VectorClockDomain,
}

/// Correlação de observabilidade (W3C Trace Context), estritamente separada de causalidade (`P7-HLC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceCorrelation {
    pub correlation_id: String,
    pub trace_id: String,
    pub span_id: String,
}

/// Registro normativo canônico `AOS-CAUSALITY-001` (`P7-HLC` — Causality & Evidence Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosCausalityRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub causality_record_id: String,
    pub event_ref: String,
    pub consistency_domain: String,
    pub hlc: HybridLogicalClock,
    pub causal_frontier_ref: CausalFrontierRef,
    pub causal_parent_event_ids: Vec<String>,
    pub causal_order_basis: CausalOrderBasis,
    pub trace_correlation: TraceCorrelation,
    pub trace_correlation_implies_causal_order: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_wall_time_utc: Option<String>,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

/// Classificação de risco derivada de `AOS-UCF-RISK-CLASSIFICATION-v0.1` (`P6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AosRiskTier {
    R0,
    R1,
    R2,
    R3,
    R4,
}

/// Tupla canônica de derivação da chave lógica de idempotência `K_idem` (`P6` / `UCF-M17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotencyKeyDerivation {
    pub domain_separator: String,
    pub intent_id: String,
    pub lineage_id: String,
    pub target_resource_id: String,
    pub target_action_id: String,
    pub destination_id: String,
    pub k_idem_digest: String,
}

/// Estado local do Transactional Outbox (nunca sobrepõe `EffectState` de `AOS-EFFECT-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutboxStatus {
    PendingLocalTx,
    CommittedToOutbox,
    HandoffReady,
    CancelledBeforeHandoff,
}

/// Registro local de Transactional Outbox persistido antes do handoff (`P6` / `UCF-M17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionalOutboxRecord {
    pub outbox_id: String,
    pub local_tx_id: String,
    pub outbox_status: OutboxStatus,
    pub atomic_with_local_state: bool,
    pub durable_fsync_confirmed: bool,
    pub committed_at_utc: String,
}

/// Referência imutável ao registro de efeito gerenciado por `AOS-EFFECT-001` (`P6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectLedgerRef {
    pub effect_contract_id: String,
    pub effect_intent_ref: String,
}

/// Guarda monotônica de *generation fencing* em `AOS-INTENT-001` (`P6` / `T-31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationFencingGuard {
    pub generation_epoch: u64,
    pub fencing_token_id: String,
    pub fencing_scope_resource_id: String,
    pub allow_stale_generation: bool,
}

/// Registro normativo canônico `AOS-INTENT-001` (`P6` — Protocol Orchestration Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosIntentRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub intent_id: String,
    pub lineage_id: String,
    pub destination_id: String,
    pub risk_tier: AosRiskTier,
    pub k_idem: IdempotencyKeyDerivation,
    pub outbox_record: TransactionalOutboxRecord,
    pub identity_binding_ref: String,
    pub causality_record_ref: String,
    pub auth_decision_ref: String,
    pub effect_ledger_ref: EffectLedgerRef,
    pub redefines_effect_states: bool,
    pub fencing_guard: GenerationFencingGuard,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

impl AosIntentRecord {
    /// Retorna a época monotônica de *generation fencing* da intenção (`P6`).
    #[must_use]
    pub const fn generation_epoch(&self) -> u64 {
        self.fencing_guard.generation_epoch
    }
}

/// Envelope de despacho canônico (`P9 -> P8 -> P7-HLC -> P6`) propagado de
/// `arkhe-ai-mcp` para `arkhe-runtime` e `arkhe-broker-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgiProtocolDispatchEnvelope {
    pub freeze_gate: String,
    pub require_human_boundary: bool,
    pub observed_physical_ms: u64,
    pub identity_binding: AosIdentityBindingRecord,
    pub causality: AosCausalityRecord,
    pub intent: AosIntentRecord,
}

/// Comprovante determinístico emitido após verificação composta *fail-closed*
/// de `P8 -> P7-HLC -> P6` via [`AgiProtocolVerifier::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAgiProtocolEnvelope {
    pub binding_id: String,
    pub canonical_agent_id: String,
    pub auth_decision_id: String,
    pub causality_record_id: String,
    pub consistency_domain: String,
    pub hlc_physical_ms: u64,
    pub hlc_logical_counter: u64,
    pub intent_id: String,
    pub generation_epoch: u64,
    pub k_idem_digest: String,
    pub outbox_id: String,
    pub effect_intent_ref: String,
    pub freeze_gate: String,
}

/// Interface contratual dos verificadores *fail-closed* `P8 -> P7-HLC -> P6`
/// usada em `arkhe-runtime` e `arkhe-broker-daemon`.
pub trait AgiProtocolVerifier: Send + Sync {
    /// Executa a verificação composta e atômica `P8 -> P7-HLC -> P6` validando
    /// `FREEZE = NOT_AUTHORIZED`, `VERIFIED_IN_SCOPE`, monotonicidade HLC,
    /// *generation fencing* e vinculação cruzada antes de atualizar watermarks.
    fn verify_chain(
        &self,
        envelope: &AgiProtocolDispatchEnvelope,
        observed_physical_ms: u64,
    ) -> Result<VerifiedAgiProtocolEnvelope, AgiProtocolError>;

    /// Executa a verificação composta `P8 -> P7-HLC -> P6` vinculada ao ator autenticado
    /// (`expected_actor`), rejeitando *fail-closed* com [`AgiProtocolRejectionCode::ActorIdentityMismatch`]
    /// antes de qualquer mutação de estado quando `expected_actor` é vazio ou
    /// `envelope.identity_binding.canonical_agent_id != expected_actor`.
    fn verify_chain_for_actor(
        &self,
        envelope: &AgiProtocolDispatchEnvelope,
        observed_physical_ms: u64,
        expected_actor: &str,
    ) -> Result<VerifiedAgiProtocolEnvelope, AgiProtocolError> {
        if expected_actor.trim().is_empty()
            || envelope.identity_binding.canonical_agent_id != expected_actor
        {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::ActorIdentityMismatch,
                format!(
                    "P8/AOS-IDENTITY-BINDING-001: canonical_agent_id ('{}') diverge do ator autenticado esperado ('{}')",
                    envelope.identity_binding.canonical_agent_id, expected_actor
                ),
            ));
        }
        self.verify_chain(envelope, observed_physical_ms)
    }

    /// Avança monotonicamente o piso de *generation fencing* (`P6`) para `target_resource`.
    fn advance_fencing_generation(
        &self,
        target_resource: &str,
        new_generation: u64,
    ) -> Result<u64, AgiProtocolError>;

    /// Retorna o piso atual de *generation fencing* (`P6`) para `target_resource`.
    fn current_fencing_generation(&self, target_resource: &str) -> u64;

    /// Retorna a última tupla HLC `(hlc_physical_ms, hlc_logical_counter)` aceita
    /// no domínio de consistência informado (`P7-HLC`).
    fn last_causal_hlc(&self, consistency_domain: &str) -> Option<(u64, u64)>;
}

#[derive(Debug, Default)]
struct VerifierState {
    revocation_epoch: u64,
    hlc_watermarks: BTreeMap<(String, String), (u64, u64)>,
    fencing_generation_by_resource: BTreeMap<String, u64>,
    intent_k_idem_registry: BTreeMap<String, String>,
}

/// Implementação thread-safe e determinística de [`AgiProtocolVerifier`] para
/// `arkhe-runtime` e `arkhe-broker-daemon`.
#[derive(Debug)]
pub struct StatefulAgiProtocolVerifier {
    state: Mutex<VerifierState>,
}

impl Default for StatefulAgiProtocolVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl StatefulAgiProtocolVerifier {
    /// Cria um verificador com época de revogação inicial `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(VerifierState {
                revocation_epoch: 1,
                ..VerifierState::default()
            }),
        }
    }

    /// Cria um verificador com época de revogação explícita (`>= 1`).
    #[must_use]
    pub fn with_revocation_epoch(revocation_epoch: u64) -> Self {
        Self {
            state: Mutex::new(VerifierState {
                revocation_epoch: revocation_epoch.max(1),
                ..VerifierState::default()
            }),
        }
    }
}

impl AgiProtocolVerifier for StatefulAgiProtocolVerifier {
    fn verify_chain(
        &self,
        envelope: &AgiProtocolDispatchEnvelope,
        observed_physical_ms: u64,
    ) -> Result<VerifiedAgiProtocolEnvelope, AgiProtocolError> {
        if envelope.freeze_gate != USF_FREEZE_GATE_CODE {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                format!(
                    "violação da trava normativa: FREEZE deve permanecer '{USF_FREEZE_GATE_CODE}' (recebido '{}')",
                    envelope.freeze_gate
                ),
            ));
        }
        if !envelope.require_human_boundary {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                "fronteira humana P9 (require_human_boundary=true) é obrigatória para despacho externo",
            ));
        }

        let mut state = self.state.lock().map_err(|_| {
            AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                "estado interno do AgiProtocolVerifier corrompido (lock poisoned)",
            )
        })?;

        let binding = &envelope.identity_binding;
        let causality = &envelope.causality;
        let intent = &envelope.intent;

        // 1. P8 (AOS-IDENTITY-BINDING-001)
        let auth_ref = validate_p8_identity_binding_pure(binding, state.revocation_epoch)?;
        let Some(ref scope) = binding.binding_scope else {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding_scope ausente para binding_id '{}' (escopo fechado obrigatório)",
                    binding.binding_id
                ),
            ));
        };
        if !scope
            .allowed_target_resources
            .iter()
            .any(|res| res == &intent.k_idem.target_resource_id)
        {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding '{}' fora do escopo autorizado para target_resource '{}'",
                    binding.binding_id, intent.k_idem.target_resource_id
                ),
            ));
        }

        // 2. P7-HLC (AOS-CAUSALITY-001)
        let hlc_key = (
            causality.consistency_domain.clone(),
            causality.hlc.hlc_node_id.clone(),
        );
        let prev_hlc = state.hlc_watermarks.get(&hlc_key).copied();
        validate_p7_hlc_causality_pure(causality, observed_physical_ms, prev_hlc)?;

        // 3. P6 (AOS-INTENT-001 com generation fencing)
        let existing_intent = state
            .intent_k_idem_registry
            .get(&intent.k_idem.k_idem_digest)
            .map(String::as_str);
        let min_generation = state
            .fencing_generation_by_resource
            .get(&intent.k_idem.target_resource_id)
            .copied()
            .unwrap_or(1);
        validate_p6_intent_and_outbox_pure(intent, existing_intent, min_generation)?;

        // 4. Vinculação cruzada P8 <-> P7-HLC <-> P6 antes de mutar estado.
        if intent.identity_binding_ref != binding.binding_id {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                format!(
                    "P6/P8: intent.identity_binding_ref ('{}') diverge de binding.binding_id ('{}')",
                    intent.identity_binding_ref, binding.binding_id
                ),
            ));
        }
        if intent.causality_record_ref != causality.causality_record_id {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::CausalFrontierBroken,
                format!(
                    "P6/P7-HLC: intent.causality_record_ref ('{}') diverge de causality.causality_record_id ('{}')",
                    intent.causality_record_ref, causality.causality_record_id
                ),
            ));
        }
        if intent.auth_decision_ref != auth_ref.auth_decision_id {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::UnverifiedIdentityScope,
                format!(
                    "P6/P8: intent.auth_decision_ref ('{}') diverge de authority_token_ref.auth_decision_id ('{}')",
                    intent.auth_decision_ref, auth_ref.auth_decision_id
                ),
            ));
        }

        // 5. Commit atômico do watermark HLC, piso de generation fencing e registro K_idem.
        state.hlc_watermarks.insert(
            hlc_key,
            (
                causality.hlc.hlc_physical_ms,
                causality.hlc.hlc_logical_counter,
            ),
        );
        let next_gen = min_generation.max(intent.generation_epoch());
        state
            .fencing_generation_by_resource
            .insert(intent.k_idem.target_resource_id.clone(), next_gen);
        state
            .intent_k_idem_registry
            .entry(intent.k_idem.k_idem_digest.clone())
            .or_insert_with(|| intent.intent_id.clone());

        Ok(VerifiedAgiProtocolEnvelope {
            binding_id: binding.binding_id.clone(),
            canonical_agent_id: binding.canonical_agent_id.clone(),
            auth_decision_id: auth_ref.auth_decision_id.clone(),
            causality_record_id: causality.causality_record_id.clone(),
            consistency_domain: causality.consistency_domain.clone(),
            hlc_physical_ms: causality.hlc.hlc_physical_ms,
            hlc_logical_counter: causality.hlc.hlc_logical_counter,
            intent_id: intent.intent_id.clone(),
            generation_epoch: intent.generation_epoch(),
            k_idem_digest: intent.k_idem.k_idem_digest.clone(),
            outbox_id: intent.outbox_record.outbox_id.clone(),
            effect_intent_ref: intent.effect_ledger_ref.effect_intent_ref.clone(),
            freeze_gate: envelope.freeze_gate.clone(),
        })
    }

    fn advance_fencing_generation(
        &self,
        target_resource: &str,
        new_generation: u64,
    ) -> Result<u64, AgiProtocolError> {
        if target_resource.trim().is_empty() || new_generation == 0 {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::IntentFenceStale,
                "target_resource não vazio e new_generation >= 1 são obrigatórios para generation fencing (P6)",
            ));
        }
        let mut state = self.state.lock().map_err(|_| {
            AgiProtocolError::new(
                AgiProtocolRejectionCode::IntentFenceStale,
                "estado interno do AgiProtocolVerifier corrompido (lock poisoned)",
            )
        })?;
        let current = state
            .fencing_generation_by_resource
            .get(target_resource)
            .copied()
            .unwrap_or(1);
        if new_generation < current {
            return Err(AgiProtocolError::new(
                AgiProtocolRejectionCode::IntentFenceStale,
                format!(
                    "rollback de generation fencing rejeitado fail-closed para '{target_resource}' ({new_generation} < {current})"
                ),
            ));
        }
        state
            .fencing_generation_by_resource
            .insert(target_resource.to_string(), new_generation);
        Ok(new_generation)
    }

    fn current_fencing_generation(&self, target_resource: &str) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|s| {
                s.fencing_generation_by_resource
                    .get(target_resource)
                    .copied()
            })
            .unwrap_or(1)
    }

    fn last_causal_hlc(&self, consistency_domain: &str) -> Option<(u64, u64)> {
        self.state.lock().ok().and_then(|s| {
            s.hlc_watermarks
                .iter()
                .filter(|((dom, _), _)| dom == consistency_domain)
                .map(|(_, &hlc)| hlc)
                .max()
        })
    }
}

#[derive(Serialize)]
struct KIdemCanonicalInput<'a> {
    destination_id: &'a str,
    intent_id: &'a str,
    lineage_id: &'a str,
    target_action_id: &'a str,
    target_resource_id: &'a str,
}

/// Calcula o digest determinístico `K_idem` (`sha256:<64 hex>`) segundo `AOS-INTENT-001` (`UCF-M17`):
/// `SHA256("ARKHE/AOS-INTENT/K_IDEM/v1" || 0x00 || sha256_digest(canonical_json(tupla)))`.
///
/// Compatível byte-a-byte com `arkhe_usf::contracts::compute_aos_intent_k_idem`.
#[must_use]
pub fn compute_aos_intent_k_idem(
    intent_id: &str,
    lineage_id: &str,
    target_resource_id: &str,
    target_action_id: &str,
    destination_id: &str,
) -> String {
    let payload = KIdemCanonicalInput {
        destination_id,
        intent_id,
        lineage_id,
        target_action_id,
        target_resource_id,
    };
    let canonical = serde_json::to_string(&payload).expect("KIdemCanonicalInput é serializável");
    let canonical_digest = sha256_prefixed(canonical.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.as_bytes());
    hasher.update([0x00]);
    hasher.update(canonical_digest.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Calcula digest SHA-256 canônico com prefixo `sha256:<64 hex>`.
#[must_use]
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn is_universal_or_wildcard_scope(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains('*') {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "universal" | "global" | "any" | "all" | "wildcard"
    )
}

fn require_non_empty(
    value: &str,
    field: &str,
    plane: &str,
    code: AgiProtocolRejectionCode,
) -> Result<(), AgiProtocolError> {
    if value.trim().is_empty() {
        return Err(AgiProtocolError::new(
            code,
            format!("{plane}: campo obrigatório '{field}' não pode ser vazio"),
        ));
    }
    Ok(())
}

fn is_valid_lower_hex_len(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex_part| is_valid_lower_hex_len(hex_part, 64))
}

fn is_valid_prefixed_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("blake3:"))
        .is_some_and(|hex_part| is_valid_lower_hex_len(hex_part, 64))
}

fn parse_utc_timestamp(raw: &str) -> Result<i64, ()> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.timestamp_millis())
        .map_err(|_| ())
}

fn validate_p8_identity_binding_pure<'a>(
    binding: &'a AosIdentityBindingRecord,
    current_revocation_epoch: u64,
) -> Result<&'a AuthTokenReference, AgiProtocolError> {
    const PLANE: &str = "P8/AOS-IDENTITY-BINDING-001";
    const CODE: AgiProtocolRejectionCode = AgiProtocolRejectionCode::UnverifiedIdentityScope;

    if binding.schema_version != AOS_IDENTITY_BINDING_SCHEMA_VERSION {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_IDENTITY_BINDING_SCHEMA_VERSION}')",
                binding.schema_version
            ),
        ));
    }
    if binding.contract_id != AOS_IDENTITY_BINDING_CONTRACT_ID {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_IDENTITY_BINDING_CONTRACT_ID}')",
                binding.contract_id
            ),
        ));
    }
    binding
        .immutable_contract_refs
        .validate_fail_closed(PLANE, CODE)?;
    require_non_empty(&binding.binding_id, "binding_id", PLANE, CODE)?;
    require_non_empty(
        &binding.canonical_agent_id,
        "canonical_agent_id",
        PLANE,
        CODE,
    )?;
    require_non_empty(
        &binding.key_possession_proof_ref,
        "key_possession_proof_ref",
        PLANE,
        CODE,
    )?;
    require_non_empty(&binding.binding_policy_id, "binding_policy_id", PLANE, CODE)?;
    require_non_empty(
        &binding.binding_policy_version,
        "binding_policy_version",
        PLANE,
        CODE,
    )?;

    // Invariante UCF-I01: ProtocolIdentity != ArkheAuthority.
    if binding.grants_arkhe_authority {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: grants_arkhe_authority=true rejeitado fail-closed (UCF-I01)"),
        ));
    }

    if !binding.is_verified_in_scope() {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: binding '{}' em estado {:?}; exigido VERIFIED_IN_SCOPE",
                binding.binding_id, binding.binding_lifecycle_state
            ),
        ));
    }

    if let Some(ref scope) = binding.binding_scope {
        if scope.scope_kind == IdentityBindingScopeKind::Universal {
            return Err(AgiProtocolError::new(
                CODE,
                format!("{PLANE}: vínculo universal (scope_kind=UNIVERSAL) proibido fail-closed"),
            ));
        }
        if is_universal_or_wildcard_scope(&scope.scope_id) {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: scope_id universal ou curinga '{}' rejeitado fail-closed",
                    scope.scope_id
                ),
            ));
        }
        if scope.allowed_target_resources.is_empty() {
            return Err(AgiProtocolError::new(
                CODE,
                format!("{PLANE}: binding_scope.allowed_target_resources não pode ser vazio"),
            ));
        }
        for resource in &scope.allowed_target_resources {
            if is_universal_or_wildcard_scope(resource) {
                return Err(AgiProtocolError::new(
                    CODE,
                    format!(
                        "{PLANE}: vínculo universal proibido em binding_scope: recurso alvo '{resource}' contém curinga ou escopo global"
                    ),
                ));
            }
        }
    }

    if binding.binding_revocation_epoch < 1
        || binding.binding_revocation_epoch < current_revocation_epoch
    {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: binding_revocation_epoch ({}) defasado perante época atual ({current_revocation_epoch})",
                binding.binding_revocation_epoch
            ),
        ));
    }

    let issued_at = parse_utc_timestamp(&binding.issued_at_utc)
        .map_err(|()| AgiProtocolError::new(CODE, format!("{PLANE}: issued_at_utc inválido")))?;
    let expires_at = parse_utc_timestamp(&binding.expires_at_utc)
        .map_err(|()| AgiProtocolError::new(CODE, format!("{PLANE}: expires_at_utc inválido")))?;
    if expires_at <= issued_at {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: janela temporal expirada ou invertida (expires_at_utc <= issued_at_utc)"
            ),
        ));
    }

    if binding.protocol_identities.is_empty() {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: protocol_identities não pode ser vazio"),
        ));
    }

    let mut seen_claims = BTreeSet::new();
    for claim in &binding.protocol_identities {
        require_non_empty(&claim.identity_value, "identity_value", PLANE, CODE)?;
        require_non_empty(
            &claim.verification_method,
            "verification_method",
            PLANE,
            CODE,
        )?;
        require_non_empty(&claim.claim_issuer, "claim_issuer", PLANE, CODE)?;
        require_non_empty(&claim.trust_domain, "trust_domain", PLANE, CODE)?;
        if is_universal_or_wildcard_scope(&claim.trust_domain) {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: trust_domain universal ou curinga '{}' rejeitado fail-closed",
                    claim.trust_domain
                ),
            ));
        }
        let not_before = parse_utc_timestamp(&claim.validity_not_before_utc).map_err(|()| {
            AgiProtocolError::new(CODE, format!("{PLANE}: validity_not_before_utc inválido"))
        })?;
        let not_after = parse_utc_timestamp(&claim.validity_not_after_utc).map_err(|()| {
            AgiProtocolError::new(CODE, format!("{PLANE}: validity_not_after_utc inválido"))
        })?;
        if not_after <= not_before {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: credencial '{}' com janela temporal inválida (not_after <= not_before)",
                    claim.identity_value
                ),
            ));
        }
        if let Some(ref digest) = claim.artifact_digest {
            if !is_valid_prefixed_digest(digest) {
                return Err(AgiProtocolError::new(
                    CODE,
                    format!("{PLANE}: artifact_digest '{digest}' inválido"),
                ));
            }
        }
        let canonical_claim = serde_json::to_string(claim).map_err(|e| {
            AgiProtocolError::new(CODE, format!("{PLANE}: falha ao serializar claim: {e}"))
        })?;
        if !seen_claims.insert(canonical_claim) {
            return Err(AgiProtocolError::new(
                CODE,
                format!("{PLANE}: declaração duplicada em protocol_identities"),
            ));
        }
    }

    let Some(ref auth_ref) = binding.authority_token_ref else {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: despacho bloqueado sem authority_token_ref emitido por AOS-AUTH-001 (UCF-I01)"
            ),
        ));
    };
    if auth_ref.auth_contract_id != AOS_CORE_AUTH_CONTRACT_ID {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: authority_token_ref.auth_contract_id '{}' inválido",
                auth_ref.auth_contract_id
            ),
        ));
    }
    require_non_empty(&auth_ref.auth_decision_id, "auth_decision_id", PLANE, CODE)?;
    require_non_empty(
        &auth_ref.auth_capability_id,
        "auth_capability_id",
        PLANE,
        CODE,
    )?;
    if !is_valid_prefixed_digest(&auth_ref.auth_decision_digest) {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: authority_token_ref.auth_decision_digest '{}' inválido",
                auth_ref.auth_decision_digest
            ),
        ));
    }

    Ok(auth_ref)
}

fn validate_p7_hlc_causality_pure(
    causality: &AosCausalityRecord,
    observed_physical_ms: u64,
    last_watermark: Option<(u64, u64)>,
) -> Result<(), AgiProtocolError> {
    const PLANE: &str = "P7-HLC/AOS-CAUSALITY-001";
    const CODE: AgiProtocolRejectionCode = AgiProtocolRejectionCode::CausalFrontierBroken;

    if causality.schema_version != AOS_CAUSALITY_SCHEMA_VERSION {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_CAUSALITY_SCHEMA_VERSION}')",
                causality.schema_version
            ),
        ));
    }
    if causality.contract_id != AOS_CAUSALITY_CONTRACT_ID {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_CAUSALITY_CONTRACT_ID}')",
                causality.contract_id
            ),
        ));
    }
    causality
        .immutable_contract_refs
        .validate_fail_closed(PLANE, CODE)?;
    require_non_empty(
        &causality.causality_record_id,
        "causality_record_id",
        PLANE,
        CODE,
    )?;
    require_non_empty(&causality.event_ref, "event_ref", PLANE, CODE)?;
    require_non_empty(
        &causality.consistency_domain,
        "consistency_domain",
        PLANE,
        CODE,
    )?;

    if causality.trace_correlation_implies_causal_order {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: trace_correlation_implies_causal_order=true rejeitado fail-closed (UCF-I13)"),
        ));
    }

    require_non_empty(&causality.hlc.hlc_node_id, "hlc.hlc_node_id", PLANE, CODE)?;
    if causality.hlc.hlc_physical_ms == 0 {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: hlc.hlc_physical_ms deve ser >= 1"),
        ));
    }
    if causality.hlc.max_physical_drift_ms == 0 {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: hlc.max_physical_drift_ms deve ser >= 1"),
        ));
    }
    let physical_drift_ms = causality.hlc.hlc_physical_ms.abs_diff(observed_physical_ms);
    if physical_drift_ms > causality.hlc.max_physical_drift_ms {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: deriva física do HLC ({physical_drift_ms}ms) excede max_physical_drift_ms ({}ms)",
                causality.hlc.max_physical_drift_ms
            ),
        ));
    }

    let current_hlc = (
        causality.hlc.hlc_physical_ms,
        causality.hlc.hlc_logical_counter,
    );
    if let Some(prev_hlc) = last_watermark {
        if current_hlc <= prev_hlc {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: regressão ou duplicidade de HLC rejeitada fail-closed (recebido {current_hlc:?} <= anterior {prev_hlc:?})"
                ),
            ));
        }
    }

    require_non_empty(
        &causality.causal_frontier_ref.frontier_id,
        "causal_frontier_ref.frontier_id",
        PLANE,
        CODE,
    )?;
    if causality.causal_frontier_ref.replica_count == 0 {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: causal_frontier_ref.replica_count deve ser >= 1"),
        ));
    }
    if !is_valid_prefixed_digest(&causality.causal_frontier_ref.frontier_digest) {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: causal_frontier_ref.frontier_digest '{}' inválido",
                causality.causal_frontier_ref.frontier_digest
            ),
        ));
    }

    if causality.causal_parent_event_ids.is_empty() {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: causal_parent_event_ids vazio rejeitado fail-closed para '{}'",
                causality.causality_record_id
            ),
        ));
    }
    let mut seen_parents = BTreeSet::new();
    for parent in &causality.causal_parent_event_ids {
        require_non_empty(parent, "causal_parent_event_ids[]", PLANE, CODE)?;
        let trimmed = parent.trim();
        if trimmed == causality.event_ref {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: autorreferência causal proibida em causal_parent_event_ids ('{}')",
                    causality.event_ref
                ),
            ));
        }
        if !seen_parents.insert(trimmed) {
            return Err(AgiProtocolError::new(
                CODE,
                format!("{PLANE}: pai causal duplicado '{trimmed}'"),
            ));
        }
    }

    require_non_empty(
        &causality.trace_correlation.correlation_id,
        "trace_correlation.correlation_id",
        PLANE,
        CODE,
    )?;
    if !is_valid_lower_hex_len(&causality.trace_correlation.trace_id, 32) {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: trace_correlation.trace_id '{}' inválido (esperado 32 hex minúsculo)",
                causality.trace_correlation.trace_id
            ),
        ));
    }
    if !is_valid_lower_hex_len(&causality.trace_correlation.span_id, 16) {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: trace_correlation.span_id '{}' inválido (esperado 16 hex minúsculo)",
                causality.trace_correlation.span_id
            ),
        ));
    }

    if let Some(ref wall_time) = causality.observed_wall_time_utc {
        parse_utc_timestamp(wall_time).map_err(|()| {
            AgiProtocolError::new(CODE, format!("{PLANE}: observed_wall_time_utc inválido"))
        })?;
    }

    Ok(())
}

fn validate_p6_intent_and_outbox_pure(
    intent: &AosIntentRecord,
    existing_intent_for_k_idem: Option<&str>,
    min_generation_epoch: u64,
) -> Result<(), AgiProtocolError> {
    const PLANE: &str = "P6/AOS-INTENT-001";
    const CODE: AgiProtocolRejectionCode = AgiProtocolRejectionCode::IntentFenceStale;

    if intent.schema_version != AOS_INTENT_SCHEMA_VERSION {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_INTENT_SCHEMA_VERSION}')",
                intent.schema_version
            ),
        ));
    }
    if intent.contract_id != AOS_INTENT_CONTRACT_ID {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_INTENT_CONTRACT_ID}')",
                intent.contract_id
            ),
        ));
    }
    intent
        .immutable_contract_refs
        .validate_fail_closed(PLANE, CODE)?;
    require_non_empty(&intent.intent_id, "intent_id", PLANE, CODE)?;
    require_non_empty(&intent.lineage_id, "lineage_id", PLANE, CODE)?;
    require_non_empty(&intent.destination_id, "destination_id", PLANE, CODE)?;
    require_non_empty(
        &intent.identity_binding_ref,
        "identity_binding_ref",
        PLANE,
        CODE,
    )?;
    require_non_empty(
        &intent.causality_record_ref,
        "causality_record_ref",
        PLANE,
        CODE,
    )?;
    require_non_empty(&intent.auth_decision_ref, "auth_decision_ref", PLANE, CODE)?;
    require_non_empty(
        &intent.effect_ledger_ref.effect_intent_ref,
        "effect_ledger_ref.effect_intent_ref",
        PLANE,
        CODE,
    )?;

    if intent.redefines_effect_states {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: redefines_effect_states=true rejeitado fail-closed"),
        ));
    }
    if intent.effect_ledger_ref.effect_contract_id != AOS_CORE_EFFECT_CONTRACT_ID {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: effect_ledger_ref.effect_contract_id '{}' inválido",
                intent.effect_ledger_ref.effect_contract_id
            ),
        ));
    }

    if intent.k_idem.domain_separator != AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: k_idem.domain_separator '{}' inválido (esperado '{AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR}')",
                intent.k_idem.domain_separator
            ),
        ));
    }
    require_non_empty(
        &intent.k_idem.target_resource_id,
        "k_idem.target_resource_id",
        PLANE,
        CODE,
    )?;
    require_non_empty(
        &intent.k_idem.target_action_id,
        "k_idem.target_action_id",
        PLANE,
        CODE,
    )?;
    if intent.k_idem.intent_id != intent.intent_id
        || intent.k_idem.lineage_id != intent.lineage_id
        || intent.k_idem.destination_id != intent.destination_id
    {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: divergência entre campos de topo e k_idem"),
        ));
    }
    if !is_valid_sha256_digest(&intent.k_idem.k_idem_digest) {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: k_idem.k_idem_digest '{}' inválido",
                intent.k_idem.k_idem_digest
            ),
        ));
    }
    let expected_k_idem = compute_aos_intent_k_idem(
        &intent.k_idem.intent_id,
        &intent.k_idem.lineage_id,
        &intent.k_idem.target_resource_id,
        &intent.k_idem.target_action_id,
        &intent.k_idem.destination_id,
    );
    if intent.k_idem.k_idem_digest != expected_k_idem {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: k_idem_digest divergente (recebido '{}', esperado '{expected_k_idem}')",
                intent.k_idem.k_idem_digest
            ),
        ));
    }
    if let Some(prev_intent_id) = existing_intent_for_k_idem {
        if prev_intent_id != intent.intent_id {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: conflito de idempotência K_idem '{}' entre '{}' e '{}'",
                    intent.k_idem.k_idem_digest, prev_intent_id, intent.intent_id
                ),
            ));
        }
    }

    require_non_empty(
        &intent.fencing_guard.fencing_token_id,
        "fencing_guard.fencing_token_id",
        PLANE,
        CODE,
    )?;
    require_non_empty(
        &intent.fencing_guard.fencing_scope_resource_id,
        "fencing_guard.fencing_scope_resource_id",
        PLANE,
        CODE,
    )?;
    if intent.fencing_guard.fencing_scope_resource_id != intent.k_idem.target_resource_id {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: fencing_guard.fencing_scope_resource_id ('{}') diverge de k_idem.target_resource_id ('{}')",
                intent.fencing_guard.fencing_scope_resource_id, intent.k_idem.target_resource_id
            ),
        ));
    }
    if intent.fencing_guard.allow_stale_generation {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: fencing_guard.allow_stale_generation=true rejeitado fail-closed"),
        ));
    }
    if intent.fencing_guard.generation_epoch == 0 {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: fencing_guard.generation_epoch deve ser >= 1"),
        ));
    }
    if intent.fencing_guard.generation_epoch < min_generation_epoch {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: generation fencing violado para '{}': geração obsoleta ({} < {min_generation_epoch})",
                intent.intent_id, intent.fencing_guard.generation_epoch
            ),
        ));
    }

    require_non_empty(
        &intent.outbox_record.outbox_id,
        "outbox_record.outbox_id",
        PLANE,
        CODE,
    )?;
    require_non_empty(
        &intent.outbox_record.local_tx_id,
        "outbox_record.local_tx_id",
        PLANE,
        CODE,
    )?;
    parse_utc_timestamp(&intent.outbox_record.committed_at_utc).map_err(|()| {
        AgiProtocolError::new(
            CODE,
            format!("{PLANE}: outbox_record.committed_at_utc inválido"),
        )
    })?;
    if !intent.outbox_record.atomic_with_local_state {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: outbox_record.atomic_with_local_state=false rejeitado fail-closed"),
        ));
    }
    match intent.outbox_record.outbox_status {
        OutboxStatus::CommittedToOutbox | OutboxStatus::HandoffReady => {
            if !intent.outbox_record.durable_fsync_confirmed {
                return Err(AgiProtocolError::new(
                    CODE,
                    format!(
                        "{PLANE}: outbox em {:?} exige durable_fsync_confirmed=true antes do despacho",
                        intent.outbox_record.outbox_status
                    ),
                ));
            }
        }
        OutboxStatus::PendingLocalTx | OutboxStatus::CancelledBeforeHandoff => {
            return Err(AgiProtocolError::new(
                CODE,
                format!(
                    "{PLANE}: outbox em {:?} não está pronto para despacho externo",
                    intent.outbox_record.outbox_status
                ),
            ));
        }
    }

    Ok(())
}

/// Valida *fail-closed* que `envelope.identity_binding.canonical_agent_id` coincide
/// exatamente com o ator autenticado `expected_actor` (`P8` / `AOS-IDENTITY-BINDING-001`).
///
/// Rejeita com [`AgiProtocolRejectionCode::UnverifiedIdentityScope`] sempre que
/// `expected_actor` estiver vazio, `canonical_agent_id` estiver vazio ou houver
/// qualquer divergência entre o ator autenticado e o agente canônico do envelope.
pub fn verify_actor_binding(
    envelope: &AgiProtocolDispatchEnvelope,
    expected_actor: &str,
) -> Result<(), AgiProtocolError> {
    const PLANE: &str = "P8/AOS-IDENTITY-BINDING-001";
    const CODE: AgiProtocolRejectionCode = AgiProtocolRejectionCode::UnverifiedIdentityScope;

    if expected_actor.trim().is_empty() {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: ator autenticado esperado não pode ser vazio"),
        ));
    }
    let canonical_agent_id = &envelope.identity_binding.canonical_agent_id;
    if canonical_agent_id.trim().is_empty() {
        return Err(AgiProtocolError::new(
            CODE,
            format!("{PLANE}: canonical_agent_id do envelope não pode ser vazio"),
        ));
    }
    if canonical_agent_id != expected_actor {
        return Err(AgiProtocolError::new(
            CODE,
            format!(
                "{PLANE}: divergência de vinculação de ator (canonical_agent_id='{canonical_agent_id}' != ator='{expected_actor}')"
            ),
        ));
    }
    Ok(())
}

/// Construtor determinístico de um `AgiProtocolDispatchEnvelope` canônico válido para testes
/// e produtores da borda (`arkhe-ai-mcp` / `arkhe-runtime`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_scoped_dispatch_envelope(
    canonical_agent_id: &str,
    auth_decision_id: &str,
    target_resource_id: &str,
    target_action_id: &str,
    consistency_domain: &str,
    hlc_physical_ms: u64,
    hlc_logical_counter: u64,
    generation_epoch: u64,
) -> AgiProtocolDispatchEnvelope {
    let binding_id =
        format!("bind-p8-{canonical_agent_id}-{hlc_physical_ms}-{hlc_logical_counter}");
    let causality_record_id = format!("caus-p7-hlc-{hlc_physical_ms}-{hlc_logical_counter}");
    let intent_id =
        format!("intent-p6-gen-{generation_epoch}-{hlc_physical_ms}-{hlc_logical_counter}");
    let lineage_id = format!("lineage:arkhe:{consistency_domain}");
    let destination_id = format!("dest:arkhe-broker:{target_resource_id}");
    let k_idem_digest = compute_aos_intent_k_idem(
        &intent_id,
        &lineage_id,
        target_resource_id,
        target_action_id,
        &destination_id,
    );

    AgiProtocolDispatchEnvelope {
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        require_human_boundary: true,
        observed_physical_ms: hlc_physical_ms,
        identity_binding: AosIdentityBindingRecord {
            schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
            contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
            binding_id: binding_id.clone(),
            canonical_agent_id: canonical_agent_id.to_string(),
            protocol_identities: vec![ProtocolIdentityClaim {
                identity_type: ProtocolIdentityType::SpiffeX509Svid,
                identity_value: format!("spiffe://arkhe.prod/ns/runtime/sa/{canonical_agent_id}"),
                verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                claim_issuer: "spiffe://arkhe.prod/spire-server".to_string(),
                trust_domain: "arkhe.prod".to_string(),
                validity_not_before_utc: "2026-01-01T00:00:00Z".to_string(),
                validity_not_after_utc: "2028-01-01T00:00:00Z".to_string(),
                artifact_digest: Some(sha256_prefixed(canonical_agent_id.as_bytes())),
            }],
            binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
            grants_arkhe_authority: false,
            authority_token_ref: Some(AuthTokenReference {
                auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                auth_decision_id: auth_decision_id.to_string(),
                auth_capability_id: format!("cap:{target_action_id}"),
                auth_decision_digest: sha256_prefixed(auth_decision_id.as_bytes()),
            }),
            workload_attestation_ref: Some(format!("rats://verifier/{canonical_agent_id}")),
            device_attestation_ref: None,
            key_possession_proof_ref: format!("proof:ed25519:{canonical_agent_id}"),
            binding_policy_id: "ucf-binding-policy-runtime-v1".to_string(),
            binding_policy_version: "1.0.0".to_string(),
            binding_revocation_epoch: 1,
            issued_at_utc: "2026-01-01T00:00:00Z".to_string(),
            expires_at_utc: "2028-01-01T00:00:00Z".to_string(),
            binding_scope: Some(IdentityBindingScope {
                scope_kind: IdentityBindingScopeKind::Scoped,
                scope_id: format!("scope:{consistency_domain}"),
                allowed_target_resources: vec![target_resource_id.to_string()],
            }),
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
        causality: AosCausalityRecord {
            schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
            contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
            causality_record_id: causality_record_id.clone(),
            event_ref: format!("evt-p7-{hlc_physical_ms}-{hlc_logical_counter}"),
            consistency_domain: consistency_domain.to_string(),
            hlc: HybridLogicalClock {
                hlc_physical_ms,
                hlc_logical_counter,
                hlc_node_id: "node-p7-runtime-01".to_string(),
                max_physical_drift_ms: 5_000,
            },
            causal_frontier_ref: CausalFrontierRef {
                frontier_id: format!("frontier-{consistency_domain}"),
                frontier_digest: sha256_prefixed(consistency_domain.as_bytes()),
                replica_count: 3,
            },
            causal_parent_event_ids: vec![format!("evt-parent-root-{consistency_domain}")],
            causal_order_basis: CausalOrderBasis::HlcAndParents,
            trace_correlation: TraceCorrelation {
                correlation_id: format!("corr-p7-{hlc_physical_ms}-{hlc_logical_counter}"),
                trace_id: "0123456789abcdef0123456789abcdef".to_string(),
                span_id: "0123456789abcdef".to_string(),
            },
            trace_correlation_implies_causal_order: false,
            observed_wall_time_utc: Some("2026-12-31T12:00:00Z".to_string()),
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
        intent: AosIntentRecord {
            schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
            contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
            intent_id: intent_id.clone(),
            lineage_id: lineage_id.clone(),
            destination_id: destination_id.clone(),
            risk_tier: AosRiskTier::R3,
            k_idem: IdempotencyKeyDerivation {
                domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                intent_id,
                lineage_id,
                target_resource_id: target_resource_id.to_string(),
                target_action_id: target_action_id.to_string(),
                destination_id,
                k_idem_digest,
            },
            outbox_record: TransactionalOutboxRecord {
                outbox_id: format!("outbox-p6-{hlc_physical_ms}-{hlc_logical_counter}"),
                local_tx_id: format!("tx-local-p6-{hlc_physical_ms}-{hlc_logical_counter}"),
                outbox_status: OutboxStatus::HandoffReady,
                atomic_with_local_state: true,
                durable_fsync_confirmed: true,
                committed_at_utc: "2026-12-31T12:00:00Z".to_string(),
            },
            identity_binding_ref: binding_id,
            causality_record_ref: causality_record_id,
            auth_decision_ref: auth_decision_id.to_string(),
            effect_ledger_ref: EffectLedgerRef {
                effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                effect_intent_ref: format!("eff-intent-p6-gen-{generation_epoch}"),
            },
            redefines_effect_states: false,
            fencing_guard: GenerationFencingGuard {
                generation_epoch,
                fencing_token_id: format!("fence-token-gen-{generation_epoch}"),
                fencing_scope_resource_id: target_resource_id.to_string(),
                allow_stale_generation: false,
            },
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_chain_enforces_p8_p7_p6_and_canonical_rejection_codes() {
        let verifier = StatefulAgiProtocolVerifier::new();
        let now_ms = 1_798_500_000_000;

        // 1. P8 fora de VERIFIED_IN_SCOPE -> UNVERIFIED_IDENTITY_SCOPE
        let mut bad_p8 = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-01",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            now_ms,
            1,
            2,
        );
        bad_p8.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Authenticated;
        let err = verifier
            .verify_chain(&bad_p8, now_ms)
            .expect_err("P8 sem VERIFIED_IN_SCOPE deve falhar");
        assert_eq!(
            err.code(),
            AgiProtocolRejectionCode::UnverifiedIdentityScope
        );

        // 2. Envelope válido -> sucesso e avanço de watermarks
        let valid = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-02",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            now_ms,
            2,
            3,
        );
        let verified = verifier
            .verify_chain(&valid, now_ms)
            .expect("envelope canônico válido deve ser aceito");
        assert_eq!(verified.generation_epoch, 3);
        assert_eq!(
            verifier.last_causal_hlc("domain.arkhe.prod"),
            Some((now_ms, 2))
        );
        assert_eq!(verifier.current_fencing_generation("prod-api"), 3);

        // 3. HLC regressivo -> CAUSAL_FRONTIER_BROKEN
        let regressive_hlc = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-03",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            now_ms,
            1,
            3,
        );
        let err = verifier
            .verify_chain(&regressive_hlc, now_ms)
            .expect_err("HLC regressivo deve falhar");
        assert_eq!(err.code(), AgiProtocolRejectionCode::CausalFrontierBroken);

        // 4. Generation epoch obsoleta (2 < 3) -> INTENT_FENCE_STALE
        let stale_gen = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-04",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            now_ms + 1,
            0,
            2,
        );
        let err = verifier
            .verify_chain(&stale_gen, now_ms + 1)
            .expect_err("generation obsoleta deve falhar");
        assert_eq!(err.code(), AgiProtocolRejectionCode::IntentFenceStale);
    }

    #[test]
    fn envelope_json_roundtrip_denies_unknown_fields() {
        let env = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-rt",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            1_798_500_000_000,
            1,
            1,
        );
        let mut val = serde_json::to_value(&env).expect("serializar envelope");
        let parsed: AgiProtocolDispatchEnvelope =
            serde_json::from_value(val.clone()).expect("roundtrip deve suceder");
        assert_eq!(parsed, env);

        val.as_object_mut()
            .unwrap()
            .insert("forged_extra".into(), serde_json::json!(true));
        serde_json::from_value::<AgiProtocolDispatchEnvelope>(val)
            .expect_err("campos desconhecidos devem falhar fechado");
    }

    #[test]
    fn verify_chain_for_actor_rejects_mismatched_or_empty_actor_without_mutating_watermarks() {
        let verifier = StatefulAgiProtocolVerifier::new();
        let now_ms = 1_798_500_000_000;

        let env = build_scoped_dispatch_envelope(
            "agent-other",
            "dec-actor-01",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            now_ms,
            10,
            7,
        );

        let err = verifier
            .verify_chain_for_actor(&env, now_ms, "agent-prod")
            .expect_err("canonical_agent_id divergente deve falhar com ActorIdentityMismatch");
        assert_eq!(err.code(), AgiProtocolRejectionCode::ActorIdentityMismatch);
        assert_eq!(err.code().as_str(), "ACTOR_IDENTITY_MISMATCH");
        assert_eq!(verifier.last_causal_hlc("domain.arkhe.prod"), None);
        assert_eq!(verifier.current_fencing_generation("prod-api"), 1);

        let empty_err = verifier
            .verify_chain_for_actor(&env, now_ms, "   ")
            .expect_err("expected_actor vazio deve falhar com ActorIdentityMismatch");
        assert_eq!(
            empty_err.code(),
            AgiProtocolRejectionCode::ActorIdentityMismatch
        );

        let verified = verifier
            .verify_chain_for_actor(&env, now_ms, "agent-other")
            .expect("ator correspondente deve ser aceito");
        assert_eq!(verified.canonical_agent_id, "agent-other");
        assert_eq!(
            verifier.last_causal_hlc("domain.arkhe.prod"),
            Some((now_ms, 10))
        );
        assert_eq!(verifier.current_fencing_generation("prod-api"), 7);
    }

    #[test]
    fn verify_actor_binding_enforces_exact_non_empty_actor_match() {
        let mut env = build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-actor",
            "prod-api",
            "publish",
            "domain.arkhe.prod",
            1_798_500_000_000,
            1,
            1,
        );

        assert!(verify_actor_binding(&env, "agent-prod").is_ok());

        let mismatch = verify_actor_binding(&env, "agent-other")
            .expect_err("divergência de ator deve falhar fechado");
        assert_eq!(
            mismatch.code(),
            AgiProtocolRejectionCode::UnverifiedIdentityScope
        );

        let empty_expected = verify_actor_binding(&env, "   ")
            .expect_err("expected_actor vazio deve falhar fechado");
        assert_eq!(
            empty_expected.code(),
            AgiProtocolRejectionCode::UnverifiedIdentityScope
        );

        env.identity_binding.canonical_agent_id = "   ".to_string();
        let empty_agent = verify_actor_binding(&env, "agent-prod")
            .expect_err("canonical_agent_id vazio deve falhar fechado");
        assert_eq!(
            empty_agent.code(),
            AgiProtocolRejectionCode::UnverifiedIdentityScope
        );
    }
}
