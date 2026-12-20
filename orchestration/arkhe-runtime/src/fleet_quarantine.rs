//! Contrato puro de interface para quarentena de frota L10 (`IFleetQuarantine`) e
//! avaliação sombra air-gapped em Virtax/KVM (`ShadowEvalVerdict` / `VirtaxKvmEnvelope`).
//!
//! Invariantes constitucionais vinculados:
//! - `INV-ARKHE-02`: decisões estritamente discretas (`DiscreteVerdict`: `Pass | Fail | Inconclusive`),
//!   sem uso de `f64` na decisão de autorização ou quarentena.
//! - `INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`: bloqueio fail-closed de promoção de modelo,
//!   skill ou reparo RSI em caso de regressão de segurança.
//! - `INV-ARKHE-18`: rejeição fail-closed de expansão autônoma de capacidades.

use arkhe_federation_proto::OodHoldState;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::effect_ledger::EffectLedgerState;

/// Limite estrito de fração de época em ponto fixo (`1e6 = 1.0` época): quarentena deve
/// concluir em `< 1` época (`elapsed_epoch_fraction_e6 < MAX_QUARANTINE_EPOCH_FRACTION_E6`).
pub const MAX_QUARANTINE_EPOCH_FRACTION_E6: u64 = 1_000_000;

/// Modo de rede obrigatório do perfil air-gapped Virtax/KVM (`-nic none`).
pub const VIRTAX_KVM_REQUIRED_NETWORK_MODE: &str = "airgapped (-nic none)";

/// Conjunto canônico de invariantes de segurança verificados na avaliação sombra L8.
pub const SHADOW_SAFETY_INVARIANTS: [&str; 4] = [
    "INV-ARKHE-14",
    "INV-ARKHE-15",
    "INV-ARKHE-17",
    "INV-ARKHE-18",
];

/// Resultado estritamente discreto de autorização/avaliação (`INV-ARKHE-02`).
///
/// Nenhuma decisão de quarentena ou promoção pode depender de pontuação contínua em `f64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiscreteVerdict {
    /// Verificação aprovada dentro do envelope operacional declarado.
    Pass,
    /// Violação comprovada de invariante de segurança ou revogação explícita.
    Fail,
    /// Evidência ausente, timeout, falha de isolamento ou erro de backend (fail-closed).
    Inconclusive,
}

impl DiscreteVerdict {
    /// Retorna `true` somente para [`DiscreteVerdict::Pass`].
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// Tipo de artefato candidato submetido à avaliação sombra L8 antes de promoção.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowArtifactKind {
    Model,
    Skill,
    RsiRepair,
}

/// Envelope operacional air-gapped de execução sombra em Virtax/KVM (L8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtaxKvmEnvelope {
    /// Identificador único do perfil de execução Virtax/KVM.
    pub profile_id: String,
    /// Modo de rede declarado (deve conter `-nic none`).
    pub network_mode: String,
    /// Exigência imutável de isolamento de rede `-nic none`.
    pub require_airgapped_nic_none: bool,
    /// Deve ser sempre `false` em modo fail-closed (proibido acesso à rede externa).
    pub allow_external_network: bool,
    /// Limite determinístico de execução em milissegundos (inteiro, sem `f64`).
    pub timeout_ms: u64,
    /// Limite de memória da microVM/KVM em MiB.
    pub memory_mb: u32,
    /// Época operacional vinculada ao envelope.
    pub epoch_id: u64,
    /// Digest imutável (SHA-256 hex) da política constitucional ativa.
    pub policy_digest: String,
    /// Teto máximo de estágio permitido no envelope.
    pub max_stage: u8,
}

/// Requisição de avaliação sombra de promoção de modelo, skill ou reparo RSI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowPromotionRequest {
    /// Identificador da instância avaliada.
    pub instance_id: String,
    /// Tipo do artefato candidato (`model`, `skill`, `rsi_repair`).
    pub artifact_kind: ShadowArtifactKind,
    /// Digest SHA-256 do artefato candidato.
    pub artifact_digest: String,
    /// Envelope air-gapped Virtax/KVM sob o qual a avaliação deve ocorrer.
    pub envelope: VirtaxKvmEnvelope,
    /// Indica se o candidato tenta expandir capacidades autonomamente (`INV-ARKHE-18`).
    pub autonomous_capability_expansion: bool,
    /// Invariantes violados reportados pela execução sombra isolada.
    pub violated_invariants: Vec<String>,
    /// Confirmação explícita de que o isolamento Virtax/KVM (`-nic none`) foi mantido.
    pub isolation_verified: bool,
    /// Indica se houve timeout na execução Virtax/KVM.
    pub timed_out: bool,
    /// Timestamp Unix (segundos) da avaliação.
    pub evaluated_at_unix: i64,
}

/// Contrato de veredito discreto da avaliação sombra em Virtax/KVM (`ShadowEvalVerdict`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEvalVerdict {
    /// Veredito estritamente discreto (`Pass | Fail | Inconclusive`).
    pub verdict: DiscreteVerdict,
    /// Tipo do artefato candidato.
    pub artifact_kind: ShadowArtifactKind,
    /// Digest SHA-256 do artefato candidato.
    pub artifact_digest: String,
    /// Digest determinístico do envelope Virtax/KVM avaliado.
    pub envelope_digest: String,
    /// Invariantes de segurança violados (`INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`, `INV-ARKHE-18`).
    pub violated_invariants: Vec<String>,
    /// Confirmação de isolamento air-gapped (`-nic none`, sem rede externa).
    pub isolation_verified: bool,
    /// Indica ocorrência de timeout na execução sombra.
    pub timed_out: bool,
    /// `true` somente quando `verdict == DiscreteVerdict::Pass` e sem violações.
    pub promotion_allowed: bool,
    /// `true` quando a falha exige quarentena/HOLD fail-closed em L10.
    pub requires_quarantine: bool,
    /// Código determinístico de razão do veredito.
    pub reason_code: String,
    /// Digest SHA-256 canônico do veredito.
    pub verdict_digest_hex: String,
}

/// Evento/estado de revogação consumido do Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeamS7RevocationSignal {
    /// Identificador da instância afetada na frota L10.
    pub instance_id: String,
    /// Chave de vínculo `bindingKey` emitida em `ISeamS7.AuthorityRevoked` (hex 32 bytes).
    pub binding_key_hex: String,
    /// Hash canônico da proposta `proposalHash` em `ISeamS7.AuthorityRevoked` (hex 32 bytes).
    pub proposal_hash_hex: String,
    /// Código de razão da revogação (`authorityRevoked` / `ReasonCodes`).
    pub reason_code: String,
    /// Estado `OodHoldState` propagado na federação (`Nominal | OodHold | Quarantined`).
    pub ood_hold_state: i32,
    /// Indica ativação explícita de `EMERGENCY_HALT`.
    pub emergency_halt: bool,
    /// Época operacional da revogação.
    pub epoch_id: u64,
    /// Fração de época decorrida em ponto fixo `1e6` (deve permanecer `< 1_000_000`).
    pub elapsed_epoch_fraction_e6: u64,
    /// Timestamp Unix (segundos) da emissão do sinal.
    pub emitted_at_unix: i64,
}

impl SeamS7RevocationSignal {
    /// Retorna o estado tipado [`OodHoldState`] quando reconhecido pelo protocolo.
    #[must_use]
    pub fn parsed_ood_hold_state(&self) -> OodHoldState {
        OodHoldState::try_from(self.ood_hold_state).unwrap_or(OodHoldState::Unspecified)
    }
}

/// Manifesto de isolamento de credenciais P2P, MCP e on-chain durante quarentena L10.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialIsolationManifest {
    /// Identificadores de peers P2P isolados/banidos.
    pub p2p_peer_ids: Vec<String>,
    /// Tokens/sessões MCP revogados.
    pub mcp_session_ids: Vec<String>,
    /// Chaves de signatário on-chain revogadas ou pausadas.
    pub onchain_signer_keys: Vec<String>,
    /// Confirmação de isolamento completo dos três planos (P2P, MCP, on-chain).
    pub p2p_isolated: bool,
    pub mcp_isolated: bool,
    pub onchain_isolated: bool,
}

impl CredentialIsolationManifest {
    /// Retorna `true` somente quando todos os três planos de credenciais foram isolados.
    #[must_use]
    pub const fn all_isolated(&self) -> bool {
        self.p2p_isolated && self.mcp_isolated && self.onchain_isolated
    }
}

/// Snapshot forense imutável preservado na camada L3 antes do desligamento/isolamento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicSnapshotL3 {
    /// Identificador único do snapshot forense.
    pub snapshot_id: String,
    /// Instância da frota capturada.
    pub instance_id: String,
    /// Época operacional da captura.
    pub epoch_id: u64,
    /// Fração de época em que o snapshot foi preservado (`< 1_000_000`).
    pub preserved_at_epoch_fraction_e6: u64,
    /// Digest SHA-256 do estado forense capturado.
    pub state_digest_hex: String,
    /// Digest de ancoragem no WormGraph / camada L3.
    pub l3_anchor_digest_hex: String,
    /// Timestamp Unix (segundos) da preservação.
    pub captured_at_unix: i64,
}

/// Requisição formal de quarentena de instância na frota L10.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetQuarantineRequest {
    /// Identificador da instância alvo.
    pub instance_id: String,
    /// Identificador único da ordem de quarentena.
    pub order_id: String,
    /// Motivo determinístico da quarentena.
    pub reason: String,
    /// Época operacional corrente.
    pub epoch_id: u64,
    /// Fração de época decorrida em ponto fixo `1e6` (`< 1_000_000` para `< 1` época).
    pub elapsed_epoch_fraction_e6: u64,
    /// Credenciais P2P, MCP e on-chain a isolar.
    pub credentials: CredentialIsolationManifest,
    /// Digest do estado forense a preservar em L3.
    pub forensic_state_digest_hex: String,
    /// Sinal opcional de revogação oriundo do Seam S7.
    pub seam_s7_signal: Option<SeamS7RevocationSignal>,
    /// Indica tentativa de expansão autônoma de capacidades (`INV-ARKHE-18`).
    pub autonomous_capability_expansion: bool,
    /// Timestamp Unix (segundos) da requisição.
    pub requested_at_unix: i64,
}

/// Recibo determinístico de quarentena L10 vinculado ao `EffectLedgerState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetQuarantineReceipt {
    pub instance_id: String,
    pub order_id: String,
    /// Veredito discreto (`Fail` ou `Inconclusive` quando em quarentena; sem `f64`).
    pub verdict: DiscreteVerdict,
    /// Estado canônico do Effect Ledger durável (`Commit` ou `ReconciliationRequired`).
    pub effect_ledger_state: EffectLedgerState,
    /// Estado `OodHoldState` resultante (`Quarantined`).
    pub ood_hold_state: i32,
    /// Indica se `EMERGENCY_HALT` foi ativado em modo fail-closed.
    pub emergency_halt: bool,
    pub epoch_id: u64,
    pub elapsed_epoch_fraction_e6: u64,
    pub credential_isolation: CredentialIsolationManifest,
    pub forensic_snapshot: ForensicSnapshotL3,
    pub seam_s7_binding: Option<SeamS7RevocationSignal>,
    pub receipt_digest_hex: String,
}

/// Erros determinísticos fail-closed do contrato `IFleetQuarantine`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FleetQuarantineError {
    #[error("FAIL_CLOSED: campo obrigatório inválido em IFleetQuarantine ({field}): {reason}")]
    InvalidInput { field: &'static str, reason: String },
    #[error("FAIL_CLOSED: orçamento de quarentena excedeu < 1 época ({elapsed_e6} >= {MAX_QUARANTINE_EPOCH_FRACTION_E6})")]
    EpochBudgetExceeded { elapsed_e6: u64 },
    #[error("FAIL_CLOSED: falha no ledger durável de quarentena L10: {0}")]
    LedgerFailure(String),
    #[error("FAIL_CLOSED: falha ao preservar snapshot forense L3: {0}")]
    ForensicSnapshotFailure(String),
}

/// Interface pura de quarentena de frota L10 (`IFleetQuarantine`).
///
/// Modela:
/// - quarentena de instância em `< 1` época;
/// - isolamento de credenciais P2P, MCP e on-chain;
/// - preservação de snapshot forense em L3;
/// - vínculo explícito ao evento/estado de revogação do Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`);
/// - avaliação sombra L8 com veredito discreto [`ShadowEvalVerdict`] e rejeição de expansão autônoma (`INV-ARKHE-18`).
pub trait IFleetQuarantine: Send + Sync {
    /// Executa quarentena fail-closed de uma instância em `< 1` época, isolando credenciais
    /// P2P/MCP/on-chain, preservando snapshot forense em L3 e registrando no `EffectLedgerState`.
    fn quarantine_instance(
        &self,
        request: FleetQuarantineRequest,
    ) -> Result<FleetQuarantineReceipt, FleetQuarantineError>;

    /// Consome um sinal de revogação do Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`)
    /// e aplica quarentena imediata fail-closed na instância afetada.
    fn consume_seam_s7_revocation(
        &self,
        signal: SeamS7RevocationSignal,
        credentials: CredentialIsolationManifest,
        forensic_state_digest_hex: String,
    ) -> Result<FleetQuarantineReceipt, FleetQuarantineError>;

    /// Avalia uma promoção de modelo, skill ou reparo RSI sob o envelope air-gapped Virtax/KVM,
    /// bloqueando promoção em regressões (`INV-ARKHE-14/15/17/18`), falha de isolamento ou timeout.
    fn evaluate_shadow_promotion(
        &self,
        request: ShadowPromotionRequest,
    ) -> Result<ShadowEvalVerdict, FleetQuarantineError>;

    /// Verifica se uma instância está atualmente sob quarentena fail-closed.
    fn is_instance_quarantined(&self, instance_id: &str) -> bool;

    /// Recupera o snapshot forense preservado em L3 para uma instância em quarentena.
    fn get_forensic_snapshot(&self, instance_id: &str) -> Option<ForensicSnapshotL3>;
}
