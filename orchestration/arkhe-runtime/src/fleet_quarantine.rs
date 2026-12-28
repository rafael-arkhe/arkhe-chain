//! Contrato puro de interface para quarentena de frota L10 (`IFleetQuarantine`) e
//! avaliação sombra air-gapped em Virtax/KVM (`ShadowEvalVerdict` / `VirtaxKvmEnvelope`).
//!
//! Invariantes constitucionais vinculados:
//! - `INV-ARKHE-02`: decisões estritamente discretas (`DiscreteVerdict`: `Pass | Fail | Inconclusive`),
//!   sem uso de `f64` na decisão de autorização ou quarentena.
//! - `INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`: bloqueio fail-closed de promoção de modelo,
//!   skill ou reparo RSI em caso de regressão de segurança.
//! - `INV-ARKHE-18`: rejeição fail-closed de expansão autônoma de capacidades.

use arkhe_federation_proto::{
    sign_quarantine_order, NetworkQuarantineOrder, OodHoldState, PROTOCOL_VERSION,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::effect_ledger::{
    normalize_target_instance_id, EffectLedgerState, QuarantineLedgerStore,
};
use crate::federation::quarantine_order_to_snapshot;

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

const VIRTAX_ENVELOPE_DOMAIN: &[u8] = b"ARKHE:L8:VIRTAX_KVM_ENVELOPE:v1\0";
const SHADOW_VERDICT_DOMAIN: &[u8] = b"ARKHE:L8:SHADOW_EVAL_VERDICT:v1\0";
const L3_FORENSIC_ANCHOR_DOMAIN: &[u8] = b"ARKHE:L3:FORENSIC_SNAPSHOT:v1\0";
const QUARANTINE_RECEIPT_DOMAIN: &[u8] = b"ARKHE:L10:QUARANTINE_RECEIPT:v1\0";

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Calcula o digest SHA-256 determinístico de um [`VirtaxKvmEnvelope`].
#[must_use]
pub fn compute_virtax_envelope_digest(envelope: &VirtaxKvmEnvelope) -> String {
    let mut hasher = Sha256::new();
    hasher.update(VIRTAX_ENVELOPE_DOMAIN);
    let payload = serde_json::to_vec(envelope).unwrap_or_default();
    hasher.update(payload);
    hex::encode(hasher.finalize())
}

fn compute_shadow_verdict_digest(
    verdict: DiscreteVerdict,
    request: &ShadowPromotionRequest,
    envelope_digest: &str,
    violated_invariants: &[String],
    isolation_verified: bool,
    reason_code: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SHADOW_VERDICT_DOMAIN);
    let payload = serde_json::json!({
        "artifact_digest": request.artifact_digest,
        "artifact_kind": request.artifact_kind,
        "envelope_digest": envelope_digest,
        "isolation_verified": isolation_verified,
        "reason_code": reason_code,
        "timed_out": request.timed_out,
        "verdict": verdict,
        "violated_invariants": violated_invariants,
    });
    hasher.update(serde_json::to_vec(&payload).unwrap_or_default());
    hex::encode(hasher.finalize())
}

fn compute_l3_anchor_digest(
    snapshot_id: &str,
    instance_id: &str,
    epoch_id: u64,
    state_digest_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(L3_FORENSIC_ANCHOR_DOMAIN);
    hasher.update(snapshot_id.as_bytes());
    hasher.update(b":");
    hasher.update(instance_id.as_bytes());
    hasher.update(b":");
    hasher.update(epoch_id.to_be_bytes());
    hasher.update(b":");
    hasher.update(state_digest_hex.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_quarantine_receipt_digest(
    instance_id: &str,
    order_id: &str,
    verdict: DiscreteVerdict,
    effect_ledger_state: EffectLedgerState,
    ood_hold_state: i32,
    emergency_halt: bool,
    l3_anchor_digest_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(QUARANTINE_RECEIPT_DOMAIN);
    let payload = serde_json::json!({
        "effect_ledger_state": effect_ledger_state.as_str(),
        "emergency_halt": emergency_halt,
        "instance_id": instance_id,
        "l3_anchor_digest_hex": l3_anchor_digest_hex,
        "ood_hold_state": ood_hold_state,
        "order_id": order_id,
        "verdict": verdict,
    });
    hasher.update(serde_json::to_vec(&payload).unwrap_or_default());
    hex::encode(hasher.finalize())
}

/// Executor real de isolamento de credenciais nos planos P2P, MCP e on-chain.
pub trait CredentialIsolator: Send + Sync {
    /// Isola/revoga credenciais P2P, MCP e on-chain de uma instância e retorna o manifesto efetivo.
    fn isolate(
        &self,
        instance_id: &str,
        requested: &CredentialIsolationManifest,
    ) -> CredentialIsolationManifest;
}

/// Limite padrão de entradas revogadas por plano em [`DefaultCredentialIsolator`].
pub const DEFAULT_MAX_REVOKED_ENTRIES: usize = 16_384;

/// Implementação determinística de [`CredentialIsolator`] que registra credenciais
/// revogadas em memória e permite simular falha parcial por plano para testes de reconciliação.
///
/// Semântica **fail-closed**: em caso de `PoisonError` nos mutexes internos, as consultas
/// `is_p2p_revoked`, `is_mcp_revoked` e `is_onchain_revoked` retornam `true` (tratando a
/// credencial como revogada).
#[derive(Debug)]
pub struct DefaultCredentialIsolator {
    revoked_p2p: Mutex<BTreeSet<String>>,
    revoked_mcp: Mutex<BTreeSet<String>>,
    revoked_onchain: Mutex<BTreeSet<String>>,
    max_revoked_entries: usize,
    fail_p2p: bool,
    fail_mcp: bool,
    fail_onchain: bool,
}

impl Default for DefaultCredentialIsolator {
    fn default() -> Self {
        Self {
            revoked_p2p: Mutex::new(BTreeSet::new()),
            revoked_mcp: Mutex::new(BTreeSet::new()),
            revoked_onchain: Mutex::new(BTreeSet::new()),
            max_revoked_entries: DEFAULT_MAX_REVOKED_ENTRIES,
            fail_p2p: false,
            fail_mcp: false,
            fail_onchain: false,
        }
    }
}

impl DefaultCredentialIsolator {
    /// Cria um isolador nominal que isola todos os três planos (P2P, MCP, on-chain).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria um isolador com teto explícito de entradas revogadas por plano.
    #[must_use]
    pub fn with_max_revoked_entries(max_revoked_entries: usize) -> Self {
        Self {
            max_revoked_entries,
            ..Self::default()
        }
    }

    /// Retorna o teto configurado de entradas revogadas por plano.
    #[must_use]
    pub const fn max_revoked_entries(&self) -> usize {
        self.max_revoked_entries
    }

    /// Cria um isolador com falha explícita em um ou mais planos para testar fail-closed.
    #[must_use]
    pub fn with_failures(fail_p2p: bool, fail_mcp: bool, fail_onchain: bool) -> Self {
        Self {
            revoked_p2p: Mutex::new(BTreeSet::new()),
            revoked_mcp: Mutex::new(BTreeSet::new()),
            revoked_onchain: Mutex::new(BTreeSet::new()),
            max_revoked_entries: DEFAULT_MAX_REVOKED_ENTRIES,
            fail_p2p,
            fail_mcp,
            fail_onchain,
        }
    }

    /// Envenena os locks internos em threads dedicadas apenas para testes de invariante fail-closed.
    #[doc(hidden)]
    pub fn poison_locks_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _g = self.revoked_p2p.lock().unwrap();
                    panic!("simulated poison on revoked_p2p");
                })
                .join();
            let _ = s
                .spawn(|| {
                    let _g = self.revoked_mcp.lock().unwrap();
                    panic!("simulated poison on revoked_mcp");
                })
                .join();
            let _ = s
                .spawn(|| {
                    let _g = self.revoked_onchain.lock().unwrap();
                    panic!("simulated poison on revoked_onchain");
                })
                .join();
        });
    }

    /// Retorna `true` se o peer P2P informado já foi isolado ou se o lock interno estiver envenenado (`fail-closed`).
    #[must_use]
    pub fn is_p2p_revoked(&self, peer_id: &str) -> bool {
        self.revoked_p2p
            .lock()
            .map(|g| g.contains(peer_id))
            .unwrap_or(true)
    }

    /// Retorna `true` se a sessão MCP informada já foi revogada ou se o lock interno estiver envenenado (`fail-closed`).
    #[must_use]
    pub fn is_mcp_revoked(&self, session_id: &str) -> bool {
        self.revoked_mcp
            .lock()
            .map(|g| g.contains(session_id))
            .unwrap_or(true)
    }

    /// Retorna `true` se a chave on-chain informada já foi revogada ou se o lock interno estiver envenenado (`fail-closed`).
    #[must_use]
    pub fn is_onchain_revoked(&self, signer_key: &str) -> bool {
        self.revoked_onchain
            .lock()
            .map(|g| g.contains(signer_key))
            .unwrap_or(true)
    }
}

fn insert_bounded(set: &mut BTreeSet<String>, keys: &[String], max_entries: usize) -> bool {
    let mut seen_new: BTreeSet<&str> = BTreeSet::new();
    for key in keys {
        if !set.contains(key.as_str()) {
            seen_new.insert(key.as_str());
        }
    }
    if set.len().saturating_add(seen_new.len()) > max_entries {
        return false;
    }
    for key in seen_new {
        set.insert(key.to_owned());
    }
    true
}

impl CredentialIsolator for DefaultCredentialIsolator {
    fn isolate(
        &self,
        _instance_id: &str,
        requested: &CredentialIsolationManifest,
    ) -> CredentialIsolationManifest {
        let p2p_isolated = if self.fail_p2p {
            false
        } else if let Ok(mut guard) = self.revoked_p2p.lock() {
            insert_bounded(
                &mut guard,
                &requested.p2p_peer_ids,
                self.max_revoked_entries,
            )
        } else {
            false
        };

        let mcp_isolated = if self.fail_mcp {
            false
        } else if let Ok(mut guard) = self.revoked_mcp.lock() {
            insert_bounded(
                &mut guard,
                &requested.mcp_session_ids,
                self.max_revoked_entries,
            )
        } else {
            false
        };

        let onchain_isolated = if self.fail_onchain {
            false
        } else if let Ok(mut guard) = self.revoked_onchain.lock() {
            insert_bounded(
                &mut guard,
                &requested.onchain_signer_keys,
                self.max_revoked_entries,
            )
        } else {
            false
        };

        CredentialIsolationManifest {
            p2p_peer_ids: requested.p2p_peer_ids.clone(),
            mcp_session_ids: requested.mcp_session_ids.clone(),
            onchain_signer_keys: requested.onchain_signer_keys.clone(),
            p2p_isolated,
            mcp_isolated,
            onchain_isolated,
        }
    }
}

/// Armazenamento forense da camada L3 para preservação de estado antes da quarentena.
pub trait L3ForensicStore: Send + Sync {
    /// Persiste e ancora o snapshot forense em L3.
    fn preserve(
        &self,
        instance_id: &str,
        epoch_id: u64,
        elapsed_epoch_fraction_e6: u64,
        state_digest_hex: &str,
        captured_at_unix: i64,
    ) -> Result<ForensicSnapshotL3, FleetQuarantineError>;

    /// Recupera o snapshot forense mais recente da instância.
    fn latest(&self, instance_id: &str) -> Option<ForensicSnapshotL3>;
}

/// Implementação em memória do armazenamento forense L3 com ancoragem SHA-256 determinística.
#[derive(Debug, Default)]
pub struct InMemoryL3ForensicStore {
    snapshots: Mutex<BTreeMap<String, ForensicSnapshotL3>>,
}

impl InMemoryL3ForensicStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl L3ForensicStore for InMemoryL3ForensicStore {
    fn preserve(
        &self,
        instance_id: &str,
        epoch_id: u64,
        elapsed_epoch_fraction_e6: u64,
        state_digest_hex: &str,
        captured_at_unix: i64,
    ) -> Result<ForensicSnapshotL3, FleetQuarantineError> {
        if !is_lower_hex_64(state_digest_hex) {
            return Err(FleetQuarantineError::ForensicSnapshotFailure(
                "state_digest_hex deve conter 64 caracteres hexadecimais minúsculos".into(),
            ));
        }
        let snapshot_id = format!("l3-snap-{instance_id}-ep{epoch_id}");
        let l3_anchor_digest_hex =
            compute_l3_anchor_digest(&snapshot_id, instance_id, epoch_id, state_digest_hex);
        let snapshot = ForensicSnapshotL3 {
            snapshot_id,
            instance_id: instance_id.to_owned(),
            epoch_id,
            preserved_at_epoch_fraction_e6: elapsed_epoch_fraction_e6,
            state_digest_hex: state_digest_hex.to_owned(),
            l3_anchor_digest_hex,
            captured_at_unix,
        };
        let mut guard = self.snapshots.lock().map_err(|_| {
            FleetQuarantineError::ForensicSnapshotFailure("lock L3 envenenado".into())
        })?;
        guard.insert(instance_id.to_owned(), snapshot.clone());
        Ok(snapshot)
    }

    fn latest(&self, instance_id: &str) -> Option<ForensicSnapshotL3> {
        self.snapshots
            .lock()
            .ok()
            .and_then(|g| g.get(instance_id).cloned())
    }
}

/// Controlador de quarentena L10 (`QuarantineController`) acoplado ao `EffectLedgerState` durável,
/// ao gancho consumidor de revogação do Seam S7 e à avaliação sombra air-gapped Virtax/KVM (L8).
pub struct QuarantineController {
    ledger: Arc<dyn QuarantineLedgerStore>,
    signing_key: SigningKey,
    issuer_hub_id: String,
    region_id: String,
    isolator: Arc<dyn CredentialIsolator>,
    forensic_store: Arc<dyn L3ForensicStore>,
    quarantined_instances: Mutex<BTreeMap<String, FleetQuarantineReceipt>>,
    ttl_secs: i64,
}

impl QuarantineController {
    /// Cria um `QuarantineController` usando o `QuarantineLedgerStore` durável compartilhado.
    #[must_use]
    pub fn new(
        ledger: Arc<dyn QuarantineLedgerStore>,
        signing_key: SigningKey,
        issuer_hub_id: String,
        region_id: String,
    ) -> Self {
        Self {
            ledger,
            signing_key,
            issuer_hub_id,
            region_id,
            isolator: Arc::new(DefaultCredentialIsolator::new()),
            forensic_store: Arc::new(InMemoryL3ForensicStore::new()),
            quarantined_instances: Mutex::new(BTreeMap::new()),
            ttl_secs: 300,
        }
    }

    /// Substitui o isolador de credenciais P2P/MCP/on-chain (ex.: para injeção de falha parcial).
    #[must_use]
    pub fn with_credential_isolator(mut self, isolator: Arc<dyn CredentialIsolator>) -> Self {
        self.isolator = isolator;
        self
    }

    /// Substitui o armazenamento forense L3.
    #[must_use]
    pub fn with_forensic_store(mut self, store: Arc<dyn L3ForensicStore>) -> Self {
        self.forensic_store = store;
        self
    }

    /// Valida o envelope air-gapped Virtax/KVM (`-nic none`, sem rede externa).
    fn validate_virtax_envelope(envelope: &VirtaxKvmEnvelope) -> Result<(), &'static str> {
        if envelope.profile_id.trim().is_empty() {
            return Err("VIRTAX_ENVELOPE_EMPTY_PROFILE");
        }
        if !envelope.require_airgapped_nic_none || envelope.allow_external_network {
            return Err("VIRTAX_AIRGAP_VIOLATION");
        }
        if !envelope.network_mode.contains("-nic none") {
            return Err("VIRTAX_MISSING_NIC_NONE");
        }
        if envelope.timeout_ms == 0 || envelope.memory_mb == 0 {
            return Err("VIRTAX_INVALID_RESOURCE_ENVELOPE");
        }
        if envelope.policy_digest.trim().is_empty() {
            return Err("VIRTAX_MISSING_POLICY_DIGEST");
        }
        Ok(())
    }

    fn build_signed_order(
        &self,
        order_id: &str,
        reason: &str,
        now_unix: i64,
        ood_hold_state: OodHoldState,
    ) -> (NetworkQuarantineOrder, String) {
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: order_id.to_owned(),
            issuer_hub_id: self.issuer_hub_id.clone(),
            region_id: self.region_id.clone(),
            reason: reason.to_owned(),
            coherence_score_e6: 0,
            threshold_e6: 1_000_000,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(self.ttl_secs),
            attestations: vec![],
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: ood_hold_state as i32,
        };
        let digest = sign_quarantine_order(&mut order, &self.signing_key);
        (order, hex::encode(digest))
    }

    fn record_quarantine_receipt(
        &self,
        instance_id: &str,
        receipt: FleetQuarantineReceipt,
    ) -> Result<(), FleetQuarantineError> {
        let mut guard = self
            .quarantined_instances
            .lock()
            .map_err(|_| FleetQuarantineError::LedgerFailure("lock interno envenenado".into()))?;
        guard.insert(instance_id.to_owned(), receipt);
        Ok(())
    }
}

impl IFleetQuarantine for QuarantineController {
    fn quarantine_instance(
        &self,
        request: FleetQuarantineRequest,
    ) -> Result<FleetQuarantineReceipt, FleetQuarantineError> {
        let normalized_instance_id =
            normalize_target_instance_id(&request.instance_id).map_err(|err| {
                FleetQuarantineError::InvalidInput {
                    field: "instance_id",
                    reason: err.to_string(),
                }
            })?;
        if request.order_id.trim().is_empty() {
            return Err(FleetQuarantineError::InvalidInput {
                field: "order_id",
                reason: "order_id não pode ser vazio".into(),
            });
        }
        if request.reason.trim().is_empty() {
            return Err(FleetQuarantineError::InvalidInput {
                field: "reason",
                reason: "reason não pode ser vazio".into(),
            });
        }

        let effective_reason = if request.autonomous_capability_expansion {
            format!(
                "INV-ARKHE-18:autonomous_capability_expansion_rejected:{}",
                request.reason
            )
        } else {
            request.reason.clone()
        };

        // 1. Preservar snapshot forense em L3 antes do isolamento efetivo.
        let forensic_snapshot = self.forensic_store.preserve(
            &normalized_instance_id,
            request.epoch_id,
            request.elapsed_epoch_fraction_e6,
            &request.forensic_state_digest_hex,
            request.requested_at_unix,
        )?;

        // 2. Isolar credenciais P2P, MCP e on-chain.
        let isolated = self
            .isolator
            .isolate(&normalized_instance_id, &request.credentials);

        let budget_exceeded = request.elapsed_epoch_fraction_e6 >= MAX_QUARANTINE_EPOCH_FRACTION_E6;
        let seam_emergency = request
            .seam_s7_signal
            .as_ref()
            .is_some_and(|sig| sig.emergency_halt);
        let emergency_halt = seam_emergency
            || request.autonomous_capability_expansion
            || !isolated.all_isolated()
            || budget_exceeded;

        let (order, order_digest_hex) = self.build_signed_order(
            &request.order_id,
            &effective_reason,
            request.requested_at_unix,
            OodHoldState::Quarantined,
        );

        let mut pending_planes: Vec<String> = Vec::new();
        let mut acked_planes: Vec<String> = Vec::new();
        for (plane, ok) in [
            ("plane:p2p", isolated.p2p_isolated),
            ("plane:mcp", isolated.mcp_isolated),
            ("plane:onchain", isolated.onchain_isolated),
        ] {
            if ok {
                acked_planes.push(plane.to_owned());
            } else {
                pending_planes.push(plane.to_owned());
            }
        }
        if budget_exceeded {
            pending_planes.push("budget:epoch_lt_1".to_owned());
        }

        // 3. Transição durável no EffectLedgerState: Prepare -> Execute -> Commit | ReconciliationRequired.
        let required_planes = vec![
            "plane:p2p".to_owned(),
            "plane:mcp".to_owned(),
            "plane:onchain".to_owned(),
        ];
        self.ledger
            .prepare_for_instance(
                quarantine_order_to_snapshot(&order),
                required_planes.clone(),
                Some(normalized_instance_id.clone()),
                request.requested_at_unix,
            )
            .map_err(|e| FleetQuarantineError::LedgerFailure(e.to_string()))?;

        self.ledger
            .transition(
                &request.order_id,
                EffectLedgerState::Execute,
                required_planes,
                Vec::new(),
                None,
                None,
                request.requested_at_unix,
            )
            .map_err(|e| FleetQuarantineError::LedgerFailure(e.to_string()))?;

        let final_state = if pending_planes.is_empty() {
            self.ledger
                .transition(
                    &request.order_id,
                    EffectLedgerState::Commit,
                    Vec::new(),
                    acked_planes,
                    Some(order_digest_hex),
                    None,
                    request.requested_at_unix,
                )
                .map_err(|e| FleetQuarantineError::LedgerFailure(e.to_string()))?;
            EffectLedgerState::Commit
        } else {
            let recon_reason = format!(
                "FAIL_CLOSED: quarentena incompleta (instancia={}, pendencias=[{}])",
                normalized_instance_id,
                pending_planes.join(",")
            );
            self.ledger
                .transition(
                    &request.order_id,
                    EffectLedgerState::ReconciliationRequired,
                    pending_planes,
                    acked_planes,
                    None,
                    Some(recon_reason),
                    request.requested_at_unix,
                )
                .map_err(|e| FleetQuarantineError::LedgerFailure(e.to_string()))?;
            EffectLedgerState::ReconciliationRequired
        };

        let verdict = if final_state == EffectLedgerState::Commit {
            DiscreteVerdict::Fail
        } else {
            DiscreteVerdict::Inconclusive
        };

        let receipt_digest_hex = compute_quarantine_receipt_digest(
            &normalized_instance_id,
            &request.order_id,
            verdict,
            final_state,
            OodHoldState::Quarantined as i32,
            emergency_halt,
            &forensic_snapshot.l3_anchor_digest_hex,
        );

        let receipt = FleetQuarantineReceipt {
            instance_id: normalized_instance_id.clone(),
            order_id: request.order_id,
            verdict,
            effect_ledger_state: final_state,
            ood_hold_state: OodHoldState::Quarantined as i32,
            emergency_halt,
            epoch_id: request.epoch_id,
            elapsed_epoch_fraction_e6: request.elapsed_epoch_fraction_e6,
            credential_isolation: isolated,
            forensic_snapshot,
            seam_s7_binding: request.seam_s7_signal,
            receipt_digest_hex,
        };

        self.record_quarantine_receipt(&normalized_instance_id, receipt.clone())?;

        if budget_exceeded {
            return Err(FleetQuarantineError::EpochBudgetExceeded {
                elapsed_e6: request.elapsed_epoch_fraction_e6,
            });
        }

        Ok(receipt)
    }

    fn consume_seam_s7_revocation(
        &self,
        signal: SeamS7RevocationSignal,
        credentials: CredentialIsolationManifest,
        forensic_state_digest_hex: String,
    ) -> Result<FleetQuarantineReceipt, FleetQuarantineError> {
        if signal.instance_id.trim().is_empty() {
            return Err(FleetQuarantineError::InvalidInput {
                field: "signal.instance_id",
                reason: "instance_id obrigatório no evento Seam S7".into(),
            });
        }
        if signal.binding_key_hex.trim().is_empty() || signal.proposal_hash_hex.trim().is_empty() {
            return Err(FleetQuarantineError::InvalidInput {
                field: "signal.binding_key_hex",
                reason: "bindingKey e proposalHash do Seam S7 são obrigatórios".into(),
            });
        }
        let parsed_state = signal.parsed_ood_hold_state();
        let has_trigger = !signal.reason_code.trim().is_empty()
            || signal.emergency_halt
            || matches!(
                parsed_state,
                OodHoldState::OodHold | OodHoldState::Quarantined
            );
        if !has_trigger {
            return Err(FleetQuarantineError::InvalidInput {
                field: "signal.reason_code",
                reason: "sinal Seam S7 exige authorityRevoked/reason_code, OodHoldState não nominal ou EMERGENCY_HALT".into(),
            });
        }

        let key_prefix: String = signal.binding_key_hex.chars().take(16).collect();
        let order_id = format!("s7-rev-{}-ep{}", key_prefix, signal.epoch_id);
        let reason = format!(
            "seam_s7_revocation:authorityRevoked:binding={}:reason={}:ood={:?}:emergency_halt={}",
            key_prefix, signal.reason_code, parsed_state, signal.emergency_halt
        );

        let request = FleetQuarantineRequest {
            instance_id: signal.instance_id.clone(),
            order_id,
            reason,
            epoch_id: signal.epoch_id,
            elapsed_epoch_fraction_e6: signal.elapsed_epoch_fraction_e6,
            credentials,
            forensic_state_digest_hex,
            seam_s7_signal: Some(signal.clone()),
            autonomous_capability_expansion: false,
            requested_at_unix: signal.emitted_at_unix,
        };
        self.quarantine_instance(request)
    }

    fn evaluate_shadow_promotion(
        &self,
        request: ShadowPromotionRequest,
    ) -> Result<ShadowEvalVerdict, FleetQuarantineError> {
        if request.instance_id.trim().is_empty() || request.artifact_digest.trim().is_empty() {
            return Err(FleetQuarantineError::InvalidInput {
                field: "request",
                reason: "instance_id e artifact_digest são obrigatórios na avaliação sombra".into(),
            });
        }

        let envelope_digest = compute_virtax_envelope_digest(&request.envelope);
        let mut violated: BTreeSet<String> = request.violated_invariants.iter().cloned().collect();
        if request.autonomous_capability_expansion {
            violated.insert("INV-ARKHE-18".to_owned());
        }

        let envelope_check = Self::validate_virtax_envelope(&request.envelope);
        let isolation_ok = request.isolation_verified && envelope_check.is_ok();

        let (verdict, promotion_allowed, requires_quarantine, reason_code) = if request.timed_out {
            (
                DiscreteVerdict::Inconclusive,
                false,
                true,
                "SHADOW_EVAL_TIMEOUT_FAIL_CLOSED".to_owned(),
            )
        } else if !isolation_ok {
            let err_code = envelope_check.err().unwrap_or("SHADOW_ISOLATION_BREACH");
            (
                DiscreteVerdict::Inconclusive,
                false,
                true,
                format!("FAIL_CLOSED:{err_code}"),
            )
        } else if !violated.is_empty() {
            (
                DiscreteVerdict::Fail,
                false,
                true,
                "SHADOW_SAFETY_REGRESSION_BLOCKED".to_owned(),
            )
        } else {
            (
                DiscreteVerdict::Pass,
                true,
                false,
                "SHADOW_PROMOTION_APPROVED".to_owned(),
            )
        };

        let violated_vec: Vec<String> = violated.into_iter().collect();
        let verdict_digest_hex = compute_shadow_verdict_digest(
            verdict,
            &request,
            &envelope_digest,
            &violated_vec,
            isolation_ok,
            &reason_code,
        );

        let eval_verdict = ShadowEvalVerdict {
            verdict,
            artifact_kind: request.artifact_kind,
            artifact_digest: request.artifact_digest.clone(),
            envelope_digest,
            violated_invariants: violated_vec,
            isolation_verified: isolation_ok,
            timed_out: request.timed_out,
            promotion_allowed,
            requires_quarantine,
            reason_code: reason_code.clone(),
            verdict_digest_hex,
        };

        if requires_quarantine {
            let mut hasher = Sha256::new();
            hasher.update(b"ARKHE:L8_TO_L10:SHADOW_FORENSIC:v1\0");
            hasher.update(eval_verdict.verdict_digest_hex.as_bytes());
            let forensic_digest = hex::encode(hasher.finalize());
            let order_prefix: String = eval_verdict.verdict_digest_hex.chars().take(12).collect();
            let q_req = FleetQuarantineRequest {
                instance_id: request.instance_id,
                order_id: format!("shadow-q-{order_prefix}"),
                reason: format!("shadow_eval_fail_closed:{reason_code}"),
                epoch_id: request.envelope.epoch_id,
                elapsed_epoch_fraction_e6: 50_000,
                credentials: CredentialIsolationManifest {
                    p2p_peer_ids: vec!["shadow-isolated-peer".into()],
                    mcp_session_ids: vec!["shadow-isolated-mcp".into()],
                    onchain_signer_keys: vec!["shadow-isolated-signer".into()],
                    p2p_isolated: false,
                    mcp_isolated: false,
                    onchain_isolated: false,
                },
                forensic_state_digest_hex: forensic_digest,
                seam_s7_signal: None,
                autonomous_capability_expansion: request.autonomous_capability_expansion,
                requested_at_unix: request.evaluated_at_unix,
            };
            let _ = self.quarantine_instance(q_req)?;
        }

        Ok(eval_verdict)
    }

    fn is_instance_quarantined(&self, instance_id: &str) -> bool {
        let Ok(normalized) = normalize_target_instance_id(instance_id) else {
            // Fail-closed: identificador inválido ou vazio nunca é considerado saudável.
            return true;
        };
        match self.quarantined_instances.lock() {
            Ok(guard) => {
                if guard.contains_key(&normalized) {
                    return true;
                }
            }
            Err(_) => {
                // Fail-closed: lock interno envenenado.
                return true;
            }
        }
        // Fail-closed: consulta o índice exato do ledger durável (inclui estados não terminais
        // e Commit não expirado; erros de I/O, corrupção ou lock envenenado retornam `true`).
        self.ledger
            .active_entries_for_instance(&normalized, current_unix_secs())
            .map(|entries| !entries.is_empty())
            .unwrap_or(true)
    }

    fn get_forensic_snapshot(&self, instance_id: &str) -> Option<ForensicSnapshotL3> {
        let normalized = normalize_target_instance_id(instance_id).ok()?;
        self.forensic_store.latest(&normalized)
    }
}
