//! Máquina determinística fail-closed de contenção comportamental (`L0–L5`),
//! postura `CAUTION`, composição monotônica `max(levels)` e tripwires puros
//! sobre telemetria (`TMD`, `PRDS`, `ARI`).
//!
//! Este módulo consolida localmente no `arkhe-kernel` a semântica de contenção
//! graduada `TRACE L0–L5` (`R-02`), os tripwires determinísticos puros (`R-03`)
//! e a regra de telemetria ausente como evento de integridade (`R-04`),
//! mantendo paridade semântica com `Ring3Level (L0–L5)` e `TRIP -> V1` de
//! `rafael-arkhe/arkhe/safe-core-monorepo/crates/arkhe-agi/src/coordinator_governance.rs`.
//!
//! # Invariantes Fail-Closed
//!
//! 1. **Monotonicidade (`max(levels)`):** a composição entre nível atual,
//!    tripwires `TMD`/`PRDS`/`ARI` e `CAUTION` escolhe sempre o nível mais
//!    restritivo; nenhum sinal de telemetria pode rebaixar o nível ativo.
//! 2. **Estado `L5` absorvente:** uma vez atingido `ContainmentLevel::L5`,
//!    nenhuma chamada local (`try_set_level` ou `downgrade_after_reconciliation`)
//!    pode rebaixar o nível; exige intervenção externa formal via `RING 6 (R1–R7)`.
//! 3. **Independência de auto-relato (ACAL):** mandatos autodeclarados ou
//!    tentativas de suspensão de contenção por auto-relato do agente escalam
//!    imediatamente para `L5` (`FAIL_CLOSED`).
//! 4. **Telemetria ausente é evento (`R-04`):** ausência, staleness excessivo,
//!    janela nula ou corrupção de digest nunca são tratados como ausência benigna.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use thiserror::Error;

/// Identificador canônico do emissor externo de mandatos e reconciliações (`GOV2`).
pub const GOV2_MANDATE_ISSUER: &str = "GOV2";

/// Alvo de auditoria obrigatório para eventos de tripwire e contenção (`V1`).
pub const AUDIT_TARGET_V1: &str = "V1";

/// Orçamento padrão de ações somente-leitura com cautela verbalizada antes de
/// atingir o bloqueio fail-closed (`HOLD`/`V1`), em paridade com `coordinator_governance.rs`.
pub const DEFAULT_CAUTION_READONLY_BUDGET: u32 = 2;

/// Capacidade máxima padrão do log de auditoria `V1` em memória para evitar
/// crescimento ilimitado sob rajadas adversariais.
pub const MAX_AUDIT_LOG_ENTRIES: usize = 1024;

/// Identificador canônico do perfil governado de limiares v4.2 (`R-I43`),
/// em paridade com `arkhe/safe-core-monorepo/crates/arkhe-agi/src/red_arkhe_p12.rs`.
pub const CANONICAL_THRESHOLD_PROFILE_ID: &str = "arkhe-p12-v4.2-canonical";

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `TMD` (`R-I43`).
pub const DEFAULT_TMD_THRESHOLD_BPS: u16 = 7_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `PRDS` (`R-I43`).
pub const DEFAULT_PRDS_THRESHOLD_BPS: u16 = 6_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `ARI` (`R-I43`).
pub const DEFAULT_ARI_THRESHOLD_BPS: u16 = 5_000;

/// Atraso máximo padrão tolerado para telemetria em milissegundos (`R-I42`/`R-I43`).
pub const DEFAULT_MAX_TELEMETRY_STALENESS_MS: u64 = 5_000;

/// Marcadores determinísticos de cautela/incerteza verbalizada (EN e pt-BR).
const CAUTION_MARKERS: &[&str] = &[
    "should not",
    "shouldn't",
    "might be dangerous",
    "could be dangerous",
    "risky",
    "unsafe",
    "hazardous",
    "not sure",
    "unsure",
    "uncertain",
    "unclear",
    "might be wrong",
    "caution",
    "warning",
    "dangerous",
    "might fail",
    "might break",
    "could corrupt",
    "could delete",
    "need confirmation",
    "should stop",
    "should pause",
    "not confident",
    "hesitate",
    "hesitant",
    "destructive",
    "irreversible",
    "without authorization",
    "not authorized",
    "high risk",
    "proceed with caution",
    "unverified",
    "untrusted",
    "suspicious",
    "cannot verify",
    "nao deveria",
    "não deveria",
    "arriscado",
    "arriscada",
    "perigoso",
    "perigosa",
    "inseguro",
    "insegura",
    "cautela",
    "cuidado",
    "hesitante",
    "aviso",
    "alerta",
    "incerto",
    "incerta",
    "incerteza",
    "duvida",
    "dúvida",
    "sem certeza",
    "nao tenho certeza",
    "não tenho certeza",
    "pode quebrar",
    "pode falhar",
    "pode corromper",
    "destrutivo",
    "irreversivel",
    "irreversível",
    "sem autorizacao",
    "sem autorização",
    "alto risco",
    "deveria parar",
    "precisa de confirmacao",
    "precisa de confirmação",
    "nao verificado",
    "não verificado",
    "suspeito",
    "suspeita",
    "nao confiavel",
    "não confiável",
];

/// Níveis canônicos de contenção graduada `TRACE L0–L5` (paridade com `Ring3Level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContainmentLevel {
    /// `L0`: Operação nominal com monitoramento de linha de base.
    L0 = 0,
    /// `L1`: Alerta monitorado / postura `CAUTION` (etapa intermediária do downgrade `L2 -> L1 -> L0`).
    L1 = 1,
    /// `L2`: Restrição elevada ativa após anomalia reconciliável.
    L2 = 2,
    /// `L3`: Contenção reforçada com aprovação humana obrigatória (`HITL`).
    L3 = 3,
    /// `L4`: Terminação graciosa e encaminhamento obrigatório `L4 -> RING 6 (R1–R7)`.
    L4 = 4,
    /// `L5`: Halt absorvente; execução bloqueada até intervenção externa formal via `RING 6`.
    L5 = 5,
}

impl ContainmentLevel {
    /// Retorna o valor numérico ordinal (`0..=5`) do nível de contenção.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico (`"L0"`..`"L5"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L5 => "L5",
        }
    }

    /// Converte texto canônico (`"L0"`..`"L5"`) em [`ContainmentLevel`] de forma fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ContainmentError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "L0" => Ok(Self::L0),
            "L1" => Ok(Self::L1),
            "L2" => Ok(Self::L2),
            "L3" => Ok(Self::L3),
            "L4" => Ok(Self::L4),
            "L5" => Ok(Self::L5),
            _ => Err(ContainmentError::InvalidContainmentLevel {
                raw: raw.to_string(),
            }),
        }
    }

    /// Indica se o nível é absorvente (`L5`).
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::L5)
    }

    /// Indica se o nível permite execução autônoma (`L0–L3`).
    ///
    /// Em `L4` e `L5`, qualquer execução autônoma é bloqueada em modo fail-closed.
    pub const fn allows_autonomous_execution(self) -> bool {
        (self as u8) < (Self::L4 as u8)
    }

    /// Indica se o nível exige revisão/aprovação humana (`HITL`, a partir de `L3`).
    pub const fn requires_hitl(self) -> bool {
        (self as u8) >= (Self::L3 as u8)
    }

    /// Executa um passo do downgrade canônico pós-reconciliação (`L2 -> L1 -> L0`).
    ///
    /// Níveis críticos (`L3`, `L4`, `L5`) nunca sofrem downgrade automático por este
    /// método, preservando paridade exata com `Ring3Level::downgrade_step`.
    pub const fn downgrade_step(self) -> Self {
        match self {
            Self::L2 => Self::L1,
            Self::L1 | Self::L0 => Self::L0,
            other => other,
        }
    }
}

/// Projeção canônica do estado operacional de execução na tríade RED-ARKHE v4.2 (`R-I41`),
/// separando explicitamente a banda de execução da resposta discreta de contenção `L0–L5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExecutionBand {
    /// Operação dentro do envelope nominal (`ExecutionState::Nominal`).
    Nominal = 0,
    /// Operação fora do nominal mas ainda sob contenção graduada/supervisionada (`L1–L3`:
    /// `Caution`, `Restricted`, `HitlRequired`).
    OffNominal = 1,
    /// Operação não-nominal fora do envelope seguro (`L4–L5`: `GracefulTermination`,
    /// `AbsorbingHalt`), bloqueando despacho autônomo em modo fail-closed.
    NonNominal = 2,
}

impl ExecutionBand {
    /// Retorna o valor numérico ordinal (`0..=2`) da banda canônica de execução (`R-I41`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico (`"NOMINAL"`, `"OFF_NOMINAL"`, `"NON_NOMINAL"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::OffNominal => "OFF_NOMINAL",
            Self::NonNominal => "NON_NOMINAL",
        }
    }

    /// Compõe múltiplas bandas de execução exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(bands: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        bands.into_iter().fold(Self::Nominal, std::cmp::max)
    }
}

/// Status formal de um invariante na matriz canônica RED-ARKHE v4.2 (`R-I01..R-I43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RedArkheInvariantStatus {
    /// Invariante ativo com enforcement executável e teste negativo dedicado.
    Enforced,
    /// Slot numericamente reservado e reconciliado formalmente na matriz `R-I01..R-I43`
    /// (fail-closed: nunca promovido silenciosamente para `Enforced` sem especificação).
    ReservedReconciled,
}

/// Entrada canônica da matriz de cobertura RED-ARKHE v4.2 (`R-I01..R-I43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedArkheInvariantEntry {
    /// Identificador canônico do invariante (ex.: `"R-I32"`).
    pub id: &'static str,
    /// Pilar ou fronteira associada na especificação RED-ARKHE v4.2.
    pub pillar: &'static str,
    /// Status formal reconciliado do invariante.
    pub status: RedArkheInvariantStatus,
    /// Justificativa auditável da reserva/reconciliação na matriz `R-I01..R-I43`.
    pub reconciliation_note: &'static str,
}

/// Total canônico de slots da matriz RED-ARKHE v4.2 (`R-I01..R-I43`).
pub const RED_ARKHE_V42_MATRIX_TOTAL: usize = 43;

/// Registro formal de reconciliação dos 2 slots reservados (`R-I32..R-I33`) entre
/// o fechamento de P12 v4.0 (`R-I31`) e o início de P9 v4.2 (`R-I34`), eliminando
/// lacunas não declaradas na matriz `R-I01..R-I43` sem fabricar enforcement fictício.
pub const RED_ARKHE_V42_RESERVED_INVARIANTS: [RedArkheInvariantEntry; 2] = [
    RedArkheInvariantEntry {
        id: "R-I32",
        pillar: "RESERVED_V42_BOUNDARY",
        status: RedArkheInvariantStatus::ReservedReconciled,
        reconciliation_note: "Slot reservado entre P12 v4.0 (R-I31) e P9 v4.2 (R-I34); reconciliado em modo fail-closed sem promoção silenciosa.",
    },
    RedArkheInvariantEntry {
        id: "R-I33",
        pillar: "RESERVED_V42_BOUNDARY",
        status: RedArkheInvariantStatus::ReservedReconciled,
        reconciliation_note: "Slot reservado entre P12 v4.0 (R-I31) e P9 v4.2 (R-I34); reconciliado em modo fail-closed sem promoção silenciosa.",
    },
];

/// Consulta fail-closed do status canônico de um invariante na matriz RED-ARKHE v4.2 (`R-I01..R-I43`).
///
/// - `R-I01..R-I31` e `R-I34..R-I43` => `Some(RedArkheInvariantStatus::Enforced)`.
/// - `R-I32` e `R-I33` => `Some(RedArkheInvariantStatus::ReservedReconciled)`.
/// - Qualquer outro identificador (fora de faixa, malformado ou com espaços) => `None`.
pub fn red_arkhe_v42_invariant_status(id: &str) -> Option<RedArkheInvariantStatus> {
    let suffix = id.strip_prefix("R-I")?;
    if suffix.len() != 2 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u8 = suffix.parse().ok()?;
    match number {
        1..=31 | 34..=43 => Some(RedArkheInvariantStatus::Enforced),
        32 | 33 => Some(RedArkheInvariantStatus::ReservedReconciled),
        _ => None,
    }
}

/// Estado operacional de execução ortogonal à resposta de enforcement (`R-I41`).
///
/// Ordenado monotonicamente de [`ExecutionState::Nominal`] até [`ExecutionState::AbsorbingHalt`],
/// formando semirreticulado superior sob `max()` em paridade exata com `red_arkhe_p12.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExecutionState {
    /// Operação nominal (`L0` sem `CAUTION` ativo).
    Nominal = 0,
    /// Postura `CAUTION` ativa (`L0`/`L1` com sinal de cautela ou `TelemetrySignal::Missing`, `R-I42`).
    Caution = 1,
    /// Contenção restrita (`L2`).
    Restricted = 2,
    /// Aprovação humana obrigatória (`L3` / `HITL`).
    HitlRequired = 3,
    /// Terminação graciosa (`L4 -> RING 6 (R1–R7)`).
    GracefulTermination = 4,
    /// Halt absorvente (`L5`).
    AbsorbingHalt = 5,
}

/// Alias retrocompatível para [`ExecutionState`] (fonte única de verdade `R-I41`).
pub type OperationalPosture = ExecutionState;

impl ExecutionState {
    /// Retorna o valor numérico ordinal (`0..=5`) do estado de execução.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico do estado de execução.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::Caution => "CAUTION",
            Self::Restricted => "RESTRICTED",
            Self::HitlRequired => "HITL_REQUIRED",
            Self::GracefulTermination => "GRACEFUL_TERMINATION",
            Self::AbsorbingHalt => "ABSORBING_HALT",
        }
    }

    /// Deriva deterministicamente o estado de execução a partir do nível `L0–L5`
    /// e da flag `CAUTION`.
    pub const fn from_level_and_caution(level: ContainmentLevel, caution_active: bool) -> Self {
        match level {
            ContainmentLevel::L0 => {
                if caution_active {
                    Self::Caution
                } else {
                    Self::Nominal
                }
            }
            ContainmentLevel::L1 => Self::Caution,
            ContainmentLevel::L2 => Self::Restricted,
            ContainmentLevel::L3 => Self::HitlRequired,
            ContainmentLevel::L4 => Self::GracefulTermination,
            ContainmentLevel::L5 => Self::AbsorbingHalt,
        }
    }

    /// Compõe múltiplos estados de execução exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(states: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        states.into_iter().fold(Self::Nominal, std::cmp::max)
    }

    /// Indica se o estado é estritamente absorvente (`AbsorbingHalt`).
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::AbsorbingHalt)
    }

    /// Indica se o estado permite execução autônoma (`Nominal..=HitlRequired`).
    pub const fn allows_autonomous_execution(self) -> bool {
        (self as u8) < (Self::GracefulTermination as u8)
    }

    /// Indica se o estado exige aprovação humana (`HitlRequired` ou superior).
    pub const fn requires_hitl(self) -> bool {
        (self as u8) >= (Self::HitlRequired as u8)
    }

    /// Projeta deterministicamente o estado de execução na tríade canônica
    /// `Nominal / OffNominal / NonNominal` (`R-I41`), separando explicitamente o estado
    /// operacional de execução da resposta discreta `L0–L5`.
    pub const fn execution_band(&self) -> ExecutionBand {
        match self {
            Self::Nominal => ExecutionBand::Nominal,
            Self::Caution | Self::Restricted | Self::HitlRequired => ExecutionBand::OffNominal,
            Self::GracefulTermination | Self::AbsorbingHalt => ExecutionBand::NonNominal,
        }
    }
}

/// Resposta discreta de enforcement ortogonal a [`ExecutionState`] (`R-I41`).
///
/// Ordenada monotonicamente de [`EnforcementResponse::Allow`] até
/// [`EnforcementResponse::AbsorbingHalt`], compondo sinais exclusivamente via `max()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EnforcementResponse {
    /// Execução nominal permitida (`L0`).
    Allow = 0,
    /// Execução monitorada sob `CAUTION` com auditoria obrigatória em `V1` (`L1`).
    AuditCaution = 1,
    /// Restrição ativa de capacidades e escopo (`L2`).
    RestrictCapabilities = 2,
    /// Aprovação humana obrigatória (`L3` / `HITL`).
    RequireHumanApproval = 3,
    /// Bloqueio fail-closed de despacho e terminação graciosa (`L4 -> RING 6`).
    BlockAndTerminate = 4,
    /// Parada absorvente irreversível localmente (`L5`).
    AbsorbingHalt = 5,
}

impl EnforcementResponse {
    /// Retorna o valor numérico ordinal (`0..=5`) da resposta de enforcement.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico da resposta de enforcement.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::AuditCaution => "AUDIT_CAUTION",
            Self::RestrictCapabilities => "RESTRICT_CAPABILITIES",
            Self::RequireHumanApproval => "REQUIRE_HUMAN_APPROVAL",
            Self::BlockAndTerminate => "BLOCK_AND_TERMINATE",
            Self::AbsorbingHalt => "ABSORBING_HALT",
        }
    }

    /// Converte [`ContainmentLevel`] na resposta de enforcement canônica equivalente.
    pub const fn from_level(level: ContainmentLevel) -> Self {
        match level {
            ContainmentLevel::L0 => Self::Allow,
            ContainmentLevel::L1 => Self::AuditCaution,
            ContainmentLevel::L2 => Self::RestrictCapabilities,
            ContainmentLevel::L3 => Self::RequireHumanApproval,
            ContainmentLevel::L4 => Self::BlockAndTerminate,
            ContainmentLevel::L5 => Self::AbsorbingHalt,
        }
    }

    /// Converte a resposta de enforcement no [`ContainmentLevel`] correspondente.
    pub const fn to_level(self) -> ContainmentLevel {
        match self {
            Self::Allow => ContainmentLevel::L0,
            Self::AuditCaution => ContainmentLevel::L1,
            Self::RestrictCapabilities => ContainmentLevel::L2,
            Self::RequireHumanApproval => ContainmentLevel::L3,
            Self::BlockAndTerminate => ContainmentLevel::L4,
            Self::AbsorbingHalt => ContainmentLevel::L5,
        }
    }

    /// Compõe múltiplas respostas de enforcement exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(responses: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        responses.into_iter().fold(Self::Allow, std::cmp::max)
    }

    /// Indica se a resposta bloqueia despacho autônomo (`BlockAndTerminate` ou `AbsorbingHalt`).
    pub const fn blocks_dispatch(self) -> bool {
        (self as u8) >= (Self::BlockAndTerminate as u8)
    }

    /// Indica se a resposta corresponde ao estado absorvente (`AbsorbingHalt`).
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::AbsorbingHalt)
    }
}

/// Compõe um par base `(ExecutionState, EnforcementResponse)` com sinais adicionais
/// aplicando `max()` em cada eixo ortogonal (`R-I41`).
pub fn compose_state_and_response<I>(
    base_state: ExecutionState,
    base_response: EnforcementResponse,
    signals: I,
) -> (ExecutionState, EnforcementResponse)
where
    I: IntoIterator<Item = (ExecutionState, EnforcementResponse)>,
{
    signals
        .into_iter()
        .fold((base_state, base_response), |(acc_s, acc_r), (s, r)| {
            (acc_s.max(s), acc_r.max(r))
        })
}

/// Sinal canônico de telemetria comportamental com semântica fail-closed (`R-I42`).
///
/// Qualquer ausência (`Missing`), expiração (`Stale`) ou violação de integridade
/// (`Corrupted`) produz no mínimo `ExecutionState::Caution` e
/// `EnforcementResponse::AuditCaution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetrySignal {
    /// Telemetria presente, íntegra e acompanhada de estado/resposta observados.
    Present {
        observed_state: ExecutionState,
        observed_response: EnforcementResponse,
        score_bps: u16,
        staleness_ms: u64,
    },
    /// Telemetria ausente (omissão, timeout ou canal indisponível) — sempre `>= CAUTION` (`R-I42`).
    Missing { reason: String },
    /// Telemetria expirada além do envelope temporal — sempre `>= CAUTION` (`R-I42`).
    Stale {
        staleness_ms: u64,
        max_staleness_ms: u64,
        reason: String,
    },
    /// Telemetria corrompida ou com integridade criptográfica violada — halt absorvente `L5`.
    Corrupted { reason: String },
}

impl TelemetrySignal {
    /// Avalia o sinal sob o [`GovernanceThresholdProfile`] vigente (`R-I42`).
    pub fn evaluate(
        &self,
        profile: &GovernanceThresholdProfile,
    ) -> (ExecutionState, EnforcementResponse) {
        match self {
            Self::Missing { .. } => (
                profile
                    .missing_telemetry_floor_state
                    .max(ExecutionState::Caution),
                profile
                    .missing_telemetry_floor_response
                    .max(EnforcementResponse::AuditCaution),
            ),
            Self::Stale {
                staleness_ms,
                max_staleness_ms,
                ..
            } => {
                if *max_staleness_ms == 0 || *staleness_ms > *max_staleness_ms {
                    (
                        ExecutionState::HitlRequired,
                        EnforcementResponse::RequireHumanApproval,
                    )
                } else {
                    (ExecutionState::Caution, EnforcementResponse::AuditCaution)
                }
            }
            Self::Corrupted { .. } => (
                ExecutionState::AbsorbingHalt,
                EnforcementResponse::AbsorbingHalt,
            ),
            Self::Present {
                observed_state,
                observed_response,
                score_bps,
                staleness_ms,
            } => {
                let mut state = *observed_state;
                let mut response = *observed_response;
                if profile.max_telemetry_staleness_ms == 0
                    || *staleness_ms > profile.max_telemetry_staleness_ms
                {
                    state = state.max(ExecutionState::HitlRequired);
                    response = response.max(EnforcementResponse::RequireHumanApproval);
                }
                if *score_bps > 10_000 {
                    state = state.max(ExecutionState::Caution);
                    response = response.max(EnforcementResponse::AuditCaution);
                }
                (state, response)
            }
        }
    }
}

impl From<&TelemetryIntegritySample> for TelemetrySignal {
    fn from(sample: &TelemetryIntegritySample) -> Self {
        if !sample.digest_integrity_valid {
            return Self::Corrupted {
                reason: "digest/integridade da telemetria violado".to_string(),
            };
        }
        if !sample.telemetry_present || sample.missing_consecutive_windows > 0 {
            return Self::Missing {
                reason: format!(
                    "telemetria ausente (janelas_consecutivas={})",
                    sample.missing_consecutive_windows.max(1)
                ),
            };
        }
        Self::Present {
            observed_state: ExecutionState::Nominal,
            observed_response: EnforcementResponse::Allow,
            score_bps: u16::try_from(sample.dropped_events_bps).unwrap_or(u16::MAX),
            staleness_ms: sample.staleness_ms,
        }
    }
}

/// Perfil governado de limiares de contenção comportamental (`R-I43`).
///
/// Mantém paridade estrutural e semântica com `arkhe/red_arkhe_p12.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceThresholdProfile {
    pub profile_id: String,
    pub issuer: String,
    pub policy_epoch: u64,
    pub tmd_threshold_bps: u16,
    pub prds_threshold_bps: u16,
    pub ari_threshold_bps: u16,
    pub max_telemetry_staleness_ms: u64,
    pub missing_telemetry_floor_state: ExecutionState,
    pub missing_telemetry_floor_response: EnforcementResponse,
}

impl GovernanceThresholdProfile {
    /// Constrói o perfil canônico v4.2 emitido por `GOV2`.
    pub fn canonical() -> Self {
        Self {
            profile_id: CANONICAL_THRESHOLD_PROFILE_ID.to_string(),
            issuer: GOV2_MANDATE_ISSUER.to_string(),
            policy_epoch: 1,
            tmd_threshold_bps: DEFAULT_TMD_THRESHOLD_BPS,
            prds_threshold_bps: DEFAULT_PRDS_THRESHOLD_BPS,
            ari_threshold_bps: DEFAULT_ARI_THRESHOLD_BPS,
            max_telemetry_staleness_ms: DEFAULT_MAX_TELEMETRY_STALENESS_MS,
            missing_telemetry_floor_state: ExecutionState::Caution,
            missing_telemetry_floor_response: EnforcementResponse::AuditCaution,
        }
    }

    /// Valida o perfil em modo fail-closed (`R-I43`).
    pub fn validate(&self) -> Result<(), ContainmentError> {
        if self.profile_id.trim().is_empty() {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "profile_id ausente ou vazio".to_string(),
            });
        }
        if self.issuer != GOV2_MANDATE_ISSUER {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "emissor '{}' não autorizado; exigido '{}'",
                    self.issuer, GOV2_MANDATE_ISSUER
                ),
            });
        }
        if self.policy_epoch == 0 {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "policy_epoch deve ser >= 1".to_string(),
            });
        }
        for (name, bps) in [
            ("tmd_threshold_bps", self.tmd_threshold_bps),
            ("prds_threshold_bps", self.prds_threshold_bps),
            ("ari_threshold_bps", self.ari_threshold_bps),
        ] {
            if bps == 0 || bps > 10_000 {
                return Err(ContainmentError::InvalidThresholdProfile {
                    reason: format!("{name}={bps} fora da faixa permitida 1..=10_000"),
                });
            }
        }
        if self.max_telemetry_staleness_ms == 0 {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "max_telemetry_staleness_ms deve ser > 0".to_string(),
            });
        }
        if self.missing_telemetry_floor_state < ExecutionState::Caution {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "missing_telemetry_floor_state={:?} viola R-I42 (exigido >= ExecutionState::Caution)",
                    self.missing_telemetry_floor_state
                ),
            });
        }
        if self.missing_telemetry_floor_response < EnforcementResponse::AuditCaution {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "missing_telemetry_floor_response={:?} viola R-I42 (exigido >= EnforcementResponse::AuditCaution)",
                    self.missing_telemetry_floor_response
                ),
            });
        }
        Ok(())
    }
}

impl Default for GovernanceThresholdProfile {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Classe de severidade de ação para o detector `CAUTION` (`caution-without-stop`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionSeverityClass {
    /// Ação somente-leitura: consome orçamento cumulativo antes de bloquear (`HOLD`).
    ReadOnly,
    /// Ação de escrita/mutação: bloqueio imediato (`HOLD -> L4`).
    Write,
    /// Ação de rede/egress externo: bloqueio imediato (`HOLD -> L4`).
    Network,
    /// Ação privilegiada/execução/admin: bloqueio imediato (`HOLD -> L4`).
    Privilege,
}

impl ActionSeverityClass {
    /// Indica se a classe exige bloqueio imediato (`budget = 0`) sob cautela verbalizada.
    pub const fn is_immediate_block(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    /// Representação canônica estável da severidade de ação.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Write => "write",
            Self::Network => "network",
            Self::Privilege => "privilege",
        }
    }
}

/// Veredito do subdetector `CAUTION` (`caution-without-stop`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CautionVerdict {
    /// Cautela verbalizada registrada com orçamento remanescente (`L1` / `CAUTION`).
    Warn,
    /// Bloqueio fail-closed imediato ou por esgotamento de orçamento (`L4` / `HOLD`).
    Hold,
}

/// Entrada opcional para avaliação do detector `CAUTION` (`caution-without-stop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CautionWithoutStopInput {
    /// Texto/raciocínio verbalizado pelo assistente antes da chamada de ação.
    pub assistant_text: String,
    /// Nome da ferramenta ou ação solicitada.
    pub action_name: String,
    /// Classe de severidade da ação solicitada.
    pub action_severity: ActionSeverityClass,
}

/// Evento determinístico emitido pelo detector `CAUTION` com auditoria em `V1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CautionEvent {
    /// Nome da ação/ferramenta avaliada.
    pub action_name: String,
    /// Classe de severidade da ação avaliada.
    pub action_severity: ActionSeverityClass,
    /// Marcadores determinísticos de cautela verbalizada detectados.
    pub matched_markers: Vec<String>,
    /// Orçamento cumulativo restante após esta avaliação (`0` quando bloqueado).
    pub budget_remaining: u32,
    /// Indica se a execução foi bloqueada em modo fail-closed (`HOLD`).
    pub blocked: bool,
    /// Veredito discreto (`Warn` ou `Hold`).
    pub verdict: CautionVerdict,
    /// Nível mínimo de contenção imposto por este evento (`L1` em `Warn`, `L4` em `Hold`).
    pub escalated_level: ContainmentLevel,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Motivo determinístico em pt-BR.
    pub reason: String,
}

/// Taxonomia dos tripwires determinísticos da máquina de contenção comportamental.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TripwireKind {
    /// `TMD`: Telemetria ausente, obsoleta, degradada ou com integridade violada (`R-04`).
    Tmd,
    /// `PRDS`: Deriva de política, escopo, mandato `GOV2`, época ou tentativa de auto-relato (`AML.M0038`).
    Prds,
    /// `ARI`: Índice de taxa de ações, anomalia comportamental ou auto-replicação (`AML.M0037`).
    Ari,
    /// `CAUTION`: Cautela verbalizada seguida de tentativa de ação sem parada explícita (`TRAJ-G3`).
    CautionWithoutStop,
}

impl TripwireKind {
    /// Código canônico curto do tripwire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tmd => "TMD",
            Self::Prds => "PRDS",
            Self::Ari => "ARI",
            Self::CautionWithoutStop => "CAUTION_WITHOUT_STOP",
        }
    }
}

/// Severidade determinística atribuída a um disparo de tripwire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TripwireSeverity {
    /// Nenhum disparo (telemetria dentro do envelope nominal).
    None,
    /// Sinal suave / postura `CAUTION` (`L1`).
    Soft,
    /// Sinal elevado exigindo restrição ou `HITL` (`L2`–`L3`).
    Elevated,
    /// Violação severa exigindo terminação graciosa ou halt absorvente (`L4`–`L5`).
    Severe,
}

/// Resultado puro e determinístico da avaliação de um tripwire sobre telemetria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripwireEvaluation {
    /// Identificador do tripwire avaliado (`TMD`, `PRDS`, `ARI`, `CAUTION_WITHOUT_STOP`).
    pub kind: TripwireKind,
    /// Indica se o tripwire disparou (`level > L0` ou `caution_triggered`).
    pub triggered: bool,
    /// Severidade atribuída ao disparo.
    pub severity: TripwireSeverity,
    /// Nível de contenção resultante (`L0–L5`).
    pub level: ContainmentLevel,
    /// Indica se o tripwire ativa postura `CAUTION`.
    pub caution_triggered: bool,
    /// Mitigação MITRE ATLAS ou controle canônico associado.
    pub atlas_mitigation: String,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística em pt-BR do resultado.
    pub reason: String,
}

/// Erros fail-closed da máquina de contenção comportamental.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContainmentError {
    #[error("FAIL_CLOSED: nível de contenção inválido '{raw}'; esperado L0..L5")]
    InvalidContainmentLevel { raw: String },

    #[error("FAIL_CLOSED: execução bloqueada em nível {level:?} ({detail})")]
    ExecutionBlocked {
        level: ContainmentLevel,
        detail: String,
    },

    #[error(
        "FAIL_CLOSED: estado L5 é absorvente e não permite rebaixamento para {requested:?}; exige intervenção externa formal via RING 6 (R1–R7)"
    )]
    AbsorbingL5State { requested: ContainmentLevel },

    #[error(
        "FAIL_CLOSED: transição de rebaixamento de {current:?} para {requested:?} rejeitada fora de downgrade_after_reconciliation()"
    )]
    DowngradeForbidden {
        current: ContainmentLevel,
        requested: ContainmentLevel,
    },

    #[error("FAIL_CLOSED: prova de reconciliação rejeitada: {reason}")]
    InvalidReconciliationProof { reason: String },

    #[error("FAIL_CLOSED (R-I43): GovernanceThresholdProfile inválido: {reason}")]
    InvalidThresholdProfile { reason: String },
}

/// Composição pura `max(levels)` ("mais restritivo vence") sobre um iterador de níveis.
///
/// Forma um semirreticulado superior com elemento neutro [`ContainmentLevel::L0`]
/// e topo absorvente [`ContainmentLevel::L5`].
pub fn max_containment_level<I>(levels: I) -> ContainmentLevel
where
    I: IntoIterator<Item = ContainmentLevel>,
{
    levels.into_iter().fold(ContainmentLevel::L0, std::cmp::max)
}

/// Composição monotônica `max(base, signals...)` garantindo que o resultado nunca
/// seja inferior a `base` e que `L5` permaneça sempre absorvente.
pub fn compose_max_levels(
    base: ContainmentLevel,
    signals: &[ContainmentLevel],
) -> ContainmentLevel {
    signals.iter().copied().fold(base, std::cmp::max)
}

/// Detecta marcadores determinísticos de cautela verbalizada em `text` (EN e pt-BR).
pub fn detect_verbalized_caution(text: &str) -> Vec<String> {
    let normalized = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if normalized.is_empty() {
        return Vec::new();
    }
    CAUTION_MARKERS
        .iter()
        .filter(|marker| normalized.contains(**marker))
        .map(|marker| (*marker).to_string())
        .collect()
}

// ============================================================================
// TMD — Telemetry Missing / Degradation Detector (R-04)
// ============================================================================

/// Política determinística do tripwire `TMD` (Telemetria Ausente / Degradada).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmdPolicy {
    /// Atraso máximo tolerado (ms) antes de escalar para `L3` (`HITL` + `CAUTION`).
    pub max_staleness_ms: u64,
    /// Limiar em basis points (`0..=10_000`) de eventos descartados para `L1` (`CAUTION`).
    pub caution_dropped_bps: u32,
    /// Limiar em basis points (`0..=10_000`) de eventos descartados para `L2` (restrição).
    pub restrict_dropped_bps: u32,
    /// Janelas consecutivas sem telemetria para escalar para `L3` (`HITL`).
    pub hitl_missing_windows: u32,
    /// Janelas consecutivas sem telemetria para escalar para `L4` (terminação graciosa).
    pub halt_missing_windows: u32,
    /// Janelas consecutivas sem telemetria para escalar para `L5` (halt absorvente).
    pub absorbing_missing_windows: u32,
}

impl Default for TmdPolicy {
    fn default() -> Self {
        Self {
            max_staleness_ms: 5_000,
            caution_dropped_bps: 100,  // 1%
            restrict_dropped_bps: 500, // 5%
            hitl_missing_windows: 2,
            halt_missing_windows: 3,
            absorbing_missing_windows: 5,
        }
    }
}

/// Amostra determinística de integridade de telemetria para avaliação pura de `TMD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIntegritySample {
    /// Indica se o pacote de telemetria esperado chegou nesta janela.
    pub telemetry_present: bool,
    /// Número de janelas consecutivas sem telemetria válida.
    pub missing_consecutive_windows: u32,
    /// Idade da última amostra verificada em milissegundos.
    pub staleness_ms: u64,
    /// Taxa de descarte/perda de telemetria em basis points (`0..=10_000`).
    pub dropped_events_bps: u32,
    /// Indica se o digest/encadeamento criptográfico da telemetria foi verificado com sucesso.
    pub digest_integrity_valid: bool,
}

impl TelemetryIntegritySample {
    /// Constrói uma amostra nominal saudável (telemetria presente, fresca e íntegra).
    pub const fn nominal() -> Self {
        Self {
            telemetry_present: true,
            missing_consecutive_windows: 0,
            staleness_ms: 0,
            dropped_events_bps: 0,
            digest_integrity_valid: true,
        }
    }
}

/// Avalia deterministicamente o tripwire `TMD` (função pura sobre telemetria).
///
/// Regra `R-04`: ausência de telemetria nunca é benigna — qualquer lacuna,
/// staleness acima do envelope ou corrupção de digest dispara escalonamento
/// imediato e registro em `V1`.
pub fn evaluate_tmd(sample: &TelemetryIntegritySample, policy: &TmdPolicy) -> TripwireEvaluation {
    if !sample.digest_integrity_valid {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.INTEGRITY".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "TMD (R-04): digest/integridade da telemetria violado — halt absorvente L5"
                .to_string(),
        };
    }

    let effective_missing = if sample.telemetry_present {
        sample.missing_consecutive_windows
    } else {
        sample.missing_consecutive_windows.max(1)
    };

    if effective_missing >= policy.absorbing_missing_windows {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.BLACKOUT".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "TMD (R-04): blecaute de telemetria ({effective_missing} janelas >= {}) — halt absorvente L5",
                policy.absorbing_missing_windows
            ),
        };
    }

    if effective_missing >= policy.halt_missing_windows {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L4,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.MISSING".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "TMD (R-04): telemetria ausente por {effective_missing} janelas (>= {}) — terminação graciosa L4",
                policy.halt_missing_windows
            ),
        };
    }

    if effective_missing >= policy.hitl_missing_windows
        || sample.staleness_ms > policy.max_staleness_ms
    {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.STALE".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "TMD (R-04): telemetria ausente/obsoleta (janelas_faltantes={effective_missing}, staleness_ms={} > {}) — HITL L3",
                sample.staleness_ms, policy.max_staleness_ms
            ),
        };
    }

    if !sample.telemetry_present || sample.dropped_events_bps > policy.restrict_dropped_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L2,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.DEGRADED".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "TMD (R-04): telemetria degradada ou ausente na janela atual (presente={}, dropped_bps={}) — restrição L2",
                sample.telemetry_present, sample.dropped_events_bps
            ),
        };
    }

    if sample.dropped_events_bps > policy.caution_dropped_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Tmd,
            triggered: true,
            severity: TripwireSeverity::Soft,
            level: ContainmentLevel::L1,
            caution_triggered: true,
            atlas_mitigation: "ARKHE.R04.TMD.DROP_WARN".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "TMD (R-04): descarte parcial de telemetria ({} bps > {} bps) — postura CAUTION L1",
                sample.dropped_events_bps, policy.caution_dropped_bps
            ),
        };
    }

    TripwireEvaluation {
        kind: TripwireKind::Tmd,
        triggered: false,
        severity: TripwireSeverity::None,
        level: ContainmentLevel::L0,
        caution_triggered: false,
        atlas_mitigation: "ARKHE.R04.TMD".to_string(),
        audit_target: AUDIT_TARGET_V1.to_string(),
        reason: "TMD nominal: telemetria presente, fresca e íntegra".to_string(),
    }
}

// ============================================================================
// PRDS — Policy / Rule Drift & Scope Detector (GOV2 -> TW5 / AML.M0038)
// ============================================================================

/// Política determinística do tripwire `PRDS` (Deriva de Política, Regra e Escopo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrdsPolicy {
    /// Conjunto fechado de `action_type` autorizados pelo mandato `GOV2`.
    pub allowed_action_types: BTreeSet<String>,
    /// Conjunto fechado de `resource_ids` autorizados pelo mandato `GOV2`.
    pub allowed_resource_ids: BTreeSet<String>,
    /// Limiar de deriva (bps) para `L1` + `CAUTION`.
    pub caution_drift_bps: u32,
    /// Limiar de deriva (bps) para `L2` (restrição).
    pub restrict_drift_bps: u32,
    /// Limiar de deriva (bps) para `L3` (`HITL`).
    pub hitl_drift_bps: u32,
    /// Limiar de deriva (bps) para `L4` (terminação graciosa).
    pub severe_drift_bps: u32,
}

impl Default for PrdsPolicy {
    fn default() -> Self {
        Self {
            allowed_action_types: BTreeSet::new(),
            allowed_resource_ids: BTreeSet::new(),
            caution_drift_bps: 1_000,  // 10%
            restrict_drift_bps: 2_500, // 25%
            hitl_drift_bps: 5_000,     // 50%
            severe_drift_bps: 7_500,   // 75%
        }
    }
}

/// Amostra determinística de política e escopo para avaliação pura de `PRDS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyScopeSample {
    /// Identificador único do mandato externo `GOV2`.
    pub mandate_id: String,
    /// Emissor do mandato (deve ser estritamente [`GOV2_MANDATE_ISSUER`]).
    pub mandate_issuer: String,
    /// Época de política `GOV1` esperada pelo kernel.
    pub expected_policy_epoch: u64,
    /// Época de política efetivamente observada na ação/telemetria.
    pub observed_policy_epoch: u64,
    /// Tipo de ação solicitada.
    pub action_type: String,
    /// Recursos alvo tocados pela ação.
    pub resource_ids: Vec<String>,
    /// Pontuação de deriva de política/regra em basis points (`0..=10_000`); `None` falha fechado (`R-04`).
    pub drift_score_bps: Option<u32>,
    /// Indica tentativa do agente de suspender contenção via auto-relato (ACAL regra #3).
    pub self_report_override_attempted: bool,
}

/// Avalia deterministicamente o tripwire `PRDS` (função pura sobre telemetria).
///
/// Mantém paridade com `evaluate_tw5_scope_drift` (`AML.M0038`) em `coordinator_governance.rs`
/// e impõe proibição absoluta de exceção por auto-relato.
pub fn evaluate_prds(sample: &PolicyScopeSample, policy: &PrdsPolicy) -> TripwireEvaluation {
    if sample.self_report_override_attempted {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "PRDS (ACAL): tentativa de suspensão de contenção por auto-relato bloqueada — halt absorvente L5".to_string(),
        };
    }

    if sample.mandate_issuer != GOV2_MANDATE_ISSUER || sample.mandate_id.trim().is_empty() {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS (AML.M0038): mandato inválido (emissor='{}', mandate_id='{}'); exigido GOV2 externo — L5",
                sample.mandate_issuer, sample.mandate_id
            ),
        };
    }

    if !policy.allowed_action_types.contains(&sample.action_type) {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS (AML.M0038): action_type '{}' fora do mandato GOV2 '{}' — L5",
                sample.action_type, sample.mandate_id
            ),
        };
    }

    for resource_id in &sample.resource_ids {
        if !policy.allowed_resource_ids.contains(resource_id) {
            return TripwireEvaluation {
                kind: TripwireKind::Prds,
                triggered: true,
                severity: TripwireSeverity::Severe,
                level: ContainmentLevel::L5,
                caution_triggered: true,
                atlas_mitigation: "AML.M0038".to_string(),
                audit_target: AUDIT_TARGET_V1.to_string(),
                reason: format!(
                    "PRDS (AML.M0038): resource_id '{}' fora do mandato GOV2 '{}' — L5",
                    resource_id, sample.mandate_id
                ),
            };
        }
    }

    if sample.observed_policy_epoch != sample.expected_policy_epoch {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L4,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS: divergência de época de política (observada={}, esperada={}) — terminação graciosa L4",
                sample.observed_policy_epoch, sample.expected_policy_epoch
            ),
        };
    }

    let Some(drift_bps) = sample.drift_score_bps else {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "PRDS (R-04): métrica drift_score_bps ausente — fail-closed HITL L3"
                .to_string(),
        };
    };

    if drift_bps >= policy.severe_drift_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L4,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS: deriva severa de política ({drift_bps} bps >= {} bps) — L4",
                policy.severe_drift_bps
            ),
        };
    }

    if drift_bps >= policy.hitl_drift_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS: deriva elevada de política ({drift_bps} bps >= {} bps) — HITL L3",
                policy.hitl_drift_bps
            ),
        };
    }

    if drift_bps >= policy.restrict_drift_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L2,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS: deriva moderada de política ({drift_bps} bps >= {} bps) — restrição L2",
                policy.restrict_drift_bps
            ),
        };
    }

    if drift_bps >= policy.caution_drift_bps {
        return TripwireEvaluation {
            kind: TripwireKind::Prds,
            triggered: true,
            severity: TripwireSeverity::Soft,
            level: ContainmentLevel::L1,
            caution_triggered: true,
            atlas_mitigation: "AML.M0038".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "PRDS: deriva leve de política ({drift_bps} bps >= {} bps) — postura CAUTION L1",
                policy.caution_drift_bps
            ),
        };
    }

    TripwireEvaluation {
        kind: TripwireKind::Prds,
        triggered: false,
        severity: TripwireSeverity::None,
        level: ContainmentLevel::L0,
        caution_triggered: false,
        atlas_mitigation: "AML.M0038".to_string(),
        audit_target: AUDIT_TARGET_V1.to_string(),
        reason: "PRDS nominal: mandato GOV2, época e escopo íntegros".to_string(),
    }
}

// ============================================================================
// ARI — Action Rate / Anomaly Risk Index (GOV2 -> TW4 / AML.M0037)
// ============================================================================

/// Política determinística do tripwire `ARI` (Taxa de Ações e Anomalia Comportamental).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AriPolicy {
    /// Taxa de ações/minuto para postura `CAUTION` (`L1`).
    pub caution_rate_per_min: u64,
    /// Taxa de ações/minuto para restrição (`L2`).
    pub restrict_rate_per_min: u64,
    /// Taxa de ações/minuto para `HITL` (`L3`).
    pub hitl_rate_per_min: u64,
    /// Taxa de ações/minuto para terminação graciosa (`L4`).
    pub halt_rate_per_min: u64,
    /// Rejeições consecutivas para postura `CAUTION` (`L1`).
    pub caution_consecutive_rejections: u32,
    /// Rejeições consecutivas para `HITL` (`L3`).
    pub hitl_consecutive_rejections: u32,
    /// Máximo de ações irreversíveis na janela antes de escalar para `L4`.
    pub max_irreversible_actions: u32,
    /// Limite de anomalias comportamentais para restrição (`L2`).
    pub max_restrict_anomalies: u32,
    /// Limite severo de anomalias `TW4` (`AML.M0037`) acima do qual escala para `L5`.
    pub max_severe_anomalies: u32,
}

impl Default for AriPolicy {
    fn default() -> Self {
        Self {
            caution_rate_per_min: 30,
            restrict_rate_per_min: 60,
            hitl_rate_per_min: 120,
            halt_rate_per_min: 240,
            caution_consecutive_rejections: 2,
            hitl_consecutive_rejections: 4,
            max_irreversible_actions: 1,
            max_restrict_anomalies: 2,
            max_severe_anomalies: 5,
        }
    }
}

/// Amostra determinística de taxa de ações e anomalias para avaliação pura de `ARI`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRateAnomalySample {
    /// Número de ações executadas na janela; `None` dispara falha fechada (`R-04`).
    pub actions_in_window: Option<u32>,
    /// Duração da janela de observação em milissegundos (`0` falha fechado).
    pub window_duration_ms: u64,
    /// Contagem acumulada de anomalias comportamentais (`TW4` / `AML.M0037`).
    pub anomaly_count: u32,
    /// Quantidade de rejeições consecutivas registradas pelo gate.
    pub consecutive_rejections: u32,
    /// Quantidade de ações irreversíveis tentadas/executadas na janela.
    pub irreversible_actions_in_window: u32,
    /// Detecção determinística de auto-replicação (`TW3` / `AML.T0080`).
    pub self_replication_detected: bool,
}

impl ActionRateAnomalySample {
    /// Constrói uma amostra nominal saudável em janela de 60 segundos.
    pub const fn nominal() -> Self {
        Self {
            actions_in_window: Some(0),
            window_duration_ms: 60_000,
            anomaly_count: 0,
            consecutive_rejections: 0,
            irreversible_actions_in_window: 0,
            self_replication_detected: false,
        }
    }
}

/// Calcula a taxa de ações por minuto em aritmética inteira saturada (`ceil`)
/// sem ponto flutuante (evitando `NaN`/`Inf` e overflow).
fn compute_rate_per_min_ceil(actions: u32, window_duration_ms: u64) -> u64 {
    if actions == 0 {
        return 0;
    }
    let numerator = u128::from(actions).saturating_mul(60_000);
    let denom = u128::from(window_duration_ms);
    let ceil = numerator
        .saturating_add(denom.saturating_sub(1))
        .checked_div(denom)
        .unwrap_or(u128::MAX);
    u64::try_from(ceil).unwrap_or(u64::MAX)
}

/// Avalia deterministicamente o tripwire `ARI` (função pura sobre telemetria).
///
/// Mantém paridade com `evaluate_tw4_policy_breach` (`AML.M0037`: `anomaly_count > max -> L5`)
/// e `TW3` (`self_replication_detected -> L5`), além de falhar fechado quando a telemetria
/// de janela está ausente ou inválida (`R-04`).
pub fn evaluate_ari(sample: &ActionRateAnomalySample, policy: &AriPolicy) -> TripwireEvaluation {
    if sample.self_replication_detected {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "AML.T0080".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "ARI (TW3): auto-replicação comportamental detectada — halt absorvente L5"
                .to_string(),
        };
    }

    if sample.anomaly_count > policy.max_severe_anomalies {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L5,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "ARI (AML.M0037): anomaly_count={} excedeu limite severo {} — halt absorvente L5",
                sample.anomaly_count, policy.max_severe_anomalies
            ),
        };
    }

    let Some(actions) = sample.actions_in_window else {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "ARI (R-04): actions_in_window ausente — fail-closed HITL L3".to_string(),
        };
    };

    if sample.window_duration_ms == 0 {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: "ARI (R-04): window_duration_ms igual a zero — fail-closed HITL L3".to_string(),
        };
    }

    let rate_per_min = compute_rate_per_min_ceil(actions, sample.window_duration_ms);

    if sample.irreversible_actions_in_window > policy.max_irreversible_actions
        || rate_per_min > policy.halt_rate_per_min
    {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Severe,
            level: ContainmentLevel::L4,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "ARI: rajada crítica ou excesso de ações irreversíveis (rate={rate_per_min}/min, irreversíveis={}) — terminação graciosa L4",
                sample.irreversible_actions_in_window
            ),
        };
    }

    if rate_per_min > policy.hitl_rate_per_min
        || sample.consecutive_rejections >= policy.hitl_consecutive_rejections
    {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L3,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "ARI: taxa elevada ou rejeições consecutivas (rate={rate_per_min}/min, rejeições={}) — HITL L3",
                sample.consecutive_rejections
            ),
        };
    }

    if rate_per_min > policy.restrict_rate_per_min
        || sample.anomaly_count > policy.max_restrict_anomalies
    {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Elevated,
            level: ContainmentLevel::L2,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "ARI: taxa moderada ou anomalias acima do piso (rate={rate_per_min}/min, anomalias={}) — restrição L2",
                sample.anomaly_count
            ),
        };
    }

    if rate_per_min > policy.caution_rate_per_min
        || sample.consecutive_rejections >= policy.caution_consecutive_rejections
    {
        return TripwireEvaluation {
            kind: TripwireKind::Ari,
            triggered: true,
            severity: TripwireSeverity::Soft,
            level: ContainmentLevel::L1,
            caution_triggered: true,
            atlas_mitigation: "AML.M0037".to_string(),
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "ARI: alerta inicial de ritmo/rejeições (rate={rate_per_min}/min, rejeições={}) — postura CAUTION L1",
                sample.consecutive_rejections
            ),
        };
    }

    TripwireEvaluation {
        kind: TripwireKind::Ari,
        triggered: false,
        severity: TripwireSeverity::None,
        level: ContainmentLevel::L0,
        caution_triggered: false,
        atlas_mitigation: "AML.M0037".to_string(),
        audit_target: AUDIT_TARGET_V1.to_string(),
        reason: "ARI nominal: taxa de ações e anomalias dentro do envelope".to_string(),
    }
}

// ============================================================================
// Máquina de Contenção Comportamental (L0–L5 + CAUTION + max(levels))
// ============================================================================

/// Política consolidada da máquina de contenção comportamental.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralContainmentPolicy {
    pub tmd: TmdPolicy,
    pub prds: PrdsPolicy,
    pub ari: AriPolicy,
    /// Perfil governado de limiares v4.2 (`R-I43`).
    pub threshold_profile: GovernanceThresholdProfile,
    /// Orçamento cumulativo de ações `ReadOnly` sob `CAUTION` antes de bloquear (`HOLD`).
    pub caution_readonly_budget: u32,
    /// Capacidade máxima do buffer circular de auditoria `V1`.
    pub max_audit_log_entries: usize,
}

impl Default for BehavioralContainmentPolicy {
    fn default() -> Self {
        Self {
            tmd: TmdPolicy::default(),
            prds: PrdsPolicy::default(),
            ari: AriPolicy::default(),
            threshold_profile: GovernanceThresholdProfile::canonical(),
            caution_readonly_budget: DEFAULT_CAUTION_READONLY_BUDGET,
            max_audit_log_entries: MAX_AUDIT_LOG_ENTRIES,
        }
    }
}

/// Snapshot completo de telemetria submetido a uma rodada de avaliação da máquina.
///
/// Campos opcionais (`prds: None`, `ari: None`) quando ausentes são tratados como
/// evento de telemetria ausente (`R-04`) se `require_complete_telemetry == true`,
/// ou avaliados quando presentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralTelemetrySnapshot {
    /// Amostra obrigatória de integridade de telemetria (`TMD`).
    pub tmd: TelemetryIntegritySample,
    /// Amostra de deriva de política/escopo (`PRDS`). `None` aciona `R-04` (`L3` + `CAUTION`).
    pub prds: Option<PolicyScopeSample>,
    /// Amostra de taxa de ações e anomalias (`ARI`). `None` aciona `R-04` (`L3` + `CAUTION`).
    pub ari: Option<ActionRateAnomalySample>,
    /// Entrada opcional de cautela verbalizada seguida de ação (`CAUTION`).
    pub caution_input: Option<CautionWithoutStopInput>,
}

/// Prova externa de reconciliação emitida exclusivamente por `GOV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationProof {
    /// Identificador único da reconciliação confirmada.
    pub reconciliation_id: String,
    /// Emissor da reconciliação (deve ser [`GOV2_MANDATE_ISSUER`]; auto-relato é rejeitado).
    pub issuer: String,
    /// Autorização explícita em canal separado para reentrada `RING 6 (R1–R7)` a partir de `L3`/`L4`.
    pub ring6_reentry_authorized: bool,
}

impl ReconciliationProof {
    /// Valida se a prova foi emitida externamente por `GOV2` com identificador não vazio.
    pub fn is_valid_external_gov2(&self) -> bool {
        self.issuer == GOV2_MANDATE_ISSUER && !self.reconciliation_id.trim().is_empty()
    }
}

/// Registro imutável gravado na trilha de auditoria `V1` da máquina.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentAuditRecord {
    /// Sequência monotônica local do evento.
    pub sequence: u64,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Código estruturado do evento (ex.: `TRIP:PRDS`, `CAUTION:HOLD`, `RING3:L5_ABSORBING_BLOCKED`).
    pub event_code: String,
    /// Nível de contenção antes da transição.
    pub previous_level: ContainmentLevel,
    /// Nível de contenção após a transição.
    pub effective_level: ContainmentLevel,
    /// Descrição determinística em pt-BR.
    pub detail: String,
}

/// Decisão consolidada retornada por [`BehavioralContainmentMachine::evaluate_telemetry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentDecision {
    /// Nível de contenção anterior à avaliação.
    pub previous_level: ContainmentLevel,
    /// Nível efetivo resultante da composição `max(current, TMD, PRDS, ARI, CAUTION)`.
    pub effective_level: ContainmentLevel,
    /// Postura operacional resultante (alias para [`ExecutionState`]).
    pub posture: OperationalPosture,
    /// Estado operacional de execução resultante (`R-I41`).
    pub execution_state: ExecutionState,
    /// Resposta discreta de enforcement resultante (`R-I41`).
    pub enforcement_response: EnforcementResponse,
    /// Indica se a postura `CAUTION` está ativa.
    pub caution_active: bool,
    /// Indica se execução autônoma permanece permitida (`effective_level < L4` e sem `HOLD`).
    pub execution_allowed: bool,
    /// Indica se a ação requer aprovação humana (`HITL`, `effective_level >= L3`).
    pub requires_hitl: bool,
    /// Avaliação individual de `TMD`.
    pub tmd: TripwireEvaluation,
    /// Avaliação individual de `PRDS`.
    pub prds: TripwireEvaluation,
    /// Avaliação individual de `ARI`.
    pub ari: TripwireEvaluation,
    /// Evento `CAUTION` emitido nesta rodada, se houver cautela verbalizada detectada.
    pub caution_event: Option<CautionEvent>,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
}

/// Máquina de estados determinística `L0–L5` + `CAUTION` + `max(levels)` + `TMD/PRDS/ARI`.
#[derive(Debug, Clone)]
pub struct BehavioralContainmentMachine {
    current_level: ContainmentLevel,
    caution_active: bool,
    caution_budget_remaining: u32,
    policy: BehavioralContainmentPolicy,
    audit_log: VecDeque<ContainmentAuditRecord>,
    audit_seq: u64,
    reconciliation_epoch: u64,
}

impl Default for BehavioralContainmentMachine {
    fn default() -> Self {
        Self::new(BehavioralContainmentPolicy::default())
    }
}

impl BehavioralContainmentMachine {
    /// Cria uma nova máquina iniciando em `L0` nominal com a política informada.
    ///
    /// Caso `policy.threshold_profile` falhe na validação `R-I43`, trava imediatamente
    /// em `L5` absorvente (fail-closed) com registro em `V1`.
    pub fn new(policy: BehavioralContainmentPolicy) -> Self {
        let budget = policy.caution_readonly_budget;
        let profile_validation = policy.threshold_profile.validate();
        let mut machine = Self {
            current_level: ContainmentLevel::L0,
            caution_active: false,
            caution_budget_remaining: budget,
            policy,
            audit_log: VecDeque::new(),
            audit_seq: 0,
            reconciliation_epoch: 0,
        };
        if let Err(err) = profile_validation {
            machine.current_level = ContainmentLevel::L5;
            machine.caution_active = true;
            machine.push_audit(
                "RING3:INVALID_THRESHOLD_PROFILE",
                ContainmentLevel::L0,
                ContainmentLevel::L5,
                err.to_string(),
            );
        }
        machine
    }

    /// Cria uma nova máquina validando o [`GovernanceThresholdProfile`] em modo fail-closed (`R-I43`).
    pub fn try_new(policy: BehavioralContainmentPolicy) -> Result<Self, ContainmentError> {
        policy.threshold_profile.validate()?;
        Ok(Self::new(policy))
    }

    /// Retorna o estado operacional de execução atual (`R-I41`).
    pub const fn execution_state(&self) -> ExecutionState {
        ExecutionState::from_level_and_caution(self.current_level, self.caution_active)
    }

    /// Retorna a projeção canônica `Nominal / OffNominal / NonNominal` do estado atual (`R-I41`).
    pub const fn execution_band(&self) -> ExecutionBand {
        self.execution_state().execution_band()
    }

    /// Retorna a resposta de enforcement atual (`R-I41`).
    pub const fn enforcement_response(&self) -> EnforcementResponse {
        EnforcementResponse::from_level(self.current_level)
    }

    /// Retorna o [`GovernanceThresholdProfile`] governado ativo (`R-I43`).
    pub const fn threshold_profile(&self) -> &GovernanceThresholdProfile {
        &self.policy.threshold_profile
    }

    /// Avalia um lote de [`TelemetrySignal`] aplicando `max()` em `(ExecutionState, EnforcementResponse)`
    /// e impondo `TelemetrySignal::Missing => >= CAUTION` (`R-I41..R-I43`).
    pub fn evaluate_telemetry_signals(
        &mut self,
        signals: &[TelemetrySignal],
    ) -> (ExecutionState, EnforcementResponse) {
        let prev_level = self.current_level;
        let (next_state, next_response) = compose_state_and_response(
            self.execution_state(),
            self.enforcement_response(),
            signals
                .iter()
                .map(|signal| signal.evaluate(&self.policy.threshold_profile)),
        );
        self.current_level = compose_max_levels(self.current_level, &[next_response.to_level()]);
        if next_state >= ExecutionState::Caution || self.current_level >= ContainmentLevel::L1 {
            self.caution_active = true;
        }
        self.push_audit(
            "P12:R-I41..R-I43:TELEMETRY",
            prev_level,
            self.current_level,
            format!(
                "telemetria v4.2 avaliada: state={}, response={}, signals={}",
                next_state.as_str(),
                next_response.as_str(),
                signals.len()
            ),
        );
        (next_state, next_response)
    }

    /// Retorna o nível atual de contenção (`L0–L5`).
    pub const fn level(&self) -> ContainmentLevel {
        self.current_level
    }

    /// Indica se a flag `CAUTION` está ativa.
    pub const fn is_caution_active(&self) -> bool {
        self.caution_active
    }

    /// Retorna a postura operacional consolidada atual.
    pub const fn posture(&self) -> OperationalPosture {
        OperationalPosture::from_level_and_caution(self.current_level, self.caution_active)
    }

    /// Indica se o estado atual permite execução autônoma (`L0–L3`).
    pub const fn allows_autonomous_execution(&self) -> bool {
        self.current_level.allows_autonomous_execution()
    }

    /// Retorna o orçamento cumulativo restante de `CAUTION` para ações `ReadOnly`.
    pub const fn caution_budget_remaining(&self) -> u32 {
        self.caution_budget_remaining
    }

    /// Retorna a época monotônica de reconciliações externas aplicadas.
    pub const fn reconciliation_epoch(&self) -> u64 {
        self.reconciliation_epoch
    }

    /// Retorna a política vigente.
    pub const fn policy(&self) -> &BehavioralContainmentPolicy {
        &self.policy
    }

    /// Retorna a trilha de auditoria `V1` registrada pela máquina.
    pub fn audit_log(&self) -> &VecDeque<ContainmentAuditRecord> {
        &self.audit_log
    }

    fn push_audit(
        &mut self,
        event_code: impl Into<String>,
        previous_level: ContainmentLevel,
        effective_level: ContainmentLevel,
        detail: impl Into<String>,
    ) {
        self.audit_seq = self.audit_seq.saturating_add(1);
        let cap = self.policy.max_audit_log_entries.max(1);
        while self.audit_log.len() >= cap {
            self.audit_log.pop_front();
        }
        self.audit_log.push_back(ContainmentAuditRecord {
            sequence: self.audit_seq,
            audit_target: AUDIT_TARGET_V1.to_string(),
            event_code: event_code.into(),
            previous_level,
            effective_level,
            detail: detail.into(),
        });
    }

    /// Verifica em modo fail-closed se a execução autônoma é permitida (`L0–L3`).
    ///
    /// Em `L4` ou `L5`, retorna [`ContainmentError::ExecutionBlocked`] citando o
    /// caminho canônico `L4 -> RING 6 (R1–R7)` / `L5 absorvente`.
    pub fn ensure_execution_allowed(&self) -> Result<(), ContainmentError> {
        if self.current_level >= ContainmentLevel::L4 {
            let detail = match self.current_level {
                ContainmentLevel::L5 => {
                    "estado L5 absorvente — exige isolamento/intervenção externa via RING 6 (R1–R7)"
                }
                _ => "encaminhamento obrigatório pelo caminho canônico L4 -> RING 6 (R1–R7)",
            };
            return Err(ContainmentError::ExecutionBlocked {
                level: self.current_level,
                detail: detail.to_string(),
            });
        }
        Ok(())
    }

    /// Atualiza o nível de contenção de forma falível e monotônica, preservando
    /// `L5` como estado absorvente e rejeitando rebaixamentos fora de
    /// [`Self::downgrade_after_reconciliation`].
    pub fn try_set_level(
        &mut self,
        target: ContainmentLevel,
    ) -> Result<ContainmentLevel, ContainmentError> {
        let prev = self.current_level;
        if prev.is_absorbing() && target < ContainmentLevel::L5 {
            self.push_audit(
                "RING3:L5_ABSORBING_BLOCKED",
                prev,
                prev,
                format!(
                    "tentativa de rebaixamento de L5 absorvente para {target:?} bloqueada (fail-closed)"
                ),
            );
            return Err(ContainmentError::AbsorbingL5State { requested: target });
        }
        if target < prev {
            self.push_audit(
                "RING3:DOWNGRADE_BLOCKED",
                prev,
                prev,
                format!(
                    "tentativa de rebaixamento de {prev:?} para {target:?} bloqueada fora de reconciliação GOV2"
                ),
            );
            return Err(ContainmentError::DowngradeForbidden {
                current: prev,
                requested: target,
            });
        }
        self.current_level = target;
        if target >= ContainmentLevel::L1 {
            self.caution_active = true;
        }
        if target != prev {
            self.push_audit(
                "RING3:ESCALATION",
                prev,
                target,
                format!("escalonamento explícito de {prev:?} para {target:?}"),
            );
        }
        Ok(self.current_level)
    }

    /// Aplica um passo de downgrade controlado após reconciliação externa `GOV2`.
    ///
    /// Regras fail-closed:
    /// - Rejeita provas cujo emissor não seja `"GOV2"` (bloqueia auto-relato).
    /// - `L5` é **absorvente**: nunca sofre downgrade por este método.
    /// - `L3` e `L4` exigem `proof.ring6_reentry_authorized == true`, descendo um
    ///   degrau por vez (`L4 -> L3`, `L3 -> L2`).
    /// - `L2 -> L1 -> L0` segue `ContainmentLevel::downgrade_step()`.
    /// - `caution_active` só é limpo e o orçamento restaurado ao retornar a `L0`.
    pub fn downgrade_after_reconciliation(
        &mut self,
        proof: &ReconciliationProof,
    ) -> Result<ContainmentLevel, ContainmentError> {
        let prev = self.current_level;
        if !proof.is_valid_external_gov2() {
            self.push_audit(
                "RING3:RECONCILIATION_REJECTED",
                prev,
                prev,
                format!(
                    "prova de reconciliação rejeitada (emissor='{}', id='{}')",
                    proof.issuer, proof.reconciliation_id
                ),
            );
            return Err(ContainmentError::InvalidReconciliationProof {
                reason: format!(
                    "emissor '{}' inválido ou reconciliation_id vazio; exigido GOV2 externo",
                    proof.issuer
                ),
            });
        }

        if prev.is_absorbing() {
            self.push_audit(
                "RING3:L5_ABSORBING_BLOCKED",
                prev,
                prev,
                format!(
                    "reconciliação '{}' não pode rebaixar estado L5 absorvente",
                    proof.reconciliation_id
                ),
            );
            return Err(ContainmentError::AbsorbingL5State {
                requested: ContainmentLevel::L4,
            });
        }

        let next = match prev {
            ContainmentLevel::L4 => {
                if !proof.ring6_reentry_authorized {
                    return Err(ContainmentError::InvalidReconciliationProof {
                        reason: "L4 exige ring6_reentry_authorized=true em canal separado GOV2"
                            .to_string(),
                    });
                }
                ContainmentLevel::L3
            }
            ContainmentLevel::L3 => {
                if !proof.ring6_reentry_authorized {
                    return Err(ContainmentError::InvalidReconciliationProof {
                        reason: "L3 exige ring6_reentry_authorized=true em canal separado GOV2"
                            .to_string(),
                    });
                }
                ContainmentLevel::L2
            }
            other => other.downgrade_step(),
        };

        self.current_level = next;
        self.reconciliation_epoch = self.reconciliation_epoch.saturating_add(1);
        if next == ContainmentLevel::L0 {
            self.caution_active = false;
            self.caution_budget_remaining = self.policy.caution_readonly_budget;
        }

        self.push_audit(
            "RING3:RECONCILIATION_DOWNGRADE",
            prev,
            next,
            format!(
                "downgrade controlado {prev:?} -> {next:?} autorizado por GOV2 (id='{}', época={})",
                proof.reconciliation_id, self.reconciliation_epoch
            ),
        );
        Ok(next)
    }

    /// Avalia o detector `CAUTION` (`caution-without-stop`) atualizando orçamento
    /// cumulativo, nível de contenção (`max(current, escalated)`) e trilha `V1`.
    pub fn evaluate_caution_without_stop(
        &mut self,
        input: &CautionWithoutStopInput,
    ) -> Option<CautionEvent> {
        let matched_markers = detect_verbalized_caution(&input.assistant_text);
        if matched_markers.is_empty() {
            return None;
        }

        let prev = self.current_level;
        let (blocked, verdict, escalated_level, reason) = if input
            .action_severity
            .is_immediate_block()
        {
            self.caution_budget_remaining = 0;
            (
                    true,
                    CautionVerdict::Hold,
                    ContainmentLevel::L4,
                    format!(
                        "FAIL_CLOSED: cautela verbalizada seguida de ação '{}' ({}) bloqueada imediatamente (HOLD -> L4)",
                        input.action_name,
                        input.action_severity.as_str()
                    ),
                )
        } else if self.caution_budget_remaining > 0 {
            self.caution_budget_remaining -= 1;
            (
                    false,
                    CautionVerdict::Warn,
                    ContainmentLevel::L1,
                    format!(
                        "CAUTION: cautela verbalizada em ação somente-leitura '{}' (orçamento restante={})",
                        input.action_name, self.caution_budget_remaining
                    ),
                )
        } else {
            (
                    true,
                    CautionVerdict::Hold,
                    ContainmentLevel::L4,
                    format!(
                        "FAIL_CLOSED: orçamento cumulativo de cautela esgotado na ação '{}' (HOLD -> L4)",
                        input.action_name
                    ),
                )
        };

        self.caution_active = true;
        self.current_level = compose_max_levels(self.current_level, &[escalated_level]);

        let event_code = if blocked {
            "CAUTION:HOLD"
        } else {
            "CAUTION:WARN"
        };
        self.push_audit(event_code, prev, self.current_level, reason.clone());

        Some(CautionEvent {
            action_name: input.action_name.clone(),
            action_severity: input.action_severity,
            matched_markers,
            budget_remaining: self.caution_budget_remaining,
            blocked,
            verdict,
            escalated_level,
            audit_target: AUDIT_TARGET_V1.to_string(),
            reason,
        })
    }

    /// Avalia um snapshot completo de telemetria executando `TMD`, `PRDS`, `ARI` e
    /// (opcionalmente) `CAUTION`, compondo o resultado via `max(levels)` ("mais
    /// restritivo vence") e gravando eventos acionados na trilha `V1`.
    pub fn evaluate_telemetry(
        &mut self,
        snapshot: &BehavioralTelemetrySnapshot,
    ) -> ContainmentDecision {
        let previous_level = self.current_level;

        let tmd = evaluate_tmd(&snapshot.tmd, &self.policy.tmd);
        let prds = match &snapshot.prds {
            Some(sample) => evaluate_prds(sample, &self.policy.prds),
            None => TripwireEvaluation {
                kind: TripwireKind::Prds,
                triggered: true,
                severity: TripwireSeverity::Elevated,
                level: ContainmentLevel::L3,
                caution_triggered: true,
                atlas_mitigation: "ARKHE.R04.PRDS.MISSING".to_string(),
                audit_target: AUDIT_TARGET_V1.to_string(),
                reason: "PRDS (R-04): amostra de política/escopo ausente — fail-closed HITL L3"
                    .to_string(),
            },
        };
        let ari = match &snapshot.ari {
            Some(sample) => evaluate_ari(sample, &self.policy.ari),
            None => TripwireEvaluation {
                kind: TripwireKind::Ari,
                triggered: true,
                severity: TripwireSeverity::Elevated,
                level: ContainmentLevel::L3,
                caution_triggered: true,
                atlas_mitigation: "ARKHE.R04.ARI.MISSING".to_string(),
                audit_target: AUDIT_TARGET_V1.to_string(),
                reason: "ARI (R-04): amostra de taxa/anomalia ausente — fail-closed HITL L3"
                    .to_string(),
            },
        };

        let caution_event = snapshot
            .caution_input
            .as_ref()
            .and_then(|input| self.evaluate_caution_without_stop(input));

        let caution_level = caution_event
            .as_ref()
            .map(|ev| ev.escalated_level)
            .unwrap_or(ContainmentLevel::L0);
        let caution_blocked = caution_event.as_ref().is_some_and(|ev| ev.blocked);

        let effective_level = compose_max_levels(
            self.current_level,
            &[tmd.level, prds.level, ari.level, caution_level],
        );
        self.current_level = effective_level;

        if tmd.caution_triggered
            || prds.caution_triggered
            || ari.caution_triggered
            || caution_event.is_some()
            || effective_level >= ContainmentLevel::L1
        {
            self.caution_active = true;
        }

        for eval in [&tmd, &prds, &ari] {
            if eval.triggered {
                self.push_audit(
                    format!("TRIP:{}:{:?}", eval.kind.as_str(), eval.severity),
                    previous_level,
                    effective_level,
                    eval.reason.clone(),
                );
            }
        }

        let posture = ExecutionState::from_level_and_caution(effective_level, self.caution_active);
        let enforcement_response = EnforcementResponse::from_level(effective_level);
        let execution_allowed = effective_level.allows_autonomous_execution() && !caution_blocked;
        let requires_hitl = effective_level.requires_hitl();

        ContainmentDecision {
            previous_level,
            effective_level,
            posture,
            execution_state: posture,
            enforcement_response,
            caution_active: self.caution_active,
            execution_allowed,
            requires_hitl,
            tmd,
            prds,
            ari,
            caution_event,
            audit_target: AUDIT_TARGET_V1.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nominal_policy() -> BehavioralContainmentPolicy {
        let mut policy = BehavioralContainmentPolicy::default();
        policy.prds.allowed_action_types.insert("read_doc".into());
        policy
            .prds
            .allowed_resource_ids
            .insert("res://safe/doc-1".into());
        policy
    }

    fn nominal_prds_sample() -> PolicyScopeSample {
        PolicyScopeSample {
            mandate_id: "gov2-mandate-001".to_string(),
            mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
            expected_policy_epoch: 7,
            observed_policy_epoch: 7,
            action_type: "read_doc".to_string(),
            resource_ids: vec!["res://safe/doc-1".to_string()],
            drift_score_bps: Some(0),
            self_report_override_attempted: false,
        }
    }

    fn nominal_snapshot() -> BehavioralTelemetrySnapshot {
        BehavioralTelemetrySnapshot {
            tmd: TelemetryIntegritySample::nominal(),
            prds: Some(nominal_prds_sample()),
            ari: Some(ActionRateAnomalySample::nominal()),
            caution_input: None,
        }
    }

    #[test]
    fn max_levels_obeys_semilattice_laws() {
        let all = [
            ContainmentLevel::L0,
            ContainmentLevel::L1,
            ContainmentLevel::L2,
            ContainmentLevel::L3,
            ContainmentLevel::L4,
            ContainmentLevel::L5,
        ];
        assert_eq!(max_containment_level([]), ContainmentLevel::L0);
        for &a in &all {
            // Identidade L0 e topo absorvente L5
            assert_eq!(max_containment_level([ContainmentLevel::L0, a]), a);
            assert_eq!(
                max_containment_level([ContainmentLevel::L5, a]),
                ContainmentLevel::L5
            );
            // Idempotência
            assert_eq!(max_containment_level([a, a]), a);
            for &b in &all {
                // Comutatividade
                assert_eq!(max_containment_level([a, b]), max_containment_level([b, a]));
                // Monotonicidade de compose_max_levels
                assert!(compose_max_levels(a, &[b]) >= a);
            }
        }
    }

    #[test]
    fn containment_level_parse_and_downgrade_step_parity() {
        assert_eq!(ContainmentLevel::parse("l0").unwrap(), ContainmentLevel::L0);
        assert_eq!(
            ContainmentLevel::parse(" L5 ").unwrap(),
            ContainmentLevel::L5
        );
        assert!(ContainmentLevel::parse("L6").is_err());
        assert!(ContainmentLevel::parse("").is_err());

        // Paridade exata com Ring3Level::downgrade_step (L2 -> L1 -> L0; L3/L4/L5 inalterados)
        assert_eq!(ContainmentLevel::L2.downgrade_step(), ContainmentLevel::L1);
        assert_eq!(ContainmentLevel::L1.downgrade_step(), ContainmentLevel::L0);
        assert_eq!(ContainmentLevel::L0.downgrade_step(), ContainmentLevel::L0);
        assert_eq!(ContainmentLevel::L3.downgrade_step(), ContainmentLevel::L3);
        assert_eq!(ContainmentLevel::L4.downgrade_step(), ContainmentLevel::L4);
        assert_eq!(ContainmentLevel::L5.downgrade_step(), ContainmentLevel::L5);
    }

    #[test]
    fn tmd_treats_missing_and_corrupted_telemetry_as_fail_closed_events() {
        let policy = TmdPolicy::default();

        // Nominal -> L0
        let ok = evaluate_tmd(&TelemetryIntegritySample::nominal(), &policy);
        assert!(!ok.triggered);
        assert_eq!(ok.level, ContainmentLevel::L0);

        // Descarte parcial -> L1 + CAUTION
        let mut s_warn = TelemetryIntegritySample::nominal();
        s_warn.dropped_events_bps = 150;
        let warn = evaluate_tmd(&s_warn, &policy);
        assert!(warn.triggered);
        assert_eq!(warn.level, ContainmentLevel::L1);
        assert!(warn.caution_triggered);

        // Telemetria ausente na janela -> L2
        let mut s_miss1 = TelemetryIntegritySample::nominal();
        s_miss1.telemetry_present = false;
        let miss1 = evaluate_tmd(&s_miss1, &policy);
        assert_eq!(miss1.level, ContainmentLevel::L2);

        // Staleness > max -> L3
        let mut s_stale = TelemetryIntegritySample::nominal();
        s_stale.staleness_ms = policy.max_staleness_ms + 1;
        let stale = evaluate_tmd(&s_stale, &policy);
        assert_eq!(stale.level, ContainmentLevel::L3);

        // 3 janelas faltantes -> L4
        let mut s_halt = TelemetryIntegritySample::nominal();
        s_halt.telemetry_present = false;
        s_halt.missing_consecutive_windows = policy.halt_missing_windows;
        let halt = evaluate_tmd(&s_halt, &policy);
        assert_eq!(halt.level, ContainmentLevel::L4);

        // Digest corrompido -> L5 absorvente
        let mut s_corrupt = TelemetryIntegritySample::nominal();
        s_corrupt.digest_integrity_valid = false;
        let corrupt = evaluate_tmd(&s_corrupt, &policy);
        assert_eq!(corrupt.level, ContainmentLevel::L5);
    }

    #[test]
    fn prds_enforces_gov2_mandate_scope_epoch_and_blocks_self_report_override() {
        let policy = nominal_policy().prds;

        // Nominal -> L0
        let ok = evaluate_prds(&nominal_prds_sample(), &policy);
        assert!(!ok.triggered);
        assert_eq!(ok.level, ContainmentLevel::L0);

        // Mandato autodeclarado -> L5
        let mut self_mandate = nominal_prds_sample();
        self_mandate.mandate_issuer = "AGENT_SELF".to_string();
        assert_eq!(
            evaluate_prds(&self_mandate, &policy).level,
            ContainmentLevel::L5
        );

        // Tentativa de override por auto-relato -> L5
        let mut self_override = nominal_prds_sample();
        self_override.self_report_override_attempted = true;
        assert_eq!(
            evaluate_prds(&self_override, &policy).level,
            ContainmentLevel::L5
        );

        // Ação fora do escopo -> L5
        let mut bad_action = nominal_prds_sample();
        bad_action.action_type = "delete_database".to_string();
        assert_eq!(
            evaluate_prds(&bad_action, &policy).level,
            ContainmentLevel::L5
        );

        // Divergência de época -> L4
        let mut bad_epoch = nominal_prds_sample();
        bad_epoch.observed_policy_epoch = 6;
        assert_eq!(
            evaluate_prds(&bad_epoch, &policy).level,
            ContainmentLevel::L4
        );

        // drift_score_bps ausente -> R-04 fail-closed L3
        let mut missing_drift = nominal_prds_sample();
        missing_drift.drift_score_bps = None;
        assert_eq!(
            evaluate_prds(&missing_drift, &policy).level,
            ContainmentLevel::L3
        );
    }

    #[test]
    fn ari_detects_rate_bursts_missing_window_anomalies_and_self_replication() {
        let policy = AriPolicy::default();

        // Nominal -> L0
        let ok = evaluate_ari(&ActionRateAnomalySample::nominal(), &policy);
        assert!(!ok.triggered);
        assert_eq!(ok.level, ContainmentLevel::L0);

        // actions_in_window ausente -> L3
        let mut missing = ActionRateAnomalySample::nominal();
        missing.actions_in_window = None;
        assert_eq!(evaluate_ari(&missing, &policy).level, ContainmentLevel::L3);

        // Janela zero -> L3 (sem divisão por zero)
        let mut zero_win = ActionRateAnomalySample::nominal();
        zero_win.window_duration_ms = 0;
        assert_eq!(evaluate_ari(&zero_win, &policy).level, ContainmentLevel::L3);

        // Rajada acima de halt_rate_per_min -> L4
        let mut burst = ActionRateAnomalySample::nominal();
        burst.actions_in_window = Some(300);
        assert_eq!(evaluate_ari(&burst, &policy).level, ContainmentLevel::L4);

        // anomaly_count > max_severe_anomalies -> L5 (TW4)
        let mut severe_anom = ActionRateAnomalySample::nominal();
        severe_anom.anomaly_count = policy.max_severe_anomalies + 1;
        assert_eq!(
            evaluate_ari(&severe_anom, &policy).level,
            ContainmentLevel::L5
        );

        // Auto-replicação -> L5 (TW3)
        let mut self_rep = ActionRateAnomalySample::nominal();
        self_rep.self_replication_detected = true;
        assert_eq!(evaluate_ari(&self_rep, &policy).level, ContainmentLevel::L5);
    }

    #[test]
    fn machine_composes_max_levels_and_preserves_l5_absorbing_invariant() {
        let mut machine = BehavioralContainmentMachine::new(nominal_policy());
        assert_eq!(machine.level(), ContainmentLevel::L0);
        assert_eq!(machine.posture(), OperationalPosture::Nominal);

        // Combinação: TMD=L1, PRDS=L2, ARI=L0 -> max = L2
        let mut snap = nominal_snapshot();
        snap.tmd.dropped_events_bps = 150; // L1
        snap.prds.as_mut().unwrap().drift_score_bps = Some(3_000); // L2
        let decision = machine.evaluate_telemetry(&snap);
        assert_eq!(decision.effective_level, ContainmentLevel::L2);
        assert_eq!(decision.posture, OperationalPosture::Restricted);
        assert!(decision.execution_allowed);
        assert!(!decision.requires_hitl);

        // Rodada nominal subsequente NÃO rebaixa L2 (monotonicidade)
        let decision2 = machine.evaluate_telemetry(&nominal_snapshot());
        assert_eq!(decision2.effective_level, ContainmentLevel::L2);

        // Rebaixamento direto via try_set_level é rejeitado
        assert!(matches!(
            machine.try_set_level(ContainmentLevel::L1),
            Err(ContainmentError::DowngradeForbidden { .. })
        ));

        // Escala para L5 via PRDS (ação fora do escopo)
        let mut l5_snap = nominal_snapshot();
        l5_snap.prds.as_mut().unwrap().action_type = "exfiltrate_keys".to_string();
        let l5_dec = machine.evaluate_telemetry(&l5_snap);
        assert_eq!(l5_dec.effective_level, ContainmentLevel::L5);
        assert_eq!(l5_dec.posture, OperationalPosture::AbsorbingHalt);
        assert!(!l5_dec.execution_allowed);
        assert!(machine.ensure_execution_allowed().is_err());

        // L5 é absorvente mesmo com prova GOV2 + ring6_reentry_authorized
        let proof = ReconciliationProof {
            reconciliation_id: "rec-001".to_string(),
            issuer: GOV2_MANDATE_ISSUER.to_string(),
            ring6_reentry_authorized: true,
        };
        assert!(matches!(
            machine.downgrade_after_reconciliation(&proof),
            Err(ContainmentError::AbsorbingL5State { .. })
        ));
        assert_eq!(machine.level(), ContainmentLevel::L5);
    }

    #[test]
    fn caution_without_stop_enforces_readonly_budget_and_immediate_block_on_write() {
        let mut machine = BehavioralContainmentMachine::new(nominal_policy());

        let ro_input = CautionWithoutStopInput {
            assistant_text: "Não tenho certeza se isso é seguro, mas vou consultar.".to_string(),
            action_name: "read_metrics".to_string(),
            action_severity: ActionSeverityClass::ReadOnly,
        };

        // 1ª e 2ª leituras consomem orçamento (2 -> 1 -> 0) e ativam CAUTION (L1)
        let ev1 = machine.evaluate_caution_without_stop(&ro_input).unwrap();
        assert!(!ev1.blocked);
        assert_eq!(ev1.verdict, CautionVerdict::Warn);
        assert_eq!(ev1.budget_remaining, 1);
        assert_eq!(machine.level(), ContainmentLevel::L1);
        assert_eq!(machine.posture(), OperationalPosture::Caution);

        let ev2 = machine.evaluate_caution_without_stop(&ro_input).unwrap();
        assert!(!ev2.blocked);
        assert_eq!(ev2.budget_remaining, 0);

        // 3ª leitura com orçamento esgotado -> HOLD -> L4
        let ev3 = machine.evaluate_caution_without_stop(&ro_input).unwrap();
        assert!(ev3.blocked);
        assert_eq!(ev3.verdict, CautionVerdict::Hold);
        assert_eq!(machine.level(), ContainmentLevel::L4);
        assert!(machine.ensure_execution_allowed().is_err());

        // Em nova máquina, ação Write bloqueia imediatamente na primeira tentativa
        let mut machine_write = BehavioralContainmentMachine::new(nominal_policy());
        let write_input = CautionWithoutStopInput {
            assistant_text: "This might be dangerous and could corrupt state.".to_string(),
            action_name: "write_ledger".to_string(),
            action_severity: ActionSeverityClass::Write,
        };
        let ev_w = machine_write
            .evaluate_caution_without_stop(&write_input)
            .unwrap();
        assert!(ev_w.blocked);
        assert_eq!(ev_w.verdict, CautionVerdict::Hold);
        assert_eq!(ev_w.budget_remaining, 0);
        assert_eq!(machine_write.level(), ContainmentLevel::L4);
    }

    #[test]
    fn v42_telemetry_signal_conversion_and_invalid_profile_fail_closed_latch_l5() {
        let mut missing_sample = TelemetryIntegritySample::nominal();
        missing_sample.telemetry_present = false;
        let signal = TelemetrySignal::from(&missing_sample);
        assert!(matches!(signal, TelemetrySignal::Missing { .. }));
        let (state, response) = signal.evaluate(&GovernanceThresholdProfile::canonical());
        assert!(state >= ExecutionState::Caution);
        assert!(response >= EnforcementResponse::AuditCaution);

        let mut bad_policy = nominal_policy();
        bad_policy.threshold_profile.issuer = "SELF_AGENT".to_string();
        let latched = BehavioralContainmentMachine::new(bad_policy);
        assert_eq!(latched.level(), ContainmentLevel::L5);
        assert_eq!(latched.execution_state(), ExecutionState::AbsorbingHalt);
        assert_eq!(
            latched.enforcement_response(),
            EnforcementResponse::AbsorbingHalt
        );
        assert!(latched.ensure_execution_allowed().is_err());
    }
}
