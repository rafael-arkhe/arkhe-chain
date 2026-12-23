//! Contrato de janela temporal para conciliação e despacho de trilhos Stripe e Pix.
//!
//! Define as fronteiras temporais fail-closed do consumidor de conciliação:
//! - **Stripe (24h):** após `STRIPE_IDEMPOTENCY_WINDOW_SECS` (86.400s), replay ou
//!   sondagem cega com a mesma `Idempotency-Key` é bloqueada, exigindo nova chave
//!   `SINGLE_USE` e novo `Candidate Act`.
//! - **Pix Automático pós-21h BRT + MED 2.0:** operações do Pix Automático na janela
//!   noturna pós-21h (horário de Brasília, `UTC-3`) são adiadas sem replay cego, e
//!   qualquer retenção/contestação ativa no MED 2.0 escala fail-closed para revisão manual.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Janela máxima de retenção de `Idempotency-Key` na API Stripe (24 horas em segundos).
pub const STRIPE_IDEMPOTENCY_WINDOW_SECS: i64 = 24 * 60 * 60;

/// Deslocamento fixo do horário de Brasília (`America/Sao_Paulo`, `UTC-3`) em segundos.
pub const BRT_UTC_OFFSET_SECS: i64 = -3 * 60 * 60;

/// Hora de corte em BRT (21:00) a partir da qual o Pix Automático entra na janela
/// noturna de conciliação/liquidação.
pub const PIX_AUTOMATICO_POST_21H_HOUR_BRT: u8 = 21;

/// Janela máxima de contestação/retenção do MED 2.0 do BCB (80 dias em segundos).
pub const MED_2_0_MAX_WINDOW_SECS: i64 = 80 * 24 * 60 * 60;

/// Classificação canônica do trilho de pagamento para aplicação da guarda temporal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaymentRailClass {
    /// Trilho Stripe com expiração de idempotência em 24h.
    Stripe,
    /// Trilho Pix Automático sujeito ao corte pós-21h BRT e ao MED 2.0.
    PixAutomatico,
    /// Trilho Pix instantâneo (24/7), sujeito à guarda fail-closed do MED 2.0.
    PixInstant,
    /// Outros trilhos ou provedores sem regra temporal específica Stripe/Pix.
    Other,
}

/// Tipo de chave de idempotência exigido ao abrir um novo `Candidate Act`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyKeyKind {
    /// Chave de uso único (`SINGLE_USE`), jamais reaproveitada após expiração de 24h.
    SingleUse,
}

/// Metadados de retenção ou contestação MED 2.0 associados a uma operação Pix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Med2Status {
    /// Indica contestação/bloqueio MED 2.0 explicitamente ativo.
    pub active: bool,
    /// Identificador opcional do caso/ocorrência MED 2.0.
    pub case_id: Option<String>,
    /// Timestamp Unix (UTC) até o qual a retenção MED 2.0 permanece vigente.
    pub hold_until_unix: Option<i64>,
    /// Estado textual opcional reportado pelo PSP/payload (`open`, `blocked`, `contested`, etc.).
    pub status: Option<String>,
}

/// Contexto temporal normalizado extraído de um job de conciliação ou despacho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalGuardContext {
    /// Classe do trilho de pagamento identificado.
    pub rail: PaymentRailClass,
    /// Escopo ou rede original do job.
    pub scope: String,
    /// Timestamp Unix (UTC) do primeiro despacho da chave de idempotência, quando disponível.
    pub first_dispatched_at_unix: Option<i64>,
    /// Estado de retenção/contestação MED 2.0 aplicável ao job.
    pub med2: Med2Status,
    /// Relógio atual em segundos Unix (UTC) usado para avaliação determinística.
    pub now_unix: i64,
}

/// Veredito determinístico da guarda temporal Stripe/Pix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemporalGuardDecision {
    /// Dentro da janela segura: permite consulta de idempotência ou despacho.
    Allow,
    /// Fronteira de 24h da Stripe atingida/excedida (ou timestamp ausente/inválido):
    /// bloqueia replay cego e exige nova chave `SINGLE_USE` + novo `Candidate Act`.
    RequireNewSingleUseAndCandidateAct {
        reason: String,
        required_key_kind: IdempotencyKeyKind,
        requires_new_candidate_act: bool,
        elapsed_secs: Option<i64>,
    },
    /// Janela noturna pós-21h BRT do Pix Automático:
    /// adia conciliação cega até a reabertura em `next_window_unix`.
    DeferPixPost21h {
        reason: String,
        brt_hour: u8,
        next_window_unix: i64,
    },
    /// Retenção/contestação ativa no MED 2.0:
    /// bloqueia conciliação ou despacho automático e escala fail-closed para revisão manual.
    EscalateMed2Hold {
        reason: String,
        case_id: Option<String>,
    },
}

/// Contrato da guarda temporal para conciliação e despacho nos trilhos Stripe e Pix.
pub trait TemporalReconciliationGuard: Send + Sync {
    /// Extrai o [`TemporalGuardContext`] normalizado a partir do escopo e payload do job.
    fn extract_context(&self, scope: &str, payload: &Value, now_unix: i64) -> TemporalGuardContext;

    /// Avalia se a conciliação de um job `UNCERTAIN` pode sondar o provedor externo
    /// ou se deve ser bloqueada, adiada ou escalada fail-closed.
    fn evaluate_reconciliation(&self, ctx: &TemporalGuardContext) -> TemporalGuardDecision;

    /// Avalia se um despacho de saída pode prosseguir com a chave atual ou se deve
    /// falhar fechado por expiração Stripe 24h ou retenção MED 2.0.
    fn evaluate_dispatch(&self, ctx: &TemporalGuardContext) -> TemporalGuardDecision;
}
