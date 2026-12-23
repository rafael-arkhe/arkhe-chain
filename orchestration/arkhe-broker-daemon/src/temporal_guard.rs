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

/// Implementação canônica fail-closed de [`TemporalReconciliationGuard`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultTemporalReconciliationGuard;

/// Calcula a hora local em BRT (`UTC-3`, `0..=23`) e o timestamp Unix (UTC) da próxima
/// meia-noite BRT (`00:00:00 BRT` = `03:00:00 UTC`).
pub fn brt_hour_and_next_midnight(now_unix: i64) -> (u8, i64) {
    let local_secs = now_unix.saturating_add(BRT_UTC_OFFSET_SECS);
    let sec_of_day = local_secs.rem_euclid(STRIPE_IDEMPOTENCY_WINDOW_SECS);
    let brt_hour = (sec_of_day / 3600) as u8;
    let secs_until_midnight = STRIPE_IDEMPOTENCY_WINDOW_SECS - sec_of_day;
    let next_midnight_unix = now_unix.saturating_add(secs_until_midnight);
    (brt_hour, next_midnight_unix)
}

fn classify_rail(scope: &str, payload: &Value) -> PaymentRailClass {
    let network = payload
        .get("payment_execution")
        .and_then(|v| v.get("network"))
        .and_then(Value::as_str)
        .or_else(|| payload.get("network").and_then(Value::as_str))
        .unwrap_or(scope)
        .trim()
        .to_ascii_lowercase();
    let scope_norm = scope.trim().to_ascii_lowercase();

    let is_stripe = |s: &str| s == "stripe" || s.starts_with("stripe-") || s.starts_with("stripe_");
    if is_stripe(&network) || is_stripe(&scope_norm) {
        return PaymentRailClass::Stripe;
    }

    let is_pix_auto_name = |s: &str| {
        s == "pix_automatico"
            || s == "pix-automatico"
            || s.starts_with("pix_automatico-")
            || s.starts_with("pix_automatico_")
            || s.starts_with("pix-automatico-")
            || s.starts_with("pix-automatico_")
    };
    if is_pix_auto_name(&network) || is_pix_auto_name(&scope_norm) {
        return PaymentRailClass::PixAutomatico;
    }

    let is_pix_name = |s: &str| s == "pix" || s.starts_with("pix-") || s.starts_with("pix_");
    if is_pix_name(&network) || is_pix_name(&scope_norm) {
        let has_auto_flag = payload
            .get("pix_automatico")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || payload
                .get("recurring_mandate_id")
                .and_then(Value::as_str)
                .is_some_and(|v| !v.trim().is_empty())
            || payload
                .get("id_rec")
                .and_then(Value::as_str)
                .is_some_and(|v| !v.trim().is_empty());
        return if has_auto_flag {
            PaymentRailClass::PixAutomatico
        } else {
            PaymentRailClass::PixInstant
        };
    }

    PaymentRailClass::Other
}

fn extract_first_dispatched_at(payload: &Value) -> Option<i64> {
    payload
        .get("first_dispatched_at_unix")
        .and_then(Value::as_i64)
        .or_else(|| {
            payload
                .get("idempotency_issued_at_unix")
                .and_then(Value::as_i64)
        })
        .or_else(|| payload.get("dispatched_at_unix").and_then(Value::as_i64))
}

fn extract_med2_status(payload: &Value) -> Med2Status {
    let obj = payload.get("med2").or_else(|| payload.get("med_2_0"));
    let active_nested = obj
        .and_then(|v| v.get("active"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let active_top = payload
        .get("med2_active")
        .or_else(|| payload.get("med_2_0_active"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let case_id = obj
        .and_then(|v| v.get("case_id"))
        .and_then(Value::as_str)
        .or_else(|| payload.get("med_case_id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let hold_until_unix = obj
        .and_then(|v| v.get("hold_until_unix"))
        .and_then(Value::as_i64)
        .or_else(|| payload.get("med_hold_until_unix").and_then(Value::as_i64));
    let status = obj
        .and_then(|v| v.get("status"))
        .and_then(Value::as_str)
        .or_else(|| payload.get("med_status").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Med2Status {
        active: active_nested || active_top,
        case_id,
        hold_until_unix,
        status,
    }
}

/// Retorna `true` se o status textual indica retenção ou contestação MED 2.0 ativa.
pub fn is_med2_blocking_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "open"
            | "under_analysis"
            | "blocked"
            | "refund_requested"
            | "contested"
            | "med_hold"
            | "med_2_0_hold"
            | "med_2_0_blocked"
            | "med_contested"
            | "med_refund_in_progress"
    )
}

fn evaluate_med2_hold(med2: &Med2Status, now_unix: i64) -> Option<TemporalGuardDecision> {
    let status_blocks = med2.status.as_deref().is_some_and(is_med2_blocking_status);
    let hold_window_active = med2.hold_until_unix.is_some_and(|until| {
        now_unix < until && until.saturating_sub(now_unix) <= MED_2_0_MAX_WINDOW_SECS
    });
    if med2.active || status_blocks || hold_window_active {
        let case_suffix = med2
            .case_id
            .as_deref()
            .map(|id| format!(" (caso {id})"))
            .unwrap_or_default();
        return Some(TemporalGuardDecision::EscalateMed2Hold {
            reason: format!(
                "MED 2.0 ativo{case_suffix}: conciliação e replay automático bloqueados fail-closed; revisão manual obrigatória"
            ),
            case_id: med2.case_id.clone(),
        });
    }
    None
}

fn evaluate_stripe_window(
    first_dispatched_at_unix: Option<i64>,
    now_unix: i64,
    require_timestamp: bool,
) -> TemporalGuardDecision {
    let Some(issued_at) = first_dispatched_at_unix else {
        if require_timestamp {
            return TemporalGuardDecision::RequireNewSingleUseAndCandidateAct {
                reason: "Stripe UNCERTAIN sem first_dispatched_at_unix: impossível provar janela < 24h; gerar nova chave SINGLE_USE e novo Candidate Act".into(),
                required_key_kind: IdempotencyKeyKind::SingleUse,
                requires_new_candidate_act: true,
                elapsed_secs: None,
            };
        }
        return TemporalGuardDecision::Allow;
    };

    if now_unix < issued_at {
        return TemporalGuardDecision::RequireNewSingleUseAndCandidateAct {
            reason: format!(
                "Stripe relógio inconsistente (now={now_unix} < first_dispatched_at={issued_at}): replay bloqueado fail-closed; gerar nova chave SINGLE_USE e novo Candidate Act"
            ),
            required_key_kind: IdempotencyKeyKind::SingleUse,
            requires_new_candidate_act: true,
            elapsed_secs: None,
        };
    }

    let elapsed = now_unix.saturating_sub(issued_at);
    if elapsed >= STRIPE_IDEMPOTENCY_WINDOW_SECS {
        return TemporalGuardDecision::RequireNewSingleUseAndCandidateAct {
            reason: format!(
                "Stripe janela de idempotência de 24h expirada ({elapsed}s >= {STRIPE_IDEMPOTENCY_WINDOW_SECS}s): replay cego bloqueado; gerar nova chave SINGLE_USE e novo Candidate Act"
            ),
            required_key_kind: IdempotencyKeyKind::SingleUse,
            requires_new_candidate_act: true,
            elapsed_secs: Some(elapsed),
        };
    }

    TemporalGuardDecision::Allow
}

impl TemporalReconciliationGuard for DefaultTemporalReconciliationGuard {
    fn extract_context(&self, scope: &str, payload: &Value, now_unix: i64) -> TemporalGuardContext {
        TemporalGuardContext {
            rail: classify_rail(scope, payload),
            scope: scope.to_owned(),
            first_dispatched_at_unix: extract_first_dispatched_at(payload),
            med2: extract_med2_status(payload),
            now_unix,
        }
    }

    fn evaluate_reconciliation(&self, ctx: &TemporalGuardContext) -> TemporalGuardDecision {
        match ctx.rail {
            PaymentRailClass::Stripe => {
                evaluate_stripe_window(ctx.first_dispatched_at_unix, ctx.now_unix, true)
            }
            PaymentRailClass::PixAutomatico => {
                if let Some(med_decision) = evaluate_med2_hold(&ctx.med2, ctx.now_unix) {
                    return med_decision;
                }
                let (brt_hour, next_window_unix) = brt_hour_and_next_midnight(ctx.now_unix);
                if brt_hour >= PIX_AUTOMATICO_POST_21H_HOUR_BRT {
                    return TemporalGuardDecision::DeferPixPost21h {
                        reason: format!(
                            "Pix Automático em janela noturna pós-21h BRT ({brt_hour:02}h BRT): conciliação adiada até {next_window_unix}"
                        ),
                        brt_hour,
                        next_window_unix,
                    };
                }
                TemporalGuardDecision::Allow
            }
            PaymentRailClass::PixInstant => {
                if let Some(med_decision) = evaluate_med2_hold(&ctx.med2, ctx.now_unix) {
                    return med_decision;
                }
                TemporalGuardDecision::Allow
            }
            PaymentRailClass::Other => TemporalGuardDecision::Allow,
        }
    }

    fn evaluate_dispatch(&self, ctx: &TemporalGuardContext) -> TemporalGuardDecision {
        match ctx.rail {
            PaymentRailClass::Stripe => {
                evaluate_stripe_window(ctx.first_dispatched_at_unix, ctx.now_unix, false)
            }
            PaymentRailClass::PixAutomatico | PaymentRailClass::PixInstant => {
                if let Some(med_decision) = evaluate_med2_hold(&ctx.med2, ctx.now_unix) {
                    return med_decision;
                }
                TemporalGuardDecision::Allow
            }
            PaymentRailClass::Other => TemporalGuardDecision::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stripe_24h_exact_boundary_allows_below_and_blocks_at_86400s() {
        let guard = DefaultTemporalReconciliationGuard;
        let issued = 1_700_000_000i64;
        let payload = json!({ "network": "stripe", "first_dispatched_at_unix": issued });

        let before = guard.extract_context("stripe", &payload, issued + 86_399);
        assert_eq!(
            guard.evaluate_reconciliation(&before),
            TemporalGuardDecision::Allow
        );

        let at_boundary = guard.extract_context("stripe", &payload, issued + 86_400);
        assert!(matches!(
            guard.evaluate_reconciliation(&at_boundary),
            TemporalGuardDecision::RequireNewSingleUseAndCandidateAct {
                required_key_kind: IdempotencyKeyKind::SingleUse,
                requires_new_candidate_act: true,
                elapsed_secs: Some(86_400),
                ..
            }
        ));

        // Sem timestamp em UNCERTAIN Stripe: fail-closed na conciliação.
        let missing_ts = guard.extract_context("stripe", &json!({"network": "stripe"}), issued);
        assert!(matches!(
            guard.evaluate_reconciliation(&missing_ts),
            TemporalGuardDecision::RequireNewSingleUseAndCandidateAct {
                elapsed_secs: None,
                ..
            }
        ));
        // Mas o primeiro despacho sem timestamp prévio é permitido.
        assert_eq!(
            guard.evaluate_dispatch(&missing_ts),
            TemporalGuardDecision::Allow
        );
    }

    #[test]
    fn pix_automatico_post_21h_brt_and_med2_precedence() {
        let guard = DefaultTemporalReconciliationGuard;
        // 2026-12-22 20:59:59 BRT = 2026-12-22T23:59:59Z = 1_797_983_999
        let brt_20_59_59 = 1_797_983_999i64;
        // 2026-12-22 21:00:00 BRT = 2026-12-23T00:00:00Z = 1_797_984_000
        let brt_21_00_00 = 1_797_984_000i64;
        // 2026-12-23 00:00:00 BRT = 2026-12-23T03:00:00Z = 1_797_994_800
        let brt_00_00_00 = 1_797_994_800i64;

        let pix_auto_payload = json!({ "network": "pix_automatico" });
        assert_eq!(
            guard.evaluate_reconciliation(&guard.extract_context(
                "pix_automatico",
                &pix_auto_payload,
                brt_20_59_59
            )),
            TemporalGuardDecision::Allow
        );
        assert!(matches!(
            guard.evaluate_reconciliation(&guard.extract_context(
                "pix_automatico",
                &pix_auto_payload,
                brt_21_00_00
            )),
            TemporalGuardDecision::DeferPixPost21h {
                brt_hour: 21,
                next_window_unix,
                ..
            } if next_window_unix == brt_00_00_00
        ));
        assert_eq!(
            guard.evaluate_reconciliation(&guard.extract_context(
                "pix_automatico",
                &pix_auto_payload,
                brt_00_00_00
            )),
            TemporalGuardDecision::Allow
        );

        // MED 2.0 ativo bloqueia mesmo antes das 21h BRT.
        let med_payload = json!({
            "network": "pix_automatico",
            "med2": { "active": true, "case_id": "MED2-2026-99" }
        });
        assert!(matches!(
            guard.evaluate_reconciliation(&guard.extract_context(
                "pix_automatico",
                &med_payload,
                brt_20_59_59
            )),
            TemporalGuardDecision::EscalateMed2Hold {
                case_id: Some(ref id),
                ..
            } if id == "MED2-2026-99"
        ));
    }
}
