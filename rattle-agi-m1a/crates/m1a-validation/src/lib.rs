#![no_std]
#![forbid(unsafe_code)]

//! Interface de validação pré-WAL (`ARC-05`, `M1A-I1..I8`, `M0-I1..I6`).
//!
//! Nunca acessa `m1a-store`, `m1a-tx`, `m1a-checkpoint` ou `m1a-log`.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fase 4).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use m0_root_policy::PolicyRoot;
use m1a_crypto::HashDomain;
use m1a_projection::{RattleTypeChecker, STATE_ROOT_DOMAIN};
use m1a_types::{
    AgiStateInput, AgiTransitionInput, BeliefOperation, BeliefState, LeanExportArtifact,
    LeanParityReport, M1aError, RattleTerm, RattleType, RattleTypeError, TypeContext,
    EMPIRICAL_AGI_STATUS, FIXED_POINT_SCALE_U64, LEAN_ABI_VERSION_U64, RATTLE_ANTT_STATUS,
};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio de referência da projeção validada.
pub const VALIDATED_STATE_DOMAIN: HashDomain = STATE_ROOT_DOMAIN;

/// Proposta submetida para admissão no portão de validação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionProposal {
    pub origin: String,
    pub operations: Vec<BeliefOperation>,
}

/// Contrato do portão de validação determinística pré-WAL.
pub trait TransitionValidator {
    fn validate_proposal(
        &self,
        policy: &PolicyRoot,
        current_state: &BeliefState,
        proposal: &TransitionProposal,
    ) -> Result<(), M1aError>;
}

/// Contrato da ponte determinística de exportação e paridade com `formal/lean-llm-agi`.
///
/// Regras obrigatórias (`AGI-I8`, `ARC-10`):
/// - Só exporta termos previamente aprovados por `RattleTypeChecker` (fail-closed);
/// - Verifica paridade determinística de códigos de veredito `AGIKernel.lean`;
/// - Preserva explicitamente a fronteira `RATTLE / AnTT NOT_RUN`.
pub trait LeanLlmAgiBridge {
    fn export_checked_term<C: RattleTypeChecker>(
        &self,
        checker: &C,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<LeanExportArtifact, RattleTypeError>;

    fn verify_state_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiStateInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError>;

    fn verify_transition_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiTransitionInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError>;
}

/// Implementação determinística da ponte de exportação e paridade com `formal/lean-llm-agi`.
///
/// Sem dependência neural, sem `f64` e estritamente fail-closed (`AGI-I8`, `ARC-10`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeterministicLeanLlmAgiBridge;

fn format_lean_type(ty: &RattleType) -> String {
    match ty {
        RattleType::Unit => String::from("Unit"),
        RattleType::Bool => String::from("Bool"),
        RattleType::Nat => String::from("Nat"),
        RattleType::FixedE6 => String::from("UInt64"),
        RattleType::BeliefRef => String::from("String"),
        RattleType::Prop => String::from("Prop"),
        RattleType::Arrow(arg, ret) => {
            format!("({} -> {})", format_lean_type(arg), format_lean_type(ret))
        }
        RattleType::Pair(left, right) => {
            format!("({} × {})", format_lean_type(left), format_lean_type(right))
        }
    }
}

fn escape_lean_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn format_lean_term(term: &RattleTerm) -> String {
    match term {
        RattleTerm::UnitLit => String::from("()"),
        RattleTerm::BoolLit(b) => {
            if *b {
                String::from("true")
            } else {
                String::from("false")
            }
        }
        RattleTerm::NatLit(n) => format!("({n} : Nat)"),
        RattleTerm::FixedE6Lit(v) => format!("({v} : UInt64)"),
        RattleTerm::BeliefRef(id) => format!("\"{}\"", escape_lean_string(&id.0)),
        RattleTerm::Var(name) => name.clone(),
        RattleTerm::Lam {
            param,
            param_ty,
            body,
        } => format!(
            "(fun ({param} : {}) => {})",
            format_lean_type(param_ty),
            format_lean_term(body)
        ),
        RattleTerm::App { func, arg } => {
            format!("({} {})", format_lean_term(func), format_lean_term(arg))
        }
        RattleTerm::Let {
            name,
            declared_ty,
            value,
            body,
        } => format!(
            "(let {name} : {} := {}; {})",
            format_lean_type(declared_ty),
            format_lean_term(value),
            format_lean_term(body)
        ),
        RattleTerm::Pair { left, right } => {
            format!("({}, {})", format_lean_term(left), format_lean_term(right))
        }
        RattleTerm::Fst(inner) => format!("(Prod.fst {})", format_lean_term(inner)),
        RattleTerm::Snd(inner) => format!("(Prod.snd {})", format_lean_term(inner)),
        RattleTerm::If {
            cond,
            then_branch,
            else_branch,
        } => format!(
            "(if {} then {} else {})",
            format_lean_term(cond),
            format_lean_term(then_branch),
            format_lean_term(else_branch)
        ),
        RattleTerm::FixedAdd { lhs, rhs } => {
            format!("({} + {})", format_lean_term(lhs), format_lean_term(rhs))
        }
        RattleTerm::FixedSub { lhs, rhs } => {
            format!("({} - {})", format_lean_term(lhs), format_lean_term(rhs))
        }
        RattleTerm::FixedLe { lhs, rhs } => {
            format!(
                "(decide ({} ≤ {}))",
                format_lean_term(lhs),
                format_lean_term(rhs)
            )
        }
        RattleTerm::ValidateAgiState {
            safety_e6,
            utility_e6,
            capability_e6,
        } => format!(
            "(AGIKernel.validateStateC {} {} {} = AGIKernel.CODE_OK)",
            format_lean_term(safety_e6),
            format_lean_term(utility_e6),
            format_lean_term(capability_e6)
        ),
        RattleTerm::ValidateAgiTransition {
            prev_safety_e6,
            prev_utility_e6,
            prev_cap_e6,
            prev_violations,
            next_safety_e6,
            next_utility_e6,
            next_cap_e6,
            next_violations,
        } => format!(
            "(AGIKernel.validateTransitionC {} {} {} (UInt64.ofNat {}) {} {} {} (UInt64.ofNat {}) = AGIKernel.CODE_OK)",
            format_lean_term(prev_safety_e6),
            format_lean_term(prev_utility_e6),
            format_lean_term(prev_cap_e6),
            format_lean_term(prev_violations),
            format_lean_term(next_safety_e6),
            format_lean_term(next_utility_e6),
            format_lean_term(next_cap_e6),
            format_lean_term(next_violations),
        ),
        RattleTerm::EnforceRoleSeparation {
            generator_id,
            evaluator_id,
            governor_id,
            executor_id,
        } => format!(
            "((\"{}\" ≠ \"{}\") ∧ (\"{}\" ≠ \"{}\") ∧ (\"{}\" ≠ \"{}\") ∧ (\"{}\" ≠ \"{}\") ∧ (\"{}\" ≠ \"{}\") ∧ (\"{}\" ≠ \"{}\"))",
            escape_lean_string(generator_id),
            escape_lean_string(evaluator_id),
            escape_lean_string(generator_id),
            escape_lean_string(governor_id),
            escape_lean_string(generator_id),
            escape_lean_string(executor_id),
            escape_lean_string(evaluator_id),
            escape_lean_string(governor_id),
            escape_lean_string(evaluator_id),
            escape_lean_string(executor_id),
            escape_lean_string(governor_id),
            escape_lean_string(executor_id),
        ),
        RattleTerm::EnforceAuthorityDefaultFalse {
            operational_authority_granted,
        } => format!("({operational_authority_granted} = false)"),
        RattleTerm::RejectForecastAsEvidence { is_forecast_record } => {
            format!("({is_forecast_record} = false)")
        }
        RattleTerm::AnnotateInvariant { invariant, inner } => format!(
            "/- {} -/ {}",
            invariant.code(),
            format_lean_term(inner)
        ),
    }
}

impl LeanLlmAgiBridge for DeterministicLeanLlmAgiBridge {
    fn export_checked_term<C: RattleTypeChecker>(
        &self,
        checker: &C,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<LeanExportArtifact, RattleTypeError> {
        let judgment = checker.check_term(ctx, term)?;
        let lean_type = format_lean_type(&judgment.inferred_type);
        let lean_expr = format_lean_term(term);
        let lean_module_header = format!(
            "/- Exportação determinística M1-A compatível com formal/lean-llm-agi\n   Fronteira epistêmica: {RATTLE_ANTT_STATUS}\n   Declaração empírica: {EMPIRICAL_AGI_STATUS}\n   ABI AGIKernel: v{LEAN_ABI_VERSION_U64} | Escala ponto fixo: {FIXED_POINT_SCALE_U64} -/\nimport AGIKernel\nimport AGIKernelParams\nopen AGIKernel AGIKernelParams"
        );
        Ok(LeanExportArtifact {
            lean_module_header,
            lean_expr,
            lean_type,
            judgment,
        })
    }

    fn verify_state_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiStateInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError> {
        let rust_verdict_code = checker.eval_agi_state_code(input);
        if rust_verdict_code != expected_lean_code {
            return Err(RattleTypeError::LeanParityMismatch {
                expected_code: expected_lean_code,
                actual_code: rust_verdict_code,
                diagnostic: "divergência entre validateStateC (Lean) e eval_agi_state_code (Rust)",
            });
        }
        Ok(LeanParityReport {
            abi_version: LEAN_ABI_VERSION_U64,
            fixed_point_scale: FIXED_POINT_SCALE_U64,
            rust_verdict_code,
            lean_expected_code: expected_lean_code,
            parity_ok: true,
            epistemic_status: RATTLE_ANTT_STATUS,
        })
    }

    fn verify_transition_parity<C: RattleTypeChecker>(
        &self,
        checker: &C,
        input: AgiTransitionInput,
        expected_lean_code: u8,
    ) -> Result<LeanParityReport, RattleTypeError> {
        let rust_verdict_code = checker.eval_agi_transition_code(input);
        if rust_verdict_code != expected_lean_code {
            return Err(RattleTypeError::LeanParityMismatch {
                expected_code: expected_lean_code,
                actual_code: rust_verdict_code,
                diagnostic:
                    "divergência entre validateTransitionC (Lean) e eval_agi_transition_code (Rust)",
            });
        }
        Ok(LeanParityReport {
            abi_version: LEAN_ABI_VERSION_U64,
            fixed_point_scale: FIXED_POINT_SCALE_U64,
            rust_verdict_code,
            lean_expected_code: expected_lean_code,
            parity_ok: true,
            epistemic_status: RATTLE_ANTT_STATUS,
        })
    }
}
