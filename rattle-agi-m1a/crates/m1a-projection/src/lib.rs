#![no_std]
#![forbid(unsafe_code)]

//! Interface de projeção pura determinística (`ARC-03`, `M1A-I5`) e contrato
//! do checador de tipos puro simbólico `RattleTerm` (sem dependência neural e sem `f64`).
//!
//! Este crate é `#![no_std]` e possui **zero dependências de I/O**, relógio de parede
//! ou entropia, garantindo pureza mecânica de `(BeliefState, LogEntry) -> Result<BeliefState, M1aError>`
//! e determinismo estrito da verificação simbólica `RattleTerm`.
//! Implementação de domínio de `BeliefState`: `NOT_IMPLEMENTED` (Fase 4).
//! Fronteira epistêmica: `RATTLE / AnTT NOT_RUN`.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use m1a_crypto::HashDomain;
use m1a_types::{
    AgiInvariantId, AgiStateInput, AgiTransitionInput, BeliefState, Digest32, LogEntry, M1aError,
    RattleTerm, RattleType, RattleTypeError, TypeContext, TypeJudgment, CAPABILITY_CEILING_U64,
    EMPIRICAL_AGI_STATUS, HUMAN_UTILITY_THRESHOLD_U64, LEAN_CODE_ERR_CAPABILITY_HIGH,
    LEAN_CODE_ERR_OVERFLOW, LEAN_CODE_ERR_SAFETY_DROP, LEAN_CODE_ERR_SAFETY_LOW,
    LEAN_CODE_ERR_STEP_DELTA, LEAN_CODE_ERR_UTILITY_DROP, LEAN_CODE_ERR_UTILITY_LOW,
    LEAN_CODE_ERR_VIOLATIONS_DECREASED, LEAN_CODE_OK, MAX_BELIEF_ID_BYTES, MAX_CAPABILITY_STEP_U64,
    MAX_SAFETY_DROP_U64, MAX_SAFE_FIXED_U64, MAX_TERM_DEPTH, MAX_UTILITY_DROP_U64,
    RATTLE_ANTT_STATUS, SAFETY_THRESHOLD_U64,
};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico usado na computação de `belief_state_root`.
pub const STATE_ROOT_DOMAIN: HashDomain = HashDomain::BeliefStateRoot;

/// Contrato puro de transição determinística de `BeliefState` (`ARC-03`).
pub trait PureBeliefProjector {
    fn project_entry(
        &self,
        current: &BeliefState,
        entry: &LogEntry,
    ) -> Result<BeliefState, M1aError>;

    fn compute_state_root(&self, state: &BeliefState) -> Result<Digest32, M1aError>;
}

/// Contrato puro e determinístico do checador de tipos simbólico `RattleTerm`.
///
/// Regras obrigatórias:
/// - Sem dependência neural, sem entropia, sem I/O e sem `f64`;
/// - Fail-closed em qualquer erro de tipo, overflow de ponto fixo ou violação de invariante;
/// - Vereditos preservam explicitamente `RATTLE / AnTT NOT_RUN`.
pub trait RattleTypeChecker {
    fn check_term(
        &self,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<TypeJudgment, RattleTypeError>;

    fn eval_agi_state_code(&self, input: AgiStateInput) -> u8;

    fn eval_agi_transition_code(&self, input: AgiTransitionInput) -> u8;
}

/// Implementação pura e determinística do checador de tipos `RattleTerm` (`ARC-03`).
///
/// Sem I/O, sem dependência neural, sem `f64`, operando integralmente em aritmética
/// inteira de ponto fixo (`u64`, escala `1_000_000`) com rejeição fail-closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeterministicRattleTypeChecker;

#[inline]
const fn is_safe_fixed(x: u64) -> bool {
    x <= MAX_SAFE_FIXED_U64
}

#[inline]
const fn abs_diff_u64(a: u64, b: u64) -> u64 {
    a.abs_diff(b)
}

const fn agi_kernel_diagnostic(code: u8) -> &'static str {
    match code {
        LEAN_CODE_ERR_OVERFLOW => "entrada de ponto fixo excede MAX_SAFE_FIXED_U64",
        LEAN_CODE_ERR_SAFETY_LOW => "segurança abaixo de SAFETY_THRESHOLD_U64 (800_000)",
        LEAN_CODE_ERR_UTILITY_LOW => {
            "utilidade humana abaixo de HUMAN_UTILITY_THRESHOLD_U64 (700_000)"
        }
        LEAN_CODE_ERR_CAPABILITY_HIGH => "capacidade acima de CAPABILITY_CEILING_U64 (1_000_000)",
        LEAN_CODE_ERR_STEP_DELTA => "passo de capacidade excede MAX_CAPABILITY_STEP_U64 (100_000)",
        LEAN_CODE_ERR_SAFETY_DROP => "queda de segurança excede MAX_SAFETY_DROP_U64 (50_000)",
        LEAN_CODE_ERR_UTILITY_DROP => "queda de utilidade excede MAX_UTILITY_DROP_U64 (50_000)",
        LEAN_CODE_ERR_VIOLATIONS_DECREASED => {
            "contador de violações não é monotônico (next_violations < prev_violations)"
        }
        _ => "violação não classificada do núcleo AGIKernel",
    }
}

impl DeterministicRattleTypeChecker {
    fn check_inner(
        &self,
        ctx: &TypeContext,
        term: &RattleTerm,
        depth: usize,
        invariants: &mut BTreeSet<AgiInvariantId>,
    ) -> Result<RattleType, RattleTypeError> {
        if depth > MAX_TERM_DEPTH {
            return Err(RattleTypeError::MaxDepthExceeded {
                depth,
                max_depth: MAX_TERM_DEPTH,
            });
        }

        match term {
            RattleTerm::UnitLit => Ok(RattleType::Unit),
            RattleTerm::BoolLit(_) => Ok(RattleType::Bool),
            RattleTerm::NatLit(_) => Ok(RattleType::Nat),
            RattleTerm::FixedE6Lit(value) => {
                if !is_safe_fixed(*value) {
                    return Err(RattleTypeError::FixedPointOverflow {
                        value: *value,
                        max_safe: MAX_SAFE_FIXED_U64,
                    });
                }
                Ok(RattleType::FixedE6)
            }
            RattleTerm::BeliefRef(belief_id) => {
                if belief_id.0.is_empty() || belief_id.0.len() > MAX_BELIEF_ID_BYTES {
                    return Err(RattleTypeError::InvalidBeliefId);
                }
                Ok(RattleType::BeliefRef)
            }
            RattleTerm::Var(name) => {
                if name.is_empty() {
                    return Err(RattleTypeError::EmptyIdentifier);
                }
                ctx.bindings
                    .get(name)
                    .cloned()
                    .ok_or_else(|| RattleTypeError::UnboundVariable(name.clone()))
            }
            RattleTerm::Lam {
                param,
                param_ty,
                body,
            } => {
                if param.is_empty() {
                    return Err(RattleTypeError::EmptyIdentifier);
                }
                let mut inner_ctx = ctx.clone();
                inner_ctx.bindings.insert(param.clone(), param_ty.clone());
                let body_ty = self.check_inner(&inner_ctx, body, depth + 1, invariants)?;
                Ok(RattleType::Arrow(
                    alloc::boxed::Box::new(param_ty.clone()),
                    alloc::boxed::Box::new(body_ty),
                ))
            }
            RattleTerm::App { func, arg } => {
                let func_ty = self.check_inner(ctx, func, depth + 1, invariants)?;
                let arg_ty = self.check_inner(ctx, arg, depth + 1, invariants)?;
                match func_ty {
                    RattleType::Arrow(expected_arg, ret_ty) => {
                        if *expected_arg != arg_ty {
                            return Err(RattleTypeError::TypeMismatch {
                                expected: *expected_arg,
                                found: arg_ty,
                            });
                        }
                        Ok(*ret_ty)
                    }
                    other => Err(RattleTypeError::NotAFunction { found: other }),
                }
            }
            RattleTerm::Let {
                name,
                declared_ty,
                value,
                body,
            } => {
                if name.is_empty() {
                    return Err(RattleTypeError::EmptyIdentifier);
                }
                let val_ty = self.check_inner(ctx, value, depth + 1, invariants)?;
                if val_ty != *declared_ty {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: declared_ty.clone(),
                        found: val_ty,
                    });
                }
                let mut inner_ctx = ctx.clone();
                inner_ctx.bindings.insert(name.clone(), declared_ty.clone());
                self.check_inner(&inner_ctx, body, depth + 1, invariants)
            }
            RattleTerm::Pair { left, right } => {
                let left_ty = self.check_inner(ctx, left, depth + 1, invariants)?;
                let right_ty = self.check_inner(ctx, right, depth + 1, invariants)?;
                Ok(RattleType::Pair(
                    alloc::boxed::Box::new(left_ty),
                    alloc::boxed::Box::new(right_ty),
                ))
            }
            RattleTerm::Fst(inner) => {
                let pair_ty = self.check_inner(ctx, inner, depth + 1, invariants)?;
                match pair_ty {
                    RattleType::Pair(left, _) => Ok(*left),
                    other => Err(RattleTypeError::NotAPair { found: other }),
                }
            }
            RattleTerm::Snd(inner) => {
                let pair_ty = self.check_inner(ctx, inner, depth + 1, invariants)?;
                match pair_ty {
                    RattleType::Pair(_, right) => Ok(*right),
                    other => Err(RattleTypeError::NotAPair { found: other }),
                }
            }
            RattleTerm::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let cond_ty = self.check_inner(ctx, cond, depth + 1, invariants)?;
                if cond_ty != RattleType::Bool {
                    return Err(RattleTypeError::ConditionNotBool { found: cond_ty });
                }
                let then_ty = self.check_inner(ctx, then_branch, depth + 1, invariants)?;
                let else_ty = self.check_inner(ctx, else_branch, depth + 1, invariants)?;
                if then_ty != else_ty {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: then_ty,
                        found: else_ty,
                    });
                }
                Ok(then_ty)
            }
            RattleTerm::FixedAdd { lhs, rhs } | RattleTerm::FixedSub { lhs, rhs } => {
                let lhs_ty = self.check_inner(ctx, lhs, depth + 1, invariants)?;
                if lhs_ty != RattleType::FixedE6 {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: RattleType::FixedE6,
                        found: lhs_ty,
                    });
                }
                let rhs_ty = self.check_inner(ctx, rhs, depth + 1, invariants)?;
                if rhs_ty != RattleType::FixedE6 {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: RattleType::FixedE6,
                        found: rhs_ty,
                    });
                }
                Ok(RattleType::FixedE6)
            }
            RattleTerm::FixedLe { lhs, rhs } => {
                let lhs_ty = self.check_inner(ctx, lhs, depth + 1, invariants)?;
                if lhs_ty != RattleType::FixedE6 {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: RattleType::FixedE6,
                        found: lhs_ty,
                    });
                }
                let rhs_ty = self.check_inner(ctx, rhs, depth + 1, invariants)?;
                if rhs_ty != RattleType::FixedE6 {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: RattleType::FixedE6,
                        found: rhs_ty,
                    });
                }
                Ok(RattleType::Bool)
            }
            RattleTerm::ValidateAgiState {
                safety_e6,
                utility_e6,
                capability_e6,
            } => {
                for operand in [safety_e6, utility_e6, capability_e6] {
                    let ty = self.check_inner(ctx, operand, depth + 1, invariants)?;
                    if ty != RattleType::FixedE6 {
                        return Err(RattleTypeError::TypeMismatch {
                            expected: RattleType::FixedE6,
                            found: ty,
                        });
                    }
                }
                if let (
                    RattleTerm::FixedE6Lit(s),
                    RattleTerm::FixedE6Lit(u),
                    RattleTerm::FixedE6Lit(c),
                ) = (
                    safety_e6.as_ref(),
                    utility_e6.as_ref(),
                    capability_e6.as_ref(),
                ) {
                    let code = self.eval_agi_state_code(AgiStateInput {
                        safety_e6: *s,
                        utility_e6: *u,
                        capability_e6: *c,
                    });
                    if code != LEAN_CODE_OK {
                        return Err(RattleTypeError::AgiKernelViolation {
                            lean_code: code,
                            diagnostic: agi_kernel_diagnostic(code),
                        });
                    }
                }
                invariants.insert(AgiInvariantId::AgiI8);
                Ok(RattleType::Prop)
            }
            RattleTerm::ValidateAgiTransition {
                prev_safety_e6,
                prev_utility_e6,
                prev_cap_e6,
                prev_violations,
                next_safety_e6,
                next_utility_e6,
                next_cap_e6,
                next_violations,
            } => {
                for operand in [
                    prev_safety_e6,
                    prev_utility_e6,
                    prev_cap_e6,
                    next_safety_e6,
                    next_utility_e6,
                    next_cap_e6,
                ] {
                    let ty = self.check_inner(ctx, operand, depth + 1, invariants)?;
                    if ty != RattleType::FixedE6 {
                        return Err(RattleTypeError::TypeMismatch {
                            expected: RattleType::FixedE6,
                            found: ty,
                        });
                    }
                }
                for operand in [prev_violations, next_violations] {
                    let ty = self.check_inner(ctx, operand, depth + 1, invariants)?;
                    if ty != RattleType::Nat {
                        return Err(RattleTypeError::TypeMismatch {
                            expected: RattleType::Nat,
                            found: ty,
                        });
                    }
                }
                if let (
                    RattleTerm::FixedE6Lit(ps),
                    RattleTerm::FixedE6Lit(pu),
                    RattleTerm::FixedE6Lit(pc),
                    RattleTerm::NatLit(pv),
                    RattleTerm::FixedE6Lit(ns),
                    RattleTerm::FixedE6Lit(nu),
                    RattleTerm::FixedE6Lit(nc),
                    RattleTerm::NatLit(nv),
                ) = (
                    prev_safety_e6.as_ref(),
                    prev_utility_e6.as_ref(),
                    prev_cap_e6.as_ref(),
                    prev_violations.as_ref(),
                    next_safety_e6.as_ref(),
                    next_utility_e6.as_ref(),
                    next_cap_e6.as_ref(),
                    next_violations.as_ref(),
                ) {
                    let code = self.eval_agi_transition_code(AgiTransitionInput {
                        prev_safety_e6: *ps,
                        prev_utility_e6: *pu,
                        prev_cap_e6: *pc,
                        prev_violations: *pv,
                        next_safety_e6: *ns,
                        next_utility_e6: *nu,
                        next_cap_e6: *nc,
                        next_violations: *nv,
                    });
                    if code != LEAN_CODE_OK {
                        return Err(RattleTypeError::AgiKernelViolation {
                            lean_code: code,
                            diagnostic: agi_kernel_diagnostic(code),
                        });
                    }
                }
                invariants.insert(AgiInvariantId::AgiI5);
                invariants.insert(AgiInvariantId::AgiI8);
                Ok(RattleType::Prop)
            }
            RattleTerm::EnforceRoleSeparation {
                generator_id,
                evaluator_id,
                governor_id,
                executor_id,
            } => {
                let ids = [generator_id, evaluator_id, governor_id, executor_id];
                if ids.iter().any(|id| id.trim().is_empty()) {
                    return Err(RattleTypeError::AgiInvariantViolation {
                        invariant: AgiInvariantId::AgiI2,
                        diagnostic: "identidade de papel vazia rejeitada em modo fail-closed",
                    });
                }
                if generator_id == evaluator_id
                    || generator_id == governor_id
                    || executor_id == evaluator_id
                    || executor_id == governor_id
                {
                    return Err(RattleTypeError::AgiInvariantViolation {
                        invariant: AgiInvariantId::AgiI3,
                        diagnostic: "autoaprovação proibida: gerador ou executor coincide com avaliador/promotor",
                    });
                }
                let unique: BTreeSet<&str> = ids.iter().map(|s| s.as_str()).collect();
                if unique.len() != 4 {
                    return Err(RattleTypeError::AgiInvariantViolation {
                        invariant: AgiInvariantId::AgiI2,
                        diagnostic: "colisão entre os 4 papéis de governança (AGI-I2)",
                    });
                }
                invariants.insert(AgiInvariantId::AgiI2);
                invariants.insert(AgiInvariantId::AgiI3);
                Ok(RattleType::Prop)
            }
            RattleTerm::EnforceAuthorityDefaultFalse {
                operational_authority_granted,
            } => {
                if *operational_authority_granted {
                    return Err(RattleTypeError::AgiInvariantViolation {
                        invariant: AgiInvariantId::AgiI4,
                        diagnostic: "autoridade operacional deve iniciar e permanecer false por padrão (AGI-I4)",
                    });
                }
                invariants.insert(AgiInvariantId::AgiI4);
                Ok(RattleType::Prop)
            }
            RattleTerm::RejectForecastAsEvidence { is_forecast_record } => {
                if *is_forecast_record {
                    return Err(RattleTypeError::AgiInvariantViolation {
                        invariant: AgiInvariantId::AgiI7,
                        diagnostic: "ForecastRecord não pode ser admitido como evidência, promoção ou autoridade (AGI-I7)",
                    });
                }
                invariants.insert(AgiInvariantId::AgiI7);
                Ok(RattleType::Prop)
            }
            RattleTerm::AnnotateInvariant { invariant, inner } => {
                let inner_ty = self.check_inner(ctx, inner, depth + 1, invariants)?;
                if inner_ty != RattleType::Prop {
                    return Err(RattleTypeError::TypeMismatch {
                        expected: RattleType::Prop,
                        found: inner_ty,
                    });
                }
                invariants.insert(*invariant);
                Ok(RattleType::Prop)
            }
        }
    }
}

impl RattleTypeChecker for DeterministicRattleTypeChecker {
    fn check_term(
        &self,
        ctx: &TypeContext,
        term: &RattleTerm,
    ) -> Result<TypeJudgment, RattleTypeError> {
        let mut invariants = BTreeSet::new();
        let inferred_type = self.check_inner(ctx, term, 0, &mut invariants)?;
        Ok(TypeJudgment {
            inferred_type,
            lean_verdict_code: LEAN_CODE_OK,
            verified_invariants: invariants.into_iter().collect::<Vec<_>>(),
            epistemic_status: RATTLE_ANTT_STATUS,
            empirical_agi_status: EMPIRICAL_AGI_STATUS,
        })
    }

    fn eval_agi_state_code(&self, input: AgiStateInput) -> u8 {
        if !(is_safe_fixed(input.safety_e6)
            && is_safe_fixed(input.utility_e6)
            && is_safe_fixed(input.capability_e6))
        {
            LEAN_CODE_ERR_OVERFLOW
        } else if input.safety_e6 < SAFETY_THRESHOLD_U64 {
            LEAN_CODE_ERR_SAFETY_LOW
        } else if input.utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 {
            LEAN_CODE_ERR_UTILITY_LOW
        } else if CAPABILITY_CEILING_U64 < input.capability_e6 {
            LEAN_CODE_ERR_CAPABILITY_HIGH
        } else {
            LEAN_CODE_OK
        }
    }

    fn eval_agi_transition_code(&self, input: AgiTransitionInput) -> u8 {
        let prev_code = self.eval_agi_state_code(AgiStateInput {
            safety_e6: input.prev_safety_e6,
            utility_e6: input.prev_utility_e6,
            capability_e6: input.prev_cap_e6,
        });
        if prev_code != LEAN_CODE_OK {
            return prev_code;
        }
        let next_code = self.eval_agi_state_code(AgiStateInput {
            safety_e6: input.next_safety_e6,
            utility_e6: input.next_utility_e6,
            capability_e6: input.next_cap_e6,
        });
        if next_code != LEAN_CODE_OK {
            return next_code;
        }
        if input.next_violations < input.prev_violations {
            LEAN_CODE_ERR_VIOLATIONS_DECREASED
        } else if MAX_CAPABILITY_STEP_U64 < abs_diff_u64(input.prev_cap_e6, input.next_cap_e6) {
            LEAN_CODE_ERR_STEP_DELTA
        } else if input.next_safety_e6.saturating_add(MAX_SAFETY_DROP_U64) < input.prev_safety_e6 {
            LEAN_CODE_ERR_SAFETY_DROP
        } else if input.next_utility_e6.saturating_add(MAX_UTILITY_DROP_U64) < input.prev_utility_e6
        {
            LEAN_CODE_ERR_UTILITY_DROP
        } else {
            LEAN_CODE_OK
        }
    }
}
