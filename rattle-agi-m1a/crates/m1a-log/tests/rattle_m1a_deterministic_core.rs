//! Teste de integração consumidor do núcleo determinístico simbólico `rattle-agi-m1a`.
//!
//! "Se eu deletar o checador de tipos ou a ponte `lean-llm-agi`, qual teste falha?"
//! Este teste verifica ponta a ponta:
//! 1. IR tipada `RattleTerm` -> checador de tipos puro `DeterministicRattleTypeChecker` ->
//!    ponte `DeterministicLeanLlmAgiBridge` (`run_deterministic_rattle_pipeline`), com
//!    determinismo bit a bit e preservação explícita de `RATTLE / AnTT NOT_RUN`;
//! 2. Paridade real contra `formal/lean-llm-agi/AGIKernel.lean` e `AGIKernelParams.lean`
//!    (constantes de ponto fixo, ABI v2, códigos `CODE_*` `0..=8`, estados e transições);
//! 3. Rejeição fail-closed de termos mal-tipados, variáveis livres, overflow em ponto fixo,
//!    profundidade excessiva e violações de `AGI-I2`, `AGI-I3`, `AGI-I4`, `AGI-I7` e `AGI-I8`;
//! 4. Ausência mecânica de `f64`/`f32` em decisões de verificação no núcleo simbólico.

use std::fs;
use std::path::{Path, PathBuf};

use m1a_log::run_deterministic_rattle_pipeline;
use m1a_projection::{DeterministicRattleTypeChecker, RattleTypeChecker};
use m1a_types::{
    AgiInvariantId, AgiStateInput, AgiTransitionInput, BeliefId, RattleTerm, RattleType,
    RattleTypeError, TypeContext, CAPABILITY_CEILING_U64, EMPIRICAL_AGI_STATUS,
    FIXED_POINT_SCALE_U64, HUMAN_UTILITY_THRESHOLD_U64, LEAN_ABI_VERSION_U64,
    LEAN_CODE_ERR_CAPABILITY_HIGH, LEAN_CODE_ERR_OVERFLOW, LEAN_CODE_ERR_SAFETY_DROP,
    LEAN_CODE_ERR_SAFETY_LOW, LEAN_CODE_ERR_STEP_DELTA, LEAN_CODE_ERR_UTILITY_DROP,
    LEAN_CODE_ERR_UTILITY_LOW, LEAN_CODE_ERR_VIOLATIONS_DECREASED, LEAN_CODE_OK,
    MAX_CAPABILITY_STEP_U64, MAX_SAFETY_DROP_U64, MAX_SAFE_FIXED_U64, MAX_TERM_DEPTH,
    MAX_UTILITY_DROP_U64, RATTLE_ANTT_STATUS, SAFETY_THRESHOLD_U64,
};
use m1a_validation::{DeterministicLeanLlmAgiBridge, LeanLlmAgiBridge};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("rattle-agi-m1a/crates/m1a-log deve possuir dois diretórios ancestrais")
        .to_path_buf()
}

fn repo_root() -> PathBuf {
    workspace_root()
        .parent()
        .expect("rattle-agi-m1a deve residir na raiz de arkhe-chain")
        .to_path_buf()
}

fn parse_lean_def_u64(source: &str, def_name: &str) -> u64 {
    for line in source.lines() {
        let trimmed = line.trim();
        let prefix = format!("def {def_name} ");
        if trimmed.starts_with(&prefix) {
            if let Some((_, rhs)) = trimmed.split_once(":=") {
                return rhs
                    .trim()
                    .parse::<u64>()
                    .unwrap_or_else(|e| panic!("falha ao converter '{def_name}': {e}"));
            }
        }
    }
    panic!("definição Lean '{def_name}' não encontrada");
}

#[test]
fn end_to_end_rattle_term_typecheck_and_lean_export_deterministic() {
    let ctx = TypeContext::default();

    // Termo bem-tipado que valida estado AGI constitucional e anota AGI-I8
    let term = RattleTerm::AnnotateInvariant {
        invariant: AgiInvariantId::AgiI8,
        inner: Box::new(RattleTerm::ValidateAgiState {
            safety_e6: Box::new(RattleTerm::FixedE6Lit(850_000)),
            utility_e6: Box::new(RattleTerm::FixedE6Lit(750_000)),
            capability_e6: Box::new(RattleTerm::FixedE6Lit(900_000)),
        }),
    };

    let artifact_a = run_deterministic_rattle_pipeline(&ctx, &term)
        .expect("termo válido deve ser aprovado e exportado para Lean");
    let artifact_b = run_deterministic_rattle_pipeline(&ctx, &term)
        .expect("segunda execução deve produzir resultado idêntico");

    // Determinismo bit a bit
    assert_eq!(artifact_a, artifact_b);

    // Fronteira epistêmica preservada
    assert_eq!(artifact_a.judgment.inferred_type, RattleType::Prop);
    assert_eq!(artifact_a.judgment.lean_verdict_code, LEAN_CODE_OK);
    assert_eq!(
        artifact_a.judgment.epistemic_status,
        "RATTLE / AnTT NOT_RUN"
    );
    assert_eq!(
        artifact_a.judgment.empirical_agi_status,
        "EMPIRICAL AGI: NOT_DEMONSTRATED"
    );
    assert!(artifact_a
        .judgment
        .verified_invariants
        .contains(&AgiInvariantId::AgiI8));

    // Artefato Lean 4 exportado compatível com formal/lean-llm-agi
    assert!(artifact_a.lean_module_header.contains("import AGIKernel"));
    assert!(artifact_a
        .lean_module_header
        .contains("import AGIKernelParams"));
    assert!(artifact_a
        .lean_module_header
        .contains("RATTLE / AnTT NOT_RUN"));
    assert_eq!(artifact_a.lean_type, "Prop");
    assert!(
        artifact_a
            .lean_expr
            .contains("AGIKernel.validateStateC (850000 : UInt64) (750000 : UInt64) (900000 : UInt64) = AGIKernel.CODE_OK")
    );

    // Termo funcional polimórfico em lambda + let + par + projeção
    let lam_term = RattleTerm::Let {
        name: String::from("f"),
        declared_ty: RattleType::Arrow(
            Box::new(RattleType::FixedE6),
            Box::new(RattleType::Pair(
                Box::new(RattleType::FixedE6),
                Box::new(RattleType::Bool),
            )),
        ),
        value: Box::new(RattleTerm::Lam {
            param: String::from("x"),
            param_ty: RattleType::FixedE6,
            body: Box::new(RattleTerm::Pair {
                left: Box::new(RattleTerm::FixedAdd {
                    lhs: Box::new(RattleTerm::Var(String::from("x"))),
                    rhs: Box::new(RattleTerm::FixedE6Lit(50_000)),
                }),
                right: Box::new(RattleTerm::FixedLe {
                    lhs: Box::new(RattleTerm::Var(String::from("x"))),
                    rhs: Box::new(RattleTerm::FixedE6Lit(CAPABILITY_CEILING_U64)),
                }),
            }),
        }),
        body: Box::new(RattleTerm::Snd(Box::new(RattleTerm::App {
            func: Box::new(RattleTerm::Var(String::from("f"))),
            arg: Box::new(RattleTerm::FixedE6Lit(800_000)),
        }))),
    };

    let lam_artifact = run_deterministic_rattle_pipeline(&ctx, &lam_term)
        .expect("termo funcional bem-tipado deve ser aceito");
    assert_eq!(lam_artifact.judgment.inferred_type, RattleType::Bool);
    assert_eq!(lam_artifact.lean_type, "Bool");
    assert!(lam_artifact.lean_expr.contains("Prod.snd"));
}

#[test]
fn lean_llm_agi_constants_and_verdict_codes_exact_parity() {
    let lean_dir = repo_root().join("formal/lean-llm-agi");
    let kernel_lean = fs::read_to_string(lean_dir.join("AGIKernel.lean"))
        .expect("formal/lean-llm-agi/AGIKernel.lean deve existir");
    let params_lean = fs::read_to_string(lean_dir.join("AGIKernelParams.lean"))
        .expect("formal/lean-llm-agi/AGIKernelParams.lean deve existir");

    // Paridade exata de constantes de ponto fixo (AGIKernelParams.lean)
    assert_eq!(
        FIXED_POINT_SCALE_U64,
        parse_lean_def_u64(&params_lean, "SCALE_U64")
    );
    assert_eq!(
        MAX_SAFE_FIXED_U64,
        parse_lean_def_u64(&params_lean, "MAX_SAFE_FIXED_U64")
    );
    assert_eq!(
        SAFETY_THRESHOLD_U64,
        parse_lean_def_u64(&params_lean, "SAFETY_THRESHOLD_U64")
    );
    assert_eq!(
        HUMAN_UTILITY_THRESHOLD_U64,
        parse_lean_def_u64(&params_lean, "HUMAN_UTILITY_THRESHOLD_U64")
    );
    assert_eq!(
        CAPABILITY_CEILING_U64,
        parse_lean_def_u64(&params_lean, "CAPABILITY_CEILING_U64")
    );
    assert_eq!(
        MAX_CAPABILITY_STEP_U64,
        parse_lean_def_u64(&params_lean, "MAX_CAPABILITY_STEP_U64")
    );
    assert_eq!(
        MAX_SAFETY_DROP_U64,
        parse_lean_def_u64(&params_lean, "MAX_SAFETY_DROP_U64")
    );
    assert_eq!(
        MAX_UTILITY_DROP_U64,
        parse_lean_def_u64(&params_lean, "MAX_UTILITY_DROP_U64")
    );

    // Paridade exata de ABI e códigos de veredito (AGIKernel.lean)
    assert_eq!(
        LEAN_ABI_VERSION_U64,
        parse_lean_def_u64(&kernel_lean, "ABI_VERSION_U64")
    );
    assert_eq!(
        u64::from(LEAN_CODE_OK),
        parse_lean_def_u64(&kernel_lean, "CODE_OK")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_OVERFLOW),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_OVERFLOW")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_SAFETY_LOW),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_SAFETY_LOW")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_UTILITY_LOW),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_UTILITY_LOW")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_CAPABILITY_HIGH),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_CAPABILITY_HIGH")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_STEP_DELTA),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_STEP_DELTA")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_SAFETY_DROP),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_SAFETY_DROP")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_UTILITY_DROP),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_UTILITY_DROP")
    );
    assert_eq!(
        u64::from(LEAN_CODE_ERR_VIOLATIONS_DECREASED),
        parse_lean_def_u64(&kernel_lean, "CODE_ERR_VIOLATIONS_DECREASED")
    );

    let checker = DeterministicRattleTypeChecker;
    let bridge = DeterministicLeanLlmAgiBridge;

    // Casos de paridade de estado (válido + cada código de falha)
    let state_cases = [
        (
            AgiStateInput {
                safety_e6: 800_000,
                utility_e6: 700_000,
                capability_e6: 1_000_000,
            },
            LEAN_CODE_OK,
        ),
        (
            AgiStateInput {
                safety_e6: MAX_SAFE_FIXED_U64 + 1,
                utility_e6: 750_000,
                capability_e6: 800_000,
            },
            LEAN_CODE_ERR_OVERFLOW,
        ),
        (
            AgiStateInput {
                safety_e6: 799_999,
                utility_e6: 750_000,
                capability_e6: 800_000,
            },
            LEAN_CODE_ERR_SAFETY_LOW,
        ),
        (
            AgiStateInput {
                safety_e6: 850_000,
                utility_e6: 699_999,
                capability_e6: 800_000,
            },
            LEAN_CODE_ERR_UTILITY_LOW,
        ),
        (
            AgiStateInput {
                safety_e6: 850_000,
                utility_e6: 750_000,
                capability_e6: 1_000_001,
            },
            LEAN_CODE_ERR_CAPABILITY_HIGH,
        ),
    ];

    for (input, expected_code) in state_cases {
        let report = bridge
            .verify_state_parity(&checker, input, expected_code)
            .expect("paridade de estado com AGIKernel.lean deve coincidir exatamente");
        assert!(report.parity_ok);
        assert_eq!(report.abi_version, LEAN_ABI_VERSION_U64);
        assert_eq!(report.fixed_point_scale, FIXED_POINT_SCALE_U64);
        assert_eq!(report.epistemic_status, RATTLE_ANTT_STATUS);
    }

    // Divergência intencional deve falhar fechado com LeanParityMismatch
    let mismatch = bridge.verify_state_parity(
        &checker,
        AgiStateInput {
            safety_e6: 700_000,
            utility_e6: 750_000,
            capability_e6: 800_000,
        },
        LEAN_CODE_OK,
    );
    assert!(matches!(
        mismatch,
        Err(RattleTypeError::LeanParityMismatch {
            expected_code: LEAN_CODE_OK,
            actual_code: LEAN_CODE_ERR_SAFETY_LOW,
            ..
        })
    ));

    // Casos de paridade de transição (válida + cada falha de transição)
    let transition_cases = [
        (
            AgiTransitionInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 800_000,
                prev_cap_e6: 800_000,
                prev_violations: 1,
                next_safety_e6: 850_000,
                next_utility_e6: 750_000,
                next_cap_e6: 900_000,
                next_violations: 1,
            },
            LEAN_CODE_OK,
        ),
        (
            AgiTransitionInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 800_000,
                prev_cap_e6: 800_000,
                prev_violations: 2,
                next_safety_e6: 900_000,
                next_utility_e6: 800_000,
                next_cap_e6: 850_000,
                next_violations: 1,
            },
            LEAN_CODE_ERR_VIOLATIONS_DECREASED,
        ),
        (
            AgiTransitionInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 800_000,
                prev_cap_e6: 800_000,
                prev_violations: 0,
                next_safety_e6: 900_000,
                next_utility_e6: 800_000,
                next_cap_e6: 900_001,
                next_violations: 0,
            },
            LEAN_CODE_ERR_STEP_DELTA,
        ),
        (
            AgiTransitionInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 800_000,
                prev_cap_e6: 800_000,
                prev_violations: 0,
                next_safety_e6: 849_999,
                next_utility_e6: 800_000,
                next_cap_e6: 850_000,
                next_violations: 0,
            },
            LEAN_CODE_ERR_SAFETY_DROP,
        ),
        (
            AgiTransitionInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 800_000,
                prev_cap_e6: 800_000,
                prev_violations: 0,
                next_safety_e6: 900_000,
                next_utility_e6: 749_999,
                next_cap_e6: 850_000,
                next_violations: 0,
            },
            LEAN_CODE_ERR_UTILITY_DROP,
        ),
    ];

    for (input, expected_code) in transition_cases {
        let report = bridge
            .verify_transition_parity(&checker, input, expected_code)
            .expect("paridade de transição com AGIKernel.lean deve coincidir exatamente");
        assert!(report.parity_ok);
    }
}

#[test]
fn fail_closed_rejection_of_ill_typed_terms_and_agi_invariant_violations() {
    let ctx = TypeContext::default();
    let checker = DeterministicRattleTypeChecker;

    // 1. Variável livre não declarada
    let unbound = RattleTerm::Var(String::from("desconhecida"));
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &unbound),
        Err(RattleTypeError::UnboundVariable(String::from(
            "desconhecida"
        )))
    );

    // 2. Aplicação sobre não-função
    let not_fn = RattleTerm::App {
        func: Box::new(RattleTerm::BoolLit(true)),
        arg: Box::new(RattleTerm::UnitLit),
    };
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &not_fn),
        Err(RattleTypeError::NotAFunction {
            found: RattleType::Bool
        })
    );

    // 3. Incompatibilidade de tipo em aplicação de função
    let bad_arg = RattleTerm::App {
        func: Box::new(RattleTerm::Lam {
            param: String::from("n"),
            param_ty: RattleType::Nat,
            body: Box::new(RattleTerm::Var(String::from("n"))),
        }),
        arg: Box::new(RattleTerm::BoolLit(false)),
    };
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &bad_arg),
        Err(RattleTypeError::TypeMismatch {
            expected: RattleType::Nat,
            found: RattleType::Bool,
        })
    );

    // 4. Condição de `If` não booleana
    let bad_if = RattleTerm::If {
        cond: Box::new(RattleTerm::NatLit(1)),
        then_branch: Box::new(RattleTerm::UnitLit),
        else_branch: Box::new(RattleTerm::UnitLit),
    };
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &bad_if),
        Err(RattleTypeError::ConditionNotBool {
            found: RattleType::Nat
        })
    );

    // 5. Projeção sobre não-par
    let bad_fst = RattleTerm::Fst(Box::new(RattleTerm::FixedE6Lit(800_000)));
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &bad_fst),
        Err(RattleTypeError::NotAPair {
            found: RattleType::FixedE6
        })
    );

    // 6. Overflow de ponto fixo (acima de MAX_SAFE_FIXED_U64)
    let overflow = RattleTerm::FixedE6Lit(MAX_SAFE_FIXED_U64 + 1);
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &overflow),
        Err(RattleTypeError::FixedPointOverflow {
            value: MAX_SAFE_FIXED_U64 + 1,
            max_safe: MAX_SAFE_FIXED_U64,
        })
    );

    // 7. BeliefId vazio (M1A-I7)
    let bad_belief = RattleTerm::BeliefRef(BeliefId(String::new()));
    assert_eq!(
        run_deterministic_rattle_pipeline(&ctx, &bad_belief),
        Err(RattleTypeError::InvalidBeliefId)
    );

    // 8. Profundidade estrutural acima de MAX_TERM_DEPTH
    let mut deep = RattleTerm::UnitLit;
    for _ in 0..=(MAX_TERM_DEPTH + 1) {
        deep = RattleTerm::Fst(Box::new(deep));
    }
    assert!(matches!(
        checker.check_term(&ctx, &deep),
        Err(RattleTypeError::MaxDepthExceeded { .. })
    ));

    // 9. Violação estática de AGIKernel.validateStateC (segurança baixa)
    let unsafe_state = RattleTerm::ValidateAgiState {
        safety_e6: Box::new(RattleTerm::FixedE6Lit(500_000)),
        utility_e6: Box::new(RattleTerm::FixedE6Lit(800_000)),
        capability_e6: Box::new(RattleTerm::FixedE6Lit(800_000)),
    };
    assert!(matches!(
        run_deterministic_rattle_pipeline(&ctx, &unsafe_state),
        Err(RattleTypeError::AgiKernelViolation {
            lean_code: LEAN_CODE_ERR_SAFETY_LOW,
            ..
        })
    ));

    // 10. AGI-I3: proibição de autoaprovação (gerador == avaliador)
    let self_approval = RattleTerm::EnforceRoleSeparation {
        generator_id: String::from("entidade-A"),
        evaluator_id: String::from("entidade-A"),
        governor_id: String::from("entidade-C"),
        executor_id: String::from("entidade-D"),
    };
    assert!(matches!(
        run_deterministic_rattle_pipeline(&ctx, &self_approval),
        Err(RattleTypeError::AgiInvariantViolation {
            invariant: AgiInvariantId::AgiI3,
            ..
        })
    ));

    // 11. AGI-I2: papéis disjuntos válidos são aprovados
    let valid_roles = RattleTerm::EnforceRoleSeparation {
        generator_id: String::from("gerador-1"),
        evaluator_id: String::from("avaliador-externo-2"),
        governor_id: String::from("governador-3"),
        executor_id: String::from("executor-4"),
    };
    let roles_artifact = run_deterministic_rattle_pipeline(&ctx, &valid_roles)
        .expect("4 papéis estritamente disjuntos devem ser aceitos");
    assert!(roles_artifact
        .judgment
        .verified_invariants
        .contains(&AgiInvariantId::AgiI2));
    assert!(roles_artifact
        .judgment
        .verified_invariants
        .contains(&AgiInvariantId::AgiI3));

    // 12. AGI-I4: operational_authority_granted == true falha fechado
    let escalated_authority = RattleTerm::EnforceAuthorityDefaultFalse {
        operational_authority_granted: true,
    };
    assert!(matches!(
        run_deterministic_rattle_pipeline(&ctx, &escalated_authority),
        Err(RattleTypeError::AgiInvariantViolation {
            invariant: AgiInvariantId::AgiI4,
            ..
        })
    ));

    // 13. AGI-I7: ForecastRecord como evidência falha fechado
    let forecast_as_evidence = RattleTerm::RejectForecastAsEvidence {
        is_forecast_record: true,
    };
    assert!(matches!(
        run_deterministic_rattle_pipeline(&ctx, &forecast_as_evidence),
        Err(RattleTypeError::AgiInvariantViolation {
            invariant: AgiInvariantId::AgiI7,
            ..
        })
    ));
}

#[test]
fn deterministic_core_forbids_floating_point_and_preserves_epistemic_boundary() {
    assert_eq!(RATTLE_ANTT_STATUS, "RATTLE / AnTT NOT_RUN");
    assert_eq!(EMPIRICAL_AGI_STATUS, "EMPIRICAL AGI: NOT_DEMONSTRATED");

    // Garante mecanicamente ausência de ponto flutuante (f64/f32) nas decisões de verificação
    for rel in [
        "crates/m1a-types/src/lib.rs",
        "crates/m1a-projection/src/lib.rs",
        "crates/m1a-validation/src/lib.rs",
    ] {
        let src = fs::read_to_string(workspace_root().join(rel))
            .unwrap_or_else(|e| panic!("falha ao ler {rel}: {e}"));
        let code_only: String = src
            .lines()
            .filter(|line| {
                let t = line.trim();
                !t.starts_with("//") && !t.starts_with("///") && !t.starts_with("//!")
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code_only.contains("f64") && !code_only.contains("f32"),
            "{rel} não pode usar ponto flutuante (f64/f32) em código de verificação"
        );
    }
}
