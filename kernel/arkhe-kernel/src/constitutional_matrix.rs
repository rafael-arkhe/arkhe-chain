//! Matriz declarativa de aplicação constitucional para os 18 invariantes `INV-ARKHE-01`..`INV-ARKHE-18`.
//!
//! Vincula cada invariante do manifesto constitucional (`formal/constitutional_invariants.json`)
//! a um verificador determinístico explícito (`RustNative`, `WasmVerifier` ou `Lean4Bridge`),
//! exigindo 100% de cobertura fail-closed na inicialização do `ContainmentGate` e emitindo
//! recibos estruturados auditáveis com versão/hash do manifesto e vereditos discretos.

use crate::agi_gate::AgiGateExecutionRecord;
use arkhe_agi_lean_bridge::AgiVerdictCode;
use arkhe_core::{
    enforcement::{ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalVerdict},
    ArkheInvariant, Digest32, VerificationOutcome, CONSTITUTIONAL_MANIFEST_SHA256,
    CONSTITUTIONAL_MANIFEST_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Motor determinístico vinculado à aplicação de um invariante constitucional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierEngine {
    /// Verificador nativo em Rust no kernel ou em camada de governança/capacidade.
    RustNative { verifier_id: &'static str },
    /// Verificador determinístico WASM sandboxed em `wasm_verifier.rs`.
    WasmVerifier { export_symbol: &'static str },
    /// Códigos de veredito formais da ponte Lean 4 (`arkhe-agi-lean-bridge`).
    Lean4Bridge {
        verdict_codes: &'static [AgiVerdictCode],
    },
}

impl VerifierEngine {
    /// Descrição canônica auditável do motor vinculado.
    #[must_use]
    pub fn descriptor(&self) -> String {
        match self {
            Self::RustNative { verifier_id } => format!("rust_native:{verifier_id}"),
            Self::WasmVerifier { export_symbol } => format!("wasm_verifier:{export_symbol}"),
            Self::Lean4Bridge { verdict_codes } => {
                let codes: Vec<String> = verdict_codes.iter().map(|c| c.to_string()).collect();
                format!("lean4_bridge:{}", codes.join(","))
            }
        }
    }
}

/// Vínculo declarativo entre um invariante constitucional e seu verificador fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantBinding {
    pub invariant: ArkheInvariant,
    pub engine: VerifierEngine,
    pub fail_closed: bool,
}

/// Erro fail-closed retornado quando a matriz de aplicação não cobre 100% dos 18 invariantes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatrixCompletenessError {
    /// Um ou mais invariantes do manifesto não possuem verificador vinculado.
    UncoveredInvariants { missing: Vec<ArkheInvariant> },
    /// Um ou mais vínculos não garantem semântica fail-closed.
    NonFailClosedBindings { invariants: Vec<ArkheInvariant> },
    /// Versão ou hash do manifesto constitucional divergente ou inválido.
    InvalidManifestMetadata(String),
}

impl fmt::Display for MatrixCompletenessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UncoveredInvariants { missing } => {
                let ids: Vec<&str> = missing.iter().map(|i| i.id()).collect();
                write!(
                    f,
                    "cobertura constitucional incompleta ({}/18): invariantes sem verificador vinculado: {}",
                    ArkheInvariant::ALL.len().saturating_sub(missing.len()),
                    ids.join(", ")
                )
            }
            Self::NonFailClosedBindings { invariants } => {
                let ids: Vec<&str> = invariants.iter().map(|i| i.id()).collect();
                write!(
                    f,
                    "vínculos constitucionais sem semântica fail-closed: {}",
                    ids.join(", ")
                )
            }
            Self::InvalidManifestMetadata(msg) => {
                write!(f, "metadados do manifesto constitucional inválidos: {msg}")
            }
        }
    }
}

impl std::error::Error for MatrixCompletenessError {}

/// Registro discreto de avaliação de um invariante em um recibo de autorização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantEvaluationRecord {
    pub invariant: ArkheInvariant,
    pub invariant_id: String,
    pub engine: String,
    pub outcome: VerificationOutcome,
}

/// Recibo estruturado de autorização emitido pelo `ContainmentGate`.
///
/// Vincula a versão e o hash SHA-256 canônicos do manifesto constitucional ao
/// `authorization_ref` e aos vereditos discretos dos 18 invariantes `INV-ARKHE-01`..`INV-ARKHE-18`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionalAuthorizationReceipt {
    pub manifest_version: String,
    pub manifest_sha256: String,
    pub authorization_ref: Digest32,
    pub evaluations: Vec<InvariantEvaluationRecord>,
}

impl ConstitutionalAuthorizationReceipt {
    /// Retorna os identificadores `INV-ARKHE-XX` avaliados neste recibo.
    #[must_use]
    pub fn evaluated_ids(&self) -> Vec<&str> {
        self.evaluations
            .iter()
            .map(|e| e.invariant_id.as_str())
            .collect()
    }

    /// Retorna `true` somente se todos os 18 invariantes foram avaliados com `VerificationOutcome::Pass`.
    #[must_use]
    pub fn is_complete_pass(&self) -> bool {
        self.evaluations.len() == ArkheInvariant::ALL.len()
            && self
                .evaluations
                .iter()
                .all(|e| e.outcome == VerificationOutcome::Pass)
    }
}

/// Matriz declarativa de aplicação constitucional usada pelo `ContainmentGate`.
#[derive(Debug, Clone)]
pub struct ConstitutionalEnforcementMatrix {
    manifest_version: &'static str,
    manifest_sha256: &'static str,
    bindings: BTreeMap<ArkheInvariant, InvariantBinding>,
}

impl ConstitutionalEnforcementMatrix {
    /// Constrói a matriz canônica completa cobrindo 100% dos 18 invariantes do manifesto.
    #[must_use]
    pub fn canonical() -> Self {
        let mut bindings = BTreeMap::new();
        let canonical_entries = [
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe01,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::deterministic_authority",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe02,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::discrete_outcome_guard",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe03,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::fail_closed_completeness",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe04,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-gate::capability_gate::decide",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe05,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::evidence_proof_separation",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe06,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-core::canonical::akg_cbor_blake3",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe07,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::broker::journal_idempotency",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe08,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::worker_execution_record_binding",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe09,
                engine: VerifierEngine::WasmVerifier {
                    export_symbol: "arkhe_verify_invariants.wasm::sha256_pin",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe10,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::temporal_freshness",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe11,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-kernel::containment_gate::epistemic_economic_isolation",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe12,
                engine: VerifierEngine::RustNative {
                    verifier_id: "arkhe-governance::policy_resolver::compensation_independence",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe13,
                engine: VerifierEngine::Lean4Bridge {
                    verdict_codes: &[AgiVerdictCode::ViolationsDecreased],
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe14,
                engine: VerifierEngine::WasmVerifier {
                    export_symbol: "arkhe_agi_validate_rsi_step_delta",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe15,
                engine: VerifierEngine::Lean4Bridge {
                    verdict_codes: &[
                        AgiVerdictCode::SafetyDropExceeded,
                        AgiVerdictCode::UtilityDropExceeded,
                    ],
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe16,
                engine: VerifierEngine::WasmVerifier {
                    export_symbol: "arkhe_agi_validate_state",
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe17,
                engine: VerifierEngine::Lean4Bridge {
                    verdict_codes: &[
                        AgiVerdictCode::PerturbationMargin,
                        AgiVerdictCode::WeightNormExceeded,
                        AgiVerdictCode::EntropyOutOfBounds,
                        AgiVerdictCode::LossDeltaExceeded,
                    ],
                },
                fail_closed: true,
            },
            InvariantBinding {
                invariant: ArkheInvariant::InvArkhe18,
                engine: VerifierEngine::WasmVerifier {
                    export_symbol: "arkhe_agi_validate_contracting_step",
                },
                fail_closed: true,
            },
        ];

        for binding in canonical_entries {
            bindings.insert(binding.invariant, binding);
        }

        Self {
            manifest_version: CONSTITUTIONAL_MANIFEST_VERSION,
            manifest_sha256: CONSTITUTIONAL_MANIFEST_SHA256,
            bindings,
        }
    }

    /// Constrói uma matriz customizada (útil para auditoria e testes fail-closed de cobertura parcial).
    #[must_use]
    pub fn from_bindings(bindings: impl IntoIterator<Item = InvariantBinding>) -> Self {
        let mut map = BTreeMap::new();
        for binding in bindings {
            map.insert(binding.invariant, binding);
        }
        Self {
            manifest_version: CONSTITUTIONAL_MANIFEST_VERSION,
            manifest_sha256: CONSTITUTIONAL_MANIFEST_SHA256,
            bindings: map,
        }
    }

    #[must_use]
    pub fn manifest_version(&self) -> &'static str {
        self.manifest_version
    }

    #[must_use]
    pub fn manifest_sha256(&self) -> &'static str {
        self.manifest_sha256
    }

    #[must_use]
    pub fn binding_for(&self, invariant: ArkheInvariant) -> Option<&InvariantBinding> {
        self.bindings.get(&invariant)
    }

    #[must_use]
    pub fn covered_count(&self) -> usize {
        ArkheInvariant::ALL
            .iter()
            .filter(|inv| self.bindings.contains_key(inv))
            .count()
    }

    /// Exige cobertura de 100% dos 18 invariantes constitucionais com semântica fail-closed.
    pub fn validate_completeness(&self) -> Result<(), MatrixCompletenessError> {
        if self.manifest_version.trim().is_empty()
            || self.manifest_sha256.len() != 64
            || !self
                .manifest_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(MatrixCompletenessError::InvalidManifestMetadata(format!(
                "version='{}', sha256='{}'",
                self.manifest_version, self.manifest_sha256
            )));
        }

        let mut missing = Vec::new();
        let mut non_fail_closed = Vec::new();
        for inv in ArkheInvariant::ALL {
            match self.bindings.get(&inv) {
                None => missing.push(inv),
                Some(binding) if !binding.fail_closed => non_fail_closed.push(inv),
                Some(_) => {}
            }
        }

        if !missing.is_empty() {
            return Err(MatrixCompletenessError::UncoveredInvariants { missing });
        }
        if !non_fail_closed.is_empty() {
            return Err(MatrixCompletenessError::NonFailClosedBindings {
                invariants: non_fail_closed,
            });
        }
        Ok(())
    }

    /// Retorna o descritor `rust_native:` efetivo para verificações executadas apenas
    /// pelo [`ConstitutionalEnforcer`] em Rust.
    fn rust_native_descriptor(binding: &InvariantBinding) -> String {
        match binding.engine {
            VerifierEngine::RustNative { .. } => binding.engine.descriptor(),
            VerifierEngine::WasmVerifier { .. } | VerifierEngine::Lean4Bridge { .. } => {
                format!(
                    "rust_native:arkhe-kernel::constitutional_enforcer::{}",
                    binding.invariant.id()
                )
            }
        }
    }

    /// Executa os verificadores registrados no [`ConstitutionalEnforcer`] para todos os
    /// 18 invariantes vinculados na matriz e constrói um [`ConstitutionalAuthorizationReceipt`]
    /// estritamente a partir dos vereditos discretos reais produzidos pelos verificadores.
    ///
    /// Registra descritores `rust_native:` para verificações executadas somente pelo
    /// [`ConstitutionalEnforcer`], sem reivindicar `wasm_verifier:` ou `lean4_bridge:`
    /// na ausência de um registro explícito de execução do [`AgiGateBinding`].
    ///
    /// Falha fechado se a matriz estiver incompleta, se qualquer invariante não possuir
    /// verificador registrado ou se qualquer verificador retornar `Fail` ou `Inconclusive`.
    pub fn evaluate_and_build_receipt(
        &self,
        enforcer: &ConstitutionalEnforcer,
        ctx: &ConstitutionalContext<'_>,
        authorization_ref: Digest32,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        self.evaluate_and_build_receipt_with_agi_record(enforcer, ctx, authorization_ref, None)
    }

    /// Executa os verificadores registrados no [`ConstitutionalEnforcer`] e constrói o
    /// [`ConstitutionalAuthorizationReceipt`], registrando `wasm_verifier:` ou `lean4_bridge:`
    /// exclusivamente para os invariantes presentes no [`AgiGateExecutionRecord`] efetivamente
    /// executado pelo [`AgiGateBinding`].
    pub fn evaluate_and_build_receipt_with_agi_record(
        &self,
        enforcer: &ConstitutionalEnforcer,
        ctx: &ConstitutionalContext<'_>,
        authorization_ref: Digest32,
        agi_execution: Option<&AgiGateExecutionRecord>,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        self.validate_completeness()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let outcomes = enforcer
            .evaluate_invariants(ArkheInvariant::ALL, ctx)
            .map_err(|verdict| match verdict {
                ConstitutionalVerdict::Denied { reason, .. } => reason,
                ConstitutionalVerdict::Allowed { .. } => {
                    "FAIL_CLOSED: unexpected constitutional verdict".to_string()
                }
            })?;

        self.build_receipt_with_executed_engines(
            authorization_ref,
            &outcomes,
            agi_execution.map(AgiGateExecutionRecord::executed_engines),
        )
    }

    /// Constrói um [`ConstitutionalAuthorizationReceipt`] exigindo 100% de cobertura e
    /// veredito discreto `VerificationOutcome::Pass` para todos os 18 invariantes.
    ///
    /// Sem um mapa explícito de motores executados, registra exclusivamente descritores
    /// `rust_native:` para evitar falsas alegações de execução em `wasm_verifier:` ou
    /// `lean4_bridge:`.
    pub fn build_receipt(
        &self,
        authorization_ref: Digest32,
        outcomes: &BTreeMap<ArkheInvariant, VerificationOutcome>,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        self.build_receipt_with_executed_engines(authorization_ref, outcomes, None)
    }

    /// Constrói um [`ConstitutionalAuthorizationReceipt`] registrando para cada invariante o
    /// descritor do motor efetivamente executado (`executed_engines`) quando fornecido, ou o
    /// descritor `rust_native:` correspondente quando apenas o verificador Rust executou.
    pub fn build_receipt_with_executed_engines(
        &self,
        authorization_ref: Digest32,
        outcomes: &BTreeMap<ArkheInvariant, VerificationOutcome>,
        executed_engines: Option<&BTreeMap<ArkheInvariant, String>>,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        self.validate_completeness()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let mut evaluations = Vec::with_capacity(ArkheInvariant::ALL.len());
        for inv in ArkheInvariant::ALL {
            let binding = self
                .bindings
                .get(&inv)
                .ok_or_else(|| format!("FAIL_CLOSED: invariante sem verificador: {}", inv.id()))?;
            let actual_engine = executed_engines
                .and_then(|engines| engines.get(&inv))
                .filter(|desc| !desc.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| Self::rust_native_descriptor(binding));
            let outcome = outcomes
                .get(&inv)
                .copied()
                .unwrap_or(VerificationOutcome::Inconclusive);
            if outcome != VerificationOutcome::Pass {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} retornou veredito {:?} via {}",
                    inv.id(),
                    outcome,
                    actual_engine
                ));
            }
            evaluations.push(InvariantEvaluationRecord {
                invariant: inv,
                invariant_id: inv.id().to_string(),
                engine: actual_engine,
                outcome,
            });
        }

        Ok(ConstitutionalAuthorizationReceipt {
            manifest_version: self.manifest_version.to_string(),
            manifest_sha256: self.manifest_sha256.to_string(),
            authorization_ref,
            evaluations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matrix_covers_all_18_invariants_fail_closed() {
        let matrix = ConstitutionalEnforcementMatrix::canonical();
        assert_eq!(matrix.covered_count(), 18);
        assert!(matrix.validate_completeness().is_ok());

        for inv in ArkheInvariant::ALL {
            let binding = matrix
                .binding_for(inv)
                .expect("every invariant must be bound");
            assert!(binding.fail_closed);
            assert!(!binding.engine.descriptor().is_empty());
        }
    }

    #[test]
    fn incomplete_matrix_fails_closed() {
        let partial = ConstitutionalEnforcementMatrix::from_bindings([InvariantBinding {
            invariant: ArkheInvariant::InvArkhe01,
            engine: VerifierEngine::RustNative {
                verifier_id: "test",
            },
            fail_closed: true,
        }]);
        let err = partial
            .validate_completeness()
            .expect_err("partial matrix must fail closed");
        match err {
            MatrixCompletenessError::UncoveredInvariants { missing } => {
                assert_eq!(missing.len(), 17);
                assert!(missing.contains(&ArkheInvariant::InvArkhe18));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn receipt_rejects_any_non_pass_outcome() {
        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let mut outcomes: BTreeMap<ArkheInvariant, VerificationOutcome> = ArkheInvariant::ALL
            .into_iter()
            .map(|inv| (inv, VerificationOutcome::Pass))
            .collect();

        let receipt = matrix
            .build_receipt(Digest32::ZERO, &outcomes)
            .expect("all Pass must build receipt");
        assert_eq!(receipt.manifest_version, CONSTITUTIONAL_MANIFEST_VERSION);
        assert_eq!(receipt.manifest_sha256, CONSTITUTIONAL_MANIFEST_SHA256);
        assert!(receipt.is_complete_pass());
        assert_eq!(receipt.evaluated_ids().len(), 18);

        outcomes.insert(
            ArkheInvariant::InvArkhe16,
            VerificationOutcome::Inconclusive,
        );
        let err = matrix
            .build_receipt(Digest32::ZERO, &outcomes)
            .expect_err("Inconclusive outcome must be rejected");
        assert!(err.contains("INV-ARKHE-16"));
    }

    #[test]
    fn evaluate_and_build_receipt_fails_closed_on_default_signals_and_empty_enforcer() {
        use crate::constitutional::default_constitutional_enforcer;
        use arkhe_core::{
            enforcement::{ConstitutionalContext, ConstitutionalSignals, OperationClass},
            work::{RequestIdentity, WorkIntent, WorkIntentType},
        };

        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let intent = WorkIntent {
            requested_by: "tester".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"TEST:MATRIX:TARGET", b"t1"),
            parameters_digest: Digest32::blake3(b"TEST:MATRIX:PARAMS", b"p1"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-matrix-1"),
            claimed_created_at: 100,
        };
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::ReadOnly,
            intent: &intent,
            worker_record: None,
            policy_id: "pol-1",
            policy_digest: Digest32::blake3(b"TEST:MATRIX:POL", b"pol-1"),
            evidence_admitted: false,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(100),
            signals: ConstitutionalSignals::default(),
        };

        let enforcer = default_constitutional_enforcer();
        let err = matrix
            .evaluate_and_build_receipt(&enforcer, &ctx, Digest32::ZERO)
            .expect_err("default signals must fail closed");
        assert!(err.contains("INV-ARKHE-01"), "unexpected error: {err}");

        let empty = ConstitutionalEnforcer::new();
        let err_empty = matrix
            .evaluate_and_build_receipt(&empty, &ctx, Digest32::ZERO)
            .expect_err("empty enforcer must fail closed");
        assert!(
            err_empty.contains("INV-ARKHE-03"),
            "unexpected error: {err_empty}"
        );
    }

    #[test]
    fn receipts_never_claim_unexecuted_wasm_or_lean4_engines() {
        use crate::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};
        use crate::constitutional::default_constitutional_enforcer;
        use arkhe_agi_lean_bridge::{AgiStateMetrics, AgiTransitionMetrics};
        use arkhe_core::{
            enforcement::{
                AuthorityOrigin, ConstitutionalContext, ConstitutionalSignals, EpistemicClass,
                OperationClass,
            },
            work::{RequestIdentity, WorkIntent, WorkIntentType},
        };

        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let outcomes: BTreeMap<ArkheInvariant, VerificationOutcome> = ArkheInvariant::ALL
            .into_iter()
            .map(|inv| (inv, VerificationOutcome::Pass))
            .collect();

        // 1. build_receipt sem registro explícito de execução nunca carimba wasm_verifier: ou lean4_bridge:.
        let rust_only_receipt = matrix
            .build_receipt(Digest32::ZERO, &outcomes)
            .expect("all Pass outcomes must build receipt");
        for record in &rust_only_receipt.evaluations {
            assert!(
                record.engine.starts_with("rust_native:"),
                "build_receipt sem motor externo deve registrar rust_native:, obtido {} para {}",
                record.engine,
                record.invariant_id
            );
            assert!(!record.engine.starts_with("wasm_verifier:"));
            assert!(!record.engine.starts_with("lean4_bridge:"));
        }

        // 2. evaluate_and_build_receipt executando somente ConstitutionalEnforcer registra apenas rust_native:.
        let intent = WorkIntent {
            requested_by: "tester".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"TEST:MATRIX:TARGET", b"t2"),
            parameters_digest: Digest32::blake3(b"TEST:MATRIX:PARAMS", b"p2"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-matrix-truthful"),
            claimed_created_at: 100,
        };
        let verified_signals = ConstitutionalSignals {
            authority_origin: AuthorityOrigin::DeterministicKernel,
            discrete_outcomes_only: true,
            epistemic_class: EpistemicClass::VerifiedProof,
            canonical_hashing_valid: true,
            replay_detected: false,
            worker_self_check_passed: true,
            package_hash_verified: true,
            evidence_expired: false,
            epistemic_verified: true,
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
            evidence_context_sufficient: true,
            independent_verification_present: true,
            guardrail_weakening_detected: false,
            confidence_override_requested: false,
            within_constitutional_envelope: true,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        };
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::ReadOnly,
            intent: &intent,
            worker_record: None,
            policy_id: "pol-1",
            policy_digest: Digest32::blake3(b"TEST:MATRIX:POL", b"pol-1"),
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(100),
            signals: verified_signals,
        };
        let enforcer = default_constitutional_enforcer();
        let enforcer_receipt = matrix
            .evaluate_and_build_receipt(&enforcer, &ctx, Digest32::ZERO)
            .expect("verified signals must build receipt");
        for record in &enforcer_receipt.evaluations {
            assert!(
                record.engine.starts_with("rust_native:"),
                "evaluate_and_build_receipt sem AgiGateExecutionRecord deve registrar rust_native:, obtido {} para {}",
                record.engine,
                record.invariant_id
            );
        }

        // 3. Com AgiGateExecutionRecord do backend WASM (sem perturbed/rsi_step_delta),
        //    somente os invariantes realmente verificados pelo WASM recebem wasm_verifier: e nenhum recebe lean4_bridge:.
        let agi_binding = AgiGateBinding::embedded_wasm();
        let metrics = AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 750_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 800_000,
                },
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        };
        let exec_record = agi_binding
            .check_with_record(&metrics)
            .expect("embedded wasm must pass valid metrics");
        let enforcer2 = default_constitutional_enforcer();
        let wasm_receipt = matrix
            .evaluate_and_build_receipt_with_agi_record(
                &enforcer2,
                &ctx,
                Digest32::ZERO,
                Some(&exec_record),
            )
            .expect("receipt with wasm execution record must succeed");
        for record in &wasm_receipt.evaluations {
            assert!(
                !record.engine.starts_with("lean4_bridge:"),
                "backend WASM nunca pode registrar lean4_bridge:, obtido {} para {}",
                record.engine,
                record.invariant_id
            );
            match record.invariant {
                ArkheInvariant::InvArkhe09
                | ArkheInvariant::InvArkhe13
                | ArkheInvariant::InvArkhe15
                | ArkheInvariant::InvArkhe16
                | ArkheInvariant::InvArkhe18 => {
                    assert!(
                        record.engine.starts_with("wasm_verifier:"),
                        "invariante {} verificado por WASM deve registrar wasm_verifier:, obtido {}",
                        record.invariant_id,
                        record.engine
                    );
                }
                _ => {
                    assert!(
                        record.engine.starts_with("rust_native:"),
                        "invariante {} não executado no WASM deve registrar rust_native:, obtido {}",
                        record.invariant_id,
                        record.engine
                    );
                }
            }
        }
    }
}
