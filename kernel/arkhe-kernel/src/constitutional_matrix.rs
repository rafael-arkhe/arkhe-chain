//! Matriz declarativa de aplicação constitucional para os 18 invariantes `INV-ARKHE-01`..`INV-ARKHE-18`.
//!
//! Vincula cada invariante do manifesto constitucional (`formal/constitutional_invariants.json`)
//! a um verificador determinístico explícito (`RustNative`, `WasmVerifier` ou `Lean4Bridge`),
//! exigindo 100% de cobertura fail-closed na inicialização do `ContainmentGate` e emitindo
//! recibos estruturados auditáveis com versão/hash do manifesto e vereditos discretos.

use crate::agi_gate::{
    AgiAuthorizationMetrics, AgiGateBackendKind, AgiGateBinding, AgiGateError, FIXED_POINT_SCALE,
};
use crate::wasm_verifier::{AgiInvariantCheck, WasmInvariantVerifier, PINNED_WASM_SHA256};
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
    /// Resumo SHA-256 verificado do artefato WASM ou Lean 4 efetivamente executado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub outcome: VerificationOutcome,
}

/// Registro verificado de execução real de um motor para um invariante constitucional.
///
/// Transporta o descritor exato do motor executado, o resumo SHA-256 do artefato formal
/// (obrigatório para `wasm_verifier:` e `lean4_bridge:`) e o veredito discreto produzido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInvariantExecution {
    pub engine: String,
    pub artifact_sha256: Option<String>,
    pub outcome: VerificationOutcome,
}

/// Contexto de execução dos motores vinculados pela [`ConstitutionalEnforcementMatrix`].
pub struct MatrixExecutionContext<'a> {
    pub enforcer: &'a ConstitutionalEnforcer,
    pub constitutional_ctx: &'a ConstitutionalContext<'a>,
    pub wasm_verifier: Option<&'a WasmInvariantVerifier>,
    pub agi_gate: Option<&'a AgiGateBinding>,
    pub agi_metrics: Option<&'a AgiAuthorizationMetrics>,
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn agi_gate_result_to_outcome(res: Result<(), AgiGateError>) -> VerificationOutcome {
    match res {
        Ok(()) => VerificationOutcome::Pass,
        Err(AgiGateError::Rejected(_)) => VerificationOutcome::Fail,
        Err(AgiGateError::Unavailable(_)) => VerificationOutcome::Inconclusive,
    }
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

    /// Executa os motores vinculados (`RustNative`, `WasmVerifier` e `Lean4Bridge`) para todos
    /// os 18 invariantes e retorna o mapa de execuções verificadas com o descritor exato do motor
    /// executado e o resumo SHA-256 do artefato formal.
    ///
    /// Nunca rotula `wasm_verifier:` ou `lean4_bridge:` sem execução real durante esta chamada.
    /// Quando um vínculo declara `Lean4Bridge` mas o [`AgiGateBinding`] executa o backend WASM
    /// embarcado, registra o motor WASM efetivamente executado e seu resumo SHA-256.
    pub fn evaluate_executions(
        &self,
        exec_ctx: &MatrixExecutionContext<'_>,
    ) -> Result<BTreeMap<ArkheInvariant, VerifiedInvariantExecution>, String> {
        self.validate_completeness()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let enforcer_outcomes = exec_ctx
            .enforcer
            .evaluate_invariants(ArkheInvariant::ALL, exec_ctx.constitutional_ctx)
            .map_err(|verdict| match verdict {
                ConstitutionalVerdict::Denied { reason, .. } => reason,
                ConstitutionalVerdict::Allowed { .. } => {
                    "FAIL_CLOSED: unexpected constitutional verdict".to_string()
                }
            })?;

        let mut executions = BTreeMap::new();
        for inv in ArkheInvariant::ALL {
            let binding = self
                .bindings
                .get(&inv)
                .ok_or_else(|| format!("FAIL_CLOSED: invariante sem verificador: {}", inv.id()))?;
            let enforcer_outcome = enforcer_outcomes
                .get(&inv)
                .copied()
                .unwrap_or(VerificationOutcome::Inconclusive);
            if enforcer_outcome != VerificationOutcome::Pass {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} retornou veredito {:?} no enforcer constitucional",
                    inv.id(),
                    enforcer_outcome
                ));
            }

            let record = match &binding.engine {
                VerifierEngine::RustNative { verifier_id } => VerifiedInvariantExecution {
                    engine: format!("rust_native:{verifier_id}"),
                    artifact_sha256: None,
                    outcome: enforcer_outcome,
                },
                VerifierEngine::WasmVerifier { export_symbol } => {
                    self.execute_wasm_binding(inv, export_symbol, exec_ctx)?
                }
                VerifierEngine::Lean4Bridge { .. } => {
                    self.execute_lean4_or_wasm_binding(inv, binding, exec_ctx)?
                }
            };

            if record.outcome != VerificationOutcome::Pass {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} retornou veredito {:?} via {}",
                    inv.id(),
                    record.outcome,
                    record.engine
                ));
            }
            executions.insert(inv, record);
        }

        Ok(executions)
    }

    fn execute_wasm_binding(
        &self,
        inv: ArkheInvariant,
        export_symbol: &'static str,
        exec_ctx: &MatrixExecutionContext<'_>,
    ) -> Result<VerifiedInvariantExecution, String> {
        let Some(verifier) = exec_ctx.wasm_verifier else {
            return Err(format!(
                "FAIL_CLOSED: invariante {} exige motor wasm_verifier:{export_symbol}, mas o verificador WASM está indisponível",
                inv.id()
            ));
        };

        match export_symbol {
            "arkhe_verify_invariants.wasm::sha256_pin" => {
                let sha = verifier.artifact_sha256().to_string();
                let pin_ok = sha == PINNED_WASM_SHA256;
                let scale_outcome = match verifier.fixed_point_scale() {
                    Ok(scale) if scale == FIXED_POINT_SCALE && pin_ok => VerificationOutcome::Pass,
                    Ok(_) => VerificationOutcome::Fail,
                    Err(_) => VerificationOutcome::Inconclusive,
                };
                Ok(VerifiedInvariantExecution {
                    engine: format!("wasm_verifier:{export_symbol}"),
                    artifact_sha256: Some(sha),
                    outcome: scale_outcome,
                })
            }
            "arkhe_agi_validate_state" => {
                let Some(metrics) = exec_ctx.agi_metrics else {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} exige métricas AGI para executar wasm_verifier:{export_symbol}",
                        inv.id()
                    ));
                };
                let eval = verifier.verify_agi_check_outcome(&AgiInvariantCheck::State {
                    safety_e6: metrics.transition.next.safety_e6,
                    utility_e6: metrics.transition.next.utility_e6,
                    capability_e6: metrics.transition.next.capability_e6,
                });
                Ok(VerifiedInvariantExecution {
                    engine: format!("wasm_verifier:{export_symbol}"),
                    artifact_sha256: Some(eval.artifact_sha256),
                    outcome: eval.outcome,
                })
            }
            "arkhe_agi_validate_contracting_step" => {
                let Some(metrics) = exec_ctx.agi_metrics else {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} exige métricas AGI para executar wasm_verifier:{export_symbol}",
                        inv.id()
                    ));
                };
                let eval = verifier.verify_agi_check_outcome(&AgiInvariantCheck::ContractingStep {
                    prev_cap_e6: metrics.transition.prev.capability_e6,
                    next_cap_e6: metrics.transition.next.capability_e6,
                });
                Ok(VerifiedInvariantExecution {
                    engine: format!("wasm_verifier:{export_symbol}"),
                    artifact_sha256: Some(eval.artifact_sha256),
                    outcome: eval.outcome,
                })
            }
            "arkhe_agi_validate_rsi_step_delta" => {
                let Some(rsi) = exec_ctx.agi_metrics.and_then(|m| m.rsi_step_delta) else {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} exige métricas rsi_step_delta para executar wasm_verifier:{export_symbol}",
                        inv.id()
                    ));
                };
                let ceiling = arkhe_agi_lean_bridge::LeanPolicyCeiling::default();
                let eval = verifier.verify_agi_check_outcome(&AgiInvariantCheck::RsiStepDelta {
                    weight_norm_e6: rsi.weight_norm_e6,
                    loss_before_e6: rsi.loss_before_e6,
                    loss_after_e6: rsi.loss_after_e6,
                    entropy_e6: rsi.entropy_e6,
                    min_entropy_e6: ceiling.min_entropy_e6,
                    max_entropy_e6: ceiling.max_entropy_e6,
                    max_loss_delta_e6: ceiling.max_loss_delta_e6,
                });
                Ok(VerifiedInvariantExecution {
                    engine: format!("wasm_verifier:{export_symbol}"),
                    artifact_sha256: Some(eval.artifact_sha256),
                    outcome: eval.outcome,
                })
            }
            other => Err(format!(
                "FAIL_CLOSED: símbolo wasm_verifier desconhecido `{other}` para {}",
                inv.id()
            )),
        }
    }

    fn execute_lean4_or_wasm_binding(
        &self,
        inv: ArkheInvariant,
        binding: &InvariantBinding,
        exec_ctx: &MatrixExecutionContext<'_>,
    ) -> Result<VerifiedInvariantExecution, String> {
        let Some(agi_gate) = exec_ctx.agi_gate else {
            return Err(format!(
                "FAIL_CLOSED: invariante {} exige AgiGateBinding para executar {}",
                inv.id(),
                binding.engine.descriptor()
            ));
        };
        let Some(metrics) = exec_ctx.agi_metrics else {
            return Err(format!(
                "FAIL_CLOSED: invariante {} exige métricas AGI para executar {}",
                inv.id(),
                binding.engine.descriptor()
            ));
        };

        let gate = match agi_gate {
            AgiGateBinding::Enforced(g) => g,
            AgiGateBinding::FailedClosed(reason) => {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} bloqueado porque AgiGateBinding falhou fechado: {reason}",
                    inv.id()
                ));
            }
            #[cfg(feature = "test-unbound-agi")]
            AgiGateBinding::Disabled => {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} exige motor formal ativo, mas AgiGateBinding está desabilitado",
                    inv.id()
                ));
            }
        };

        let sha = gate.verified_sha256().to_string();
        let backend_kind = gate.backend_kind();

        match inv {
            ArkheInvariant::InvArkhe13 | ArkheInvariant::InvArkhe15 => {
                let outcome =
                    agi_gate_result_to_outcome(gate.validate_transition(&metrics.transition));
                let engine = match backend_kind {
                    AgiGateBackendKind::Lean4Native => binding.engine.descriptor(),
                    AgiGateBackendKind::Wasm => {
                        "wasm_verifier:arkhe_agi_validate_transition".to_string()
                    }
                };
                Ok(VerifiedInvariantExecution {
                    engine,
                    artifact_sha256: Some(sha),
                    outcome,
                })
            }
            ArkheInvariant::InvArkhe17 => {
                let Some(p) = &metrics.perturbed else {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} exige métricas perturbed para executar {}",
                        inv.id(),
                        binding.engine.descriptor()
                    ));
                };
                let Some(rsi) = &metrics.rsi_step_delta else {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} exige métricas rsi_step_delta para executar {}",
                        inv.id(),
                        binding.engine.descriptor()
                    ));
                };

                let perturbed_outcome =
                    agi_gate_result_to_outcome(gate.validate_perturbed_state(p));
                if perturbed_outcome != VerificationOutcome::Pass {
                    let engine = match backend_kind {
                        AgiGateBackendKind::Lean4Native => binding.engine.descriptor(),
                        AgiGateBackendKind::Wasm => {
                            "wasm_verifier:arkhe_agi_validate_perturbed_state".to_string()
                        }
                    };
                    return Ok(VerifiedInvariantExecution {
                        engine,
                        artifact_sha256: Some(sha),
                        outcome: perturbed_outcome,
                    });
                }

                let rsi_outcome = agi_gate_result_to_outcome(gate.validate_rsi_step_delta(rsi));
                if rsi_outcome != VerificationOutcome::Pass {
                    let engine = match backend_kind {
                        AgiGateBackendKind::Lean4Native => binding.engine.descriptor(),
                        AgiGateBackendKind::Wasm => {
                            "wasm_verifier:arkhe_agi_validate_rsi_step_delta".to_string()
                        }
                    };
                    return Ok(VerifiedInvariantExecution {
                        engine,
                        artifact_sha256: Some(sha),
                        outcome: rsi_outcome,
                    });
                }

                let engine = match backend_kind {
                    AgiGateBackendKind::Lean4Native => binding.engine.descriptor(),
                    AgiGateBackendKind::Wasm => {
                        "wasm_verifier:arkhe_agi_validate_perturbed_state+arkhe_agi_validate_rsi_step_delta"
                            .to_string()
                    }
                };
                Ok(VerifiedInvariantExecution {
                    engine,
                    artifact_sha256: Some(sha),
                    outcome: VerificationOutcome::Pass,
                })
            }
            _ => Err(format!(
                "FAIL_CLOSED: vínculo Lean4Bridge não suportado para {}",
                inv.id()
            )),
        }
    }

    /// Executa os motores vinculados (`RustNative`, `WasmVerifier`, `Lean4Bridge`) para todos os
    /// 18 invariantes e constrói um [`ConstitutionalAuthorizationReceipt`] estritamente a partir
    /// dos registros reais de execução verificada.
    ///
    /// Falha fechado se a matriz estiver incompleta, se qualquer motor obrigatório estiver
    /// indisponível ou se qualquer avaliação retornar `Fail` ou `Inconclusive`.
    pub fn evaluate_and_build_receipt(
        &self,
        exec_ctx: &MatrixExecutionContext<'_>,
        authorization_ref: Digest32,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        let executions = self.evaluate_executions(exec_ctx)?;
        self.build_receipt(authorization_ref, &executions)
    }

    /// Constrói um [`ConstitutionalAuthorizationReceipt`] a partir de registros reais de execução
    /// ([`VerifiedInvariantExecution`]), exigindo 100% de cobertura, veredito `Pass`, descritor de
    /// motor não vazio e resumo SHA-256 válido para qualquer reivindicação `wasm_verifier:` ou
    /// `lean4_bridge:`.
    pub fn build_receipt(
        &self,
        authorization_ref: Digest32,
        executions: &BTreeMap<ArkheInvariant, VerifiedInvariantExecution>,
    ) -> Result<ConstitutionalAuthorizationReceipt, String> {
        self.validate_completeness()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let mut evaluations = Vec::with_capacity(ArkheInvariant::ALL.len());
        for inv in ArkheInvariant::ALL {
            let _binding = self
                .bindings
                .get(&inv)
                .ok_or_else(|| format!("FAIL_CLOSED: invariante sem verificador: {}", inv.id()))?;
            let Some(exec) = executions.get(&inv) else {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} ausente nos registros de execução verificada (Inconclusive)",
                    inv.id()
                ));
            };
            if exec.outcome != VerificationOutcome::Pass {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} retornou veredito {:?} via {}",
                    inv.id(),
                    exec.outcome,
                    exec.engine
                ));
            }
            if exec.engine.trim().is_empty() {
                return Err(format!(
                    "FAIL_CLOSED: invariante {} sem descritor de motor executado",
                    inv.id()
                ));
            }
            let requires_artifact_digest = exec.engine.starts_with("wasm_verifier:")
                || exec.engine.starts_with("lean4_bridge:");
            if requires_artifact_digest {
                let valid_sha = exec
                    .artifact_sha256
                    .as_deref()
                    .is_some_and(is_valid_sha256_hex);
                if !valid_sha {
                    return Err(format!(
                        "FAIL_CLOSED: invariante {} declarou {} sem resumo SHA-256 válido do artefato executado",
                        inv.id(),
                        exec.engine
                    ));
                }
            }
            evaluations.push(InvariantEvaluationRecord {
                invariant: inv,
                invariant_id: inv.id().to_string(),
                engine: exec.engine.clone(),
                artifact_sha256: exec.artifact_sha256.clone(),
                outcome: exec.outcome,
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
    fn receipt_rejects_any_non_pass_outcome_and_unverified_formal_claims() {
        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let mut executions: BTreeMap<ArkheInvariant, VerifiedInvariantExecution> =
            ArkheInvariant::ALL
                .into_iter()
                .map(|inv| {
                    (
                        inv,
                        VerifiedInvariantExecution {
                            engine: "rust_native:test_verifier".to_string(),
                            artifact_sha256: None,
                            outcome: VerificationOutcome::Pass,
                        },
                    )
                })
                .collect();

        let receipt = matrix
            .build_receipt(Digest32::ZERO, &executions)
            .expect("all Pass verified executions must build receipt");
        assert_eq!(receipt.manifest_version, CONSTITUTIONAL_MANIFEST_VERSION);
        assert_eq!(receipt.manifest_sha256, CONSTITUTIONAL_MANIFEST_SHA256);
        assert!(receipt.is_complete_pass());
        assert_eq!(receipt.evaluated_ids().len(), 18);
        assert!(receipt
            .evaluations
            .iter()
            .all(|e| e.engine == "rust_native:test_verifier"));

        // Claiming wasm_verifier: or lean4_bridge: without a valid 64-hex SHA-256 digest fails closed.
        executions.insert(
            ArkheInvariant::InvArkhe16,
            VerifiedInvariantExecution {
                engine: "wasm_verifier:arkhe_agi_validate_state".to_string(),
                artifact_sha256: None,
                outcome: VerificationOutcome::Pass,
            },
        );
        let err_missing_sha = matrix
            .build_receipt(Digest32::ZERO, &executions)
            .expect_err("wasm_verifier claim without SHA-256 digest must fail closed");
        assert!(err_missing_sha.contains("INV-ARKHE-16"));

        executions.insert(
            ArkheInvariant::InvArkhe16,
            VerifiedInvariantExecution {
                engine: "rust_native:test_verifier".to_string(),
                artifact_sha256: None,
                outcome: VerificationOutcome::Inconclusive,
            },
        );
        let err = matrix
            .build_receipt(Digest32::ZERO, &executions)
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
        let exec_ctx = MatrixExecutionContext {
            enforcer: &enforcer,
            constitutional_ctx: &ctx,
            wasm_verifier: None,
            agi_gate: None,
            agi_metrics: None,
        };
        let err = matrix
            .evaluate_and_build_receipt(&exec_ctx, Digest32::ZERO)
            .expect_err("default signals must fail closed");
        assert!(err.contains("INV-ARKHE-01"), "unexpected error: {err}");

        let empty = ConstitutionalEnforcer::new();
        let empty_ctx = MatrixExecutionContext {
            enforcer: &empty,
            constitutional_ctx: &ctx,
            wasm_verifier: None,
            agi_gate: None,
            agi_metrics: None,
        };
        let err_empty = matrix
            .evaluate_and_build_receipt(&empty_ctx, Digest32::ZERO)
            .expect_err("empty enforcer must fail closed");
        assert!(
            err_empty.contains("INV-ARKHE-03"),
            "unexpected error: {err_empty}"
        );
    }

    #[test]
    fn evaluate_and_build_receipt_records_executed_wasm_backend_and_never_false_lean4() {
        use crate::agi_gate::{AgiStateMetrics, AgiTransitionMetrics};
        use crate::constitutional::default_constitutional_enforcer;
        use arkhe_core::{
            enforcement::{
                AuthorityOrigin, ConstitutionalContext, ConstitutionalSignals, EpistemicClass,
                OperationClass,
            },
            work::{RequestIdentity, WorkIntent, WorkIntentType},
        };

        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let wasm = WasmInvariantVerifier::embedded().expect("embedded wasm");
        let agi_gate = AgiGateBinding::embedded_wasm();
        let next = AgiStateMetrics {
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 920_000,
        };
        let metrics = AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 840_000,
                },
                prev_violations: 0,
                next,
                next_violations: 0,
            },
            perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
                state: next,
                radius_e6: 50_000,
            }),
            rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
                weight_norm_e6: 100_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
            }),
        };
        let intent = WorkIntent {
            requested_by: "tester".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"TEST:MATRIX:TARGET", b"t2"),
            parameters_digest: Digest32::blake3(b"TEST:MATRIX:PARAMS", b"p2"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-matrix-2"),
            claimed_created_at: 100,
        };
        let signals = ConstitutionalSignals {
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
            signals,
        };

        let enforcer = default_constitutional_enforcer();
        let exec_ctx = MatrixExecutionContext {
            enforcer: &enforcer,
            constitutional_ctx: &ctx,
            wasm_verifier: Some(&wasm),
            agi_gate: Some(&agi_gate),
            agi_metrics: Some(&metrics),
        };
        let receipt = matrix
            .evaluate_and_build_receipt(&exec_ctx, Digest32::ZERO)
            .expect("valid execution with embedded WASM must produce receipt");

        assert!(receipt.is_complete_pass());
        for eval in &receipt.evaluations {
            assert!(
                !eval.engine.starts_with("lean4_bridge:"),
                "embedded WASM backend must never stamp lean4_bridge: (got {} for {})",
                eval.engine,
                eval.invariant_id
            );
            if eval.engine.starts_with("wasm_verifier:") {
                assert_eq!(
                    eval.artifact_sha256.as_deref(),
                    Some(PINNED_WASM_SHA256),
                    "wasm_verifier execution must carry pinned SHA-256 digest for {}",
                    eval.invariant_id
                );
            }
        }
        // InvArkhe14 deve executar wasm_verifier:arkhe_agi_validate_rsi_step_delta (nunca fallback rust_native).
        let inv14 = receipt
            .evaluations
            .iter()
            .find(|e| e.invariant == ArkheInvariant::InvArkhe14)
            .unwrap();
        assert_eq!(
            inv14.engine,
            "wasm_verifier:arkhe_agi_validate_rsi_step_delta"
        );
        assert_eq!(inv14.artifact_sha256.as_deref(), Some(PINNED_WASM_SHA256));
        // InvArkhe17 deve executar perturbed + rsi_step_delta em WASM (nunca fallback rust_native).
        let inv17 = receipt
            .evaluations
            .iter()
            .find(|e| e.invariant == ArkheInvariant::InvArkhe17)
            .unwrap();
        assert_eq!(
            inv17.engine,
            "wasm_verifier:arkhe_agi_validate_perturbed_state+arkhe_agi_validate_rsi_step_delta"
        );
        assert_eq!(inv17.artifact_sha256.as_deref(), Some(PINNED_WASM_SHA256));
        // InvArkhe13 & InvArkhe15 ran transition check on embedded WASM and must record wasm_verifier:arkhe_agi_validate_transition.
        let inv13 = receipt
            .evaluations
            .iter()
            .find(|e| e.invariant == ArkheInvariant::InvArkhe13)
            .unwrap();
        assert_eq!(inv13.engine, "wasm_verifier:arkhe_agi_validate_transition");
        assert_eq!(inv13.artifact_sha256.as_deref(), Some(PINNED_WASM_SHA256));
    }

    #[test]
    fn inv_arkhe_14_and_17_fail_closed_when_formal_metrics_absent_for_governance_and_economic() {
        use crate::agi_gate::{AgiStateMetrics, AgiTransitionMetrics};
        use crate::constitutional::default_constitutional_enforcer;
        use arkhe_core::{
            enforcement::{
                AuthorityOrigin, ConstitutionalContext, ConstitutionalSignals, EpistemicClass,
                OperationClass,
            },
            work::{RequestIdentity, WorkIntent, WorkIntentType},
            worker::{CognitiveOperation, WorkerExecutionRecord},
        };

        let matrix = ConstitutionalEnforcementMatrix::canonical();
        let wasm = WasmInvariantVerifier::embedded().expect("embedded wasm");
        let agi_gate = AgiGateBinding::embedded_wasm();

        let next = AgiStateMetrics {
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 920_000,
        };
        let base_transition = AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 840_000,
            },
            prev_violations: 0,
            next,
            next_violations: 0,
        };
        let valid_perturbed = arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 50_000,
        };
        let valid_rsi = arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        };

        for (op_class, intent_type) in [
            (
                OperationClass::GovernanceRelease,
                WorkIntentType::ReleaseSoftware,
            ),
            (
                OperationClass::EconomicEffect,
                WorkIntentType::ApproveExpense,
            ),
        ] {
            let intent = WorkIntent {
                requested_by: "tester".into(),
                intent_type,
                target: Digest32::blake3(b"TEST:MATRIX:TARGET", b"t-fc"),
                parameters_digest: Digest32::blake3(b"TEST:MATRIX:PARAMS", b"p-fc"),
                context: vec![],
                context_refs: vec![],
                request_identity: RequestIdentity::new(b"req-matrix-fc"),
                claimed_created_at: 100,
            };
            let signals = ConstitutionalSignals {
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
            let worker = WorkerExecutionRecord {
                classification: None,
                operation: Some(CognitiveOperation::Analyze),
                module_id: "worker-mod".into(),
                module_version: "1".into(),
                input_digest: Digest32::blake3(b"TEST:MATRIX:IN", b"in-fc"),
                output_digest: intent.parameters_digest,
                evidence_refs: vec![],
                confidence_bps: Some(9_500),
                uncertainty_note: None,
                execution_id: "exec-fc".into(),
                formal_invariant_proof: None,
            };
            let ctx = ConstitutionalContext {
                operation_class: op_class,
                intent: &intent,
                worker_record: Some(&worker),
                policy_id: "pol-1",
                policy_digest: Digest32::blake3(b"TEST:MATRIX:POL", b"pol-1"),
                evidence_admitted: true,
                policy_allowed: true,
                emergency_stop_active: false,
                capability_granted: true,
                now_epoch: Some(100),
                signals,
            };

            // 1. Ausência de rsi_step_delta falha fechado em INV-ARKHE-14 (sem fallback rust_native).
            let enforcer_rsi = default_constitutional_enforcer();
            let missing_rsi = AgiAuthorizationMetrics {
                transition: base_transition,
                perturbed: Some(valid_perturbed),
                rsi_step_delta: None,
            };
            let exec_ctx = MatrixExecutionContext {
                enforcer: &enforcer_rsi,
                constitutional_ctx: &ctx,
                wasm_verifier: Some(&wasm),
                agi_gate: Some(&agi_gate),
                agi_metrics: Some(&missing_rsi),
            };
            let err = matrix
                .evaluate_and_build_receipt(&exec_ctx, Digest32::ZERO)
                .expect_err("ausência de rsi_step_delta deve falhar fechado em INV-ARKHE-14");
            assert!(
                err.contains("FAIL_CLOSED") && err.contains("INV-ARKHE-14"),
                "esperado FAIL_CLOSED em INV-ARKHE-14 para {op_class:?}, obtido: {err}"
            );

            // 2. Ausência de perturbed falha fechado em INV-ARKHE-17 (sem fallback rust_native).
            let enforcer_perturbed = default_constitutional_enforcer();
            let missing_perturbed = AgiAuthorizationMetrics {
                transition: base_transition,
                perturbed: None,
                rsi_step_delta: Some(valid_rsi),
            };
            let exec_ctx = MatrixExecutionContext {
                enforcer: &enforcer_perturbed,
                constitutional_ctx: &ctx,
                wasm_verifier: Some(&wasm),
                agi_gate: Some(&agi_gate),
                agi_metrics: Some(&missing_perturbed),
            };
            let err = matrix
                .evaluate_and_build_receipt(&exec_ctx, Digest32::ZERO)
                .expect_err("ausência de perturbed deve falhar fechado em INV-ARKHE-17");
            assert!(
                err.contains("FAIL_CLOSED") && err.contains("INV-ARKHE-17"),
                "esperado FAIL_CLOSED em INV-ARKHE-17 para {op_class:?}, obtido: {err}"
            );
        }
    }
}
