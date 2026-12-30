#![allow(dead_code)]

use arkhe_kernel::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};
use arkhe_safety_protocol::{CanonicalSafetyReceipt, SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use ed25519_dalek::SigningKey;
use std::sync::{Arc, Mutex};

pub fn test_agi_gate_binding() -> AgiGateBinding {
    AgiGateBinding::embedded_wasm()
}

/// Constrói os sinais nominais mínimos exigidos por `INV-ARKHE-17` em modo `Strict`
/// (`arkhe:constitutional:phi_c:` e `arkhe:constitutional:effect:`) para testes de integração.
pub fn nominal_inv_arkhe_17_context() -> Vec<arkhe_core::work::ContextEntry> {
    vec![
        arkhe_core::work::ContextEntry {
            kind: arkhe_core::work::ContextKind::Named(format!(
                "{}0.75",
                arkhe_kernel::PHI_C_SIGNAL_PREFIX
            )),
            hash: arkhe_core::Digest32::blake3(b"TEST:CONST:PHIC", b"0.75"),
        },
        arkhe_core::work::ContextEntry {
            kind: arkhe_core::work::ContextKind::Named(format!(
                "{}prepare_release",
                arkhe_kernel::CONSTITUTION_EFFECT_SIGNAL_PREFIX
            )),
            hash: arkhe_core::Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
        },
    ]
}

/// Alias compatível para [`nominal_inv_arkhe_17_context`].
pub fn nominal_constitutional_signals() -> Vec<arkhe_core::work::ContextEntry> {
    nominal_inv_arkhe_17_context()
}

/// Chave determinística de assinatura usada apenas para atestações constitucionais em testes.
pub fn test_attestation_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x74u8; 32])
}

/// Emite uma [`arkhe_kernel::SignedConstitutionalAttestation`] nominal válida na janela temporal
/// atual, vinculada ao `intent`, `worker` e `policy` fornecidos em testes de integração.
pub fn sign_nominal_constitutional_attestation(
    intent: &arkhe_core::work::WorkIntent,
    worker: &arkhe_core::worker::WorkerExecutionRecord,
    policy: &arkhe_governance::PolicyBinding,
) -> arkhe_kernel::SignedConstitutionalAttestation {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio do sistema deve estar após UNIX_EPOCH")
        .as_secs() as i64;
    let mut invariant_outcomes = std::collections::BTreeMap::new();
    for inv in arkhe_core::invariants::ArkheInvariant::ALL {
        invariant_outcomes.insert(inv, arkhe_core::invariants::VerificationOutcome::Pass);
    }
    let payload = arkhe_kernel::ConstitutionalAttestationPayload {
        version: arkhe_kernel::attestation::CONSTITUTIONAL_ATTESTATION_VERSION,
        intent_digest: intent.digest(),
        operation_id: intent.operation_id(),
        request_identity: intent.request_identity.0,
        worker_digest: worker.digest(),
        policy_digest: policy.policy_digest,
        signals: arkhe_core::enforcement::ConstitutionalSignals {
            authority_origin: arkhe_core::enforcement::AuthorityOrigin::DeterministicKernel,
            discrete_outcomes_only: true,
            epistemic_class: arkhe_core::enforcement::EpistemicClass::VerifiedProof,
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
        },
        invariant_outcomes,
        agi_metrics: arkhe_kernel::AttestedAgiMetrics::from(valid_agi_metrics()),
        issued_at: now.saturating_sub(1),
        expires_at: now.saturating_add(60),
        compute_receipt_digest: None,
        model_attestation_digest: None,
    };
    arkhe_kernel::SignedConstitutionalAttestation::sign(payload, &test_attestation_signing_key())
        .expect("assinar atestação constitucional nominal de teste")
}

/// Configura os limites nominais de teste em um [`arkhe_kernel::ContainmentGate`],
/// injetando explicitamente o binding do gate AGI embarcado, a chave verificadora de atestação
/// constitucional de teste e um [`NominalTestSafetyClient`].
pub fn with_nominal_test_boundaries<R: arkhe_governance::PolicyResolver>(
    gate: arkhe_kernel::ContainmentGate<R>,
) -> arkhe_kernel::ContainmentGate<R> {
    gate.with_agi_gate_binding(test_agi_gate_binding())
        .with_attestation_verifying_key(test_attestation_signing_key().verifying_key())
        .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new()))
}

pub fn valid_agi_metrics() -> AgiAuthorizationMetrics {
    let prev = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6: 840_000,
    };
    let next = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 920_000,
    };
    AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    }
}

struct ReceiptChainState {
    seq: u64,
    prev_hash_hex: String,
}

/// Cliente nominal compartilhado para testes de integração do plano de segurança.
///
/// Centraliza a emissão de [`CanonicalSafetyReceipt`] encadeados (`seq` + `prev_hash_hex`),
/// o snapshot nominal de [`arkhe_kernel::SafetyPlaneStatus`] (assíncrono e bloqueante) e
/// a verificação criptográfica de recibos assinados.
pub struct NominalTestSafetyClient {
    key: SigningKey,
    chain: Mutex<ReceiptChainState>,
}

impl NominalTestSafetyClient {
    pub fn new() -> Self {
        Self {
            key: SigningKey::from_bytes(&[0x73u8; 32]),
            chain: Mutex::new(ReceiptChainState {
                seq: 0,
                prev_hash_hex: GENESIS_RECEIPT_HASH_HEX.to_string(),
            }),
        }
    }

    fn nominal_status() -> arkhe_kernel::SafetyPlaneStatus {
        arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        }
    }

    fn sign(
        &self,
        phase: &str,
        subject: &str,
        applied_torque_nm: f64,
    ) -> arkhe_kernel::SignedSafetyReceipt {
        let mut state = self
            .chain
            .lock()
            .expect("lock do estado de encadeamento de recibos não deve estar envenenado");
        state.seq += 1;
        let seq = state.seq;
        let prev_hash_hex = state.prev_hash_hex.clone();
        let receipt = CanonicalSafetyReceipt::seal(
            &self.key,
            seq,
            prev_hash_hex,
            phase,
            1_000_000 + seq,
            subject,
            seq,
            applied_torque_nm,
            true,
            true,
            SafetyEStopState::Nominal,
            "NOMINAL",
            false,
        );
        state.prev_hash_hex = receipt.receipt_digest_hex.clone();
        receipt
    }
}

impl Default for NominalTestSafetyClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl arkhe_kernel::CapabilityChecker for NominalTestSafetyClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> arkhe_gate::Decision {
        arkhe_gate::Decision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(Self::nominal_status())
    }

    fn fetch_status_blocking(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(Self::nominal_status())
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id, cmd.torque_nm);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
            allowed: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            released_to_wbc: true,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: true,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &arkhe_kernel::SignedSafetyReceipt,
    ) -> Result<(), arkhe_kernel::SafetyClientError> {
        receipt
            .verify(&self.key.verifying_key())
            .map_err(arkhe_kernel::SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action, 0.0))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome, 0.0))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action, 0.0))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome, 0.0))
    }
}
