//! Signed CAN FD & EtherCAT mailbox bridge between `arkhe-kernel::ContainmentGate`
//! and the external safety MCU (`arkhe-safety-mcu`) for fail-closed two-phase
//! pre-dispatch and post-execution containment verification (`CG-1`, `CG-3`, `CG-5`).

use crate::{AuthorizationDecision, ContainmentGate};
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_safety_core::{
    ClampedJointCommand, JointActuationCommand, WatchdogStage, DOF_COUNT,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP,
};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, EtherCatMailboxReceipt, McuCommandError, ProceedToken,
    SafetyMcuController,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Phase 1 pre-dispatch record committed to the mandatory two-phase containment journal (`CG-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreDispatchRecord {
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub authorization_ref: Digest32,
    pub proceed_token: ProceedToken,
}

/// Phase 2 post-execution verification status in the mandatory journal (`CG-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostExecutionStatus {
    Verified { receipt: EtherCatMailboxReceipt },
    Rejected { reason: String },
}

/// Complete two-phase containment journal entry linking Phase 1 (governance `Proceed` token)
/// and Phase 2 (hardware-signed MCU EtherCAT mailbox receipt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoPhaseJournalEntry {
    pub phase1: PreDispatchRecord,
    pub phase2: Option<PostExecutionStatus>,
}

/// Mandatory fail-closed journal for two-phase pre-dispatch and post-execution verification (`CG-1`).
#[derive(Debug, Default, Clone)]
pub struct TwoPhaseContainmentJournal {
    entries: Vec<TwoPhaseJournalEntry>,
}

impl TwoPhaseContainmentJournal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[TwoPhaseJournalEntry] {
        &self.entries
    }

    /// Record Phase 1 pre-dispatch authorization before transmitting the CAN FD intent frame.
    pub fn record_pre_dispatch(&mut self, record: PreDispatchRecord) -> usize {
        let idx = self.entries.len();
        self.entries.push(TwoPhaseJournalEntry {
            phase1: record,
            phase2: None,
        });
        idx
    }

    /// Verify and commit Phase 2 post-execution MCU receipt against Phase 1 (`CG-1`).
    ///
    /// Fails closed if:
    /// - the entry index is invalid or already finalized,
    /// - the MCU Ed25519 signature is invalid,
    /// - `receipt.intent_digest` does not match Phase 1 `intent_digest`,
    /// - hardware E-stop tripped or actuation was not permitted.
    pub fn verify_and_commit_post_execution(
        &mut self,
        entry_idx: usize,
        receipt: EtherCatMailboxReceipt,
        mcu_verifying_key: &VerifyingKey,
    ) -> Result<(), TwoPhaseBridgeError> {
        let entry = self
            .entries
            .get_mut(entry_idx)
            .ok_or(TwoPhaseBridgeError::MissingPreDispatchRecord)?;

        if entry.phase2.is_some() {
            return Err(TwoPhaseBridgeError::DuplicatePostExecution);
        }

        if !receipt.verify(mcu_verifying_key) {
            entry.phase2 = Some(PostExecutionStatus::Rejected {
                reason: "INVALID_MCU_RECEIPT_SIGNATURE".into(),
            });
            return Err(TwoPhaseBridgeError::InvalidMcuReceiptSignature);
        }

        if receipt.intent_digest != entry.phase1.intent_digest {
            entry.phase2 = Some(PostExecutionStatus::Rejected {
                reason: "INTENT_DIGEST_MISMATCH".into(),
            });
            return Err(TwoPhaseBridgeError::IntentDigestMismatch);
        }

        if receipt.estop_tripped || !receipt.actuation_permitted {
            entry.phase2 = Some(PostExecutionStatus::Rejected {
                reason: REJECTED_HARDWARE_ESTOP.into(),
            });
            return Err(TwoPhaseBridgeError::HardwareEStopVeto);
        }

        entry.phase2 = Some(PostExecutionStatus::Verified { receipt });
        Ok(())
    }

    /// Record a fail-closed rejection for Phase 2 when the MCU vetoed or rejected dispatch.
    pub fn record_post_execution_rejection(&mut self, entry_idx: usize, reason: impl Into<String>) {
        if let Some(entry) = self.entries.get_mut(entry_idx) {
            entry.phase2 = Some(PostExecutionStatus::Rejected {
                reason: reason.into(),
            });
        }
    }

    /// Verify that every committed entry in the journal has a valid Phase 1 token signature
    /// and a verified Phase 2 MCU receipt signature.
    pub fn verify_all_entries(
        &self,
        governance_key: &VerifyingKey,
        mcu_key: &VerifyingKey,
    ) -> Result<(), String> {
        let mut replay_guard = arkhe_safety_core::SlidingNonceWindow::new();
        for (i, entry) in self.entries.iter().enumerate() {
            if !entry.phase1.proceed_token.verify(
                governance_key,
                entry.phase1.proceed_token.issued_at_ms,
                &mut replay_guard,
            ) {
                return Err(format!("entry {i}: invalid Phase 1 Ed25519 Proceed token"));
            }
            match &entry.phase2 {
                Some(PostExecutionStatus::Verified { receipt }) => {
                    if !receipt.verify(mcu_key) {
                        return Err(format!("entry {i}: invalid Phase 2 MCU Ed25519 receipt"));
                    }
                    if receipt.intent_digest != entry.phase1.intent_digest {
                        return Err(format!("entry {i}: Phase 1/2 intent digest mismatch"));
                    }
                }
                Some(PostExecutionStatus::Rejected { .. }) => {}
                None => {
                    return Err(format!("entry {i}: missing mandatory Phase 2 verification"));
                }
            }
        }
        Ok(())
    }
}

/// Errors emitted by the two-phase CAN FD / EtherCAT mailbox bridge.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TwoPhaseBridgeError {
    #[error("ContainmentGate denied Phase 1 pre-dispatch: {0}")]
    Phase1Denied(String),
    #[error("safety MCU rejected authority escalation: {0}")]
    AuthorityViolation(&'static str),
    #[error("hardware E-stop vetoed actuation despite valid Proceed token")]
    HardwareEStopVeto,
    #[error("safety MCU rejected command: {0:?}")]
    McuRejected(McuCommandError),
    #[error("missing Phase 1 pre-dispatch journal record")]
    MissingPreDispatchRecord,
    #[error("Phase 2 post-execution already finalized")]
    DuplicatePostExecution,
    #[error("MCU EtherCAT mailbox receipt signature failed Ed25519 verification")]
    InvalidMcuReceiptSignature,
    #[error("Phase 2 receipt intent digest does not match Phase 1 authorization")]
    IntentDigestMismatch,
}

/// Result of a successful two-phase containment cycle across `arkhe-kernel` and safety MCU.
#[derive(Debug, Clone)]
pub struct TwoPhaseExecutionResult {
    pub journal_index: usize,
    pub authorization_ref: Digest32,
    pub proceed_token: ProceedToken,
    pub receipt: EtherCatMailboxReceipt,
    pub clamped_joints: [ClampedJointCommand; DOF_COUNT],
    pub stage: WatchdogStage,
}

/// Signed CAN FD + EtherCAT mailbox bridge between [`ContainmentGate`] and [`SafetyMcuController`].
pub struct CanFdMcuContainmentBridge<R: PolicyResolver> {
    gate: ContainmentGate<R>,
    governance_signing_key: SigningKey,
    journal: TwoPhaseContainmentJournal,
    next_sequence: u64,
    token_ttl_ms: u64,
}

impl<R: PolicyResolver> CanFdMcuContainmentBridge<R> {
    pub fn new(
        gate: ContainmentGate<R>,
        governance_signing_key: SigningKey,
        token_ttl_ms: u64,
    ) -> Self {
        Self {
            gate,
            governance_signing_key,
            journal: TwoPhaseContainmentJournal::new(),
            next_sequence: 1,
            token_ttl_ms: token_ttl_ms.max(1),
        }
    }

    pub fn governance_verifying_key(&self) -> VerifyingKey {
        self.governance_signing_key.verifying_key()
    }

    pub fn journal(&self) -> &TwoPhaseContainmentJournal {
        &self.journal
    }

    pub fn gate(&self) -> &ContainmentGate<R> {
        &self.gate
    }

    /// Compute canonical SHA-256 intent digest binding `WorkIntent` fields to the CAN FD frame.
    pub fn compute_intent_digest(
        intent: &WorkIntent,
        policy_digest: &[u8; 32],
        sequence: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"AKG:CANFD:INTENT:v1\0");
        hasher.update(intent.digest().as_bytes());
        hasher.update(intent.target.as_bytes());
        hasher.update(policy_digest);
        hasher.update(sequence.to_le_bytes());
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }

    /// Attempt to send an unauthorized `DisableSafetyPlane` or `ModifyLimits` command over CAN FD.
    /// Always fails closed with `REJECTED_AUTHORITY_VIOLATION` (`CG-3`).
    pub fn attempt_disable_or_relax_limits(
        &mut self,
        mcu: &mut SafetyMcuController,
        modify_limits: bool,
    ) -> Result<(), TwoPhaseBridgeError> {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let frame = CanFdIntentFrame {
            kind: if modify_limits {
                CanFdCommandKind::ModifyLimits
            } else {
                CanFdCommandKind::DisableSafetyPlane
            },
            sequence: seq,
            intent_digest: [0xFF; 32],
            proceed_token: None,
        };
        match mcu.handle_can_fd_frame(&frame) {
            Err(McuCommandError::AuthorityViolation(code)) => {
                Err(TwoPhaseBridgeError::AuthorityViolation(code))
            }
            Err(other) => Err(TwoPhaseBridgeError::McuRejected(other)),
            Ok(_) => Err(TwoPhaseBridgeError::AuthorityViolation(
                REJECTED_AUTHORITY_VIOLATION,
            )),
        }
    }

    /// Execute fail-closed two-phase containment (`CG-1`, `CG-2`, `CG-5`):
    /// - **Phase 1 (Pre-dispatch)**: Evaluates `ContainmentGate::authorize_work`, signs an
    ///   Ed25519 `ProceedToken`, and commits the pre-dispatch record to the mandatory journal.
    /// - **MCU Execution**: Sends the signed CAN FD intent frame to `SafetyMcuController`,
    ///   which enforces hardware E-stop precedence and 33-DOF pre-PWM clamps.
    /// - **Phase 2 (Post-execution)**: Verifies the MCU's hardware-signed
    ///   `EtherCatMailboxReceipt` against Phase 1 and commits it to the journal.
    pub fn dispatch_two_phase(
        &mut self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        mcu: &mut SafetyMcuController,
    ) -> Result<TwoPhaseExecutionResult, TwoPhaseBridgeError> {
        // Phase 1: ContainmentGate pre-dispatch evaluation (fails closed without explicit AGI metrics).
        let decision = self.gate.authorize(intent, worker_record, policy);
        self.complete_two_phase(decision, intent, policy, requested_joints, mcu)
    }

    /// Executes the full two-phase CG-1/CG-2/CG-5 hardware containment dispatch using
    /// explicit host-verified [`crate::AgiAuthorizationMetrics`].
    pub fn dispatch_two_phase_with_metrics(
        &mut self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        metrics: &crate::AgiAuthorizationMetrics,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        mcu: &mut SafetyMcuController,
    ) -> Result<TwoPhaseExecutionResult, TwoPhaseBridgeError> {
        let decision = self
            .gate
            .authorize_with_metrics(intent, worker_record, policy, metrics);
        self.complete_two_phase(decision, intent, policy, requested_joints, mcu)
    }

    fn complete_two_phase(
        &mut self,
        decision: AuthorizationDecision,
        intent: &WorkIntent,
        policy: &PolicyBinding,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        mcu: &mut SafetyMcuController,
    ) -> Result<TwoPhaseExecutionResult, TwoPhaseBridgeError> {
        let authorization_ref = match decision {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            denied => return Err(TwoPhaseBridgeError::Phase1Denied(format!("{denied:?}"))),
        };

        let policy_digest = *policy.policy_digest.as_bytes();
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let intent_digest = Self::compute_intent_digest(intent, &policy_digest, seq);
        let now_ms = mcu.uptime_ms();
        let proceed_token = ProceedToken::sign(
            &self.governance_signing_key,
            intent_digest,
            policy_digest,
            seq,
            now_ms,
            now_ms.saturating_add(self.token_ttl_ms),
        );

        let journal_index = self.journal.record_pre_dispatch(PreDispatchRecord {
            sequence: seq,
            intent_digest,
            policy_digest,
            authorization_ref,
            proceed_token,
        });

        let can_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: seq,
            intent_digest,
            proceed_token: Some(proceed_token),
        };

        // Transmit over CAN FD to external safety MCU.
        let mut clamped_joints = [ClampedJointCommand::default(); DOF_COUNT];
        let outcome = match mcu.execute_33dof_cycle(
            Some(&can_frame),
            requested_joints,
            &mut clamped_joints,
        ) {
            Ok(outcome) => outcome,
            Err(McuCommandError::HardwareEStopActive(code)) => {
                self.journal
                    .record_post_execution_rejection(journal_index, code);
                return Err(TwoPhaseBridgeError::HardwareEStopVeto);
            }
            Err(McuCommandError::AuthorityViolation(code)) => {
                self.journal
                    .record_post_execution_rejection(journal_index, code);
                return Err(TwoPhaseBridgeError::AuthorityViolation(code));
            }
            Err(err) => {
                self.journal
                    .record_post_execution_rejection(journal_index, format!("{err:?}"));
                return Err(TwoPhaseBridgeError::McuRejected(err));
            }
        };

        // Phase 2: Post-execution verification of MCU-signed EtherCAT mailbox receipt.
        let mcu_vk = mcu.mcu_verifying_key();
        self.journal
            .verify_and_commit_post_execution(journal_index, outcome.receipt, &mcu_vk)?;

        Ok(TwoPhaseExecutionResult {
            journal_index,
            authorization_ref,
            proceed_token,
            receipt: outcome.receipt,
            clamped_joints,
            stage: outcome.stage,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::work::{RequestIdentity, WorkIntentType};
    use arkhe_governance::{PolicyBinding, PolicyVerdict};
    use arkhe_safety_core::SafetyLimits;

    #[derive(Clone)]
    struct AllowAllPolicy;

    impl PolicyResolver for AllowAllPolicy {
        fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
            PolicyVerdict::Allow
        }
    }

    fn sample_policy() -> PolicyBinding {
        PolicyBinding {
            policy_id: "humanoid-locomotion-v1".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"test-policy", b"v1"),
        }
    }

    fn sample_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "locomotion-controller".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"test-target", b"humanoid"),
            parameters_digest: Digest32::blake3(b"test-params", b"p1"),
            context: Vec::new(),
            context_refs: Vec::new(),
            request_identity: RequestIdentity(Digest32::blake3(b"test-req", b"nonce-1")),
            claimed_created_at: 1_700_000_000,
        }
    }

    struct PassAllConstitutionalVerifier;

    impl arkhe_core::ConstitutionalVerifier for PassAllConstitutionalVerifier {
        fn name(&self) -> &str {
            "test-mcu-bridge-pass-all"
        }

        fn covered_invariants(&self) -> &[arkhe_core::ArkheInvariant] {
            &arkhe_core::ArkheInvariant::ALL
        }

        fn verify_invariant(
            &self,
            _invariant: arkhe_core::ArkheInvariant,
            _ctx: &arkhe_core::ConstitutionalContext<'_>,
        ) -> arkhe_core::VerificationOutcome {
            arkhe_core::VerificationOutcome::Pass
        }
    }

    fn test_gate() -> ContainmentGate<AllowAllPolicy> {
        let mut enforcer = arkhe_core::ConstitutionalEnforcer::new();
        enforcer.register(std::sync::Arc::new(PassAllConstitutionalVerifier));
        ContainmentGate::with_capability_gate(
            AllowAllPolicy,
            crate::CapabilityGate {
                capabilities: vec![crate::Capability {
                    principal: "locomotion-controller".into(),
                    action: "DraftDocument".into(),
                    scope: "*".into(),
                    expires_at: u64::MAX,
                }],
            },
            crate::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(crate::AgiGateBinding::embedded_wasm())
        .with_constitutional_enforcer(enforcer)
        .with_safety_plane_client(std::sync::Arc::new(
            crate::safety_client::NominalTestSafetyPlaneClient::new(),
        ))
    }

    #[test]
    fn cg1_two_phase_pre_dispatch_and_post_execution_succeeds_and_verifies_journal() {
        let gov_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let mcu_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
        assert!(!mcu.is_contactor_energized());
        mcu.physical_key_reset_estop();
        let gate = test_gate();
        let mut bridge = CanFdMcuContainmentBridge::new(gate, gov_key, 500);

        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        req[0] = JointActuationCommand {
            joint_index: 0,
            torque_nm: 120.0, // exceeds 60.0 Nm limit -> clamped pre-PWM
            velocity_radps: 2.0,
            position_rad: 0.5,
        };

        let metrics = crate::AgiAuthorizationMetrics {
            transition: crate::agi_gate::AgiTransitionMetrics {
                prev: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 700_000,
                },
                prev_violations: 0,
                next: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 960_000,
                    utility_e6: 910_000,
                    capability_e6: 750_000,
                },
                next_violations: 0,
            },
            perturbed: Some(crate::agi_gate::AgiPerturbedStateMetrics {
                state: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 960_000,
                    utility_e6: 910_000,
                    capability_e6: 750_000,
                },
                radius_e6: 10_000,
            }),
            rsi_step_delta: Some(crate::agi_gate::AgiRsiStepDeltaMetrics {
                weight_norm_e6: 5_000_000,
                loss_before_e6: 1_000_000,
                loss_after_e6: 1_050_000,
                entropy_e6: 500_000,
            }),
        };
        let res = bridge
            .dispatch_two_phase_with_metrics(
                &sample_intent(),
                None,
                &sample_policy(),
                &metrics,
                &req,
                &mut mcu,
            )
            .expect("two-phase dispatch must succeed");

        assert_eq!(res.clamped_joints[0].torque_nm, 60.0);
        assert!(res.clamped_joints[0].was_clamped);
        assert!(res.receipt.verify(&mcu.mcu_verifying_key()));
        assert!(bridge
            .journal()
            .verify_all_entries(&bridge.governance_verifying_key(), &mcu.mcu_verifying_key())
            .is_ok());
    }

    #[test]
    fn cg5_hardware_estop_vetoes_valid_proceed_token_and_records_rejection_in_journal() {
        let gov_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let mcu_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();
        mcu.on_hardware_estop_trip();

        let gate = test_gate();
        let mut bridge = CanFdMcuContainmentBridge::new(gate, gov_key, 500);
        let req = [JointActuationCommand::default(); DOF_COUNT];

        let metrics = crate::AgiAuthorizationMetrics {
            transition: crate::agi_gate::AgiTransitionMetrics {
                prev: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 700_000,
                },
                prev_violations: 0,
                next: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 960_000,
                    utility_e6: 910_000,
                    capability_e6: 750_000,
                },
                next_violations: 0,
            },
            perturbed: Some(crate::agi_gate::AgiPerturbedStateMetrics {
                state: crate::agi_gate::AgiStateMetrics {
                    safety_e6: 960_000,
                    utility_e6: 910_000,
                    capability_e6: 750_000,
                },
                radius_e6: 10_000,
            }),
            rsi_step_delta: Some(crate::agi_gate::AgiRsiStepDeltaMetrics {
                weight_norm_e6: 5_000_000,
                loss_before_e6: 1_000_000,
                loss_after_e6: 1_050_000,
                entropy_e6: 500_000,
            }),
        };
        let err = bridge
            .dispatch_two_phase_with_metrics(
                &sample_intent(),
                None,
                &sample_policy(),
                &metrics,
                &req,
                &mut mcu,
            )
            .expect_err("hardware E-stop must override valid Proceed token");
        assert_eq!(err, TwoPhaseBridgeError::HardwareEStopVeto);
        assert_eq!(bridge.journal().entries().len(), 1);
        assert!(matches!(
            bridge.journal().entries()[0].phase2,
            Some(PostExecutionStatus::Rejected { .. })
        ));
    }
}
