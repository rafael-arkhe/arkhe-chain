#![allow(dead_code)]

use arkhe_safety_protocol::{CanonicalSafetyReceipt, SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use ed25519_dalek::SigningKey;
use std::sync::Mutex;

struct ReceiptChainState {
    seq: u64,
    prev_hash_hex: String,
}

/// Cliente nominal compartilhado para testes de integração do plano de segurança.
///
/// Centraliza a emissão de [`CanonicalSafetyReceipt`] encadeados (`seq` + `prev_hash_hex`),
/// o snapshot nominal de [`arkhe_kernel::SafetyPlaneStatus`] e a conversão de
/// [`arkhe_safety_protocol::ProtocolError`] em [`arkhe_kernel::SafetyClientError`].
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
        Ok(arkhe_kernel::SafetyPlaneStatus {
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
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id, cmd.torque_nm);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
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
            .map_err(Into::into)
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
