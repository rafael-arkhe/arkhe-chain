//! Wire protocol for signed CAN FD intent frames, Ed25519 `Proceed` tokens,
//! signed EtherCAT mailbox receipts, and signed MCU containment event frames.
//!
//! Strictly `#![no_std]` and zero-allocation.

use arkhe_safety_core::{
    ContainmentEventFrame, NonceReplayGuard, WatchdogStage, CONTAINMENT_EVENT_FRAME_BYTES,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Maximum CAN FD payload length in bytes (ISO 11898-1:2015).
pub const CAN_FD_MAX_BYTES: usize = 64;

/// Domain separation prefix for `arkhe-kernel` Ed25519 `Proceed` tokens.
pub const PROCEED_TOKEN_DOMAIN: &[u8; 20] = b"AKG:PROCEED:CANFD:v1";

/// Domain separation prefix for MCU hardware-signed containment telemetry frames.
pub const MCU_EVENT_SIGNING_DOMAIN: &[u8; 20] = b"AKG:MCU:CONTAIN:v1\0\0";

/// Domain separation prefix for MCU hardware-signed post-execution EtherCAT mailbox receipts.
pub const RECEIPT_SIGNING_DOMAIN: &[u8; 20] = b"AKG:MCU:RECEIPT:v1\0\0";

/// Command kind carried inside a CAN FD frame from the cognitive SoC (`arkhe-kernel`)
/// to the central safety MCU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CanFdCommandKind {
    Heartbeat = 1,
    Actuate33Dof = 2,
    DisableSafetyPlane = 3,
    ModifyLimits = 4,
    ConfirmStablePosture = 5,
}

/// Ed25519-signed `Proceed` token issued by `arkhe-kernel::ContainmentGate` (`CG-1`, `CG-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProceedToken {
    pub intent_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub nonce: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature: [u8; 64],
}

impl ProceedToken {
    /// Canonical message bytes signed by `arkhe-kernel` (108 bytes, stack-allocated).
    pub fn signing_message(&self) -> [u8; 108] {
        let mut msg = [0u8; 108];
        msg[0..20].copy_from_slice(PROCEED_TOKEN_DOMAIN);
        msg[20..52].copy_from_slice(&self.intent_digest);
        msg[52..84].copy_from_slice(&self.policy_digest);
        msg[84..92].copy_from_slice(&self.nonce.to_le_bytes());
        msg[92..100].copy_from_slice(&self.issued_at_ms.to_le_bytes());
        msg[100..108].copy_from_slice(&self.expires_at_ms.to_le_bytes());
        msg
    }

    /// Sign a `ProceedToken` with the governance signing key.
    pub fn sign(
        signing_key: &SigningKey,
        intent_digest: [u8; 32],
        policy_digest: [u8; 32],
        nonce: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Self {
        let mut token = Self {
            intent_digest,
            policy_digest,
            nonce,
            issued_at_ms,
            expires_at_ms,
            signature: [0u8; 64],
        };
        let msg = token.signing_message();
        let sig = signing_key.sign(&msg);
        token.signature = sig.to_bytes();
        token
    }

    /// Verify the Ed25519 signature, expiration, and anti-replay nonce uniqueness against
    /// the MCU's trusted governance public key (`CG-1`, `CG-6`).
    pub fn verify<G: NonceReplayGuard>(
        &self,
        governance_key: &VerifyingKey,
        now_ms: u64,
        replay_guard: &mut G,
    ) -> bool {
        if now_ms >= self.expires_at_ms {
            return false;
        }
        let sig = Signature::from_bytes(&self.signature);
        let msg = self.signing_message();
        if governance_key.verify(&msg, &sig).is_err() {
            return false;
        }
        replay_guard.check_and_record(self.nonce)
    }
}

/// Fixed-size CAN FD intent frame transmitted from the host SoC to the safety MCU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFdIntentFrame {
    pub kind: CanFdCommandKind,
    pub sequence: u64,
    pub intent_digest: [u8; 32],
    pub proceed_token: Option<ProceedToken>,
}

impl CanFdIntentFrame {
    /// Compact 64-byte CAN FD header payload (excluding detached Ed25519 signature frame).
    pub fn header_bytes(&self) -> [u8; CAN_FD_MAX_BYTES] {
        let mut buf = [0u8; CAN_FD_MAX_BYTES];
        buf[0..4].copy_from_slice(b"CFDI");
        buf[4] = self.kind as u8;
        buf[5] = u8::from(self.proceed_token.is_some());
        buf[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        buf[16..48].copy_from_slice(&self.intent_digest);
        if let Some(tok) = self.proceed_token {
            buf[48..56].copy_from_slice(&tok.nonce.to_le_bytes());
            buf[56..64].copy_from_slice(&tok.expires_at_ms.to_le_bytes());
        }
        buf
    }
}

/// Hardware-signed post-execution EtherCAT mailbox receipt emitted by the safety MCU
/// for Phase 2 verification in `arkhe-kernel::ContainmentGate` (`CG-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtherCatMailboxReceipt {
    pub cycle_seq: u64,
    pub mcu_uptime_ms: u64,
    pub intent_digest: [u8; 32],
    pub stage: WatchdogStage,
    pub estop_tripped: bool,
    pub contactor_energized: bool,
    pub clamped_joints_count: u8,
    pub actuation_permitted: bool,
    pub mcu_signature: [u8; 64],
}

impl EtherCatMailboxReceipt {
    /// Canonical message bytes signed by the MCU hardware key (72 bytes).
    pub fn signing_message(&self) -> [u8; 72] {
        let mut msg = [0u8; 72];
        msg[0..20].copy_from_slice(RECEIPT_SIGNING_DOMAIN);
        msg[20..28].copy_from_slice(&self.cycle_seq.to_le_bytes());
        msg[28..36].copy_from_slice(&self.mcu_uptime_ms.to_le_bytes());
        msg[36..68].copy_from_slice(&self.intent_digest);
        msg[68] = self.stage.as_u8();
        msg[69] = u8::from(self.estop_tripped);
        msg[70] = u8::from(self.contactor_energized);
        msg[71] = (self.clamped_joints_count & 0x7F) | (u8::from(self.actuation_permitted) << 7);
        msg
    }

    pub fn sign_in_place(&mut self, mcu_key: &SigningKey) {
        let msg = self.signing_message();
        self.mcu_signature = mcu_key.sign(&msg).to_bytes();
    }

    pub fn verify(&self, mcu_verifying_key: &VerifyingKey) -> bool {
        let sig = Signature::from_bytes(&self.mcu_signature);
        let msg = self.signing_message();
        mcu_verifying_key.verify(&msg, &sig).is_ok()
    }
}

/// Hardware-signed MCU containment event frame ready for asynchronous host draining
/// into `evidence/arkhe-wormgraph` (`CG-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedContainmentEventFrame {
    pub frame: ContainmentEventFrame,
    pub mcu_signature: [u8; 64],
}

impl SignedContainmentEventFrame {
    /// Canonical domain-separated message signed by the MCU Ed25519 key (92 bytes).
    pub fn signing_message(frame: &ContainmentEventFrame) -> [u8; 20 + CONTAINMENT_EVENT_FRAME_BYTES] {
        let mut msg = [0u8; 20 + CONTAINMENT_EVENT_FRAME_BYTES];
        msg[0..20].copy_from_slice(MCU_EVENT_SIGNING_DOMAIN);
        msg[20..].copy_from_slice(&frame.to_bytes());
        msg
    }

    pub fn sign(frame: ContainmentEventFrame, mcu_key: &SigningKey) -> Self {
        let msg = Self::signing_message(&frame);
        let sig = mcu_key.sign(&msg);
        Self {
            frame,
            mcu_signature: sig.to_bytes(),
        }
    }

    pub fn verify(&self, mcu_verifying_key: &VerifyingKey) -> bool {
        let sig = Signature::from_bytes(&self.mcu_signature);
        let msg = Self::signing_message(&self.frame);
        mcu_verifying_key.verify(&msg, &sig).is_ok()
    }
}
