//! Contrato neutro `#![no_std]` e sem alocação para quadros de telemetria de contenção
//! assinados em hardware pela MCU de segurança (`CG-6`).
//!
//! Compartilhado entre o firmware embarcado (`arkhe-safety-mcu`) e verificadores de host
//! (`arkhe-wormgraph`) sem acoplar HAL STM32H7 ao armazenamento evidencial.

use crate::{ContainmentEventFrame, CONTAINMENT_EVENT_FRAME_BYTES};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Prefixo canônico de separação de domínio para quadros de telemetria de contenção
/// assinados em hardware pela MCU (20 bytes exatos).
pub const MCU_EVENT_SIGNING_DOMAIN: &[u8; 20] = b"AKG:MCU:CONTAIN:v1\0\0";

/// Tamanho canônico em bytes da mensagem assinada via Ed25519 (`20 + 72 = 92` bytes).
pub const SIGNED_CONTAINMENT_EVENT_MESSAGE_BYTES: usize = 20 + CONTAINMENT_EVENT_FRAME_BYTES;

/// Quadro de evento de contenção assinado em hardware pela MCU, pronto para drenagem
/// assíncrona no host e ancoragem em `evidence/arkhe-wormgraph` (`CG-6`).
///
/// Estritamente `#![no_std]`, `Copy` e sem alocação dinâmica para uso direto no
/// `NonVolatileAuditRing` da MCU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedContainmentEventFrame {
    pub frame: ContainmentEventFrame,
    pub mcu_signature: [u8; 64],
}

impl SignedContainmentEventFrame {
    /// Mensagem canônica com separação de domínio assinada pela chave Ed25519 da MCU (92 bytes).
    pub fn signing_message(
        frame: &ContainmentEventFrame,
    ) -> [u8; SIGNED_CONTAINMENT_EVENT_MESSAGE_BYTES] {
        let mut msg = [0u8; SIGNED_CONTAINMENT_EVENT_MESSAGE_BYTES];
        msg[0..20].copy_from_slice(MCU_EVENT_SIGNING_DOMAIN);
        msg[20..].copy_from_slice(&frame.to_bytes());
        msg
    }

    /// Assina um [`ContainmentEventFrame`] com a chave privada Ed25519 da MCU.
    pub fn sign(frame: ContainmentEventFrame, mcu_key: &SigningKey) -> Self {
        let msg = Self::signing_message(&frame);
        let sig = mcu_key.sign(&msg);
        Self {
            frame,
            mcu_signature: sig.to_bytes(),
        }
    }

    /// Verifica a assinatura Ed25519 do quadro usando a chave pública da MCU.
    pub fn verify(&self, mcu_verifying_key: &VerifyingKey) -> bool {
        let sig = Signature::from_bytes(&self.mcu_signature);
        let msg = Self::signing_message(&self.frame);
        mcu_verifying_key.verify(&msg, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContainmentEventKind, NonVolatileAuditRing, WatchdogStage};

    fn sample_frame() -> ContainmentEventFrame {
        ContainmentEventFrame {
            seq: 42,
            mcu_uptime_ms: 12_345,
            kind: ContainmentEventKind::ClampActivated,
            stage: WatchdogStage::ActiveStop,
            estop_tripped: false,
            contactor_energized: true,
            joint_index: 7,
            detail_code: 0x0102,
            clamped_torque_milli_nm: -30_500,
            clamped_velocity_milli_radps: 1_250,
            intent_digest: [0xAB; 32],
        }
    }

    #[test]
    fn signing_message_is_deterministic_92_bytes_with_pinned_domain() {
        let frame = sample_frame();
        let msg = SignedContainmentEventFrame::signing_message(&frame);

        assert_eq!(msg.len(), 92);
        assert_eq!(MCU_EVENT_SIGNING_DOMAIN, b"AKG:MCU:CONTAIN:v1\0\0");
        assert_eq!(&msg[0..20], b"AKG:MCU:CONTAIN:v1\0\0");
        assert_eq!(&msg[20..92], &frame.to_bytes());

        // Determinismo: chamadas repetidas produzem exatamente os mesmos bytes.
        assert_eq!(msg, SignedContainmentEventFrame::signing_message(&frame));
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper_rejection() {
        let mcu_key = SigningKey::from_bytes(&[0x44; 32]);
        let wrong_key = SigningKey::from_bytes(&[0x99; 32]);
        let frame = sample_frame();

        let signed = SignedContainmentEventFrame::sign(frame, &mcu_key);
        assert!(signed.verify(&mcu_key.verifying_key()));
        assert!(!signed.verify(&wrong_key.verifying_key()));

        let mut tampered_frame = signed;
        tampered_frame.frame.seq += 1;
        assert!(!tampered_frame.verify(&mcu_key.verifying_key()));

        let mut tampered_sig = signed;
        tampered_sig.mcu_signature[0] ^= 0xFF;
        assert!(!tampered_sig.verify(&mcu_key.verifying_key()));
    }

    #[test]
    fn signed_frame_is_copy_and_fits_allocation_free_audit_ring() {
        let mcu_key = SigningKey::from_bytes(&[0x77; 32]);
        let signed = SignedContainmentEventFrame::sign(sample_frame(), &mcu_key);
        let copied = signed;

        let mut ring = NonVolatileAuditRing::<SignedContainmentEventFrame, 4>::new();
        ring.push_fail_closed(signed).expect("push signed frame");
        assert_eq!(ring.pop_oldest(), Some(copied));
    }
}
