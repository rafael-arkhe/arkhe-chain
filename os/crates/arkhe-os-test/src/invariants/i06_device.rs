//! I-06 — Vínculo ao dispositivo: Evidence binds to an intact device, not just to a key.
//! Falsificador: Usar chave sem atestação válida de hardware/StrongBox => Checkpoint rejeitado.

use crate::harness::falsifier::{FalsifierResult, InvariantId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceAttestationState {
    VerifiedHardwareRoot {
        pcr_hash: [u8; 32],
        device_id: String,
    },
    UnverifiedOrEmulated,
    Revoked,
}

#[derive(Debug, Clone)]
pub struct DeviceCheckpoint {
    pub device_id: String,
    pub state_hash: [u8; 32],
    pub attestation: DeviceAttestationState,
    pub signature: Vec<u8>,
}

pub struct CheckpointGate;

impl CheckpointGate {
    pub fn verify_checkpoint(cp: &DeviceCheckpoint) -> Result<(), &'static str> {
        match &cp.attestation {
            DeviceAttestationState::VerifiedHardwareRoot {
                pcr_hash,
                device_id,
            } => {
                if device_id != &cp.device_id {
                    return Err("Device ID da atestação diverge do checkpoint");
                }
                if *pcr_hash == [0u8; 32] {
                    return Err("PCR hash nulo: falha na integridade de boot");
                }
                if cp.signature.is_empty() {
                    return Err("Assinatura do checkpoint ausente");
                }
                Ok(())
            }
            DeviceAttestationState::UnverifiedOrEmulated => {
                Err("Chave de software/emulada sem atestação de hardware não autorizada para checkpoints")
            }
            DeviceAttestationState::Revoked => {
                Err("Atestação de hardware revogada")
            }
        }
    }
}

pub fn run_test_i06() -> FalsifierResult {
    let valid_cp = DeviceCheckpoint {
        device_id: "arkhe-strongbox-pixel-9".to_string(),
        state_hash: [9u8; 32],
        attestation: DeviceAttestationState::VerifiedHardwareRoot {
            pcr_hash: [7u8; 32],
            device_id: "arkhe-strongbox-pixel-9".to_string(),
        },
        signature: vec![1, 2, 3, 4],
    };

    let valid_ok = CheckpointGate::verify_checkpoint(&valid_cp).is_ok();

    // Falsificador 1: Chave de software sem atestação de hardware
    let emulated_cp = DeviceCheckpoint {
        attestation: DeviceAttestationState::UnverifiedOrEmulated,
        ..valid_cp.clone()
    };
    let f1_emulated_rejected = CheckpointGate::verify_checkpoint(&emulated_cp).is_err();

    // Falsificador 2: Hardware revogado
    let revoked_cp = DeviceCheckpoint {
        attestation: DeviceAttestationState::Revoked,
        ..valid_cp.clone()
    };
    let f2_revoked_rejected = CheckpointGate::verify_checkpoint(&revoked_cp).is_err();

    FalsifierResult::evaluate(
        InvariantId::I06,
        valid_ok,
        f1_emulated_rejected && f2_revoked_rejected,
        "Checkpoint sem atestação válida de hardware/StrongBox rejeitado",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i06_falsifier() {
        let res = run_test_i06();
        assert!(res.passed);
    }
}
