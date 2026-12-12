//! Guardrails normativos de Feature Flags (I-T06) e Rollback Seguro (I-T05).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureFlagPolicy {
    pub name: String,
    pub controls_security_check: bool,
    pub description: String,
}

pub struct FlagGuardrail;

impl FlagGuardrail {
    /// Invariante I-T06: feature flag não enfraquece segurança.
    /// flag !in {signature check, hash check, MMR append-only, role separation}
    pub fn validate_flag(flag: &FeatureFlagPolicy) -> Result<(), &'static str> {
        let name_lower = flag.name.to_lowercase();
        let forbidden = [
            "disable_signature",
            "disable_hash",
            "skip_hash",
            "skip_signature",
            "bypass_verification",
            "allow_mmr_rewrite",
            "disable_role_separation",
        ];

        for f in &forbidden {
            if name_lower.contains(f) {
                return Err("Violação de I-T06: Feature flag tenta contornar verificação de segurança obrigatória");
            }
        }

        if flag.controls_security_check {
            return Err("Violação de I-T06: Flag configurada com permissão de alterar controles de segurança");
        }

        Ok(())
    }
}

pub struct RollbackGuardrail;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackTarget {
    CodeBinary,
    ConfigurationFile,
    MmrLedger,
    ReceiptDatabase,
    CheckpointLog,
}

impl RollbackGuardrail {
    /// Invariante I-T05: rollback => evidência existente intacta.
    /// Rollback é permitido para código e configuração, NUNCA para MMR, recibos ou checkpoints.
    pub fn validate_rollback_target(target: RollbackTarget) -> Result<(), &'static str> {
        match target {
            RollbackTarget::CodeBinary | RollbackTarget::ConfigurationFile => Ok(()),
            RollbackTarget::MmrLedger => {
                Err("Violação de I-T05: Rollback é estritamente proibido de reescrever ou truncar o MMR")
            }
            RollbackTarget::ReceiptDatabase => {
                Err("Violação de I-T05: Rollback é estritamente proibido de deletar recibos AFiR")
            }
            RollbackTarget::CheckpointLog => {
                Err("Violação de I-T05: Rollback é estritamente proibido de corromper logs de checkpoint")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flag_guardrail_i_t06() {
        let valid_flag = FeatureFlagPolicy {
            name: "network.experimental_transport".into(),
            controls_security_check: false,
            description: "Transporte alternativo".into(),
        };
        assert!(FlagGuardrail::validate_flag(&valid_flag).is_ok());

        let bad_flag = FeatureFlagPolicy {
            name: "bypass_verification_chunk".into(),
            controls_security_check: true,
            description: "Bypassa hash para performance".into(),
        };
        assert!(FlagGuardrail::validate_flag(&bad_flag).is_err());
    }

    #[test]
    fn test_rollback_guardrail_i_t05() {
        assert!(RollbackGuardrail::validate_rollback_target(RollbackTarget::CodeBinary).is_ok());
        assert!(
            RollbackGuardrail::validate_rollback_target(RollbackTarget::ConfigurationFile).is_ok()
        );
        assert!(RollbackGuardrail::validate_rollback_target(RollbackTarget::MmrLedger).is_err());
        assert!(
            RollbackGuardrail::validate_rollback_target(RollbackTarget::ReceiptDatabase).is_err()
        );
        assert!(
            RollbackGuardrail::validate_rollback_target(RollbackTarget::CheckpointLog).is_err()
        );
    }
}
